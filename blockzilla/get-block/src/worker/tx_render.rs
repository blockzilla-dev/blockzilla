//! Native WASM single-transaction and batch `getTransaction` renderer (`json`, `base64`, and `.bin`).
//!
//! Renders ONLY the requested transaction index(es) directly out of a decoded `FetchedHotBlock`
//! without materializing sibling transactions or block rewards, delegating all JSON, Base64,
//! and `SingleTxBundleV1` serialization to the shared `blockzilla-rpc-render` crate.

use super::*;
use crate::wire_decode::{MessageKind, MessageScratch, MetaScratch};
use blockzilla_rpc_render::{
    JsonByteWriter as CoreJsonByteWriter, WireScratch, check_supported_version,
    encode_single_tx_bundle_v1, encode_v3_tx_bundle_unresolved, fill_message_scratch_wire_bytes,
    fill_message_wire_bytes, message_kind, peek_current_message_kind, write_message_owned,
    write_message_scratch, write_metadata_owned, write_metadata_scratch, write_signatures_array,
    write_transaction_base64, write_version_field,
};
pub(super) use blockzilla_rpc_render::{
    TransactionEncoding as TxEncoding, TxRenderError, TxRenderOptions,
};

/// Render a single transaction `(slot, tx_index)` directly into a first-class binary Wincode
/// `SingleTxBundleV1` payload (`GET /v1/block/:slot/:txIndex.bin`):
/// - Canonical raw signatures (`signature_count * 64` B)
/// - Canonical Solana wire message bytes (ready for Ed25519 verify & sRFC #19 BLAKE3 txid)
/// - Raw Compact V2 metadata bytes + ONLY the `(id, pubkey)` entries referenced inside that metadata
///
/// Unlike legacy JSON-RPC, omitting `max_supported_version` allows all versions (`0..=2`); passing
/// `Some(v)` enforces the cap identically to JSON.
pub(super) fn render_single_tx_wincode_bytes(
    _source: &WorkerSource,
    fetched: &FetchedHotBlock,
    tx_index: u32,
    max_supported_version: Option<u8>,
) -> std::result::Result<Option<Vec<u8>>, TxRenderError> {
    let idx = tx_index as usize;
    let Some(row) = fetched.block.tx_rows.get(idx) else {
        return Ok(None);
    };
    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| TxRenderError::Internal("getTransaction requires full block access".into()))?;
    // Zero-allocation binary-search resolver (avoids 32 KiB hash table + 112 KiB b58 cache!).
    let mut resolver = Resolver::new_lightweight(Some(full_access));

    let mut signature_index = 0usize;
    for prev in fetched.block.tx_rows.iter().take(idx) {
        signature_index = signature_index
            .checked_add(usize::from(prev.signature_count))
            .ok_or_else(|| TxRenderError::Internal("signature ordinal overflow".into()))?;
    }
    let signatures = transaction_signature_bytes(fetched, &row, signature_index)
        .map_err(TxRenderError::Internal)?;

    let mut wire_scratch = WireScratch::default();
    let mut msg_scratch = MessageScratch::default();
    let effective_max_v = Some(max_supported_version.unwrap_or(2));

    let (kind, required) = if fetched.message_schema == MessageSchema::Current {
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has an unsupported raw transaction",
                row.tx_index
            )));
        }
        let msg_slice = region_slice(
            &fetched.block.message_bytes,
            row.message_offset,
            row.message_len,
            "message",
            row.tx_index,
        )
        .map_err(TxRenderError::Internal)?;
        msg_scratch
            .decode_current(msg_slice)
            .map_err(|err| {
                TxRenderError::Internal(format!("decode message tx_index {}: {err}", row.tx_index))
            })?;
        check_supported_version(msg_scratch.kind, effective_max_v)?;
        let req = if msg_scratch.has_ambiguous_tower_sync {
            let message = decode_message(&fetched.block, &row, fetched.message_schema)
                .map_err(TxRenderError::Internal)?;
            match vote_proof::resolve_message_wire(
                &message,
                &mut resolver,
                signatures,
                &mut wire_scratch.static_keys,
                &mut wire_scratch.lookup_keys,
                &mut wire_scratch.wire_message,
            )
            .map_err(TxRenderError::Internal)?
            {
                Some(r) => r,
                None => fill_message_scratch_wire_bytes(
                    &msg_scratch,
                    &mut resolver,
                    &mut wire_scratch,
                )
                .map_err(TxRenderError::Internal)?,
            }
        } else {
            fill_message_scratch_wire_bytes(&msg_scratch, &mut resolver, &mut wire_scratch)
                .map_err(TxRenderError::Internal)?
        };
        (msg_scratch.kind, req)
    } else {
        let message = decode_message(&fetched.block, &row, fetched.message_schema)
            .map_err(TxRenderError::Internal)?;
        let kind = message_kind(&message);
        check_supported_version(kind, effective_max_v)?;
        let req = match vote_proof::resolve_message_wire(
            &message,
            &mut resolver,
            signatures,
            &mut wire_scratch.static_keys,
            &mut wire_scratch.lookup_keys,
            &mut wire_scratch.wire_message,
        )
        .map_err(TxRenderError::Internal)?
        {
            Some(r) => r,
            None => fill_message_wire_bytes(&message, &mut resolver, &mut wire_scratch)
                .map_err(TxRenderError::Internal)?,
        };
        (kind, req)
    };
    if usize::from(required) != usize::from(row.signature_count) {
        return Err(TxRenderError::Internal(format!(
            "transaction {} signature count differs from its message header",
            row.tx_index
        )));
    }

    let mut decoded_legacy_meta: Option<CompactMetaV1> = None;
    let mut current_meta_slice: Option<&[u8]> = None;
    let mut legacy_meta_slice: Option<&[u8]> = None;

    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has unsupported raw execution metadata",
                row.tx_index
            )));
        }
        let slice = region_slice(
            &fetched.block.metadata_bytes,
            row.metadata_offset,
            row.metadata_len,
            "metadata",
            row.tx_index,
        )
        .map_err(TxRenderError::Internal)?;
        if fetched.metadata_schema == MetadataSchema::Current {
            current_meta_slice = Some(slice);
        } else {
            let meta = crate::archive_schema::decode_metadata(fetched.metadata_schema, slice)
                .map_err(|e| TxRenderError::Internal(format!("decode legacy metadata: {e}")))?;
            decoded_legacy_meta = Some(meta);
            legacy_meta_slice = Some(slice);
        }
    }

    let legacy_meta = legacy_meta_slice.zip(decoded_legacy_meta.as_ref());
    let out = encode_single_tx_bundle_v1(
        fetched.row.slot,
        fetched.block.header.block_time,
        tx_index,
        kind,
        signatures,
        &wire_scratch.wire_message,
        current_meta_slice,
        legacy_meta,
        &resolver,
    )
    .map_err(TxRenderError::Internal)?;
    Ok(Some(out))
}

/// Render a single V3 transaction `(slot, tx_index)` directly into an unresolved `BZV3TX01`
/// bundle (`GET /v1/block/:slot/:txIndex.bin`) with flat `V3TxResolveInfo` (no `u32`/`i32` ID
/// pairs, no `wire_message` reconstruction, no Ed25519 work).
///
/// - `include_resolve = true`: remaps pubkeys to dense 1-based tx-local indices (`1..=S` =
///   `static_account_keys` in exact tx order, `S+1..=K` = extra ALT/loaded/metadata keys) and
///   embeds flat `V3TxResolveInfo`.
/// - `include_resolve = false` (`?resolve=skip` / `?access=skip`): emits raw epoch-ID slices
///   with `resolve_info = None`.
/// - Historical non-Current schemas fall back to `SingleTxBundleV1`.
pub(super) fn render_single_tx_v3_resolve_bytes(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    tx_index: u32,
    max_supported_version: Option<u8>,
    include_resolve: bool,
) -> std::result::Result<Option<Vec<u8>>, TxRenderError> {
    if fetched.message_schema != MessageSchema::Current
        || fetched.metadata_schema != MetadataSchema::Current
    {
        return render_single_tx_wincode_bytes(source, fetched, tx_index, max_supported_version);
    }
    let idx = tx_index as usize;
    let Some(row) = fetched.block.tx_rows.get(idx) else {
        return Ok(None);
    };
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Err(TxRenderError::Internal(format!(
            "tx_index {} has an unsupported raw transaction",
            row.tx_index
        )));
    }
    let mut signature_index = 0usize;
    for prev in fetched.block.tx_rows.iter().take(idx) {
        signature_index = signature_index
            .checked_add(usize::from(prev.signature_count))
            .ok_or_else(|| TxRenderError::Internal("signature ordinal overflow".into()))?;
    }
    let signatures = transaction_signature_bytes(fetched, &row, signature_index)
        .map_err(TxRenderError::Internal)?;

    let msg_slice = region_slice(
        &fetched.block.message_bytes,
        row.message_offset,
        row.message_len,
        "message",
        row.tx_index,
    )
    .map_err(TxRenderError::Internal)?;
    let kind = peek_current_message_kind(msg_slice).map_err(TxRenderError::Internal)?;
    let effective_max_v = Some(max_supported_version.unwrap_or(2));
    check_supported_version(kind, effective_max_v)?;

    let meta_slice = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has unsupported raw execution metadata",
                row.tx_index
            )));
        }
        Some(
            region_slice(
                &fetched.block.metadata_bytes,
                row.metadata_offset,
                row.metadata_len,
                "metadata",
                row.tx_index,
            )
            .map_err(TxRenderError::Internal)?,
        )
    } else {
        None
    };

    let out = if include_resolve {
        let full_access = fetched
            .access
            .as_ref()
            .and_then(FetchedAccess::full)
            .ok_or_else(|| {
                TxRenderError::Internal("getTransaction requires full block resolve info".into())
            })?;
        let mut resolver = Resolver::new_lightweight(Some(full_access));
        encode_v3_tx_bundle_unresolved(
            fetched.row.slot,
            fetched.block.header.block_time,
            tx_index,
            row.signature_count,
            signatures,
            msg_slice,
            meta_slice,
            Some(&mut resolver),
        )
        .map_err(TxRenderError::Internal)?
    } else {
        encode_v3_tx_bundle_unresolved::<Resolver<'_>>(
            fetched.row.slot,
            fetched.block.header.block_time,
            tx_index,
            row.signature_count,
            signatures,
            msg_slice,
            meta_slice,
            None,
        )
        .map_err(TxRenderError::Internal)?
    };
    Ok(Some(out))
}

/// Render a single transaction `(slot, tx_index)` from an already-fetched `FetchedHotBlock`
/// directly into canonical Solana RPC `getTransaction` JSON bytes:
/// `{"slot":...,"blockTime":...,"transaction":...,"meta":...,"version":...}`.
///
/// Returns `Ok(None)` when `tx_index >= block.tx_rows.len()`.
pub(super) fn render_single_tx_json_bytes(
    _source: &WorkerSource,
    fetched: &FetchedHotBlock,
    tx_index: u32,
    options: TxRenderOptions,
) -> std::result::Result<Option<Vec<u8>>, TxRenderError> {
    let idx = tx_index as usize;
    let Some(row) = fetched.block.tx_rows.get(idx) else {
        return Ok(None);
    };
    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| TxRenderError::Internal("getTransaction requires full block access".into()))?;
    // Zero-allocation binary-search resolver (avoids 144 KiB table+b58 cache for 1 tx!).
    let mut resolver = Resolver::new_lightweight(Some(full_access));

    let mut signature_index = 0usize;
    for prev in fetched.block.tx_rows.iter().take(idx) {
        signature_index = signature_index
            .checked_add(usize::from(prev.signature_count))
            .ok_or_else(|| TxRenderError::Internal("signature ordinal overflow".into()))?;
    }

    let mut wire_scratch = WireScratch::default();
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut log_buf = String::new();
    let mut writer = CoreJsonByteWriter::with_capacity_unindexed(4096);

    write_single_tx_object(
        &mut writer,
        &mut resolver,
        fetched,
        &row,
        signature_index,
        options,
        &mut wire_scratch,
        &mut msg_scratch,
        &mut meta_scratch,
        &mut ix_scratch,
        &mut log_buf,
    )?;

    Ok(Some(writer.into_inner()))
}

/// Render multiple `tx_indices` from the SAME `FetchedHotBlock` in one pass, reusing the
/// resolver and scratch buffers across all requested transactions.
///
/// Output vector matches `tx_indices` order 1:1 (`None` for out-of-range indices).
pub(super) fn render_slot_txs_json_bytes(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    tx_indices: &[u32],
    options: TxRenderOptions,
) -> std::result::Result<Vec<Option<Vec<u8>>>, TxRenderError> {
    if tx_indices.is_empty() {
        return Ok(Vec::new());
    }
    let tx_count = fetched.block.tx_rows.len();
    let mut max_valid_idx: Option<usize> = None;
    for &idx in tx_indices {
        let i = idx as usize;
        if i < tx_count {
            max_valid_idx = Some(max_valid_idx.map_or(i, |cur| cur.max(i)));
        }
    }
    let Some(max_idx) = max_valid_idx else {
        return Ok(vec![None; tx_indices.len()]);
    };

    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| TxRenderError::Internal("getTransaction requires full block access".into()))?;
    // Only allocate hash table + quoted-b58 cache when rendering >= 16 txs from the same slot.
    let mut resolver = if tx_indices.len() >= 16 {
        Resolver::new(source, Some(full_access))
    } else {
        Resolver::new_lightweight(Some(full_access))
    };

    // Compute signature start offsets for 0..=max_idx in one tight pass.
    let mut sig_offsets = Vec::with_capacity(max_idx + 1);
    let mut running_sig = 0usize;
    for row in fetched.block.tx_rows.iter().take(max_idx + 1) {
        sig_offsets.push(running_sig);
        running_sig = running_sig
            .checked_add(usize::from(row.signature_count))
            .ok_or_else(|| TxRenderError::Internal("signature ordinal overflow".into()))?;
    }

    let mut wire_scratch = WireScratch::default();
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut log_buf = String::new();
    // Reuse a single JsonByteWriter across all txs in the slot so each tx allocates ONE exact-sized Vec!
    let mut writer = CoreJsonByteWriter::with_capacity(8192);

    let mut out = Vec::with_capacity(tx_indices.len());
    for &tx_index in tx_indices {
        let idx = tx_index as usize;
        let Some(row) = fetched.block.tx_rows.get(idx) else {
            out.push(None);
            continue;
        };
        writer.clear_buffer();
        write_single_tx_object(
            &mut writer,
            &mut resolver,
            fetched,
            &row,
            sig_offsets[idx],
            options,
            &mut wire_scratch,
            &mut msg_scratch,
            &mut meta_scratch,
            &mut ix_scratch,
            &mut log_buf,
        )?;
        out.push(Some(writer.as_bytes().to_vec()));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_single_tx_object<'a>(
    writer: &mut CoreJsonByteWriter,
    resolver: &mut Resolver<'_>,
    fetched: &'a FetchedHotBlock,
    row: &ArchiveV2HotTxRow,
    signature_index: usize,
    options: TxRenderOptions,
    wire_scratch: &mut WireScratch,
    msg_scratch: &mut MessageScratch<'a>,
    meta_scratch: &mut MetaScratch<'a>,
    ix_scratch: &mut Vec<u8>,
    log_buf: &mut String,
) -> std::result::Result<(), TxRenderError> {
    let signatures = transaction_signature_bytes(fetched, row, signature_index)
        .map_err(TxRenderError::Internal)?;
    let use_zero_alloc_msg = fetched.message_schema == MessageSchema::Current;
    let use_zero_alloc_meta = fetched.metadata_schema == MetadataSchema::Current;

    // Decode message first and validate `maxSupportedTransactionVersion` before emitting bytes.
    let kind = if use_zero_alloc_msg {
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has an unsupported raw transaction",
                row.tx_index
            )));
        }
        let msg_slice = region_slice(
            &fetched.block.message_bytes,
            row.message_offset,
            row.message_len,
            "message",
            row.tx_index,
        )
        .map_err(TxRenderError::Internal)?;
        msg_scratch
            .decode_current(msg_slice)
            .map_err(|err| {
                TxRenderError::Internal(format!("decode message tx_index {}: {err}", row.tx_index))
            })?;
        check_supported_version(msg_scratch.kind, options.max_supported_transaction_version)?;

        writer.raw(b"{\"slot\":");
        writer.u64(fetched.row.slot);
        writer.raw(b",\"blockTime\":");
        writer.option_i64(rpc_block_time(fetched.block.header.block_time));
        writer.raw(b",\"transaction\":");

        match options.encoding {
            TxEncoding::Base64 => {
                let required = if msg_scratch.has_ambiguous_tower_sync {
                    let message = decode_message(&fetched.block, row, fetched.message_schema)
                        .map_err(TxRenderError::Internal)?;
                    match vote_proof::resolve_message_wire(
                        &message,
                        resolver,
                        signatures,
                        &mut wire_scratch.static_keys,
                        &mut wire_scratch.lookup_keys,
                        &mut wire_scratch.wire_message,
                    )
                    .map_err(TxRenderError::Internal)?
                    {
                        Some(req) => req,
                        None => fill_message_scratch_wire_bytes(
                            msg_scratch,
                            resolver,
                            wire_scratch,
                        )
                        .map_err(TxRenderError::Internal)?,
                    }
                } else {
                    fill_message_scratch_wire_bytes(msg_scratch, resolver, wire_scratch)
                        .map_err(TxRenderError::Internal)?
                };
                if usize::from(required) != usize::from(row.signature_count) {
                    return Err(TxRenderError::Internal(format!(
                        "transaction {} signature count differs from its message header",
                        row.tx_index
                    )));
                }
                writer.raw(b"[\"");
                write_transaction_base64(
                    writer,
                    signatures,
                    required,
                    &wire_scratch.wire_message,
                    msg_scratch.kind == MessageKind::V1,
                    &mut wire_scratch.tx_wire,
                )
                .map_err(TxRenderError::Internal)?;
                writer.raw(b"\",\"base64\"]");
            }
            TxEncoding::Json => {
                if msg_scratch.has_ambiguous_tower_sync {
                    let mut message = decode_message(&fetched.block, row, fetched.message_schema)
                        .map_err(TxRenderError::Internal)?;
                    vote_proof::resolve_message(&mut message, resolver, signatures)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b"{\"signatures\":");
                    write_signatures_array(writer, signatures).map_err(TxRenderError::Internal)?;
                    writer.raw(b",\"message\":");
                    write_message_owned(writer, resolver, &message, false, true, ix_scratch)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b"}");
                } else {
                    writer.raw(b"{\"signatures\":");
                    write_signatures_array(writer, signatures).map_err(TxRenderError::Internal)?;
                    writer.raw(b",\"message\":");
                    write_message_scratch(writer, resolver, msg_scratch, false, true, ix_scratch)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b"}");
                }
            }
        }
        msg_scratch.kind
    } else {
        let mut message = decode_message(&fetched.block, row, fetched.message_schema)
            .map_err(TxRenderError::Internal)?;
        let kind = message_kind(&message);
        check_supported_version(kind, options.max_supported_transaction_version)?;

        writer.raw(b"{\"slot\":");
        writer.u64(fetched.row.slot);
        writer.raw(b",\"blockTime\":");
        writer.option_i64(rpc_block_time(fetched.block.header.block_time));
        writer.raw(b",\"transaction\":");

        match options.encoding {
            TxEncoding::Base64 => {
                let required = match vote_proof::resolve_message_wire(
                    &message,
                    resolver,
                    signatures,
                    &mut wire_scratch.static_keys,
                    &mut wire_scratch.lookup_keys,
                    &mut wire_scratch.wire_message,
                )
                .map_err(TxRenderError::Internal)?
                {
                    Some(req) => req,
                    None => fill_message_wire_bytes(&message, resolver, wire_scratch)
                        .map_err(TxRenderError::Internal)?,
                };
                if usize::from(required) != usize::from(row.signature_count) {
                    return Err(TxRenderError::Internal(format!(
                        "transaction {} signature count differs from its message header",
                        row.tx_index
                    )));
                }
                writer.raw(b"[\"");
                write_transaction_base64(
                    writer,
                    signatures,
                    required,
                    &wire_scratch.wire_message,
                    kind == MessageKind::V1,
                    &mut wire_scratch.tx_wire,
                )
                .map_err(TxRenderError::Internal)?;
                writer.raw(b"\",\"base64\"]");
            }
            TxEncoding::Json => {
                vote_proof::resolve_message(&mut message, resolver, signatures)
                    .map_err(TxRenderError::Internal)?;
                writer.raw(b"{\"signatures\":");
                write_signatures_array(writer, signatures).map_err(TxRenderError::Internal)?;
                writer.raw(b",\"message\":");
                write_message_owned(writer, resolver, &message, false, true, ix_scratch)
                    .map_err(TxRenderError::Internal)?;
                writer.raw(b"}");
            }
        }
        kind
    };

    writer.raw(b",\"meta\":");
    if use_zero_alloc_meta {
        if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
            writer.raw(b"null");
        } else if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has unsupported raw execution metadata",
                row.tx_index
            )));
        } else {
            let meta_slice = region_slice(
                &fetched.block.metadata_bytes,
                row.metadata_offset,
                row.metadata_len,
                "metadata",
                row.tx_index,
            )
            .map_err(TxRenderError::Internal)?;
            meta_scratch
                .decode_current(meta_slice)
                .map_err(|err| {
                    TxRenderError::Internal(format!(
                        "decode metadata tx_index {}: {err}",
                        row.tx_index
                    ))
                })?;
            write_metadata_scratch(writer, resolver, meta_scratch, false, log_buf)
                .map_err(TxRenderError::Internal)?;
        }
    } else {
        let metadata = decode_metadata(&fetched.block, row, fetched.metadata_schema)
            .map_err(TxRenderError::Internal)?;
        write_metadata_owned(writer, resolver, metadata.as_ref(), false, log_buf)
            .map_err(TxRenderError::Internal)?;
    }
    write_version_field(writer, kind);
    writer.raw(b"}");
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ArchiveV2HotBlockHeader, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
        ArchiveV2HotLegacyMessage, ArchiveV2HotV0Message,
    };
    use blockzilla_compact::{
        CompactMessageHeader, OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
    };
    use tx_locator_wire::{
        SINGLE_TX_FLAG_HAS_ERROR, SINGLE_TX_FLAG_HAS_METADATA, SINGLE_TX_FLAG_MESSAGE_V0,
        SingleTxBundleV1, WIRE_VERSION_V1,
    };

    pub(in crate::worker) fn sample_fetched_block_for_tests() -> FetchedHotBlock {
        sample_fetched_block()
    }

    fn sample_fetched_block() -> FetchedHotBlock {
        let fee_payer = [1u8; 32];
        let program = [2u8; 32];
        let lut_key = [3u8; 32];
        let recent_bh = [7u8; 32];
        let sig0 = [0x11u8; 64];
        let sig1 = [0x22u8; 64];

        let legacy_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3, 4]),
            }],
        });

        let v0_msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2],
                data: ArchiveV2HotInstructionData::Raw(vec![9, 8, 7]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(3),
                writable_indexes: vec![0],
                readonly_indexes: vec![],
            }],
        });

        let legacy_bytes =
            wincode::config::serialize(&legacy_msg, wincode_leb128_config()).unwrap();
        let v0_bytes = wincode::config::serialize(&v0_msg, wincode_leb128_config()).unwrap();

        let meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2100),
            cost_units: Some(3000),
        };
        let meta_bytes = wincode::config::serialize(&meta, wincode_leb128_config()).unwrap();

        let mut message_bytes = Vec::new();
        message_bytes.extend_from_slice(&legacy_bytes);
        let v0_offset = message_bytes.len() as u32;
        message_bytes.extend_from_slice(&v0_bytes);

        let blob = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 474_768_000,
                parent_slot: 474_767_999,
                block_time: Some(1_735_000_000),
                block_height: Some(450_000_000),
                blockhash_id: 0,
                previous_blockhash_id: 0,
                rewards: None,
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                    message_offset: 0,
                    message_len: legacy_bytes.len() as u32,
                    metadata_offset: 0,
                    metadata_len: meta_bytes.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                    message_offset: v0_offset,
                    message_len: v0_bytes.len() as u32,
                    metadata_offset: 0,
                    metadata_len: meta_bytes.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
            ],
            message_bytes,
            metadata_bytes: meta_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let decoded_len = blob.message_bytes.len() + blob.metadata_bytes.len();
        let block = HotBlockData::from(blob);

        let mut signatures = Vec::with_capacity(128);
        signatures.extend_from_slice(&sig0);
        signatures.extend_from_slice(&sig1);

        let access = FullAccessData {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash: recent_bh,
            previous_blockhash: [6u8; 32],
            signature_counts: vec![1, 1],
            signatures: signatures.into(),
            signatures_base_ordinal: 0,
            pubkeys: vec![
                ArchiveV2BlockAccessPubkey {
                    id: 1,
                    pubkey: fee_payer,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 2,
                    pubkey: program,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 3,
                    pubkey: lut_key,
                },
            ],
            v3_packed_pubkeys: vec![],
            blockhashes: vec![ArchiveV2BlockAccessBlockhash {
                id: 0,
                blockhash: recent_bh,
            }],
            vote_hashes: vec![],
        };

        FetchedHotBlock {
            epoch: 1099,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: 0,
                block_len: decoded_len as u32,
                access_offset: 0,
                access_len: 0,
            },
            row: ArchiveV2HotBlockIndexRow {
                slot: 474_768_000,
                block_id: 0,
                compressed_offset: 0,
                compressed_len: decoded_len as u32,
                uncompressed_len: decoded_len as u32,
                tx_count: 2,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 2,
            },
            decoded_len,
            block,
            v3_frames: None,
            access: Some(FetchedAccess::Full(access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
            tower_sync_canonical: true,
        }
    }

    #[test]
    fn renders_single_and_batch_json_and_base64_and_enforces_version() {
        let source = client::offline_source();
        let fetched = sample_fetched_block();

        // Legacy tx 0 succeeds with default options (no maxSupportedTransactionVersion).
        let legacy_json = render_single_tx_json_bytes(&source, &fetched, 0, TxRenderOptions::default())
            .expect("legacy json")
            .expect("present");
        let parsed: Value = serde_json::from_slice(&legacy_json).expect("valid json");
        assert_eq!(parsed["slot"], 474_768_000);
        assert_eq!(parsed["blockTime"], 1_735_000_000);
        assert_eq!(parsed["version"], "legacy");
        assert_eq!(parsed["meta"]["fee"], 5_000);
        assert_eq!(parsed["meta"]["computeUnitsConsumed"], 2100);
        // Agave getTransaction JSON emits null stackHeight on top-level instructions (C6).
        assert!(parsed["transaction"]["message"]["instructions"][0]["stackHeight"].is_null());
        assert_eq!(parsed["transaction"]["signatures"].as_array().unwrap().len(), 1);
        assert_eq!(
            parsed["transaction"]["message"]["accountKeys"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // V0 tx 1 fails when maxSupportedTransactionVersion is None.
        let v0_err = render_single_tx_json_bytes(&source, &fetched, 1, TxRenderOptions::default())
            .expect_err("v0 must require maxSupportedTransactionVersion");
        assert_eq!(
            v0_err,
            TxRenderError::UnsupportedVersion {
                version: 0,
                max_supported: None,
            }
        );

        // V0 tx 1 succeeds with maxSupportedTransactionVersion = 0 in BOTH json and base64.
        let v0_json = render_single_tx_json_bytes(
            &source,
            &fetched,
            1,
            TxRenderOptions {
                encoding: TxEncoding::Json,
                max_supported_transaction_version: Some(0),
            },
        )
        .expect("v0 json")
        .expect("present");
        let v0_val: Value = serde_json::from_slice(&v0_json).expect("valid v0 json");
        assert_eq!(v0_val["version"], 0);
        assert_eq!(
            v0_val["transaction"]["message"]["addressTableLookups"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let v0_b64 = render_single_tx_json_bytes(
            &source,
            &fetched,
            1,
            TxRenderOptions {
                encoding: TxEncoding::Base64,
                max_supported_transaction_version: Some(0),
            },
        )
        .expect("v0 base64")
        .expect("present");
        let v0_b64_val: Value = serde_json::from_slice(&v0_b64).expect("valid v0 b64 json");
        assert_eq!(v0_b64_val["version"], 0);
        assert_eq!(v0_b64_val["transaction"][1], "base64");
        let wire_bytes = base64::engine::general_purpose::STANDARD
            .decode(v0_b64_val["transaction"][0].as_str().unwrap())
            .expect("valid base64");
        // 1 sig count byte + 64 sig bytes + 0x80 v0 prefix
        assert_eq!(wire_bytes[0], 1);
        assert_eq!(&wire_bytes[1..65], &[0x22u8; 64]);
        assert_eq!(wire_bytes[65], 0x80);

        // Out-of-bounds returns Ok(None), and batch handles arbitrary order + OOB cleanly.
        assert!(
            render_single_tx_json_bytes(&source, &fetched, 99, TxRenderOptions::default())
                .unwrap()
                .is_none()
        );
        let batch = render_slot_txs_json_bytes(
            &source,
            &fetched,
            &[1, 99, 0],
            TxRenderOptions {
                encoding: TxEncoding::Json,
                max_supported_transaction_version: Some(2),
            },
        )
        .expect("batch render");
        assert_eq!(batch.len(), 3);
        assert!(batch[0].is_some());
        assert!(batch[1].is_none());
        assert!(batch[2].is_some());

        // First-class binary Wincode SingleTxBundleV1 roundtrip & parity with wire Base64.
        let bin_bytes = render_single_tx_wincode_bytes(&source, &fetched, 1, None)
            .expect("v0 .bin succeeds without explicit maxSupportedTransactionVersion")
            .expect("present");
        let decoded_bin = SingleTxBundleV1::from_wincode_bytes(&bin_bytes).expect("valid wincode");
        assert_eq!(decoded_bin.version, WIRE_VERSION_V1);
        assert_eq!(decoded_bin.slot, 474_768_000);
        assert_eq!(decoded_bin.tx_index, 1);
        assert_eq!(decoded_bin.signatures, vec![0x22u8; 64]);
        assert_eq!(decoded_bin.wire_message, wire_bytes[65..]);
        assert!((decoded_bin.flags & SINGLE_TX_FLAG_HAS_METADATA) != 0);
        assert!((decoded_bin.flags & SINGLE_TX_FLAG_MESSAGE_V0) != 0);
        assert!((decoded_bin.flags & SINGLE_TX_FLAG_HAS_ERROR) == 0);
        assert!(bin_bytes.len() < v0_json.len());

        // V3 unresolved `BZV3TX01` + flat `V3TxResolveInfo` roundtrip & byte-exact wire parity.
        let v3_bin = render_single_tx_v3_resolve_bytes(&source, &fetched, 1, None, true)
            .expect("v3 unresolved .bin succeeds")
            .expect("present");
        assert!(blockzilla_archive_v2::is_v3_tx_bundle(&v3_bin));
        let dec_v3 =
            blockzilla_archive_v2::decode_v3_tx_bundle_borrowed(&v3_bin).expect("valid BZV3TX01");
        assert_eq!(dec_v3.slot, 474_768_000);
        assert_eq!(dec_v3.tx_index, 1);
        assert_eq!(dec_v3.static_account_count, 2);
        assert_eq!(dec_v3.signatures, vec![0x22u8; 64].as_slice());
        assert!((dec_v3.flags & blockzilla_archive_v2::V3_TX_FLAG_MESSAGE_V0) != 0);
        assert!((dec_v3.flags & blockzilla_archive_v2::V3_TX_FLAG_HAS_METADATA) != 0);
        assert!((dec_v3.flags & blockzilla_archive_v2::V3_TX_FLAG_HAS_RESOLVE_INFO) != 0);
        let ri = dec_v3.resolve_info.as_ref().expect("resolve_info present");
        // Static accounts appear first in exact transaction order (1..=S), followed by ALT + loaded.
        assert_eq!(ri.pubkey(1), Some([1u8; 32]));
        assert_eq!(ri.pubkey(2), Some([2u8; 32]));
        assert_eq!(ri.recent_blockhash, Some([7u8; 32]));
        // Reconstruct Solana wire message directly from `BZV3TX01` using O(1) `V3TxResolveResolver`.
        let mut v3_msg_scratch = MessageScratch::default();
        v3_msg_scratch
            .decode_current(dec_v3.message_bytes)
            .expect("decode v3 tx-local message");
        let mut v3_resolver = blockzilla_rpc_render::V3TxResolveResolver::new(ri);
        let mut v3_wire_scratch = WireScratch::default();
        let req_sigs =
            fill_message_scratch_wire_bytes(&v3_msg_scratch, &mut v3_resolver, &mut v3_wire_scratch)
                .expect("reconstruct wire from BZV3TX01");
        assert_eq!(req_sigs, 1);
        assert_eq!(v3_wire_scratch.wire_message.as_slice(), &wire_bytes[65..]);
        // `?resolve=skip` omits `resolve_info` while preserving compact epoch-ID slices.
        let v3_skip = render_single_tx_v3_resolve_bytes(&source, &fetched, 1, None, false)
            .expect("v3 resolve=skip succeeds")
            .expect("present");
        let dec_skip =
            blockzilla_archive_v2::decode_v3_tx_bundle_borrowed(&v3_skip).expect("valid skip");
        assert!(dec_skip.resolve_info.is_none());
        assert_eq!(dec_skip.static_account_count, 2);
        assert!(v3_skip.len() < v3_bin.len());
    }
}
