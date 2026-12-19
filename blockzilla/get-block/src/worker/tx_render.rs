//! Native WASM single-transaction and batch `getTransaction` renderer (`json` & `base64`).
//!
//! Renders ONLY the requested transaction index(es) directly out of a decoded `FetchedHotBlock`
//! without materializing sibling transactions or block rewards, sharing the zero-alloc SIMD128
//! JSON/Base64 streaming machinery already used by `getBlock`.

use super::*;
use crate::wire_decode::{MessageKind, MessageScratch, MetaScratch, RefScanScratch};
use tx_locator_wire::{
    Pubkey32, SINGLE_TX_FLAG_HAS_ERROR, SINGLE_TX_FLAG_HAS_METADATA, SINGLE_TX_FLAG_MESSAGE_V0,
    SINGLE_TX_FLAG_MESSAGE_V1, SINGLE_TX_FLAG_META_SCHEMA_LEGACY, WIRE_VERSION_V1,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum TxEncoding {
    #[default]
    Json,
    Base64,
}

impl TxEncoding {
    pub(super) fn parse(raw: &str) -> std::result::Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "base64" => Ok(Self::Base64),
            other => Err(format!(
                "unsupported encoding '{other}'; expected 'json' or 'base64'"
            )),
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Base64 => "base64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct TxRenderOptions {
    pub(super) encoding: TxEncoding,
    pub(super) max_supported_transaction_version: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TxRenderError {
    UnsupportedVersion {
        version: u8,
        max_supported: Option<u8>,
    },
    Internal(String),
}

impl TxRenderError {
    pub(super) fn message(&self) -> String {
        match self {
            Self::UnsupportedVersion {
                version,
                max_supported: None,
            } => format!(
                "Transaction version ({version}) is not supported by the requesting client. Please try the request again with the following configuration parameter: \"maxSupportedTransactionVersion\": {version}"
            ),
            Self::UnsupportedVersion {
                version,
                max_supported: Some(max_v),
            } => format!(
                "Transaction version ({version}) exceeds maxSupportedTransactionVersion ({max_v})"
            ),
            Self::Internal(msg) => msg.clone(),
        }
    }
}

#[inline]
fn check_supported_version(
    kind: MessageKind,
    max_supported: Option<u8>,
) -> std::result::Result<(), TxRenderError> {
    let version = match kind {
        MessageKind::Legacy => return Ok(()),
        MessageKind::V0 => 0u8,
        MessageKind::V1 => 1u8,
    };
    match max_supported {
        None => Err(TxRenderError::UnsupportedVersion {
            version,
            max_supported: None,
        }),
        Some(max_v) if version > max_v => Err(TxRenderError::UnsupportedVersion {
            version,
            max_supported: Some(max_v),
        }),
        Some(_) => Ok(()),
    }
}

#[inline]
fn message_kind(message: &ArchiveV2HotMessagePayload) -> MessageKind {
    match message {
        ArchiveV2HotMessagePayload::Legacy(_) => MessageKind::Legacy,
        ArchiveV2HotMessagePayload::V0(_) => MessageKind::V0,
        ArchiveV2HotMessagePayload::V1(_) => MessageKind::V1,
    }
}

#[inline]
fn write_version_field(w: &mut JsonByteWriter, kind: MessageKind) {
    w.raw(b",\"version\":");
    match kind {
        MessageKind::Legacy => w.raw(br#""legacy""#),
        MessageKind::V0 => w.raw(b"0"),
        MessageKind::V1 => w.raw(b"1"),
    }
}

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
        .ok_or_else(|| {
            TxRenderError::Internal("getTransaction requires full block access".into())
        })?;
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

    let mut wire_scratch = block_base64::WireScratch::default();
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
        msg_scratch.decode_current(msg_slice).map_err(|err| {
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
                None => block_base64::fill_message_scratch_wire_bytes(
                    &msg_scratch,
                    &mut resolver,
                    &mut wire_scratch,
                )
                .map_err(TxRenderError::Internal)?,
            }
        } else {
            block_base64::fill_message_scratch_wire_bytes(
                &msg_scratch,
                &mut resolver,
                &mut wire_scratch,
            )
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
            None => {
                block_base64::fill_message_wire_bytes(&message, &mut resolver, &mut wire_scratch)
                    .map_err(TxRenderError::Internal)?
            }
        };
        (kind, req)
    };
    if usize::from(required) != usize::from(row.signature_count) {
        return Err(TxRenderError::Internal(format!(
            "transaction {} signature count differs from its message header",
            row.tx_index
        )));
    }

    let mut flags = 0u8;
    match kind {
        MessageKind::Legacy => {}
        MessageKind::V0 => flags |= SINGLE_TX_FLAG_MESSAGE_V0,
        MessageKind::V1 => flags |= SINGLE_TX_FLAG_MESSAGE_V1,
    }
    if fetched.metadata_schema == MetadataSchema::Legacy {
        flags |= SINGLE_TX_FLAG_META_SCHEMA_LEGACY;
    }

    let mut pubkey_ids: Vec<u32> = Vec::new();
    let meta_slice: &[u8] = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            return Err(TxRenderError::Internal(format!(
                "tx_index {} has unsupported raw execution metadata",
                row.tx_index
            )));
        }
        flags |= SINGLE_TX_FLAG_HAS_METADATA;
        let slice = region_slice(
            &fetched.block.metadata_bytes,
            row.metadata_offset,
            row.metadata_len,
            "metadata",
            row.tx_index,
        )
        .map_err(TxRenderError::Internal)?;

        let mut push_key = |pk: CompactPubkey| -> std::result::Result<(), String> {
            if let CompactPubkey::Id(id) = pk
                && id != 0
            {
                pubkey_ids.push(id);
            }
            Ok(())
        };

        if fetched.metadata_schema == MetadataSchema::Current {
            if slice.first() == Some(&1) {
                flags |= SINGLE_TX_FLAG_HAS_ERROR;
            }
            let mut scan_scratch = RefScanScratch::default();
            crate::wire_decode::scan_metadata_refs_current(slice, &mut scan_scratch, push_key)
                .map_err(TxRenderError::Internal)?;
        } else {
            let meta = crate::archive_schema::decode_metadata(fetched.metadata_schema, slice)
                .map_err(|e| TxRenderError::Internal(format!("decode legacy metadata: {e}")))?;
            if meta.err.is_some() {
                flags |= SINGLE_TX_FLAG_HAS_ERROR;
            }
            for k in meta
                .loaded_writable_addresses
                .iter()
                .chain(&meta.loaded_readonly_addresses)
            {
                let _ = push_key(*k);
            }
            for b in meta
                .pre_token_balances
                .iter()
                .chain(&meta.post_token_balances)
            {
                for k in [b.mint, b.owner, b.program_id].into_iter().flatten() {
                    let _ = push_key(k);
                }
            }
            for r in &meta.rewards {
                let _ = push_key(r.pubkey);
            }
            if let Some(rd) = &meta.return_data {
                let _ = push_key(rd.program_id);
            }
            if let Some(logs) = &meta.logs {
                let _ = logs.try_for_each_pubkey(|k| push_key(k));
            }
        }
        slice
    } else {
        &[]
    };

    pubkey_ids.sort_unstable();
    pubkey_ids.dedup();
    let mut metadata_pubkeys: Vec<(u32, Pubkey32)> = Vec::with_capacity(pubkey_ids.len());
    for id in pubkey_ids {
        let pk = resolver.resolve_pubkey(id).ok_or_else(|| {
            TxRenderError::Internal(format!("block access is missing pubkey id {id}"))
        })?;
        metadata_pubkeys.push((id, pk));
    }

    // Single-pass borrowed serialize matching `SingleTxBundleV1` field-for-field with zero extra copies.
    let block_time = rpc_block_time(fetched.block.header.block_time);
    let borrowed = (
        WIRE_VERSION_V1,
        flags,
        fetched.row.slot,
        block_time,
        tx_index,
        signatures,
        wire_scratch.wire_message.as_slice(),
        meta_slice,
        metadata_pubkeys.as_slice(),
    );
    let est = 64
        + signatures.len()
        + wire_scratch.wire_message.len()
        + meta_slice.len()
        + metadata_pubkeys.len() * 36;
    let mut out = Vec::with_capacity(est);
    wincode::config::serialize_into(&mut out, &borrowed, wincode_leb128_config())
        .map_err(|e| TxRenderError::Internal(format!("encode SingleTxBundleV1: {e}")))?;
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
        .ok_or_else(|| {
            TxRenderError::Internal("getTransaction requires full block access".into())
        })?;
    // Zero-allocation binary-search resolver (avoids 144 KiB table+b58 cache for 1 tx!).
    let mut resolver = Resolver::new_lightweight(Some(full_access));

    let mut signature_index = 0usize;
    for prev in fetched.block.tx_rows.iter().take(idx) {
        signature_index = signature_index
            .checked_add(usize::from(prev.signature_count))
            .ok_or_else(|| TxRenderError::Internal("signature ordinal overflow".into()))?;
    }

    let mut wire_scratch = block_base64::WireScratch::default();
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut writer = JsonByteWriter::with_capacity(4096);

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
        .ok_or_else(|| {
            TxRenderError::Internal("getTransaction requires full block access".into())
        })?;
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

    let mut wire_scratch = block_base64::WireScratch::default();
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    // Reuse a single JsonByteWriter across all txs in the slot so each tx allocates ONE exact-sized Vec!
    let mut writer = JsonByteWriter::with_capacity(8192);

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
        )?;
        out.push(Some(writer.as_bytes().to_vec()));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_single_tx_object<'a>(
    writer: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    fetched: &'a FetchedHotBlock,
    row: &ArchiveV2HotTxRow,
    signature_index: usize,
    options: TxRenderOptions,
    wire_scratch: &mut block_base64::WireScratch,
    msg_scratch: &mut MessageScratch<'a>,
    meta_scratch: &mut MetaScratch<'a>,
    ix_scratch: &mut Vec<u8>,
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
        msg_scratch.decode_current(msg_slice).map_err(|err| {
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
                        None => block_base64::fill_message_scratch_wire_bytes(
                            msg_scratch,
                            resolver,
                            wire_scratch,
                        )
                        .map_err(TxRenderError::Internal)?,
                    }
                } else {
                    block_base64::fill_message_scratch_wire_bytes(
                        msg_scratch,
                        resolver,
                        wire_scratch,
                    )
                    .map_err(TxRenderError::Internal)?
                };
                if usize::from(required) != usize::from(row.signature_count) {
                    return Err(TxRenderError::Internal(format!(
                        "transaction {} signature count differs from its message header",
                        row.tx_index
                    )));
                }
                writer.raw(b"[\"");
                block_base64::write_transaction_base64(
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
                let mut sig_cursor = signature_index;
                if msg_scratch.has_ambiguous_tower_sync {
                    let mut message = decode_message(&fetched.block, row, fetched.message_schema)
                        .map_err(TxRenderError::Internal)?;
                    vote_proof::resolve_message(&mut message, resolver, signatures)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b"{\"signatures\":");
                    stream_transaction_signatures(writer, fetched, row, &mut sig_cursor)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b",\"message\":");
                    stream_message_value(writer, resolver, &message, false, true, ix_scratch)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b"}");
                } else {
                    writer.raw(b"{\"signatures\":");
                    stream_transaction_signatures(writer, fetched, row, &mut sig_cursor)
                        .map_err(TxRenderError::Internal)?;
                    writer.raw(b",\"message\":");
                    stream_message_scratch_value(
                        writer,
                        resolver,
                        msg_scratch,
                        false,
                        true,
                        ix_scratch,
                    )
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
                    None => block_base64::fill_message_wire_bytes(&message, resolver, wire_scratch)
                        .map_err(TxRenderError::Internal)?,
                };
                if usize::from(required) != usize::from(row.signature_count) {
                    return Err(TxRenderError::Internal(format!(
                        "transaction {} signature count differs from its message header",
                        row.tx_index
                    )));
                }
                writer.raw(b"[\"");
                block_base64::write_transaction_base64(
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
                let mut sig_cursor = signature_index;
                writer.raw(b"{\"signatures\":");
                stream_transaction_signatures(writer, fetched, row, &mut sig_cursor)
                    .map_err(TxRenderError::Internal)?;
                writer.raw(b",\"message\":");
                stream_message_value(writer, resolver, &message, false, true, ix_scratch)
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
            meta_scratch.decode_current(meta_slice).map_err(|err| {
                TxRenderError::Internal(format!("decode metadata tx_index {}: {err}", row.tx_index))
            })?;
            stream_metadata_scratch_value(writer, resolver, meta_scratch, false)
                .map_err(TxRenderError::Internal)?;
        }
    } else {
        let metadata = decode_metadata(&fetched.block, row, fetched.metadata_schema)
            .map_err(TxRenderError::Internal)?;
        stream_metadata_value(writer, resolver, metadata.as_ref(), false)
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
        ArchiveV2HotBlockHeader, ArchiveV2HotInstruction, ArchiveV2HotLegacyMessage,
        ArchiveV2HotV0Message,
    };
    use blockzilla_compact::{
        CompactMessageHeader, OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
    };
    use tx_locator_wire::SingleTxBundleV1;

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
            access: Some(FetchedAccess::Full(access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        }
    }

    #[test]
    fn renders_single_and_batch_json_and_base64_and_enforces_version() {
        let source = client::offline_source();
        let fetched = sample_fetched_block();

        // Legacy tx 0 succeeds with default options (no maxSupportedTransactionVersion).
        let legacy_json =
            render_single_tx_json_bytes(&source, &fetched, 0, TxRenderOptions::default())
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
        assert_eq!(
            parsed["transaction"]["signatures"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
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
    }
}
