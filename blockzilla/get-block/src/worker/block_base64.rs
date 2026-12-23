//! Solana getBlock with Base64 transaction wire bytes and normal RPC metadata.

use super::*;
use signed_message_wire::{
    self as signed_message, SignedInstruction, SignedMessage, SignedMessageError,
    SignedMessageVersion, SignedTransactionConfig, VoteHashResolver, reconstruct_instruction_data,
    serialize_signed_message,
};

const MAX_TRANSACTION_WIRE_BYTES: usize = 65_536;
const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V0_MESSAGE_VERSION: u8 = 0;

#[derive(Default)]
struct WireScratch {
    static_keys: Vec<[u8; 32]>,
    lookup_keys: Vec<[u8; 32]>,
    reconstructed_ix: Vec<u8>,
    wire_message: Vec<u8>,
    tx_wire: Vec<u8>,
}

async fn write_block_signatures_array(
    writer: &mut JsonByteWriter,
    access: &FetchedAccess,
) -> std::result::Result<(), String> {
    let sigs_raw = access.signatures();
    let counts = access.signature_counts();
    writer.raw(b",\"signatures\":[");
    let mut off = 0usize;
    let mut first = true;
    for (idx, &cnt) in counts.iter().enumerate() {
        let cnt_usize = usize::from(cnt);
        let end = off
            .checked_add(cnt_usize * SIGNATURE_BYTES as usize)
            .ok_or("signature offset overflow")?;
        if end > sigs_raw.len() {
            return Err("signature window truncated".into());
        }
        if cnt_usize > 0 {
            if !first {
                writer.raw(b",");
            }
            first = false;
            let sig: &[u8; 64] = sigs_raw[off..off + 64]
                .try_into()
                .map_err(|_| "invalid signature slice")?;
            writer.base58_64(sig);
        }
        off = end;
        if idx & 0x7f == 0x7f || writer.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            writer.flush_chunk_async().await?;
        }
    }
    writer.raw(b"]");
    Ok(())
}

pub(super) async fn stream_full_value_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    config: GetBlockConfig,
    writer: &mut JsonByteWriter,
) -> std::result::Result<(), String> {
    let started = now_ms();
    let start_len = writer.len();
    let access = fetched
        .access
        .as_ref()
        .ok_or("Base64 getBlock requires block access")?;
    let full_access = access
        .full()
        .ok_or("Base64 getBlock requires full block access")?;
    // The V2 fields of a block with V3/V6 frames are an empty stub. Do not render them.
    if let Some(v6) = fetched.v6_frames.as_ref() {
        return stream_full_v6_direct_into(
            source,
            fetched,
            v6,
            access,
            full_access,
            config,
            writer,
            started,
            start_len,
        )
        .await;
    }
    if let Some(v3) = fetched.v3_frames.as_ref() {
        return stream_full_v3_direct_into(
            source,
            fetched,
            v3,
            access,
            full_access,
            config,
            writer,
            started,
            start_len,
        )
        .await;
    }
    let mut resolver = Resolver::new(source, Some(full_access));
    write_block_header_fields(writer, fetched, access);
    if config.rewards {
        writer.raw(b",\"rewards\":");
        stream_rewards_value(writer, &mut resolver, fetched.block.header.rewards.as_ref()).await?;
        stream_reward_partitions(writer, fetched.block.header.rewards.as_ref());
    }
    if config.transaction_details == TransactionDetails::None {
        writer.raw(b"}");
        source.record_elapsed(
            "render_base64_get_block",
            started,
            writer.len().saturating_sub(start_len) as u64,
            "none",
            None,
        );
        return Ok(());
    }
    if config.transaction_details == TransactionDetails::Signatures {
        write_block_signatures_array(writer, access).await?;
        writer.raw(b"}");
        source.record_elapsed(
            "render_base64_get_block",
            started,
            writer.len().saturating_sub(start_len) as u64,
            "signatures",
            None,
        );
        return Ok(());
    }
    writer.raw(b",\"transactions\":[");
    let mut signature_index = 0usize;
    let mut scratch = WireScratch {
        static_keys: Vec::with_capacity(64),
        lookup_keys: Vec::with_capacity(8),
        reconstructed_ix: Vec::with_capacity(128),
        wire_message: Vec::with_capacity(1232),
        tx_wire: Vec::with_capacity(1536),
    };
    let mut predecoded_iter = fetched
        .block
        .take_predecoded(fetched.message_schema, fetched.metadata_schema)
        .map(IntoIterator::into_iter);
    let use_zero_alloc_msg =
        predecoded_iter.is_none() && fetched.message_schema == MessageSchema::Current;
    let use_zero_alloc_meta =
        predecoded_iter.is_none() && fetched.metadata_schema == MetadataSchema::Current;
    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut meta_scratch = crate::wire_decode::MetaScratch::default();

    for (index, row) in fetched.block.tx_rows.iter().enumerate() {
        if index != 0 {
            writer.raw(b",");
        }
        let signatures = transaction_signature_bytes(fetched, &row, signature_index)?;
        let (required, is_v1, msg_version_kind, pre_meta) = if use_zero_alloc_msg {
            if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
                return Err(format!(
                    "tx_index {} has an unsupported raw transaction",
                    row.tx_index
                ));
            }
            let msg_slice = region_slice(
                &fetched.block.message_bytes,
                row.message_offset,
                row.message_len,
                "message",
                row.tx_index,
            )?;
            msg_scratch
                .decode_current(msg_slice)
                .map_err(|err| format!("decode message tx_index {}: {err}", row.tx_index))?;
            let required =
                fill_message_scratch_wire_bytes(&msg_scratch, &mut resolver, &mut scratch)?;
            (
                required,
                msg_scratch.kind == crate::wire_decode::MessageKind::V1,
                msg_scratch.kind,
                None,
            )
        } else {
            let (message, pre_meta) = match predecoded_iter.as_mut().and_then(Iterator::next) {
                Some((msg, meta)) => (msg, Some(meta)),
                None => (
                    decode_message(&fetched.block, &row, fetched.message_schema)?,
                    None,
                ),
            };
            let required = fill_message_wire_bytes(&message, &mut resolver, &mut scratch)?;
            let kind = match message {
                ArchiveV2HotMessagePayload::Legacy(_) => crate::wire_decode::MessageKind::Legacy,
                ArchiveV2HotMessagePayload::V0(_) => crate::wire_decode::MessageKind::V0,
                ArchiveV2HotMessagePayload::V1(_) => crate::wire_decode::MessageKind::V1,
            };
            (
                required,
                kind == crate::wire_decode::MessageKind::V1,
                kind,
                pre_meta,
            )
        };
        if usize::from(required) != usize::from(row.signature_count) {
            return Err(format!(
                "transaction {} signature count differs from its message header",
                row.tx_index
            ));
        }
        writer.raw(b"{\"transaction\":[\"");
        write_transaction_base64(
            writer,
            signatures,
            required,
            &scratch.wire_message,
            is_v1,
            &mut scratch.tx_wire,
        )?;
        writer.raw(b"\",\"base64\"],\"meta\":");
        if let Some(meta) = pre_meta {
            stream_metadata_value(writer, &mut resolver, meta.as_ref(), config.rewards)?;
        } else if use_zero_alloc_meta {
            if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                writer.raw(b"null");
            } else if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
                return Err(format!(
                    "tx_index {} has unsupported raw execution metadata",
                    row.tx_index
                ));
            } else {
                let meta_slice = region_slice(
                    &fetched.block.metadata_bytes,
                    row.metadata_offset,
                    row.metadata_len,
                    "metadata",
                    row.tx_index,
                )?;
                meta_scratch
                    .decode_current(meta_slice)
                    .map_err(|err| format!("decode metadata tx_index {}: {err}", row.tx_index))?;
                stream_metadata_scratch_value(
                    writer,
                    &mut resolver,
                    &meta_scratch,
                    config.rewards,
                )?;
            }
        } else {
            let metadata = decode_metadata(&fetched.block, &row, fetched.metadata_schema)?;
            stream_metadata_value(writer, &mut resolver, metadata.as_ref(), config.rewards)?;
        }
        writer.raw(b",\"version\":");
        match msg_version_kind {
            crate::wire_decode::MessageKind::Legacy => writer.raw(br#""legacy""#),
            crate::wire_decode::MessageKind::V0 => writer.raw(b"0"),
            crate::wire_decode::MessageKind::V1 => writer.raw(b"1"),
        }
        writer.raw(b"}");
        signature_index = signature_index
            .checked_add(usize::from(row.signature_count))
            .ok_or("Base64 signature ordinal overflows")?;
        if index & 0x3f == 0x3f || writer.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            writer.flush_chunk_async().await?;
        }
    }
    if signature_index.checked_mul(SIGNATURE_BYTES as usize) != Some(access.signatures().len()) {
        return Err("Base64 signature window has trailing bytes".into());
    }
    writer.raw(b"]}");
    source.record_elapsed(
        "render_base64_get_block",
        started,
        writer.len().saturating_sub(start_len) as u64,
        "full",
        None,
    );
    Ok(())
}

/// Zero-V2-reserialization V3 direct streaming JSON renderer:
/// decodes Frames 1..3 directly into reusable scratch buffers keeping local Frame-0
/// pubkey IDs intact so every pubkey resolves via O(1) direct array indexing with zero
/// hash-table construction or probing.
#[allow(clippy::too_many_arguments)]
async fn stream_full_v3_direct_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    v3: &V3DecodedFrames,
    access: &FetchedAccess,
    full_access: &FullAccessData,
    config: GetBlockConfig,
    writer: &mut JsonByteWriter,
    started: f64,
    start_len: usize,
) -> std::result::Result<(), String> {
    struct ScratchGuard(Option<blockzilla_archive_v2::V3DecodeScratch>);
    impl Drop for ScratchGuard {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                super::put_v3_scratch(s);
            }
        }
    }

    let mut scratch_guard = ScratchGuard(Some(super::take_v3_scratch()));
    let v3_scratch = scratch_guard.0.as_mut().expect("checked");
    let mut resolver = Resolver::new_v3_for_frame0(source, full_access, &v3.frame0);
    let key_lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
        match pk {
            CompactPubkey::Raw(k) => Ok(k),
            CompactPubkey::Id(id) => {
                super::full_access_lookup_pubkey_for_frame0(full_access, &v3.frame0, id)
                    .ok_or_else(|| format!("missing V5 pubkey id {id}"))
            }
        }
    };
    let key_source = v3
        .frame0
        .is_v5()
        .then_some(blockzilla_archive_v2::V3KeySource::Resolver(&key_lookup));
    if config.transaction_details != TransactionDetails::Full {
        write_block_header_fields(writer, fetched, access);
        if config.rewards {
            let (_, rewards_stream) =
                blockzilla_archive_v2::V3DirectCursor::open_with_keys_streaming_rewards(
                    &v3.frame0,
                    &v3.frame1_raw,
                    v3.frame2_raw.as_deref(),
                    None,
                    key_source,
                    v3_scratch,
                )?;
            if let Some(mut rstream) = rewards_stream {
                writer.raw(b",\"rewards\":");
                super::stream_v3_rewards_stream(writer, &mut resolver, &mut rstream).await?;
                super::stream_v3_rewards_partitions(writer, &rstream);
            } else {
                writer.raw(b",\"rewards\":[]");
            }
        }
        if config.transaction_details == TransactionDetails::Signatures {
            write_block_signatures_array(writer, access).await?;
        }
        writer.raw(b"}");
        source.record_elapsed(
            "render_base64_get_block",
            started,
            writer.len().saturating_sub(start_len) as u64,
            if config.transaction_details == TransactionDetails::Signatures {
                "v3_direct_signatures"
            } else {
                "v3_direct_none"
            },
            None,
        );
        return Ok(());
    }
    let (mut cursor, rewards_stream) =
        blockzilla_archive_v2::V3DirectCursor::open_with_keys_streaming_rewards(
            &v3.frame0,
            &v3.frame1_raw,
            v3.frame2_raw.as_deref(),
            v3.frame3_raw.as_deref(),
            key_source,
            v3_scratch,
        )?;

    write_block_header_fields(writer, fetched, access);
    if let Some(mut rstream) = rewards_stream {
        if config.rewards {
            writer.raw(b",\"rewards\":");
            super::stream_v3_rewards_stream(writer, &mut resolver, &mut rstream).await?;
            super::stream_v3_rewards_partitions(writer, &rstream);
        }
        let state_bytes = rstream.finish_into_state_bytes()?;
        cursor.attach_frame2_state(state_bytes);
    } else if config.rewards {
        writer.raw(b",\"rewards\":[]");
    }
    writer.raw(b",\"transactions\":[");

    let mut wire_scratch = WireScratch {
        static_keys: Vec::with_capacity(64),
        lookup_keys: Vec::with_capacity(8),
        reconstructed_ix: Vec::with_capacity(128),
        wire_message: Vec::with_capacity(1232),
        tx_wire: Vec::with_capacity(1536),
    };
    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut meta_scratch = crate::wire_decode::MetaScratch::default();
    let mut signature_index = 0usize;
    let all_sigs = access.signatures();

    while let Some((tx_index, _flags, has_meta)) =
        cursor.next_tx_into(&mut msg_scratch, &mut meta_scratch)?
    {
        if tx_index != 0 {
            writer.raw(b",");
        }
        let required = msg_scratch.header.num_required_signatures;
        let sig_start = signature_index
            .checked_mul(SIGNATURE_BYTES as usize)
            .ok_or("Base64 signature offset overflows")?;
        let sig_end = sig_start
            .checked_add(usize::from(required) * SIGNATURE_BYTES as usize)
            .ok_or("Base64 signature window overflows")?;
        let signatures = all_sigs
            .get(sig_start..sig_end)
            .ok_or("Base64 signature window exceeds fetched signatures")?;

        writer.raw(b"{\"transaction\":[\"");
        write_message_scratch_tx_base64(
            writer,
            &msg_scratch,
            &mut resolver,
            signatures,
            &mut wire_scratch,
        )?;
        writer.raw(b"\",\"base64\"],\"meta\":");
        if has_meta {
            stream_metadata_scratch_value(writer, &mut resolver, &meta_scratch, config.rewards)?;
        } else {
            writer.raw(b"null");
        }
        writer.raw(b",\"version\":");
        match msg_scratch.kind {
            crate::wire_decode::MessageKind::Legacy => writer.raw(br#""legacy""#),
            crate::wire_decode::MessageKind::V0 => writer.raw(b"0"),
            crate::wire_decode::MessageKind::V1 => writer.raw(b"1"),
        }
        writer.raw(b"}");

        signature_index = signature_index
            .checked_add(usize::from(required))
            .ok_or("Base64 signature ordinal overflows")?;
        if writer.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            writer.flush_chunk_async().await?;
        }
    }
    cursor.finish()?;
    if signature_index != fetched.row.signature_count as usize {
        return Err("V3 direct signature count differs from hot index".into());
    }
    if signature_index.checked_mul(SIGNATURE_BYTES as usize) != Some(all_sigs.len()) {
        return Err("Base64 signature window has trailing bytes".into());
    }
    writer.raw(b"]}");
    source.record_elapsed(
        "render_base64_get_block",
        started,
        writer.len().saturating_sub(start_len) as u64,
        "v3_direct",
        None,
    );
    Ok(())
}

/// Zero-V2-reserialization `BZV3 v6` direct streaming JSON renderer:
/// - Streams `V6DirectCursor` (`Full` or `NoVotes`) directly from `[F1a][F2][F1b][F3][C]`.
/// - O(1) reward skip (`0 ns` when `config.rewards == false`, skipping 1.32M rewards cleanly!).
/// - O(1) direct `pubkeys[lid - 1]` resolution with zero hash-table probing.
#[allow(clippy::too_many_arguments)]
async fn stream_full_v6_direct_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    v6: &V6DecodedFrames,
    access: &FetchedAccess,
    full_access: &FullAccessData,
    config: GetBlockConfig,
    writer: &mut JsonByteWriter,
    started: f64,
    start_len: usize,
) -> std::result::Result<(), String> {
    struct V6ScratchGuard(Option<blockzilla_archive_v2::V6DecodeScratch>);
    impl Drop for V6ScratchGuard {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                super::put_v6_scratch(s);
            }
        }
    }

    let mut scratch_guard = V6ScratchGuard(Some(super::take_v6_scratch()));
    let v6_scratch = scratch_guard.0.as_mut().expect("checked");
    let mut resolver =
        Resolver::new_v6_for_frame0(source, full_access, &v6.frame0, v6.has_vote_pubkeys);
    // Fast path for `transactionDetails: "none" | "signatures"` — zero tx/F1a/F1b/F3/FrameC decoding!
    if config.transaction_details != TransactionDetails::Full {
        write_block_header_fields(writer, fetched, access);
        if config.rewards {
            if let Some(f2_bytes) = v6.f2_raw.as_deref() {
                let mut rstream =
                    blockzilla_archive_v2::V6RewardsStream::open(v6.ctx.rewards_kind, f2_bytes)?;
                writer.raw(b",\"rewards\":");
                super::stream_v6_rewards_stream(writer, &mut resolver, &mut rstream).await?;
                super::stream_v6_rewards_partitions(writer, &rstream);
            } else {
                writer.raw(b",\"rewards\":[]");
            }
        }
        if config.transaction_details == TransactionDetails::Signatures {
            write_block_signatures_array(writer, access).await?;
        }
        writer.raw(b"}");
        source.record_elapsed(
            "render_base64_get_block",
            started,
            writer.len().saturating_sub(start_len) as u64,
            if config.transaction_details == TransactionDetails::Signatures {
                "v6_direct_signatures"
            } else {
                "v6_direct_none"
            },
            None,
        );
        return Ok(());
    }
    let key_lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
        match pk {
            CompactPubkey::Raw(k) => Ok(k),
            CompactPubkey::Id(id) => super::full_access_lookup_pubkey_for_frame0_v6(
                full_access,
                &v6.frame0,
                v6.has_vote_pubkeys,
                id,
            )
            .ok_or_else(|| format!("missing V6 pubkey id {id}")),
        }
    };
    let cursor_mode = if v6.include_votes {
        blockzilla_archive_v2::V6DirectCursorMode::Full
    } else {
        blockzilla_archive_v2::V6DirectCursorMode::NoVotes
    };
    let (mut cursor, rewards_stream) = blockzilla_archive_v2::V6DirectCursor::open(
        &v6.frame0,
        v6.ctx.rewards_kind,
        cursor_mode,
        &v6.f1a_raw,
        v6.f2_raw.as_deref(),
        v6.f1b_raw.as_deref(),
        v6.f3_raw.as_deref(),
        v6.frame_c_raw.as_deref(),
        Some(blockzilla_archive_v2::V3KeySource::Resolver(&key_lookup)),
        v6_scratch,
    )?;

    write_block_header_fields(writer, fetched, access);
    if config.rewards {
        if let Some(mut rstream) = rewards_stream {
            writer.raw(b",\"rewards\":");
            super::stream_v6_rewards_stream(writer, &mut resolver, &mut rstream).await?;
            super::stream_v6_rewards_partitions(writer, &rstream);
        } else {
            writer.raw(b",\"rewards\":[]");
        }
    }
    writer.raw(b",\"transactions\":[");

    let mut wire_scratch = WireScratch {
        static_keys: Vec::with_capacity(64),
        lookup_keys: Vec::with_capacity(8),
        reconstructed_ix: Vec::with_capacity(128),
        wire_message: Vec::with_capacity(1232),
        tx_wire: Vec::with_capacity(1536),
    };
    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut meta_scratch = crate::wire_decode::MetaScratch::default();
    let mut signature_index = 0usize;
    let mut emitted = 0usize;
    let all_sigs = access.signatures();

    while let Some(tx_meta) = cursor.next_tx_into(&mut msg_scratch, &mut meta_scratch)? {
        if emitted != 0 {
            writer.raw(b",");
        }
        emitted += 1;
        let required = msg_scratch.header.num_required_signatures;
        let sig_start = signature_index
            .checked_mul(SIGNATURE_BYTES as usize)
            .ok_or("Base64 signature offset overflows")?;
        let sig_end = sig_start
            .checked_add(usize::from(required) * SIGNATURE_BYTES as usize)
            .ok_or("Base64 signature window overflows")?;
        let signatures = all_sigs
            .get(sig_start..sig_end)
            .ok_or("Base64 signature window exceeds fetched signatures")?;

        writer.raw(b"{\"transaction\":[\"");
        write_message_scratch_tx_base64(
            writer,
            &msg_scratch,
            &mut resolver,
            signatures,
            &mut wire_scratch,
        )?;
        writer.raw(b"\",\"base64\"],\"meta\":");
        if tx_meta.has_meta {
            stream_metadata_scratch_value(writer, &mut resolver, &meta_scratch, config.rewards)?;
        } else {
            writer.raw(b"null");
        }
        writer.raw(b",\"version\":");
        match msg_scratch.kind {
            crate::wire_decode::MessageKind::Legacy => writer.raw(br#""legacy""#),
            crate::wire_decode::MessageKind::V0 => writer.raw(b"0"),
            crate::wire_decode::MessageKind::V1 => writer.raw(b"1"),
        }
        writer.raw(b"}");

        signature_index = signature_index
            .checked_add(usize::from(required))
            .ok_or("Base64 signature ordinal overflows")?;
        if writer.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            writer.flush_chunk_async().await?;
        }
    }
    if signature_index.checked_mul(SIGNATURE_BYTES as usize) != Some(all_sigs.len()) {
        return Err("Base64 v6 signature window has trailing bytes".into());
    }
    writer.raw(b"]}");
    source.record_elapsed(
        "render_base64_get_block",
        started,
        writer.len().saturating_sub(start_len) as u64,
        if v6.include_votes {
            "v6_direct"
        } else {
            "v6_direct_no_votes"
        },
        None,
    );
    Ok(())
}

struct VoteHashes<'a, 'b>(&'a Resolver<'b>);

impl VoteHashResolver for VoteHashes<'_, '_> {
    fn resolve_vote_hash(
        &self,
        block_id: u32,
        kind: signed_message::VoteHashKind,
    ) -> std::result::Result<[u8; 32], SignedMessageError> {
        let worker_kind = match kind {
            signed_message::VoteHashKind::Bank => VoteHashKind::Bank,
            signed_message::VoteHashKind::BlockId => VoteHashKind::BlockId,
        };
        self.0
            .resolve_vote_hash_ref(ArchiveV2VoteHashRef::Block(block_id), worker_kind)
            .map_err(|_| SignedMessageError::MissingVoteHash { block_id, kind })
    }
}

/// Single-pass transaction wire serializer + Base64 encoder for Legacy & V0 messages:
/// writes `[short_vec(sigs) | signatures | wire_message]` straight into `scratch.tx_wire`
/// without copying static keys, lookup keys, or `wire_message` through intermediate Vecs.
fn write_message_scratch_tx_base64(
    writer: &mut JsonByteWriter,
    msg: &crate::wire_decode::MessageScratch<'_>,
    resolver: &mut Resolver<'_>,
    signatures: &[u8],
    scratch: &mut WireScratch,
) -> std::result::Result<(), String> {
    use crate::wire_decode::{MessageKind, ScratchIxData};

    if msg.kind == MessageKind::V1 {
        let required = fill_message_scratch_wire_bytes(msg, resolver, scratch)?;
        return write_transaction_base64(
            writer,
            signatures,
            required,
            &scratch.wire_message,
            true,
            &mut scratch.tx_wire,
        );
    }

    let header = msg.header;
    let is_v0 = msg.kind == MessageKind::V0;
    let fmt_err = |e: SignedMessageError| format!("serialize transaction message: {e}");
    let required = header.num_required_signatures;
    if signatures.len() != usize::from(required) * SIGNATURE_BYTES as usize {
        return Err("Base64 transaction signature window has an invalid byte length".into());
    }
    let static_len = msg.account_keys.len();
    if !is_v0 && required & VERSIONED_MESSAGE_PREFIX != 0 {
        return Err(fmt_err(
            SignedMessageError::LegacyRequiredSignaturesSetVersionBit { required },
        ));
    }
    if usize::from(required) > static_len {
        return Err(fmt_err(
            SignedMessageError::RequiredSignaturesExceedStaticKeys {
                required,
                static_keys: static_len,
            },
        ));
    }
    let readonly_signed = header.num_readonly_signed_accounts;
    if readonly_signed > required {
        return Err(fmt_err(SignedMessageError::ReadonlySignedExceedRequired {
            readonly: readonly_signed,
            required,
        }));
    }
    if readonly_signed == required {
        return Err(fmt_err(SignedMessageError::NoWritableFeePayer {
            readonly: readonly_signed,
            required,
        }));
    }
    let unsigned_static = static_len.saturating_sub(usize::from(required));
    let readonly_unsigned = header.num_readonly_unsigned_accounts;
    if usize::from(readonly_unsigned) > unsigned_static {
        return Err(fmt_err(
            SignedMessageError::ReadonlyUnsignedExceedUnsignedStatic {
                readonly: readonly_unsigned,
                unsigned_static,
            },
        ));
    }
    let loaded = if is_v0 {
        msg.lookups
            .iter()
            .enumerate()
            .try_fold(0usize, |count, (idx, lookup)| {
                if lookup.writable_indexes.is_empty() && lookup.readonly_indexes.is_empty() {
                    return Err(SignedMessageError::EmptyAddressTableLookup { lookup: idx });
                }
                count
                    .checked_add(lookup.writable_indexes.len())
                    .and_then(|n| n.checked_add(lookup.readonly_indexes.len()))
                    .ok_or(SignedMessageError::MessageAccountCountOverflow)
            })
            .map_err(fmt_err)?
    } else {
        0
    };
    let account_count = static_len
        .checked_add(loaded)
        .ok_or_else(|| fmt_err(SignedMessageError::MessageAccountCountOverflow))?;
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(fmt_err(
            SignedMessageError::MessageAccountCountExceedsIndexRange {
                actual: account_count,
            },
        ));
    }

    let out = &mut scratch.tx_wire;
    out.clear();
    let count_u16 = u16::from(required);
    if count_u16 >= 128 {
        out.push(((count_u16 & 0x7f) as u8) | 0x80);
        out.push((count_u16 >> 7) as u8);
    } else {
        out.push(count_u16 as u8);
    }
    out.extend_from_slice(signatures);
    if is_v0 {
        out.push(VERSIONED_MESSAGE_PREFIX | V0_MESSAGE_VERSION);
    }
    out.extend_from_slice(&[
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ]);
    push_short_vec_len(out, static_len, "static account keys").map_err(fmt_err)?;
    out.reserve(static_len * 32 + 64);
    for &key in &msg.account_keys {
        let pk = resolver.resolve_pubkey_bytes(key)?;
        out.extend_from_slice(&pk);
    }
    let recent_blockhash = resolver.resolve_recent_blockhash_bytes(&msg.recent_blockhash)?;
    out.extend_from_slice(&recent_blockhash);
    push_short_vec_len(out, msg.instructions.len(), "instructions").map_err(fmt_err)?;

    let mut cb_buf = [0u8; 9];
    for (instruction_index, instruction) in msg.instructions.iter().enumerate() {
        if usize::from(instruction.program_id_index) >= account_count {
            return Err(fmt_err(
                SignedMessageError::MessageAccountIndexOutOfBounds {
                    instruction: instruction_index,
                    field: "program",
                    index: instruction.program_id_index,
                    account_count,
                },
            ));
        }
        if instruction.program_id_index == 0 {
            return Err(fmt_err(SignedMessageError::ProgramIdIsFeePayer {
                instruction: instruction_index,
            }));
        }
        if is_v0 && usize::from(instruction.program_id_index) >= static_len {
            return Err(fmt_err(SignedMessageError::V0ProgramIdIsLoaded {
                instruction: instruction_index,
                index: instruction.program_id_index,
                static_account_count: static_len,
            }));
        }
        for &index in instruction.accounts {
            if usize::from(index) >= account_count {
                return Err(fmt_err(
                    SignedMessageError::MessageAccountIndexOutOfBounds {
                        instruction: instruction_index,
                        field: "account",
                        index,
                        account_count,
                    },
                ));
            }
        }
        let data_slice: &[u8] = match &instruction.data {
            ScratchIxData::Raw(bytes)
            | ScratchIxData::UnknownSystem(bytes)
            | ScratchIxData::UnknownVote(bytes) => bytes,
            ScratchIxData::ComputeBudget(cb) => encode_compute_budget_stack(cb, &mut cb_buf),
            other => {
                scratch.reconstructed_ix.clear();
                reconstruct_scratch_ix_data_into(
                    other,
                    &msg.lockouts,
                    resolver,
                    &mut scratch.reconstructed_ix,
                )?;
                scratch.reconstructed_ix.as_slice()
            }
        };
        out.push(instruction.program_id_index);
        push_short_vec_len(out, instruction.accounts.len(), "instruction accounts")
            .map_err(fmt_err)?;
        out.extend_from_slice(instruction.accounts);
        push_short_vec_len(out, data_slice.len(), "instruction data").map_err(fmt_err)?;
        out.extend_from_slice(data_slice);
    }

    if is_v0 {
        push_short_vec_len(out, msg.lookups.len(), "address-table lookups").map_err(fmt_err)?;
        for lookup in &msg.lookups {
            let lk = resolver.resolve_pubkey_bytes(lookup.account_key)?;
            out.extend_from_slice(&lk);
            push_short_vec_len(
                out,
                lookup.writable_indexes.len(),
                "writable lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(lookup.writable_indexes);
            push_short_vec_len(
                out,
                lookup.readonly_indexes.len(),
                "readonly lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(lookup.readonly_indexes);
        }
    }
    if out.len() > MAX_TRANSACTION_WIRE_BYTES {
        return Err("Base64 transaction exceeds its 64 KiB wire limit".into());
    }
    writer.base64_bytes(out)
}

fn fill_message_scratch_wire_bytes(
    msg: &crate::wire_decode::MessageScratch<'_>,
    resolver: &mut Resolver<'_>,
    scratch: &mut WireScratch,
) -> std::result::Result<u8, String> {
    use crate::wire_decode::{MessageKind, ScratchIxData};

    let header = msg.header;
    scratch.static_keys.clear();
    scratch.static_keys.reserve(msg.account_keys.len());
    for &key in &msg.account_keys {
        scratch
            .static_keys
            .push(resolver.resolve_pubkey_bytes(key)?);
    }
    let recent_blockhash = resolver.resolve_recent_blockhash_bytes(&msg.recent_blockhash)?;

    if msg.kind == MessageKind::V1 {
        let cfg = msg.config.as_ref().ok_or("missing V1 config")?;
        let mut owned_data: Vec<std::borrow::Cow<'_, [u8]>> =
            Vec::with_capacity(msg.instructions.len());
        for ix in &msg.instructions {
            match &ix.data {
                ScratchIxData::Raw(b)
                | ScratchIxData::UnknownSystem(b)
                | ScratchIxData::UnknownVote(b) => owned_data.push(std::borrow::Cow::Borrowed(b)),
                other => {
                    let mut tmp = Vec::with_capacity(128);
                    reconstruct_scratch_ix_data_into(other, &msg.lockouts, resolver, &mut tmp)?;
                    owned_data.push(std::borrow::Cow::Owned(tmp));
                }
            }
        }
        let wire_instructions: Vec<_> = msg
            .instructions
            .iter()
            .zip(&owned_data)
            .map(|(ix, d)| SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: ix.accounts,
                data: d,
            })
            .collect();
        scratch.wire_message = serialize_signed_message(&SignedMessage {
            version: SignedMessageVersion::V1 {
                config: SignedTransactionConfig {
                    priority_fee: cfg.priority_fee,
                    compute_unit_limit: cfg.compute_unit_limit,
                    loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                    heap_size: cfg.heap_size,
                },
            },
            header,
            static_account_keys: &scratch.static_keys,
            recent_blockhash,
            instructions: &wire_instructions,
        })
        .map_err(|error| format!("serialize transaction message: {error}"))?;
        return Ok(header.num_required_signatures);
    }

    let is_v0 = msg.kind == MessageKind::V0;
    scratch.lookup_keys.clear();
    if is_v0 {
        scratch.lookup_keys.reserve(msg.lookups.len());
        for lookup in &msg.lookups {
            scratch
                .lookup_keys
                .push(resolver.resolve_pubkey_bytes(lookup.account_key)?);
        }
    }

    let fmt_err = |e: SignedMessageError| format!("serialize transaction message: {e}");
    let required = header.num_required_signatures;
    if !is_v0 && required & VERSIONED_MESSAGE_PREFIX != 0 {
        return Err(fmt_err(
            SignedMessageError::LegacyRequiredSignaturesSetVersionBit { required },
        ));
    }
    if usize::from(required) > scratch.static_keys.len() {
        return Err(fmt_err(
            SignedMessageError::RequiredSignaturesExceedStaticKeys {
                required,
                static_keys: scratch.static_keys.len(),
            },
        ));
    }
    let readonly_signed = header.num_readonly_signed_accounts;
    if readonly_signed > required {
        return Err(fmt_err(SignedMessageError::ReadonlySignedExceedRequired {
            readonly: readonly_signed,
            required,
        }));
    }
    if readonly_signed == required {
        return Err(fmt_err(SignedMessageError::NoWritableFeePayer {
            readonly: readonly_signed,
            required,
        }));
    }
    let unsigned_static = scratch
        .static_keys
        .len()
        .saturating_sub(usize::from(required));
    let readonly_unsigned = header.num_readonly_unsigned_accounts;
    if usize::from(readonly_unsigned) > unsigned_static {
        return Err(fmt_err(
            SignedMessageError::ReadonlyUnsignedExceedUnsignedStatic {
                readonly: readonly_unsigned,
                unsigned_static,
            },
        ));
    }
    let loaded = if is_v0 {
        msg.lookups
            .iter()
            .enumerate()
            .try_fold(0usize, |count, (idx, lookup)| {
                if lookup.writable_indexes.is_empty() && lookup.readonly_indexes.is_empty() {
                    return Err(SignedMessageError::EmptyAddressTableLookup { lookup: idx });
                }
                count
                    .checked_add(lookup.writable_indexes.len())
                    .and_then(|n| n.checked_add(lookup.readonly_indexes.len()))
                    .ok_or(SignedMessageError::MessageAccountCountOverflow)
            })
            .map_err(fmt_err)?
    } else {
        0
    };
    let account_count = scratch
        .static_keys
        .len()
        .checked_add(loaded)
        .ok_or_else(|| fmt_err(SignedMessageError::MessageAccountCountOverflow))?;
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(fmt_err(
            SignedMessageError::MessageAccountCountExceedsIndexRange {
                actual: account_count,
            },
        ));
    }

    let out = &mut scratch.wire_message;
    out.clear();
    if is_v0 {
        out.push(VERSIONED_MESSAGE_PREFIX | V0_MESSAGE_VERSION);
    }
    out.extend_from_slice(&[
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ]);
    push_short_vec_len(out, scratch.static_keys.len(), "static account keys").map_err(fmt_err)?;
    for key in &scratch.static_keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&recent_blockhash);
    push_short_vec_len(out, msg.instructions.len(), "instructions").map_err(fmt_err)?;

    let mut cb_buf = [0u8; 9];
    for (instruction_index, instruction) in msg.instructions.iter().enumerate() {
        if usize::from(instruction.program_id_index) >= account_count {
            return Err(fmt_err(
                SignedMessageError::MessageAccountIndexOutOfBounds {
                    instruction: instruction_index,
                    field: "program",
                    index: instruction.program_id_index,
                    account_count,
                },
            ));
        }
        if instruction.program_id_index == 0 {
            return Err(fmt_err(SignedMessageError::ProgramIdIsFeePayer {
                instruction: instruction_index,
            }));
        }
        if is_v0 && usize::from(instruction.program_id_index) >= scratch.static_keys.len() {
            return Err(fmt_err(SignedMessageError::V0ProgramIdIsLoaded {
                instruction: instruction_index,
                index: instruction.program_id_index,
                static_account_count: scratch.static_keys.len(),
            }));
        }
        for &index in instruction.accounts {
            if usize::from(index) >= account_count {
                return Err(fmt_err(
                    SignedMessageError::MessageAccountIndexOutOfBounds {
                        instruction: instruction_index,
                        field: "account",
                        index,
                        account_count,
                    },
                ));
            }
        }
        let data_slice: &[u8] = match &instruction.data {
            ScratchIxData::Raw(bytes)
            | ScratchIxData::UnknownSystem(bytes)
            | ScratchIxData::UnknownVote(bytes) => bytes,
            ScratchIxData::ComputeBudget(cb) => encode_compute_budget_stack(cb, &mut cb_buf),
            other => {
                scratch.reconstructed_ix.clear();
                reconstruct_scratch_ix_data_into(
                    other,
                    &msg.lockouts,
                    resolver,
                    &mut scratch.reconstructed_ix,
                )?;
                scratch.reconstructed_ix.as_slice()
            }
        };
        out.push(instruction.program_id_index);
        push_short_vec_len(out, instruction.accounts.len(), "instruction accounts")
            .map_err(fmt_err)?;
        out.extend_from_slice(instruction.accounts);
        push_short_vec_len(out, data_slice.len(), "instruction data").map_err(fmt_err)?;
        out.extend_from_slice(data_slice);
    }

    if is_v0 {
        push_short_vec_len(out, msg.lookups.len(), "address-table lookups").map_err(fmt_err)?;
        for (lookup, key) in msg.lookups.iter().zip(&scratch.lookup_keys) {
            out.extend_from_slice(key);
            push_short_vec_len(
                out,
                lookup.writable_indexes.len(),
                "writable lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(lookup.writable_indexes);
            push_short_vec_len(
                out,
                lookup.readonly_indexes.len(),
                "readonly lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(lookup.readonly_indexes);
        }
    }
    Ok(header.num_required_signatures)
}

#[inline]
fn encode_compute_budget_stack<'a>(
    cb: &blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData,
    buf: &'a mut [u8; 9],
) -> &'a [u8] {
    use blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData as Cb;
    match cb {
        Cb::Unused => {
            buf[0] = 0;
            &buf[..1]
        }
        Cb::RequestHeapFrame(bytes) => {
            buf[0] = 1;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
        Cb::SetComputeUnitLimit(units) => {
            buf[0] = 2;
            buf[1..5].copy_from_slice(&units.to_le_bytes());
            &buf[..5]
        }
        Cb::SetComputeUnitPrice(price) => {
            buf[0] = 3;
            buf[1..9].copy_from_slice(&price.to_le_bytes());
            &buf[..9]
        }
        Cb::SetLoadedAccountsDataSizeLimit(bytes) => {
            buf[0] = 4;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
    }
}

fn fill_message_wire_bytes(
    message: &ArchiveV2HotMessagePayload,
    resolver: &mut Resolver<'_>,
    scratch: &mut WireScratch,
) -> std::result::Result<u8, String> {
    let (header, keys, hash, instructions, lookups) = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            &[][..],
        ),
        ArchiveV2HotMessagePayload::V0(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            message.address_table_lookups.as_slice(),
        ),
        ArchiveV2HotMessagePayload::V1(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            &[][..],
        ),
    };
    scratch.static_keys.clear();
    scratch.static_keys.reserve(keys.len());
    for key in keys {
        scratch
            .static_keys
            .push(resolver.resolve_pubkey_bytes(*key)?);
    }
    let recent_blockhash = resolver.resolve_recent_blockhash_bytes(hash)?;

    if let ArchiveV2HotMessagePayload::V1(v1) = message {
        let vote_hashes = VoteHashes(resolver);
        let data = instructions
            .iter()
            .map(|instruction| match &instruction.data {
                ArchiveV2HotInstructionData::Raw(bytes)
                | ArchiveV2HotInstructionData::UnknownSystem(bytes)
                | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
                    Ok(std::borrow::Cow::Borrowed(bytes.as_slice()))
                }
                value => reconstruct_instruction_data(value, Some(&vote_hashes))
                    .map(std::borrow::Cow::Owned)
                    .map_err(|error| format!("reconstruct transaction instruction: {error}")),
            })
            .collect::<std::result::Result<Vec<_>, String>>()?;
        let wire_instructions = instructions
            .iter()
            .zip(&data)
            .map(|(instruction, data)| SignedInstruction {
                program_id_index: instruction.program_id_index,
                accounts: &instruction.accounts,
                data,
            })
            .collect::<Vec<_>>();
        scratch.wire_message = serialize_signed_message(&SignedMessage {
            version: SignedMessageVersion::V1 {
                config: SignedTransactionConfig {
                    priority_fee: v1.config.priority_fee,
                    compute_unit_limit: v1.config.compute_unit_limit,
                    loaded_accounts_data_size_limit: v1.config.loaded_accounts_data_size_limit,
                    heap_size: v1.config.heap_size,
                },
            },
            header,
            static_account_keys: &scratch.static_keys,
            recent_blockhash,
            instructions: &wire_instructions,
        })
        .map_err(|error| format!("serialize transaction message: {error}"))?;
        return Ok(header.num_required_signatures);
    }

    let is_v0 = matches!(message, ArchiveV2HotMessagePayload::V0(_));
    scratch.lookup_keys.clear();
    if is_v0 {
        scratch.lookup_keys.reserve(lookups.len());
        for lookup in lookups {
            scratch
                .lookup_keys
                .push(resolver.resolve_pubkey_bytes(lookup.account_key)?);
        }
    }

    serialize_legacy_or_v0_into(
        header,
        &scratch.static_keys,
        recent_blockhash,
        instructions,
        is_v0,
        lookups,
        &scratch.lookup_keys,
        resolver,
        &mut scratch.reconstructed_ix,
        &mut scratch.wire_message,
    )
    .map_err(|error| error.to_string())?;
    Ok(header.num_required_signatures)
}

#[allow(clippy::too_many_arguments)]
fn serialize_legacy_or_v0_into(
    header: blockzilla_compact::CompactMessageHeader,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[blockzilla_archive_v2::ArchiveV2HotInstruction],
    is_v0: bool,
    lookups: &[OwnedCompactAddressTableLookup],
    lookup_keys: &[[u8; 32]],
    resolver: &Resolver<'_>,
    ix_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    let fmt_err = |e: SignedMessageError| format!("serialize transaction message: {e}");
    let required = header.num_required_signatures;
    if !is_v0 && required & VERSIONED_MESSAGE_PREFIX != 0 {
        return Err(fmt_err(
            SignedMessageError::LegacyRequiredSignaturesSetVersionBit { required },
        ));
    }
    if usize::from(required) > static_keys.len() {
        return Err(fmt_err(
            SignedMessageError::RequiredSignaturesExceedStaticKeys {
                required,
                static_keys: static_keys.len(),
            },
        ));
    }
    let readonly_signed = header.num_readonly_signed_accounts;
    if readonly_signed > required {
        return Err(fmt_err(SignedMessageError::ReadonlySignedExceedRequired {
            readonly: readonly_signed,
            required,
        }));
    }
    if readonly_signed == required {
        return Err(fmt_err(SignedMessageError::NoWritableFeePayer {
            readonly: readonly_signed,
            required,
        }));
    }
    let unsigned_static = static_keys.len().saturating_sub(usize::from(required));
    let readonly_unsigned = header.num_readonly_unsigned_accounts;
    if usize::from(readonly_unsigned) > unsigned_static {
        return Err(fmt_err(
            SignedMessageError::ReadonlyUnsignedExceedUnsignedStatic {
                readonly: readonly_unsigned,
                unsigned_static,
            },
        ));
    }
    let loaded = if is_v0 {
        lookups
            .iter()
            .enumerate()
            .try_fold(0usize, |count, (idx, lookup)| {
                if lookup.writable_indexes.is_empty() && lookup.readonly_indexes.is_empty() {
                    return Err(SignedMessageError::EmptyAddressTableLookup { lookup: idx });
                }
                count
                    .checked_add(lookup.writable_indexes.len())
                    .and_then(|n| n.checked_add(lookup.readonly_indexes.len()))
                    .ok_or(SignedMessageError::MessageAccountCountOverflow)
            })
            .map_err(fmt_err)?
    } else {
        0
    };
    let account_count = static_keys
        .len()
        .checked_add(loaded)
        .ok_or_else(|| fmt_err(SignedMessageError::MessageAccountCountOverflow))?;
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(fmt_err(
            SignedMessageError::MessageAccountCountExceedsIndexRange {
                actual: account_count,
            },
        ));
    }

    out.clear();
    if is_v0 {
        out.push(VERSIONED_MESSAGE_PREFIX | V0_MESSAGE_VERSION);
    }
    out.extend_from_slice(&[
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ]);
    push_short_vec_len(out, static_keys.len(), "static account keys").map_err(fmt_err)?;
    for key in static_keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&recent_blockhash);
    push_short_vec_len(out, instructions.len(), "instructions").map_err(fmt_err)?;

    for (instruction_index, instruction) in instructions.iter().enumerate() {
        if usize::from(instruction.program_id_index) >= account_count {
            return Err(fmt_err(
                SignedMessageError::MessageAccountIndexOutOfBounds {
                    instruction: instruction_index,
                    field: "program",
                    index: instruction.program_id_index,
                    account_count,
                },
            ));
        }
        if instruction.program_id_index == 0 {
            return Err(fmt_err(SignedMessageError::ProgramIdIsFeePayer {
                instruction: instruction_index,
            }));
        }
        if is_v0 && usize::from(instruction.program_id_index) >= static_keys.len() {
            return Err(fmt_err(SignedMessageError::V0ProgramIdIsLoaded {
                instruction: instruction_index,
                index: instruction.program_id_index,
                static_account_count: static_keys.len(),
            }));
        }
        for &index in &instruction.accounts {
            if usize::from(index) >= account_count {
                return Err(fmt_err(
                    SignedMessageError::MessageAccountIndexOutOfBounds {
                        instruction: instruction_index,
                        field: "account",
                        index,
                        account_count,
                    },
                ));
            }
        }
        let mut cb_buf = [0u8; 9];
        let data_slice: &[u8] = match &instruction.data {
            ArchiveV2HotInstructionData::Raw(bytes)
            | ArchiveV2HotInstructionData::UnknownSystem(bytes)
            | ArchiveV2HotInstructionData::UnknownVote(bytes) => bytes.as_slice(),
            ArchiveV2HotInstructionData::ComputeBudget(cb) => {
                use blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData as Cb;
                match cb {
                    Cb::Unused => {
                        cb_buf[0] = 0;
                        &cb_buf[..1]
                    }
                    Cb::RequestHeapFrame(bytes) => {
                        cb_buf[0] = 1;
                        cb_buf[1..5].copy_from_slice(&bytes.to_le_bytes());
                        &cb_buf[..5]
                    }
                    Cb::SetComputeUnitLimit(units) => {
                        cb_buf[0] = 2;
                        cb_buf[1..5].copy_from_slice(&units.to_le_bytes());
                        &cb_buf[..5]
                    }
                    Cb::SetComputeUnitPrice(price) => {
                        cb_buf[0] = 3;
                        cb_buf[1..9].copy_from_slice(&price.to_le_bytes());
                        &cb_buf[..9]
                    }
                    Cb::SetLoadedAccountsDataSizeLimit(bytes) => {
                        cb_buf[0] = 4;
                        cb_buf[1..5].copy_from_slice(&bytes.to_le_bytes());
                        &cb_buf[..5]
                    }
                }
            }
            value => {
                ix_scratch.clear();
                reconstruct_owned_ix_data_into(value, resolver, ix_scratch)?;
                ix_scratch.as_slice()
            }
        };
        out.push(instruction.program_id_index);
        push_short_vec_len(out, instruction.accounts.len(), "instruction accounts")
            .map_err(fmt_err)?;
        out.extend_from_slice(&instruction.accounts);
        push_short_vec_len(out, data_slice.len(), "instruction data").map_err(fmt_err)?;
        out.extend_from_slice(data_slice);
    }

    if is_v0 {
        push_short_vec_len(out, lookups.len(), "address-table lookups").map_err(fmt_err)?;
        for (lookup, key) in lookups.iter().zip(lookup_keys) {
            out.extend_from_slice(key);
            push_short_vec_len(
                out,
                lookup.writable_indexes.len(),
                "writable lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(&lookup.writable_indexes);
            push_short_vec_len(
                out,
                lookup.readonly_indexes.len(),
                "readonly lookup indexes",
            )
            .map_err(fmt_err)?;
            out.extend_from_slice(&lookup.readonly_indexes);
        }
    }
    Ok(())
}

fn push_short_vec_len(
    out: &mut Vec<u8>,
    len: usize,
    field: &'static str,
) -> Result<(), SignedMessageError> {
    let mut value = u16::try_from(len)
        .map_err(|_| SignedMessageError::ShortVecLengthTooLarge { field, actual: len })?;
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    Ok(())
}

fn write_transaction_base64(
    writer: &mut JsonByteWriter,
    signatures: &[u8],
    count: u8,
    message: &[u8],
    message_first: bool,
    tx_wire: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    if signatures.len() != usize::from(count) * SIGNATURE_BYTES as usize {
        return Err("Base64 transaction signature window has an invalid byte length".into());
    }
    let count = u16::from(count);
    let mut prefix = [0; 2];
    prefix[0] = (count & 0x7f) as u8;
    let prefix_len = if message_first {
        0
    } else if count >= 128 {
        prefix[0] |= 0x80;
        prefix[1] = (count >> 7) as u8;
        2
    } else {
        1
    };
    let total = prefix_len + signatures.len() + message.len();
    if total > MAX_TRANSACTION_WIRE_BYTES {
        return Err("Base64 transaction exceeds its 64 KiB wire limit".into());
    }
    tx_wire.clear();
    tx_wire.reserve(total);
    if message_first {
        tx_wire.extend_from_slice(message);
        tx_wire.extend_from_slice(signatures);
    } else {
        tx_wire.extend_from_slice(&prefix[..prefix_len]);
        tx_wire.extend_from_slice(signatures);
        tx_wire.extend_from_slice(message);
    }
    writer.base64_bytes(tx_wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ArchiveV2HotBlockHeader,
        ArchiveV2HotInstruction, ArchiveV2HotLegacyMessage, ArchiveV2HotRewards,
        ArchiveV2HotV0Message, ArchiveV2HotV1Message, V3EncodeOptions, V3EncodeScratch,
        V3KeySource, encode_v3_frames_from_hot_block_into_scratch,
    };
    use blockzilla_compact::{CompactInnerInstruction, CompactMessageHeader};
    use futures_util::FutureExt;

    fn source() -> WorkerSource {
        WorkerSource {
            archive_prefix: String::new(),
            signatures_prefix: String::new(),
            backend: ArchiveBackend::S3(S3Source::default()),
            profile: None,
            backend_read: BackendReadTracker::default(),
            storage_metrics: StorageMetrics::default(),
            stored_compact: true,
            use_dense_slot_index: true,
            cache: None,
            object_sizes: Rc::new(RefCell::new(BTreeMap::new())),
            message_schema_overrides: BTreeMap::new(),
            metadata_schema_override: None,
            cache_write_bytes: Rc::new(Cell::new(0)),
            resolution: None,
            native_reader: None,
            slot_bundle: None,
            foundation_lookup: None,
            foundation_prepared: Rc::new(RefCell::new(None)),
            prefetched_r2_block: Rc::new(RefCell::new(None)),
            prefetched_r2_native: Rc::new(RefCell::new(None)),
            index_mirror: None,
        }
    }

    fn fetched(version: u8) -> FetchedHotBlock {
        let header = CompactMessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let keys = vec![CompactPubkey::Id(1), CompactPubkey::Id(30)];
        let hash = OwnedCompactRecentBlockhash::Id(0);
        let instructions = vec![ArchiveV2HotInstruction {
            program_id_index: 1,
            accounts: vec![0],
            data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
        }];
        let message = match version {
            0 => ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                header,
                account_keys: keys,
                recent_blockhash: hash,
                instructions,
                address_table_lookups: vec![OwnedCompactAddressTableLookup {
                    account_key: CompactPubkey::Raw([43; 32]),
                    writable_indexes: vec![2],
                    readonly_indexes: vec![3],
                }],
            }),
            1 => ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
                header,
                account_keys: keys,
                recent_blockhash: hash,
                instructions,
                config: CompactTransactionConfig {
                    priority_fee: Some(0),
                    ..Default::default()
                },
            }),
            _ => ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                header,
                account_keys: keys,
                recent_blockhash: hash,
                instructions,
            }),
        };
        let metadata = CompactMetaV1 {
            err: Some(StoredTransactionError::InsufficientFundsForFee),
            fee: 5000,
            pre_balances: vec![10_000, 1],
            post_balances: vec![5000, 1],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: vec![9, 8],
                    stack_height: Some(2),
                }],
            }]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(123),
            cost_units: Some(456),
        };
        let message_bytes = wincode::config::serialize(&message, wincode_leb128_config()).unwrap();
        let metadata_bytes =
            wincode::config::serialize(&metadata, wincode_leb128_config()).unwrap();
        let row = ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: 432_002,
            compressed_offset: 0,
            compressed_len: 1,
            uncompressed_len: 1,
            tx_count: 1,
            first_tx_ordinal: 1,
            first_signature_ordinal: 1,
            signature_count: 1,
        };
        FetchedHotBlock {
            epoch: 1,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: 0,
                block_len: 1,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len: message_bytes.len() + metadata_bytes.len(),
            v3_frames: None,
            v6_frames: None,
            block: HotBlockData::from(ArchiveV2HotBlockBlob {
                consensus_block_id: None,
                block_markers: Vec::new(),
                header: ArchiveV2HotBlockHeader {
                    slot: 432_002,
                    parent_slot: 432_000,
                    blockhash_id: 1,
                    previous_blockhash_id: 0,
                    block_time: Some(1_700_000_000),
                    block_height: Some(101),
                    rewards: None,
                },
                tx_count: 1,
                tx_rows: vec![ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_ERROR,
                    message_offset: 0,
                    message_len: message_bytes.len() as u32,
                    metadata_offset: 0,
                    metadata_len: metadata_bytes.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                }],
                message_bytes,
                metadata_bytes,
            }),
            access: Some(FetchedAccess::Full(FullAccessData::from(
                ArchiveV2BlockAccessBlob {
                    version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
                    flags: 0,
                    blockhash: [11; 32],
                    previous_blockhash: [10; 32],
                    signature_counts: vec![1],
                    signatures: vec![77; 64],
                    pubkeys: vec![
                        ArchiveV2BlockAccessPubkey {
                            id: 1,
                            pubkey: [41; 32],
                        },
                        ArchiveV2BlockAccessPubkey {
                            id: 30,
                            pubkey: [42; 32],
                        },
                    ],
                    blockhashes: vec![ArchiveV2BlockAccessBlockhash {
                        id: 0,
                        blockhash: [10; 32],
                    }],
                    vote_hashes: vec![],
                },
            ))),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        }
    }

    /// Keys 1 and 30 are in the transaction. Only a block reward has key 20.
    const KEYS: [(u32, [u8; 32]); 3] = [(1, [41; 32]), (20, [60; 32]), (30, [42; 32])];

    fn full_access(fetched: &mut FetchedHotBlock) -> &mut FullAccessData {
        match fetched.access.as_mut() {
            Some(FetchedAccess::Full(access)) => access,
            _ => panic!("the test block has full access data"),
        }
    }

    fn set_pubkeys(fetched: &mut FetchedHotBlock, keys: &[(u32, [u8; 32])]) {
        full_access(fetched).pubkeys = keys
            .iter()
            .map(|&(id, pubkey)| ArchiveV2BlockAccessPubkey { id, pubkey })
            .collect();
    }

    fn fetched_with_rewards() -> FetchedHotBlock {
        let mut fetched = fetched(255);
        let reward = |id, lamports| CompactReward {
            pubkey: CompactPubkey::Id(id),
            lamports,
            post_balance: 7_000_000,
            reward_type: 1,
            commission: None,
            commission_bps: None,
        };
        let mut blob = fetched.block.into_owned();
        blob.header.rewards = Some(ArchiveV2HotRewards {
            num_partitions: Some(3),
            decoded: vec![reward(1, 2_500), reward(20, 900)],
        });
        // Version 5 stores an account key in the instruction data as an index.
        let config = wincode_leb128_config();
        let mut metadata: CompactMetaV1 =
            wincode::config::deserialize(&blob.metadata_bytes, config).unwrap();
        metadata.inner_instructions.as_mut().unwrap()[0].instructions[0].data = vec![42; 40];
        blob.metadata_bytes = wincode::config::serialize(&metadata, config).unwrap();
        blob.tx_rows[0].metadata_len = blob.metadata_bytes.len() as u32;
        fetched.block = HotBlockData::from(blob);
        set_pubkeys(&mut fetched, &KEYS);
        fetched
    }

    /// The same block as the V3 archive paths return it: version 5 frames and an empty V2 stub.
    fn into_v3(mut fetched: FetchedHotBlock) -> FetchedHotBlock {
        let mut registry = vec![0; 30 * 32];
        for (id, key) in KEYS {
            let start = (id as usize - 1) * 32;
            registry[start..start + 32].copy_from_slice(&key);
        }
        let mut blob = fetched.block.into_owned();
        blob.tx_rows[0].flags |= ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
        let mut scratch = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &blob,
            V3EncodeOptions {
                emit_v5: true,
                key_source: Some(V3KeySource::PostRemapRegistry(&registry)),
                ..Default::default()
            },
            &mut scratch,
        )
        .unwrap();
        fetched.block = resolution::v3_stub_block(&scratch.frame0);
        fetched.v3_frames = Some(V3DecodedFrames {
            frame0: scratch.frame0,
            frame1_raw: scratch.frame1_bytes,
            frame2_raw: Some(scratch.frame2_bytes),
            frame3_raw: Some(scratch.frame3_bytes),
        });
        fetched
    }

    fn rendered(fetched: &FetchedHotBlock, rewards: bool) -> Value {
        let mut writer = JsonByteWriter::with_capacity(4096);
        stream_full_value_into(
            &source(),
            fetched,
            GetBlockConfig {
                transaction_details: TransactionDetails::Full,
                rewards,
            },
            &mut writer,
        )
        .now_or_never()
        .expect("local renderer completes without I/O")
        .unwrap();
        serde_json::from_slice(&writer.into_inner()).unwrap()
    }

    #[test]
    fn a_version_5_block_renders_like_its_v2_source_for_each_key_list() {
        for rewards in [true, false] {
            let expected = rendered(&fetched_with_rewards(), rewards);
            assert_eq!(expected["transactions"].as_array().unwrap().len(), 1);
            assert_eq!(expected.get("rewards").is_some(), rewards);

            // The archive files give one list with the IDs of the necessary accounts.
            let mut stored = into_v3(fetched_with_rewards());
            let frame0 = &stored.v3_frames.as_ref().unwrap().frame0;
            assert_eq!(frame0.block_pubkey_ids, [1, 30]);
            assert_eq!(frame0.reward_only_pubkey_ids, [20]);
            if !rewards {
                set_pubkeys(&mut stored, &[KEYS[0], KEYS[2]]);
            }
            assert_eq!(rendered(&stored, rewards), expected, "archive keys");

            // The resolver always gives the keys of all accounts, in ID order.
            let access = full_access(&mut stored);
            access.pubkeys.clear();
            access.v3_packed_pubkeys = KEYS.map(|(_, key)| key).to_vec();
            assert_eq!(rendered(&stored, rewards), expected, "resolver keys");
        }

        // A block without rewards has only one key list.
        for rewards in [true, false] {
            assert_eq!(
                rendered(&into_v3(fetched(255)), rewards),
                rendered(&fetched(255), rewards)
            );
        }
    }

    #[test]
    fn preserves_legacy_v0_and_v1_wire_versions_and_standard_failure_metadata() {
        for version in [255, 0, 1] {
            let source = source();
            let fetched = fetched(version);
            let mut writer = JsonByteWriter::with_capacity(4096);
            stream_full_value_into(
                &source,
                &fetched,
                GetBlockConfig {
                    transaction_details: TransactionDetails::Full,
                    rewards: false,
                },
                &mut writer,
            )
            .now_or_never()
            .expect("local renderer completes without I/O")
            .unwrap();
            let json: Value = serde_json::from_slice(&writer.into_inner()).unwrap();
            let entry = &json["transactions"][0];
            assert_eq!(entry["transaction"][1], "base64");
            let wire = BASE64
                .decode(entry["transaction"][0].as_str().unwrap())
                .unwrap();
            if version == 1 {
                assert_eq!(entry["version"], 1);
                // Independent SIMD-0385 packet layout, with Some(0) priority
                // fee retained and fixed-length signatures after the message.
                let mut expected = vec![0x81, 1, 0, 1, 3, 0, 0, 0];
                expected.extend_from_slice(&[10; 32]);
                expected.extend_from_slice(&[1, 2]);
                expected.extend_from_slice(&[41; 32]);
                expected.extend_from_slice(&[42; 32]);
                expected.extend_from_slice(&0u64.to_le_bytes());
                expected.extend_from_slice(&[1, 1, 3, 0]);
                expected.extend_from_slice(&[0, 1, 2, 3]);
                expected.extend_from_slice(&[77; 64]);
                assert_eq!(wire, expected);
            } else {
                let mut expected = vec![1];
                expected.extend_from_slice(&[77; 64]);
                if version == 0 {
                    expected.push(0x80);
                }
                expected.extend_from_slice(&[1, 0, 1, 2]);
                expected.extend_from_slice(&[41; 32]);
                expected.extend_from_slice(&[42; 32]);
                expected.extend_from_slice(&[10; 32]);
                expected.extend_from_slice(&[1, 1, 1, 0, 3, 1, 2, 3]);
                if version == 0 {
                    expected.push(1);
                    expected.extend_from_slice(&[43; 32]);
                    expected.extend_from_slice(&[1, 2, 1, 3]);
                    assert_eq!(entry["version"], 0);
                } else {
                    assert_eq!(entry["version"], "legacy");
                }
                assert_eq!(wire, expected);
            }
            assert_eq!(json["parentSlot"], 432_000);
            assert_eq!(entry["meta"]["err"], "InsufficientFundsForFee");
            assert_eq!(entry["meta"]["status"]["Err"], "InsufficientFundsForFee");
            assert_eq!(
                entry["meta"]["innerInstructions"][0]["instructions"][0]["data"],
                "gs"
            );
            assert!(json.get("rewards").is_none());
            assert_eq!(
                source.storage_metrics.snapshot(),
                StorageSnapshot::default()
            );
        }

        // Compact `header.rewards = None` renders as `[]` (not `null`) when
        // rewards are requested, matching Solana RPC.
        let source = source();
        let fetched = fetched(1);
        let mut writer = JsonByteWriter::with_capacity(4096);
        stream_full_value_into(
            &source,
            &fetched,
            GetBlockConfig {
                transaction_details: TransactionDetails::Full,
                rewards: true,
            },
            &mut writer,
        )
        .now_or_never()
        .expect("local renderer completes without I/O")
        .unwrap();
        let json: Value = serde_json::from_slice(&writer.into_inner()).unwrap();
        assert_eq!(json["rewards"], json!([]));
        assert_eq!(json["numRewardPartitions"], Value::Null);
    }

    #[test]
    fn streams_continuous_base64_across_signature_boundaries_and_rejects_invalid_windows() {
        for count in [0u8, 1, 2, 127, 128, 255] {
            let signatures = vec![77; usize::from(count) * 64];
            let mut writer = JsonByteWriter::with_capacity(512);
            let mut tx_wire = Vec::new();
            write_transaction_base64(
                &mut writer,
                &signatures,
                count,
                &[1, 2, 3, 4, 5],
                false,
                &mut tx_wire,
            )
            .unwrap();
            let encoded = writer.into_inner();
            let decoded = BASE64.decode(encoded).unwrap();
            let prefix = if count < 128 {
                vec![count]
            } else {
                vec![(count & 127) | 128, 1]
            };
            assert_eq!(decoded, [prefix, signatures, vec![1, 2, 3, 4, 5]].concat());
        }
        assert!(
            write_transaction_base64(
                &mut JsonByteWriter::with_capacity(0),
                &[0; 63],
                1,
                &[],
                false,
                &mut Vec::new(),
            )
            .is_err()
        );
        assert!(
            write_transaction_base64(
                &mut JsonByteWriter::with_capacity(0),
                &[],
                0,
                &vec![0; MAX_TRANSACTION_WIRE_BYTES],
                false,
                &mut Vec::new(),
            )
            .is_err()
        );
    }
}
