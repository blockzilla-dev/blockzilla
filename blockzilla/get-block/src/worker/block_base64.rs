//! Solana getBlock with Base64 transaction wire bytes and normal RPC metadata.

use super::*;
use vote_proof::signed_message::{
    self, SignedMessage, SignedMessageError, SignedMessageVersion, SignedTransactionConfig,
    VoteHashResolver, reconstruct_instruction_data, serialize_signed_message,
};

const MAX_TRANSACTION_WIRE_BYTES: usize = 65_536;
const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V0_MESSAGE_VERSION: u8 = 0;

#[derive(Default)]
pub(super) struct WireScratch {
    pub(super) static_keys: Vec<[u8; 32]>,
    pub(super) lookup_keys: Vec<[u8; 32]>,
    pub(super) reconstructed_ix: Vec<u8>,
    pub(super) wire_message: Vec<u8>,
    pub(super) tx_wire: Vec<u8>,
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
    let mut resolver = Resolver::new(source, Some(full_access));
    write_block_header_fields(writer, fetched, access);
    if config.rewards {
        writer.raw(b",\"rewards\":");
        stream_rewards_value(writer, &mut resolver, fetched.block.header.rewards.as_ref()).await?;
        stream_reward_partitions(writer, fetched.block.header.rewards.as_ref());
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
            let required = if msg_scratch.has_ambiguous_tower_sync {
                let message = decode_message(&fetched.block, &row, fetched.message_schema)?;
                match vote_proof::resolve_message_wire(
                    &message,
                    &mut resolver,
                    signatures,
                    &mut scratch.static_keys,
                    &mut scratch.lookup_keys,
                    &mut scratch.wire_message,
                )? {
                    Some(req) => req,
                    None => {
                        fill_message_scratch_wire_bytes(&msg_scratch, &mut resolver, &mut scratch)?
                    }
                }
            } else {
                fill_message_scratch_wire_bytes(&msg_scratch, &mut resolver, &mut scratch)?
            };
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
            let required = match vote_proof::resolve_message_wire(
                &message,
                &mut resolver,
                signatures,
                &mut scratch.static_keys,
                &mut scratch.lookup_keys,
                &mut scratch.wire_message,
            )? {
                Some(required) => required,
                None => fill_message_wire_bytes(&message, &mut resolver, &mut scratch)?,
            };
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

pub(super) fn fill_message_scratch_wire_bytes(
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
            .map(|(ix, d)| vote_proof::signed_message::SignedInstruction {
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

pub(super) fn fill_message_wire_bytes(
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
            .map(
                |(instruction, data)| vote_proof::signed_message::SignedInstruction {
                    program_id_index: instruction.program_id_index,
                    accounts: &instruction.accounts,
                    data,
                },
            )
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

pub(super) fn write_transaction_base64(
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
