//! Canonical Solana wire message and Base64 transaction encoding for Legacy, V0, and V1
//! (SIMD-0385) transactions directly from `MessageScratch` or owned `ArchiveV2HotMessagePayload`.

use crate::{
    ix_reconstruct::{
        compute_budget_instruction_stack, reconstruct_owned_ix_data_into,
        reconstruct_scratch_ix_data_into,
    },
    resolver::RpcKeyResolver,
    writer::JsonByteWriter,
};
use blockzilla_archive_v2::{
    ArchiveV2HotInstruction, ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload,
    wire_decode::{MessageKind, MessageScratch, ScratchIxData},
};
use blockzilla_compact::{
    CompactMessageHeader, CompactTransactionConfig, OwnedCompactAddressTableLookup,
};
use std::borrow::Cow;

pub const MAX_TRANSACTION_WIRE_BYTES: usize = 65_536;
const SIGNATURE_BYTES: usize = 64;
const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V0_MESSAGE_VERSION: u8 = 0;
const V1_MESSAGE_VERSION: u8 = 1;
const V1_MAX_ADDRESSES: u8 = 64;
const V1_MAX_INSTRUCTIONS: u8 = 64;
const V1_CONFIG_PRIORITY_FEE: u32 = 0b11;
const V1_CONFIG_COMPUTE_UNIT_LIMIT: u32 = 0b100;
const V1_CONFIG_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b1000;
const V1_CONFIG_HEAP_SIZE: u32 = 0b1_0000;

/// Reusable per-request scratch buffers for zero-allocation wire message & Base64 encoding.
pub struct WireScratch {
    pub static_keys: Vec<[u8; 32]>,
    pub lookup_keys: Vec<[u8; 32]>,
    pub reconstructed_ix: Vec<u8>,
    pub wire_message: Vec<u8>,
    pub tx_wire: Vec<u8>,
}

impl Default for WireScratch {
    fn default() -> Self {
        Self {
            static_keys: Vec::with_capacity(64),
            lookup_keys: Vec::with_capacity(8),
            reconstructed_ix: Vec::with_capacity(128),
            wire_message: Vec::with_capacity(1232),
            tx_wire: Vec::with_capacity(1536),
        }
    }
}

#[inline]
fn v1_config_mask(cfg: &CompactTransactionConfig) -> u32 {
    let mut mask = 0u32;
    if cfg.priority_fee.is_some() {
        mask |= V1_CONFIG_PRIORITY_FEE;
    }
    if cfg.compute_unit_limit.is_some() {
        mask |= V1_CONFIG_COMPUTE_UNIT_LIMIT;
    }
    if cfg.loaded_accounts_data_size_limit.is_some() {
        mask |= V1_CONFIG_LOADED_ACCOUNTS_DATA_SIZE;
    }
    if cfg.heap_size.is_some() {
        mask |= V1_CONFIG_HEAP_SIZE;
    }
    mask
}

fn validate_message_header_common(
    header: CompactMessageHeader,
    static_keys_len: usize,
    is_legacy: bool,
) -> Result<(), String> {
    let required = header.num_required_signatures;
    if is_legacy && required & VERSIONED_MESSAGE_PREFIX != 0 {
        return Err(format!(
            "serialize transaction message: legacy required signature count {required} sets version bit"
        ));
    }
    if usize::from(required) > static_keys_len {
        return Err(format!(
            "serialize transaction message: required signatures {required} exceed {static_keys_len} static keys"
        ));
    }
    let readonly_signed = header.num_readonly_signed_accounts;
    if readonly_signed > required {
        return Err(format!(
            "serialize transaction message: readonly signed {readonly_signed} exceeds required {required}"
        ));
    }
    if readonly_signed == required {
        return Err(format!(
            "serialize transaction message: no writable fee payer (readonly {readonly_signed} == required {required})"
        ));
    }
    let unsigned_static = static_keys_len.saturating_sub(usize::from(required));
    let readonly_unsigned = header.num_readonly_unsigned_accounts;
    if usize::from(readonly_unsigned) > unsigned_static {
        return Err(format!(
            "serialize transaction message: readonly unsigned {readonly_unsigned} exceeds unsigned static {unsigned_static}"
        ));
    }
    Ok(())
}

fn validate_instruction_indices(
    instruction_index: usize,
    program_id_index: u8,
    accounts: &[u8],
    account_count: usize,
    static_keys_len: usize,
    is_v0: bool,
) -> Result<(), String> {
    if usize::from(program_id_index) >= account_count {
        return Err(format!(
            "serialize transaction message: instruction {instruction_index} program index {program_id_index} out of bounds ({account_count})"
        ));
    }
    if program_id_index == 0 {
        return Err(format!(
            "serialize transaction message: instruction {instruction_index} uses fee payer as program"
        ));
    }
    if is_v0 && usize::from(program_id_index) >= static_keys_len {
        return Err(format!(
            "serialize transaction message: V0 instruction {instruction_index} program index {program_id_index} refers to loaded account"
        ));
    }
    for &index in accounts {
        if usize::from(index) >= account_count {
            return Err(format!(
                "serialize transaction message: instruction {instruction_index} account index {index} out of bounds ({account_count})"
            ));
        }
    }
    Ok(())
}

#[inline]
fn push_short_vec_len(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), String> {
    let mut value = u16::try_from(len)
        .map_err(|_| format!("serialize transaction message: {field} length {len} exceeds u16"))?;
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

struct V1IxSlice<'a> {
    program_id_index: u8,
    accounts: &'a [u8],
    data: &'a [u8],
}

fn serialize_v1_message_into(
    header: CompactMessageHeader,
    config: &CompactTransactionConfig,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[V1IxSlice<'_>],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    validate_message_header_common(header, static_keys.len(), false)?;
    let account_count = static_keys.len();
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(format!(
            "serialize transaction message: account count {account_count} exceeds 256"
        ));
    }
    let instruction_count = u8::try_from(instructions.len()).map_err(|_| {
        format!(
            "serialize transaction message: v1 instructions length {} exceeds u8",
            instructions.len()
        )
    })?;
    let address_count = u8::try_from(static_keys.len()).map_err(|_| {
        format!(
            "serialize transaction message: v1 addresses length {} exceeds u8",
            static_keys.len()
        )
    })?;
    if instruction_count > V1_MAX_INSTRUCTIONS {
        return Err(format!(
            "serialize transaction message: v1 instructions length {} exceeds {V1_MAX_INSTRUCTIONS}",
            instructions.len()
        ));
    }
    if address_count > V1_MAX_ADDRESSES {
        return Err(format!(
            "serialize transaction message: v1 addresses length {} exceeds {V1_MAX_ADDRESSES}",
            static_keys.len()
        ));
    }

    out.clear();
    out.push(VERSIONED_MESSAGE_PREFIX | V1_MESSAGE_VERSION);
    out.extend_from_slice(&[
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ]);
    out.extend_from_slice(&v1_config_mask(config).to_le_bytes());
    out.extend_from_slice(&recent_blockhash);
    out.push(instruction_count);
    out.push(address_count);

    for key in static_keys {
        out.extend_from_slice(key);
    }
    if let Some(priority_fee) = config.priority_fee {
        out.extend_from_slice(&priority_fee.to_le_bytes());
    }
    if let Some(compute_unit_limit) = config.compute_unit_limit {
        out.extend_from_slice(&compute_unit_limit.to_le_bytes());
    }
    if let Some(limit) = config.loaded_accounts_data_size_limit {
        out.extend_from_slice(&limit.to_le_bytes());
    }
    if let Some(heap_size) = config.heap_size {
        out.extend_from_slice(&heap_size.to_le_bytes());
    }

    for (instruction_index, instruction) in instructions.iter().enumerate() {
        validate_instruction_indices(
            instruction_index,
            instruction.program_id_index,
            instruction.accounts,
            account_count,
            static_keys.len(),
            false,
        )?;
        let num_accounts = u8::try_from(instruction.accounts.len()).map_err(|_| {
            format!(
                "serialize transaction message: v1 instruction accounts length {} exceeds u8",
                instruction.accounts.len()
            )
        })?;
        let data_len = u16::try_from(instruction.data.len()).map_err(|_| {
            format!(
                "serialize transaction message: v1 instruction data length {} exceeds u16",
                instruction.data.len()
            )
        })?;
        out.push(instruction.program_id_index);
        out.push(num_accounts);
        out.extend_from_slice(&data_len.to_le_bytes());
    }

    for instruction in instructions {
        out.extend_from_slice(instruction.accounts);
        out.extend_from_slice(instruction.data);
    }
    Ok(())
}

/// Serialize a zero-alloc `MessageScratch` into `scratch.wire_message`, returning `num_required_signatures`.
pub fn fill_message_scratch_wire_bytes<R: RpcKeyResolver>(
    msg: &MessageScratch<'_>,
    resolver: &mut R,
    scratch: &mut WireScratch,
) -> Result<u8, String> {
    let header = msg.header;
    scratch.static_keys.clear();
    scratch.static_keys.reserve(msg.account_keys.len());
    for &key in &msg.account_keys {
        scratch
            .static_keys
            .push(resolver.resolve_compact_pubkey(key)?);
    }
    let recent_blockhash = resolver.resolve_recent_blockhash(&msg.recent_blockhash)?;

    if msg.kind == MessageKind::V1 {
        let cfg = msg.config.as_ref().ok_or("missing V1 config")?;
        let mut owned_data: Vec<Cow<'_, [u8]>> = Vec::with_capacity(msg.instructions.len());
        for ix in &msg.instructions {
            match &ix.data {
                ScratchIxData::Raw(b)
                | ScratchIxData::UnknownSystem(b)
                | ScratchIxData::UnknownVote(b) => owned_data.push(Cow::Borrowed(b)),
                other => {
                    let mut tmp = Vec::with_capacity(128);
                    reconstruct_scratch_ix_data_into(other, &msg.lockouts, resolver, &mut tmp)?;
                    owned_data.push(Cow::Owned(tmp));
                }
            }
        }
        let wire_instructions: Vec<V1IxSlice<'_>> = msg
            .instructions
            .iter()
            .zip(&owned_data)
            .map(|(ix, d)| V1IxSlice {
                program_id_index: ix.program_id_index,
                accounts: ix.accounts,
                data: d,
            })
            .collect();
        serialize_v1_message_into(
            header,
            cfg,
            &scratch.static_keys,
            recent_blockhash,
            &wire_instructions,
            &mut scratch.wire_message,
        )?;
        return Ok(header.num_required_signatures);
    }

    let is_v0 = msg.kind == MessageKind::V0;
    scratch.lookup_keys.clear();
    if is_v0 {
        scratch.lookup_keys.reserve(msg.lookups.len());
        for lookup in &msg.lookups {
            scratch
                .lookup_keys
                .push(resolver.resolve_compact_pubkey(lookup.account_key)?);
        }
    }

    validate_message_header_common(header, scratch.static_keys.len(), !is_v0)?;
    let loaded = if is_v0 {
        msg.lookups
            .iter()
            .enumerate()
            .try_fold(0usize, |count, (idx, lookup)| {
                if lookup.writable_indexes.is_empty() && lookup.readonly_indexes.is_empty() {
                    return Err(format!(
                        "serialize transaction message: address-table lookup {idx} is empty"
                    ));
                }
                count
                    .checked_add(lookup.writable_indexes.len())
                    .and_then(|n| n.checked_add(lookup.readonly_indexes.len()))
                    .ok_or_else(|| {
                        "serialize transaction message: message account count overflow".to_string()
                    })
            })?
    } else {
        0
    };
    let account_count = scratch
        .static_keys
        .len()
        .checked_add(loaded)
        .ok_or_else(|| {
            "serialize transaction message: message account count overflow".to_string()
        })?;
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(format!(
            "serialize transaction message: message account count {account_count} exceeds 256"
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
    push_short_vec_len(out, scratch.static_keys.len(), "static account keys")?;
    for key in &scratch.static_keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&recent_blockhash);
    push_short_vec_len(out, msg.instructions.len(), "instructions")?;

    let mut cb_buf = [0u8; 9];
    for (instruction_index, instruction) in msg.instructions.iter().enumerate() {
        validate_instruction_indices(
            instruction_index,
            instruction.program_id_index,
            instruction.accounts,
            account_count,
            scratch.static_keys.len(),
            is_v0,
        )?;
        let data_slice: &[u8] = match &instruction.data {
            ScratchIxData::Raw(bytes)
            | ScratchIxData::UnknownSystem(bytes)
            | ScratchIxData::UnknownVote(bytes) => bytes,
            ScratchIxData::ComputeBudget(cb) => compute_budget_instruction_stack(cb, &mut cb_buf),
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
        push_short_vec_len(out, instruction.accounts.len(), "instruction accounts")?;
        out.extend_from_slice(instruction.accounts);
        push_short_vec_len(out, data_slice.len(), "instruction data")?;
        out.extend_from_slice(data_slice);
    }

    if is_v0 {
        push_short_vec_len(out, msg.lookups.len(), "address-table lookups")?;
        for (lookup, key) in msg.lookups.iter().zip(&scratch.lookup_keys) {
            out.extend_from_slice(key);
            push_short_vec_len(
                out,
                lookup.writable_indexes.len(),
                "writable lookup indexes",
            )?;
            out.extend_from_slice(lookup.writable_indexes);
            push_short_vec_len(
                out,
                lookup.readonly_indexes.len(),
                "readonly lookup indexes",
            )?;
            out.extend_from_slice(lookup.readonly_indexes);
        }
    }
    Ok(header.num_required_signatures)
}

/// Serialize an owned `ArchiveV2HotMessagePayload` into `scratch.wire_message`, returning `num_required_signatures`.
pub fn fill_message_wire_bytes<R: RpcKeyResolver>(
    message: &ArchiveV2HotMessagePayload,
    resolver: &mut R,
    scratch: &mut WireScratch,
) -> Result<u8, String> {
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
            .push(resolver.resolve_compact_pubkey(*key)?);
    }
    let recent_blockhash = resolver.resolve_recent_blockhash(hash)?;

    if let ArchiveV2HotMessagePayload::V1(v1) = message {
        let mut owned_data: Vec<Cow<'_, [u8]>> = Vec::with_capacity(instructions.len());
        for ix in instructions {
            match &ix.data {
                ArchiveV2HotInstructionData::Raw(bytes)
                | ArchiveV2HotInstructionData::UnknownSystem(bytes)
                | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
                    owned_data.push(Cow::Borrowed(bytes.as_slice()))
                }
                value => {
                    let mut tmp = Vec::with_capacity(128);
                    reconstruct_owned_ix_data_into(value, resolver, &mut tmp)?;
                    owned_data.push(Cow::Owned(tmp));
                }
            }
        }
        let wire_instructions: Vec<V1IxSlice<'_>> = instructions
            .iter()
            .zip(&owned_data)
            .map(|(ix, d)| V1IxSlice {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: d,
            })
            .collect();
        serialize_v1_message_into(
            header,
            &v1.config,
            &scratch.static_keys,
            recent_blockhash,
            &wire_instructions,
            &mut scratch.wire_message,
        )?;
        return Ok(header.num_required_signatures);
    }

    let is_v0 = matches!(message, ArchiveV2HotMessagePayload::V0(_));
    scratch.lookup_keys.clear();
    if is_v0 {
        scratch.lookup_keys.reserve(lookups.len());
        for lookup in lookups {
            scratch
                .lookup_keys
                .push(resolver.resolve_compact_pubkey(lookup.account_key)?);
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
    )?;
    Ok(header.num_required_signatures)
}

#[allow(clippy::too_many_arguments)]
fn serialize_legacy_or_v0_into<R: RpcKeyResolver>(
    header: CompactMessageHeader,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[ArchiveV2HotInstruction],
    is_v0: bool,
    lookups: &[OwnedCompactAddressTableLookup],
    lookup_keys: &[[u8; 32]],
    resolver: &R,
    ix_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    validate_message_header_common(header, static_keys.len(), !is_v0)?;
    let loaded = if is_v0 {
        lookups
            .iter()
            .enumerate()
            .try_fold(0usize, |count, (idx, lookup)| {
                if lookup.writable_indexes.is_empty() && lookup.readonly_indexes.is_empty() {
                    return Err(format!(
                        "serialize transaction message: address-table lookup {idx} is empty"
                    ));
                }
                count
                    .checked_add(lookup.writable_indexes.len())
                    .and_then(|n| n.checked_add(lookup.readonly_indexes.len()))
                    .ok_or_else(|| {
                        "serialize transaction message: message account count overflow".to_string()
                    })
            })?
    } else {
        0
    };
    let account_count = static_keys.len().checked_add(loaded).ok_or_else(|| {
        "serialize transaction message: message account count overflow".to_string()
    })?;
    if account_count > usize::from(u8::MAX) + 1 {
        return Err(format!(
            "serialize transaction message: message account count {account_count} exceeds 256"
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
    push_short_vec_len(out, static_keys.len(), "static account keys")?;
    for key in static_keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&recent_blockhash);
    push_short_vec_len(out, instructions.len(), "instructions")?;

    let mut cb_buf = [0u8; 9];
    for (instruction_index, instruction) in instructions.iter().enumerate() {
        validate_instruction_indices(
            instruction_index,
            instruction.program_id_index,
            &instruction.accounts,
            account_count,
            static_keys.len(),
            is_v0,
        )?;
        let data_slice: &[u8] = match &instruction.data {
            ArchiveV2HotInstructionData::Raw(bytes)
            | ArchiveV2HotInstructionData::UnknownSystem(bytes)
            | ArchiveV2HotInstructionData::UnknownVote(bytes) => bytes.as_slice(),
            ArchiveV2HotInstructionData::ComputeBudget(cb) => {
                compute_budget_instruction_stack(cb, &mut cb_buf)
            }
            value => {
                ix_scratch.clear();
                reconstruct_owned_ix_data_into(value, resolver, ix_scratch)?;
                ix_scratch.as_slice()
            }
        };
        out.push(instruction.program_id_index);
        push_short_vec_len(out, instruction.accounts.len(), "instruction accounts")?;
        out.extend_from_slice(&instruction.accounts);
        push_short_vec_len(out, data_slice.len(), "instruction data")?;
        out.extend_from_slice(data_slice);
    }

    if is_v0 {
        push_short_vec_len(out, lookups.len(), "address-table lookups")?;
        for (lookup, key) in lookups.iter().zip(lookup_keys) {
            out.extend_from_slice(key);
            push_short_vec_len(
                out,
                lookup.writable_indexes.len(),
                "writable lookup indexes",
            )?;
            out.extend_from_slice(&lookup.writable_indexes);
            push_short_vec_len(
                out,
                lookup.readonly_indexes.len(),
                "readonly lookup indexes",
            )?;
            out.extend_from_slice(&lookup.readonly_indexes);
        }
    }
    Ok(())
}

/// Assemble canonical Solana wire transaction bytes into `tx_wire` (`short_vec(sigs) || message`
/// for Legacy/V0, or `message || sigs` for SIMD-0385 V1).
#[inline]
pub fn encode_wire_transaction_into(
    signatures: &[u8],
    count: u8,
    message: &[u8],
    message_first: bool,
    tx_wire: &mut Vec<u8>,
) -> Result<(), String> {
    if signatures.len() != usize::from(count) * SIGNATURE_BYTES {
        return Err("Base64 transaction signature window has an invalid byte length".into());
    }
    let count = u16::from(count);
    let mut prefix = [0u8; 2];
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
    Ok(())
}

/// Encode a canonical Solana transaction as padded Base64 directly into `writer` using `tx_wire`
/// as reusable scratch.
#[inline]
pub fn write_transaction_base64(
    writer: &mut JsonByteWriter,
    signatures: &[u8],
    count: u8,
    message: &[u8],
    message_first: bool,
    tx_wire: &mut Vec<u8>,
) -> Result<(), String> {
    encode_wire_transaction_into(signatures, count, message, message_first, tx_wire)?;
    writer.base64_bytes(tx_wire)
}
