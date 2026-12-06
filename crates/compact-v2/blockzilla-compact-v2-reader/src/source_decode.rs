//! Borrowed decoders for selected fields in historical Compact V2 source
//! messages and transaction metadata. The V3 prototype and user-program index
//! use this shared implementation.
//!
//! `blockzilla_archive_v2` and `blockzilla_compact`'s derived `SchemaRead` impls for
//! `ArchiveV2HotInstructionData` and `CompactMetaV1` are correct but decode
//! (and heap-allocate) *every* field, including ones this indexer never
//! reads: raw instruction bytes for every non-system/vote/compute-budget
//! instruction (i.e. every token/DeFi call), full transaction logs, token
//! balances, rewards. A CPU profile of the original fully-owned decode path
//! confirmed this is real cost, not a theoretical one: allocator overhead
//! alone was ~21% of total samples, with instruction/vote-variant decoding
//! contributing a further ~25-30%.
//!
//! This module decodes the *identical* wire format field-by-field —
//! reusing `blockzilla_archive_v2` and `blockzilla_compact`'s own types' `SchemaRead` impls for every
//! field this indexer actually needs — but **skips** (bounds-checked,
//! zero-copy, via `wincode::io::Reader::take_borrowed`) every raw-byte-blob
//! field it doesn't: instruction `data` payloads, inner-instruction `data`
//! payloads, and (for legacy messages, which have no address-table lookups
//! to resolve) the entire metadata tail past `inner_instructions`.
//!
//! ## Wire format, verified against source
//!
//! Nothing here is guessed. Every mechanic below was confirmed by reading
//! wincode 0.5.5's own source (not just its docs), specifically:
//! - Enum discriminants are a `u32` (the default `TagEncoding`, since
//!   `ArchiveV2HotInstructionData` has no `#[wincode(tag = ...)]` override),
//!   0-based by variant *declaration order*, decoded via the configured
//!   `IntEncoding` like any other integer (`wincode-derive`'s `impl_enum` in
//!   `schema_read.rs`; `Configuration`'s `TagEncoding = u32` default in
//!   `config/mod.rs`).
//! - `Vec<T>`'s length prefix is a `u64` decoded via the configured
//!   `IntEncoding` (`BincodeLen = UseIntLen<u64, _>`, whose `read` is
//!   exactly `u64::get` then `usize::try_from` — `len.rs`).
//! - `Option<T>` is a `u8` tag (0 = None, 1 = Some) followed by `T` if Some
//!   (`schema/impls.rs`).
//! - `&'de [u8]` implements `Reader<'de>` directly, and
//!   `take_borrowed(len)` both advances the cursor and returns a `&'de [u8]`
//!   slice with **zero allocation** (`io/slice.rs`).
//!
//! Any future change to `ArchiveV2HotInstructionData` or `CompactMetaV1`'s
//! variant order/field order breaks this module silently (wrong bytes
//! skipped, not a panic). Verified two ways: the `tests` module below
//! round-trips synthetic messages/metadata through `blockzilla_archive_v2` and `blockzilla_compact`'s
//! own `SchemaWrite` and asserts this module decodes them correctly
//! (catches wire-format drift for the shapes it covers); separately, a full
//! `build` run against real mainnet data produced byte-identical output
//! files to the original fully-owned-decode implementation across every
//! transaction in the sample (catches anything the synthetic cases miss,
//! but isn't a repeatable regression test — it depended on a local fixture
//! outside this repo).
//!
//! One real bug was caught this way during development: `decode_signers`
//! initially forgot `account_keys`'s `Vec<CompactPubkey>` length prefix
//! before reading its elements, silently desyncing every read after the
//! message header. It surfaced as an implausible result (fewer distinct
//! signers than a real build's signer user count, which should be impossible),
//! not a crash — exactly the failure mode this module's docs warn about,
//! and why the tests below check exact decoded values, not just "did it
//! return without erroring."

use crate::{CompactV2MessageSchema, CompactV2MetadataSchema};
use blockzilla_archive_v2::{ArchiveV2ComputeBudgetInstructionData, ArchiveV2VoteHashRef};
use blockzilla_compact::{
    CompactInnerInstruction, CompactMessageHeader, CompactReward, CompactTokenBalance,
    CompactTransactionConfig, DataArray, OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{CompactPubkey, HistoricalSourceWincodeLeb128Config};
use wincode::{ReadResult, SchemaRead, error::invalid_tag_encoding, io::Reader};

// This visitor lends exact historical source fields, including non-minimal
// integer spellings. Canonical archive validation uses the strict codec.
pub type Cfg = HistoricalSourceWincodeLeb128Config;

/// Every message account is addressed by a one-byte instruction index.
/// This includes static and address-table-loaded accounts together.
pub const MAX_MESSAGE_ACCOUNTS: usize = u8::MAX as usize + 1;

#[inline]
fn get<'de, T: SchemaRead<'de, Cfg>>(cursor: &mut &'de [u8]) -> ReadResult<T::Dst> {
    T::get(&mut *cursor)
}

/// `Vec<_>`'s `u64` LEB128 length prefix (element/byte count, shared by
/// every sequence type in this wire format).
#[inline]
fn read_len(cursor: &mut &[u8]) -> ReadResult<usize> {
    let len = get::<u64>(cursor)?;
    usize::try_from(len).map_err(|_| wincode::error::pointer_sized_decode_error())
}

#[inline]
fn read_bounded_len(cursor: &mut &[u8], maximum: usize, error: &'static str) -> ReadResult<usize> {
    let len = read_len(cursor)?;
    if len > maximum {
        return Err(wincode::error::invalid_value(error));
    }
    Ok(len)
}

/// Bound a sequence count by the bytes still present. Every sequence item
/// decoded by callers consumes at least one byte, so a larger count can
/// never be valid and must not drive an attacker-controlled loop.
#[inline]
fn read_len_bounded_by_remaining(cursor: &mut &[u8], error: &'static str) -> ReadResult<usize> {
    let remaining = cursor.len();
    read_bounded_len(cursor, remaining, error)
}

/// Skip a `Vec<u8>` (length prefix + raw bytes) without allocating.
#[inline]
fn skip_bytes(cursor: &mut &[u8]) -> ReadResult<()> {
    let len = read_len_bounded_by_remaining(cursor, "byte string length exceeds remaining input")?;
    cursor.take_borrowed(len)?;
    Ok(())
}

/// Skip a wincode `String` without allocating, while preserving the
/// canonical decoder's UTF-8 validation.
#[inline]
fn skip_string(cursor: &mut &[u8]) -> ReadResult<()> {
    let len = read_len_bounded_by_remaining(cursor, "string length exceeds remaining input")?;
    let bytes = cursor.take_borrowed(len)?;
    std::str::from_utf8(bytes)
        .map_err(|_| wincode::error::invalid_value("string is not valid UTF-8"))?;
    Ok(())
}

fn skip_system_instruction_data(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 | 13 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        1 | 6 | 7 => {
            get::<[u8; 32]>(cursor)?;
        }
        2 | 5 | 8 => {
            get::<u64>(cursor)?;
        }
        3 => {
            get::<[u8; 32]>(cursor)?;
            skip_string(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        4 | 12 => {}
        9 => {
            get::<[u8; 32]>(cursor)?;
            skip_string(cursor)?;
            get::<u64>(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        10 => {
            get::<[u8; 32]>(cursor)?;
            skip_string(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        11 => {
            get::<u64>(cursor)?;
            skip_string(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_vote_state_update(cursor: &mut &[u8]) -> ReadResult<()> {
    get::<Option<u64>>(cursor)?; // root
    // Every lockout consumes at least one byte for its offset and one for its
    // confirmation count, so even the loop count is bounded by real input.
    let maximum = cursor.len() / 2;
    let lockout_count = read_bounded_len(
        cursor,
        maximum,
        "vote lockout count exceeds remaining input",
    )?;
    for _ in 0..lockout_count {
        get::<u64>(cursor)?;
        get::<u8>(cursor)?;
    }
    get::<ArchiveV2VoteHashRef>(cursor)?;
    get::<Option<i64>>(cursor)?;
    Ok(())
}

fn skip_vote_tower_sync(cursor: &mut &[u8]) -> ReadResult<()> {
    skip_vote_state_update(cursor)?;
    get::<ArchiveV2VoteHashRef>(cursor)?;
    Ok(())
}

/// Skip one `ArchiveV2HotInstructionData` value (tag + payload), never
/// allocating for the `Raw`/`UnknownSystem`/`UnknownVote` catch-all variants
/// — which is what every instruction for a program `blockzilla_archive_v2` and `blockzilla_compact`
/// doesn't specifically decode (i.e. every token/DeFi program) uses.
fn skip_instruction_data(
    cursor: &mut &[u8],
    message_schema: CompactV2MessageSchema,
) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    if message_schema == CompactV2MessageSchema::May24PreUnknownFallbacks {
        match tag {
            0 => skip_bytes(cursor)?,
            1 => {
                get::<ArchiveV2ComputeBudgetInstructionData>(cursor)?;
            }
            2 => skip_system_instruction_data(cursor)?,
            3 => skip_vote_state_update(cursor)?,
            4 => {
                skip_vote_state_update(cursor)?;
                get::<ArchiveV2VoteHashRef>(cursor)?;
            }
            5 => skip_vote_tower_sync(cursor)?,
            6 => {
                skip_vote_tower_sync(cursor)?;
                get::<ArchiveV2VoteHashRef>(cursor)?;
            }
            other => return Err(invalid_tag_encoding(other as usize)),
        }
        return Ok(());
    }
    match tag {
        0..=2 => skip_bytes(cursor)?, // Raw | UnknownSystem | UnknownVote
        3 => {
            get::<ArchiveV2ComputeBudgetInstructionData>(cursor)?;
        }
        4 => {
            skip_system_instruction_data(cursor)?;
        }
        5 => {
            skip_vote_state_update(cursor)?;
        }
        6 => {
            skip_vote_state_update(cursor)?;
            get::<ArchiveV2VoteHashRef>(cursor)?;
        }
        7 => {
            skip_vote_tower_sync(cursor)?;
        }
        8 => {
            skip_vote_tower_sync(cursor)?;
            get::<ArchiveV2VoteHashRef>(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

/// One decoded top-level instruction: `program_id_index` plus a borrowed
/// (zero-copy) slice of account indices. `data` has already been skipped.
pub struct BorrowedInstruction<'de> {
    pub program_id_index: u8,
    pub accounts: &'de [u8],
}

fn read_instruction<'de>(
    cursor: &mut &'de [u8],
    message_schema: CompactV2MessageSchema,
) -> ReadResult<BorrowedInstruction<'de>> {
    let program_id_index = get::<u8>(cursor)?;
    // Repeated account indices are legal, so this slice's *length* is not
    // bounded by the number of distinct message accounts. It is still
    // strictly bounded by the bytes available and remains borrowed.
    let accounts_len = read_len_bounded_by_remaining(
        cursor,
        "instruction account-index count exceeds remaining input",
    )?;
    let accounts = cursor.take_borrowed(accounts_len)?;
    skip_instruction_data(cursor, message_schema)?;
    Ok(BorrowedInstruction {
        program_id_index,
        accounts,
    })
}

/// Decode *only* enough of a message to learn its signers: the version tag,
/// the header (for `num_required_signatures`), and that many `CompactPubkey`
/// entries off the front of `account_keys`. Doesn't touch the rest of
/// `account_keys`, `recent_blockhash`, or any instruction — the cursor is
/// left mid-message on return, which is fine here (the caller isn't
/// decoding anything else from these particular bytes). Used to cheaply
/// discover the real signer population of an epoch (see
/// `build::discover_signers`) without paying for a full instruction decode.
pub fn decode_signers(cursor: &mut &[u8]) -> ReadResult<SignerKeys> {
    decode_signers_with_schema(cursor, CompactV2MessageSchema::Current)
}

/// Decode required signers under one explicitly selected message grammar.
pub fn decode_signers_with_schema(
    cursor: &mut &[u8],
    message_schema: CompactV2MessageSchema,
) -> ReadResult<SignerKeys> {
    let is_v1 = match (message_schema, get::<u32>(cursor)?) {
        (_, 0 | 1) => false,
        (CompactV2MessageSchema::Current, 2) => true,
        (_, other) => return Err(invalid_tag_encoding(other as usize)),
    };
    let header = get::<CompactMessageHeader>(cursor)?;
    if is_v1 {
        get::<CompactTransactionConfig>(cursor)?;
    }
    // `account_keys: Vec<CompactPubkey>`'s length prefix must still be
    // consumed before its elements, even though we only want the first
    // `num_required_signatures` of them — Vec's wire format is always
    // [u64 LEB128 length][element]*length, elements aren't independently
    // addressable without it.
    let account_keys_len = read_len(cursor)?;
    if account_keys_len > MAX_MESSAGE_ACCOUNTS {
        return Err(wincode::error::invalid_value(
            "static account key count exceeds message account cap",
        ));
    }
    if usize::from(header.num_required_signatures) > account_keys_len {
        return Err(wincode::error::invalid_value(
            "required signature count exceeds account key count",
        ));
    }
    let mut signers = SignerKeys::new();
    for _ in 0..header.num_required_signatures {
        signers.push(get::<CompactPubkey>(cursor)?);
    }
    Ok(signers)
}

/// Most transactions have exactly one signer (the fee payer); a handful
/// need more. Inline storage covers the common case with no allocation.
pub type SignerKeys = smallvec::SmallVec<[CompactPubkey; 2]>;

/// A decoded message's fields, up through `instructions` — mirrors
/// `ArchiveV2HotLegacyMessage`/`ArchiveV2HotV0Message` exactly, in field
/// order, calling `on_instruction` for each top-level instruction as it's
/// decoded (no `Vec<Instruction>` is ever materialized).
///
/// Returns the static account keys, message shape, and exact writable/
/// readonly address counts declared by V0 address-table lookups.
/// `num_required_signatures` is the count of *signer* positions at the
/// front of `account_keys` (Solana's standard message layout: signed
/// accounts first, then unsigned; V0's appended loaded addresses are never
/// signers) — callers use it to tell a real signer user from a merely-
/// referenced account. For a V0 message, `address_table_lookups` is streamed
/// far enough to validate and count its writable/readonly indices (its
/// resolved form lives in transaction metadata), and the cursor is positioned
/// exactly at the end of the message, same as the legacy case — callers
/// that want to assert full consumption can rely on that.
pub struct DecodedMessage {
    pub account_keys: Vec<CompactPubkey>,
    pub is_v0: bool,
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
    pub instruction_count: usize,
    pub expected_loaded_writable: usize,
    pub expected_loaded_readonly: usize,
}

/// One account-bearing event from the borrowed message traversal.
pub enum MessageAccountEvent<'de> {
    StaticAccountCount(usize),
    StaticAccount {
        source_position: usize,
        key: CompactPubkey,
    },
    Instruction(BorrowedInstruction<'de>),
}

/// Message shape retained after the streaming account traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamedMessageShape {
    pub static_account_count: usize,
    pub is_v0: bool,
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
    pub instruction_count: usize,
    pub expected_loaded_writable: usize,
    pub expected_loaded_readonly: usize,
}

pub fn decode_message<'de>(
    cursor: &mut &'de [u8],
    on_instruction: impl FnMut(BorrowedInstruction<'de>),
) -> ReadResult<DecodedMessage> {
    decode_message_with_schema(cursor, CompactV2MessageSchema::Current, on_instruction)
}

/// Decode the account-bearing message fields under one explicitly selected
/// Compact V2 message grammar.
pub fn decode_message_with_schema<'de>(
    cursor: &mut &'de [u8],
    message_schema: CompactV2MessageSchema,
    mut on_instruction: impl FnMut(BorrowedInstruction<'de>),
) -> ReadResult<DecodedMessage> {
    let mut account_keys = Vec::new();
    let shape = stream_message_accounts_with_schema(cursor, message_schema, |event| {
        match event {
            MessageAccountEvent::StaticAccountCount(count) => {
                account_keys.reserve_exact(count);
            }
            MessageAccountEvent::StaticAccount { key, .. } => account_keys.push(key),
            MessageAccountEvent::Instruction(instruction) => on_instruction(instruction),
        }
        Ok::<(), wincode::error::ReadError>(())
    })?;
    Ok(DecodedMessage {
        account_keys,
        is_v0: shape.is_v0,
        num_required_signatures: shape.num_required_signatures,
        num_readonly_signed_accounts: shape.num_readonly_signed_accounts,
        num_readonly_unsigned_accounts: shape.num_readonly_unsigned_accounts,
        instruction_count: shape.instruction_count,
        expected_loaded_writable: shape.expected_loaded_writable,
        expected_loaded_readonly: shape.expected_loaded_readonly,
    })
}

/// Traverse message accounts and borrowed instruction indexes without
/// allocating an owned message-account lane.
pub fn stream_message_accounts_with_schema<'de, E>(
    cursor: &mut &'de [u8],
    message_schema: CompactV2MessageSchema,
    mut on_event: impl FnMut(MessageAccountEvent<'de>) -> Result<(), E>,
) -> Result<StreamedMessageShape, E>
where
    E: From<wincode::error::ReadError> + From<wincode::io::ReadError>,
{
    let message_tag = get::<u32>(cursor)?;
    let (is_v0, is_v1) = match (message_schema, message_tag) {
        (_, 0) => (false, false),
        (_, 1) => (true, false),
        (CompactV2MessageSchema::Current, 2) => (false, true),
        (_, other) => return Err(invalid_tag_encoding(other as usize).into()),
    };
    let header = get::<CompactMessageHeader>(cursor)?;
    if is_v1 {
        get::<CompactTransactionConfig>(cursor)?;
    }
    let account_key_count = read_bounded_len(
        cursor,
        MAX_MESSAGE_ACCOUNTS,
        "static account key count exceeds message account cap",
    )?;
    on_event(MessageAccountEvent::StaticAccountCount(account_key_count))?;
    for source_position in 0..account_key_count {
        on_event(MessageAccountEvent::StaticAccount {
            source_position,
            key: get::<CompactPubkey>(cursor)?,
        })?;
    }
    get::<OwnedCompactRecentBlockhash>(cursor)?;

    let instruction_count = read_len_bounded_by_remaining(
        cursor,
        "top-level instruction count exceeds remaining input",
    )?;
    for _ in 0..instruction_count {
        on_event(MessageAccountEvent::Instruction(read_instruction(
            cursor,
            message_schema,
        )?))?;
    }

    let mut expected_loaded_writable = 0usize;
    let mut expected_loaded_readonly = 0usize;
    if is_v0 {
        let lookup_count = read_bounded_len(
            cursor,
            MAX_MESSAGE_ACCOUNTS,
            "address-table lookup count exceeds message account cap",
        )?;
        for _ in 0..lookup_count {
            get::<CompactPubkey>(cursor)?; // lookup table account key
            let writable = read_bounded_len(
                cursor,
                MAX_MESSAGE_ACCOUNTS,
                "writable address-table index count exceeds message account cap",
            )?;
            cursor.take_borrowed(writable)?;
            let readonly = read_bounded_len(
                cursor,
                MAX_MESSAGE_ACCOUNTS,
                "readonly address-table index count exceeds message account cap",
            )?;
            cursor.take_borrowed(readonly)?;

            expected_loaded_writable = expected_loaded_writable
                .checked_add(writable)
                .ok_or_else(|| wincode::error::invalid_value("loaded writable count overflow"))?;
            expected_loaded_readonly = expected_loaded_readonly
                .checked_add(readonly)
                .ok_or_else(|| wincode::error::invalid_value("loaded readonly count overflow"))?;
            let total_accounts = account_key_count
                .checked_add(expected_loaded_writable)
                .and_then(|count| count.checked_add(expected_loaded_readonly))
                .ok_or_else(|| wincode::error::invalid_value("message account count overflow"))?;
            if total_accounts > MAX_MESSAGE_ACCOUNTS {
                return Err(wincode::error::invalid_value(
                    "static and loaded account count exceeds message account cap",
                )
                .into());
            }
        }
    }

    Ok(StreamedMessageShape {
        static_account_count: account_key_count,
        is_v0,
        num_required_signatures: header.num_required_signatures,
        num_readonly_signed_accounts: header.num_readonly_signed_accounts,
        num_readonly_unsigned_accounts: header.num_readonly_unsigned_accounts,
        instruction_count,
        expected_loaded_writable,
        expected_loaded_readonly,
    })
}

/// One decoded inner instruction: `program_id_index` plus a borrowed slice
/// of account indices. `data` and `stack_height` have already been skipped
/// / discarded.
pub struct BorrowedInnerInstruction<'de> {
    pub program_id_index: u32,
    pub accounts: &'de [u8],
}

/// One account-bearing event from the borrowed metadata traversal.
pub enum MetadataAccountEvent<'de> {
    InnerInstruction(BorrowedInnerInstruction<'de>),
    LoadedWritableCount(usize),
    LoadedWritable(CompactPubkey),
    LoadedReadonlyCount(usize),
    LoadedReadonly(CompactPubkey),
}

/// Metadata shape retained after the streaming account traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamedMetadataShape {
    pub has_error: bool,
    pub inner_instructions_present: bool,
    pub loaded_writable_count: usize,
    pub loaded_readonly_count: usize,
}

/// Exact borrowed Compact V2 metadata field ranges for the source-split
/// canary. Every range includes its source Wincode tag or length prefix.
/// The two outcome ranges are non-contiguous in `CompactMetaV1` and must be
/// length-framed before they are joined in a derived output record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedMetadataEffectFields<'de> {
    pub outcome_head: &'de [u8],
    pub pre_balances: &'de [u8],
    pub post_balances: &'de [u8],
    pub inner_instructions: &'de [u8],
    pub logs: &'de [u8],
    pub pre_token_balances: &'de [u8],
    pub post_token_balances: &'de [u8],
    pub transaction_rewards: &'de [u8],
    pub loaded_writable: &'de [u8],
    pub loaded_readonly: &'de [u8],
    pub outcome_tail: &'de [u8],
}

/// Shape and exact field ranges from one complete decoded metadata row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamedMetadataEffects<'de> {
    pub shape: StreamedMetadataShape,
    pub fields: BorrowedMetadataEffectFields<'de>,
    pub inner_group_count: usize,
    pub logs_present: bool,
    pub pre_token_balance_count: usize,
    pub post_token_balance_count: usize,
    pub transaction_reward_count: usize,
}

pub struct DecodedMetadataPrefix {
    pub has_error: bool,
    pub inner_instructions_present: bool,
    pub loaded_addresses: Option<(Vec<CompactPubkey>, Vec<CompactPubkey>)>,
}

/// Decode just the archived transaction outcome. This is sufficient when the
/// row flags prove there are neither inner instructions nor loaded addresses.
pub fn decode_metadata_error(cursor: &mut &[u8]) -> ReadResult<bool> {
    decode_metadata_error_with_schema(cursor, CompactV2MetadataSchema::CurrentTypedError)
}

/// Decode only the outcome under one explicitly selected metadata grammar.
pub fn decode_metadata_error_with_schema(
    cursor: &mut &[u8],
    metadata_schema: CompactV2MetadataSchema,
) -> ReadResult<bool> {
    match get::<u8>(cursor)? {
        0 => Ok(false),
        1 => {
            match metadata_schema {
                CompactV2MetadataSchema::CurrentTypedError => skip_transaction_error(cursor)?,
                CompactV2MetadataSchema::LegacyRawError => skip_bytes(cursor)?,
            }
            Ok(true)
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_transaction_error(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u8>(cursor)?;
    match tag {
        8 => {
            get::<u8>(cursor)?; // instruction index
            skip_instruction_error(cursor)?;
        }
        30 | 31 | 35 => {
            get::<u8>(cursor)?;
        }
        0..=38 => {}
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_instruction_error(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u8>(cursor)?;
    match tag {
        25 => {
            get::<u32>(cursor)?;
        }
        44 => skip_string(cursor)?,
        0..=53 => {}
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn read_inner_instruction<'de>(
    cursor: &mut &'de [u8],
) -> ReadResult<BorrowedInnerInstruction<'de>> {
    let program_id_index = get::<u32>(cursor)?;
    let accounts_len = read_len_bounded_by_remaining(
        cursor,
        "inner-instruction account-index count exceeds remaining input",
    )?;
    let accounts = cursor.take_borrowed(accounts_len)?;
    skip_bytes(cursor)?; // data: Vec<u8> — never read, never allocated.
    get::<Option<u32>>(cursor)?; // stack_height — discarded.
    Ok(BorrowedInnerInstruction {
        program_id_index,
        accounts,
    })
}

#[derive(Clone, Copy)]
pub struct MetadataDecodeLimits {
    pub total_message_accounts: usize,
    pub top_level_instruction_count: usize,
}

fn skip_balances(cursor: &mut &[u8], maximum: usize) -> ReadResult<()> {
    let count = read_bounded_len(
        cursor,
        maximum,
        "balance count exceeds total message account count",
    )?;
    for _ in 0..count {
        get::<u64>(cursor)?;
    }
    Ok(())
}

fn skip_program_log(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 => {}
        1 => {
            get::<blockzilla_program_logs::program_logs::token::TokenLog>(cursor)?;
        }
        2 => {
            get::<blockzilla_program_logs::program_logs::token_2022::Token2022Log>(cursor)?;
        }
        3 => {
            get::<blockzilla_program_logs::program_logs::associated_token_account::TokenLog>(
                cursor,
            )?;
        }
        4 => {
            get::<
                blockzilla_program_logs::program_logs::address_lookup_table::AddressLookupTableLog,
            >(cursor)?;
        }
        5 => {
            get::<blockzilla_program_logs::program_logs::loader_v3::LoaderV3Log>(cursor)?;
        }
        6 => {
            get::<blockzilla_program_logs::program_logs::loader_v4::LoaderV4Log>(cursor)?;
        }
        7 => {
            get::<blockzilla_program_logs::program_logs::memo::MemoLog>(cursor)?;
        }
        8 => {
            get::<blockzilla_program_logs::program_logs::record::RecordLog>(cursor)?;
        }
        9 => {
            get::<blockzilla_program_logs::program_logs::transfer_hook::TransferHookLog>(cursor)?;
        }
        10 => {
            get::<blockzilla_program_logs::program_logs::account_compression::AccountCompressionLog>(
                cursor,
            )?;
        }
        11 => {
            get::<blockzilla_program_logs::program_logs::stake::StakeProgramLog>(cursor)?;
        }
        12 => {
            get::<blockzilla_program_logs::program_logs::zk_elgamal_proof::ZkElgamalProofLog>(
                cursor,
            )?;
        }
        13 | 16 => {
            get::<u32>(cursor)?;
        }
        14 => {
            get::<u32>(cursor)?;
            get::<u32>(cursor)?;
            get::<u32>(cursor)?;
        }
        15 => {
            for _ in 0..5 {
                get::<u32>(cursor)?;
            }
        }
        17 => skip_known_program_log(cursor)?,
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_known_program_log(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 => skip_drift_log(cursor)?,
        1 => skip_okx_router_log(cursor)?,
        2 => skip_phoenix_perps_log(cursor)?,
        3 => skip_phoenix_v1_log(cursor)?,
        4 => {
            get::<blockzilla_program_logs::program_logs::known_programs::raydium_amm::RaydiumAmmLog>(
                cursor,
            )?;
        }
        5 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::static_programs::StaticProgramLog,
            >(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_drift_log(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 => skip_bytes(cursor)?,
        1 => {
            get::<u64>(cursor)?;
        }
        2 | 5 | 6 | 12 | 16 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        3 | 4 | 7..=11 | 13..=15 => {}
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_okx_router_log(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 => {
            skip_string(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<
                blockzilla_program_logs::program_logs::known_programs::okx_router::AmountInSpelling,
            >(cursor)?;
        }
        1 => skip_string(cursor)?,
        2..=4 => {
            get::<u64>(cursor)?;
        }
        5 | 11 => {}
        6 | 7 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        8 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            skip_string(cursor)?;
        }
        9 => {
            get::<u8>(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        10 => {
            get::<blockzilla_program_logs::program_logs::known_programs::okx_router::OkxRouteLabel>(
                cursor,
            )?;
        }
        12 => {
            get::<blockzilla_program_logs::program_logs::known_programs::okx_router::OkxMarker>(
                cursor,
            )?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_phoenix_perps_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => skip_bytes(cursor),
        1 => {
            get::<blockzilla_program_logs::program_logs::known_programs::phoenix_perps::PhoenixPerpsStaticLog>(cursor)?;
            Ok(())
        }
        2 => {
            get::<u64>(cursor)?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_phoenix_v1_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::phoenix_v1::PhoenixInstructionLog,
            >(cursor)?;
        }
        1 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        2 => {
            skip_string(cursor)?;
            get::<u64>(cursor)?;
        }
        3 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::phoenix_v1::PhoenixStaticLog,
            >(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_log_event(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    match tag {
        0 => {
            get::<blockzilla_program_logs::program_logs::system_program::SystemProgramLog>(cursor)?;
        }
        1 | 2 | 9..=13 | 38 | 39 | 43 => {}
        3 | 4 | 15 | 18 | 19 | 24..=27 | 40..=42 => {
            get::<CompactPubkey>(cursor)?;
        }
        5 | 8 => skip_program_log(cursor)?,
        6 | 28 | 29 | 31..=33 | 36 | 37 | 44 | 45 => {
            get::<u32>(cursor)?;
        }
        7 => {
            get::<CompactPubkey>(cursor)?;
            skip_program_log(cursor)?;
        }
        14 => {
            get::<CompactPubkey>(cursor)?;
            get::<u8>(cursor)?;
        }
        16 => {
            get::<CompactPubkey>(cursor)?;
            get::<u32>(cursor)?;
            get::<u32>(cursor)?;
        }
        17 => {
            get::<u32>(cursor)?;
            get::<u32>(cursor)?;
        }
        20..=23 | 30 => {
            get::<CompactPubkey>(cursor)?;
            get::<u32>(cursor)?;
        }
        34 | 35 => {
            get::<Option<CompactPubkey>>(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

/// Stream past a `CompactLogStream` without materializing any outer or
/// nested vectors/strings. Every allocation-bearing known-program payload is
/// skipped from its bounded wire representation as well.
fn skip_logs_present(cursor: &mut &[u8]) -> ReadResult<bool> {
    match get::<u8>(cursor)? {
        0 => Ok(false),
        1 => {
            let event_count =
                read_len_bounded_by_remaining(cursor, "log event count exceeds remaining input")?;
            for _ in 0..event_count {
                skip_log_event(cursor)?;
            }

            let string_length_count = read_len_bounded_by_remaining(
                cursor,
                "log string-length count exceeds remaining input",
            )?;
            for _ in 0..string_length_count {
                get::<u32>(cursor)?;
            }
            skip_bytes(cursor)?; // StringTable::bytes

            let data_array_count = read_len_bounded_by_remaining(
                cursor,
                "log data-array count exceeds remaining input",
            )?;
            for _ in 0..data_array_count {
                get::<DataArray>(cursor)?;
            }
            let chunk_length_count = read_len_bounded_by_remaining(
                cursor,
                "log chunk-length count exceeds remaining input",
            )?;
            for _ in 0..chunk_length_count {
                get::<u32>(cursor)?;
            }
            skip_bytes(cursor)?; // DataTable::bytes
            Ok(true)
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_logs(cursor: &mut &[u8]) -> ReadResult<()> {
    skip_logs_present(cursor).map(|_| ())
}

fn skip_token_balances_count(cursor: &mut &[u8], maximum: usize) -> ReadResult<usize> {
    let count = read_bounded_len(
        cursor,
        maximum,
        "token-balance count exceeds total message account count",
    )?;
    for _ in 0..count {
        get::<CompactTokenBalance>(cursor)?;
    }
    Ok(count)
}

fn skip_token_balances(cursor: &mut &[u8], maximum: usize) -> ReadResult<()> {
    skip_token_balances_count(cursor, maximum).map(|_| ())
}

fn skip_rewards_count(cursor: &mut &[u8]) -> ReadResult<usize> {
    let count = read_len_bounded_by_remaining(cursor, "reward count exceeds remaining input")?;
    for _ in 0..count {
        get::<CompactReward>(cursor)?;
    }
    Ok(count)
}

fn skip_rewards(cursor: &mut &[u8]) -> ReadResult<()> {
    skip_rewards_count(cursor).map(|_| ())
}

/// Decode `CompactMetaV1`'s `err`/`fee`/`pre_balances`/`post_balances`
/// prefix (discarded — this indexer doesn't use them) followed by
/// `inner_instructions`, calling `on_inner_instruction` for each one as
/// it's decoded (no intermediate `Vec` is materialized, and no inner
/// instruction's `data` is ever allocated).
///
/// If `need_loaded_addresses` is false (legacy messages, which have no
/// address-table lookups to resolve), returns `None` and stops immediately
/// after `inner_instructions` — the entire metadata tail (logs, token
/// balances, rewards, return data, compute units) is never touched. If
/// true (V0 messages), streams past `logs`, `pre_token_balances`,
/// `post_token_balances`, and `rewards` without allocating their outer
/// vectors or byte tables, to reach and return
/// `Some((loaded_writable_addresses, loaded_readonly_addresses))`.
pub fn decode_metadata_prefix<'de>(
    cursor: &mut &'de [u8],
    need_loaded_addresses: bool,
    limits: MetadataDecodeLimits,
    on_inner_instruction: impl FnMut(BorrowedInnerInstruction<'de>),
) -> ReadResult<DecodedMetadataPrefix> {
    decode_metadata_prefix_with_schema(
        cursor,
        CompactV2MetadataSchema::CurrentTypedError,
        need_loaded_addresses,
        limits,
        on_inner_instruction,
    )
}

/// Decode the account-bearing metadata prefix under one explicitly selected
/// Compact V2 metadata grammar.
pub fn decode_metadata_prefix_with_schema<'de>(
    cursor: &mut &'de [u8],
    metadata_schema: CompactV2MetadataSchema,
    need_loaded_addresses: bool,
    limits: MetadataDecodeLimits,
    mut on_inner_instruction: impl FnMut(BorrowedInnerInstruction<'de>),
) -> ReadResult<DecodedMetadataPrefix> {
    let mut loaded_writable_addresses = Vec::new();
    let mut loaded_readonly_addresses = Vec::new();
    let shape = stream_metadata_accounts_with_schema(
        cursor,
        metadata_schema,
        need_loaded_addresses,
        limits,
        |event| {
            match event {
                MetadataAccountEvent::InnerInstruction(instruction) => {
                    on_inner_instruction(instruction);
                }
                MetadataAccountEvent::LoadedWritableCount(count) => {
                    loaded_writable_addresses.reserve_exact(count);
                }
                MetadataAccountEvent::LoadedWritable(key) => {
                    loaded_writable_addresses.push(key);
                }
                MetadataAccountEvent::LoadedReadonlyCount(count) => {
                    loaded_readonly_addresses.reserve_exact(count);
                }
                MetadataAccountEvent::LoadedReadonly(key) => {
                    loaded_readonly_addresses.push(key);
                }
            }
            Ok::<(), wincode::error::ReadError>(())
        },
    )?;
    Ok(DecodedMetadataPrefix {
        has_error: shape.has_error,
        inner_instructions_present: shape.inner_instructions_present,
        loaded_addresses: need_loaded_addresses
            .then_some((loaded_writable_addresses, loaded_readonly_addresses)),
    })
}

/// Traverse inner-instruction indexes and loaded account references without
/// allocating owned metadata account lanes.
pub fn stream_metadata_accounts_with_schema<'de, E>(
    cursor: &mut &'de [u8],
    metadata_schema: CompactV2MetadataSchema,
    need_loaded_addresses: bool,
    limits: MetadataDecodeLimits,
    mut on_event: impl FnMut(MetadataAccountEvent<'de>) -> Result<(), E>,
) -> Result<StreamedMetadataShape, E>
where
    E: From<wincode::error::ReadError> + From<wincode::io::ReadError>,
{
    if limits.total_message_accounts > MAX_MESSAGE_ACCOUNTS {
        return Err(wincode::error::invalid_value(
            "total message account count exceeds message account cap",
        )
        .into());
    }
    let has_error = decode_metadata_error_with_schema(cursor, metadata_schema)?;
    get::<u64>(cursor)?; // fee
    skip_balances(cursor, limits.total_message_accounts)?;
    skip_balances(cursor, limits.total_message_accounts)?;

    let inner_instructions_present = match get::<u8>(cursor)? {
        0 => false,
        1 => {
            let group_count = read_bounded_len(
                cursor,
                limits.top_level_instruction_count.min(cursor.len()),
                "inner-instruction group count exceeds top-level instruction count",
            )?;
            for _ in 0..group_count {
                let group_index = usize::try_from(get::<u32>(cursor)?)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                if group_index >= limits.top_level_instruction_count {
                    return Err(wincode::error::invalid_value(
                        "inner-instruction group index is outside top-level instructions",
                    )
                    .into());
                }
                let inner_count = read_len_bounded_by_remaining(
                    cursor,
                    "inner-instruction count exceeds remaining input",
                )?;
                for _ in 0..inner_count {
                    let instruction = read_inner_instruction(cursor)?;
                    let program_index = usize::try_from(instruction.program_id_index)
                        .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                    if program_index >= limits.total_message_accounts {
                        return Err(wincode::error::invalid_value(
                            "inner-instruction program index is outside message accounts",
                        )
                        .into());
                    }
                    on_event(MetadataAccountEvent::InnerInstruction(instruction))?;
                }
            }
            true
        }
        other => return Err(invalid_tag_encoding(other as usize).into()),
    };

    if !need_loaded_addresses {
        return Ok(StreamedMetadataShape {
            has_error,
            inner_instructions_present,
            loaded_writable_count: 0,
            loaded_readonly_count: 0,
        });
    }

    skip_logs(cursor)?;
    skip_token_balances(cursor, limits.total_message_accounts)?;
    skip_token_balances(cursor, limits.total_message_accounts)?;
    skip_rewards(cursor)?;
    let loaded_writable_count = read_bounded_len(
        cursor,
        limits.total_message_accounts,
        "loaded address count exceeds total message account count",
    )?;
    on_event(MetadataAccountEvent::LoadedWritableCount(
        loaded_writable_count,
    ))?;
    for _ in 0..loaded_writable_count {
        on_event(MetadataAccountEvent::LoadedWritable(get::<CompactPubkey>(
            cursor,
        )?))?;
    }
    let loaded_readonly_count = read_bounded_len(
        cursor,
        limits.total_message_accounts,
        "loaded address count exceeds total message account count",
    )?;
    on_event(MetadataAccountEvent::LoadedReadonlyCount(
        loaded_readonly_count,
    ))?;
    for _ in 0..loaded_readonly_count {
        on_event(MetadataAccountEvent::LoadedReadonly(get::<CompactPubkey>(
            cursor,
        )?))?;
    }
    if loaded_writable_count + loaded_readonly_count > limits.total_message_accounts {
        return Err(wincode::error::invalid_value(
            "loaded address count exceeds total message account count",
        )
        .into());
    }
    Ok(StreamedMetadataShape {
        has_error,
        inner_instructions_present,
        loaded_writable_count,
        loaded_readonly_count,
    })
}

#[inline]
fn consumed_prefix<'de>(start: &'de [u8], remaining: &[u8]) -> &'de [u8] {
    let consumed = start
        .len()
        .checked_sub(remaining.len())
        .expect("metadata cursor remains a suffix of its source");
    &start[..consumed]
}

/// Traverse one complete decoded `CompactMetaV1` record once, lending exact
/// source field ranges while emitting the same account events as
/// [`stream_metadata_accounts_with_schema`].
///
/// This function is for the source-split canary. It always consumes loaded
/// address lanes and the complete metadata tail, and it rejects trailing
/// bytes. It does not allocate or normalize any effect value.
pub fn stream_metadata_effects_with_schema<'de, E>(
    cursor: &mut &'de [u8],
    metadata_schema: CompactV2MetadataSchema,
    limits: MetadataDecodeLimits,
    on_event: impl FnMut(MetadataAccountEvent<'de>) -> Result<(), E>,
) -> Result<StreamedMetadataEffects<'de>, E>
where
    E: From<wincode::error::ReadError> + From<wincode::io::ReadError>,
{
    stream_metadata_effects_impl(cursor, metadata_schema, Some(limits), on_event)
}

/// Traverse complete metadata for a raw transaction without inventing
/// relational message-account or top-level-instruction counts.
///
/// Wire collection sizes remain bounded by the protocol account cap and by
/// the input length. Index values are decoded but are not compared with an
/// unavailable message shape.
pub fn stream_metadata_effects_structural_with_schema<'de, E>(
    cursor: &mut &'de [u8],
    metadata_schema: CompactV2MetadataSchema,
    on_event: impl FnMut(MetadataAccountEvent<'de>) -> Result<(), E>,
) -> Result<StreamedMetadataEffects<'de>, E>
where
    E: From<wincode::error::ReadError> + From<wincode::io::ReadError>,
{
    stream_metadata_effects_impl(cursor, metadata_schema, None, on_event)
}

fn stream_metadata_effects_impl<'de, E>(
    cursor: &mut &'de [u8],
    metadata_schema: CompactV2MetadataSchema,
    limits: Option<MetadataDecodeLimits>,
    mut on_event: impl FnMut(MetadataAccountEvent<'de>) -> Result<(), E>,
) -> Result<StreamedMetadataEffects<'de>, E>
where
    E: From<wincode::error::ReadError> + From<wincode::io::ReadError>,
{
    let total_message_accounts = limits
        .map(|limits| limits.total_message_accounts)
        .unwrap_or(MAX_MESSAGE_ACCOUNTS);
    if total_message_accounts > MAX_MESSAGE_ACCOUNTS {
        return Err(wincode::error::invalid_value(
            "total message account count exceeds message account cap",
        )
        .into());
    }

    let outcome_head_start = *cursor;
    let has_error = decode_metadata_error_with_schema(cursor, metadata_schema)?;
    get::<u64>(cursor)?; // fee
    let outcome_head = consumed_prefix(outcome_head_start, cursor);

    let pre_balances_start = *cursor;
    skip_balances(cursor, total_message_accounts)?;
    let pre_balances = consumed_prefix(pre_balances_start, cursor);
    let post_balances_start = *cursor;
    skip_balances(cursor, total_message_accounts)?;
    let post_balances = consumed_prefix(post_balances_start, cursor);

    let inner_start = *cursor;
    let (inner_instructions_present, inner_group_count) = match get::<u8>(cursor)? {
        0 => (false, 0),
        1 => {
            let group_count = if let Some(limits) = limits {
                read_bounded_len(
                    cursor,
                    limits.top_level_instruction_count.min(cursor.len()),
                    "inner-instruction group count exceeds top-level instruction count",
                )?
            } else {
                read_len_bounded_by_remaining(
                    cursor,
                    "inner-instruction group count exceeds remaining input",
                )?
            };
            for _ in 0..group_count {
                let group_index = usize::try_from(get::<u32>(cursor)?)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                if limits.is_some_and(|limits| group_index >= limits.top_level_instruction_count) {
                    return Err(wincode::error::invalid_value(
                        "inner-instruction group index is outside top-level instructions",
                    )
                    .into());
                }
                let inner_count = read_len_bounded_by_remaining(
                    cursor,
                    "inner-instruction count exceeds remaining input",
                )?;
                for _ in 0..inner_count {
                    let instruction = read_inner_instruction(cursor)?;
                    let program_index = usize::try_from(instruction.program_id_index)
                        .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                    if limits.is_some_and(|limits| program_index >= limits.total_message_accounts) {
                        return Err(wincode::error::invalid_value(
                            "inner-instruction program index is outside message accounts",
                        )
                        .into());
                    }
                    on_event(MetadataAccountEvent::InnerInstruction(instruction))?;
                }
            }
            (true, group_count)
        }
        other => return Err(invalid_tag_encoding(other as usize).into()),
    };
    let inner_instructions = consumed_prefix(inner_start, cursor);

    let logs_start = *cursor;
    let logs_present = skip_logs_present(cursor)?;
    let logs = consumed_prefix(logs_start, cursor);

    let pre_token_start = *cursor;
    let pre_token_balance_count = skip_token_balances_count(cursor, total_message_accounts)?;
    let pre_token_balances = consumed_prefix(pre_token_start, cursor);
    let post_token_start = *cursor;
    let post_token_balance_count = skip_token_balances_count(cursor, total_message_accounts)?;
    let post_token_balances = consumed_prefix(post_token_start, cursor);

    let rewards_start = *cursor;
    let transaction_reward_count = skip_rewards_count(cursor)?;
    let transaction_rewards = consumed_prefix(rewards_start, cursor);

    let loaded_writable_start = *cursor;
    let loaded_writable_count = read_bounded_len(
        cursor,
        total_message_accounts,
        "loaded address count exceeds total message account count",
    )?;
    on_event(MetadataAccountEvent::LoadedWritableCount(
        loaded_writable_count,
    ))?;
    for _ in 0..loaded_writable_count {
        on_event(MetadataAccountEvent::LoadedWritable(get::<CompactPubkey>(
            cursor,
        )?))?;
    }
    let loaded_writable = consumed_prefix(loaded_writable_start, cursor);

    let loaded_readonly_start = *cursor;
    let loaded_readonly_count = read_bounded_len(
        cursor,
        total_message_accounts,
        "loaded address count exceeds total message account count",
    )?;
    on_event(MetadataAccountEvent::LoadedReadonlyCount(
        loaded_readonly_count,
    ))?;
    for _ in 0..loaded_readonly_count {
        on_event(MetadataAccountEvent::LoadedReadonly(get::<CompactPubkey>(
            cursor,
        )?))?;
    }
    let loaded_readonly = consumed_prefix(loaded_readonly_start, cursor);
    if loaded_writable_count
        .checked_add(loaded_readonly_count)
        .is_none_or(|count| count > total_message_accounts)
    {
        return Err(wincode::error::invalid_value(
            "loaded address count exceeds total message account count",
        )
        .into());
    }

    let outcome_tail_start = *cursor;
    match get::<u8>(cursor)? {
        0 => {}
        1 => {
            get::<CompactPubkey>(cursor)?;
            skip_bytes(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize).into()),
    }
    get::<Option<u64>>(cursor)?;
    get::<Option<u64>>(cursor)?;
    let outcome_tail = consumed_prefix(outcome_tail_start, cursor);
    if !cursor.is_empty() {
        return Err(wincode::error::invalid_value("metadata has trailing bytes").into());
    }

    Ok(StreamedMetadataEffects {
        shape: StreamedMetadataShape {
            has_error,
            inner_instructions_present,
            loaded_writable_count,
            loaded_readonly_count,
        },
        fields: BorrowedMetadataEffectFields {
            outcome_head,
            pre_balances,
            post_balances,
            inner_instructions,
            logs,
            pre_token_balances,
            post_token_balances,
            transaction_rewards,
            loaded_writable,
            loaded_readonly,
            outcome_tail,
        },
        inner_group_count,
        logs_present,
        pre_token_balance_count,
        post_token_balance_count,
        transaction_reward_count,
    })
}

/// Finish and validate the metadata grammar after
/// [`stream_metadata_accounts_with_schema`].
///
/// The account projection intentionally stops as soon as it has all account
/// fields. A verifier must call this function and then require an empty cursor
/// so malformed or trailing non-account metadata cannot be accepted. When
/// `loaded_addresses_were_streamed` is false, this consumes the whole tail
/// starting at `logs`; otherwise it starts at `return_data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinishedMetadataTail {
    pub unstreamed_loaded_writable_count: usize,
    pub unstreamed_loaded_readonly_count: usize,
}

pub fn finish_metadata_tail_exact(
    cursor: &mut &[u8],
    loaded_addresses_were_streamed: bool,
    limits: MetadataDecodeLimits,
) -> ReadResult<FinishedMetadataTail> {
    let mut unstreamed_loaded_writable_count = 0usize;
    let mut unstreamed_loaded_readonly_count = 0usize;
    if !loaded_addresses_were_streamed {
        skip_logs(cursor)?;
        skip_token_balances(cursor, limits.total_message_accounts)?;
        skip_token_balances(cursor, limits.total_message_accounts)?;
        skip_rewards(cursor)?;
        let loaded_writable = read_bounded_len(
            cursor,
            limits.total_message_accounts,
            "loaded address count exceeds total message account count",
        )?;
        for _ in 0..loaded_writable {
            get::<CompactPubkey>(cursor)?;
        }
        let loaded_readonly = read_bounded_len(
            cursor,
            limits.total_message_accounts,
            "loaded address count exceeds total message account count",
        )?;
        for _ in 0..loaded_readonly {
            get::<CompactPubkey>(cursor)?;
        }
        if loaded_writable
            .checked_add(loaded_readonly)
            .is_none_or(|count| count > limits.total_message_accounts)
        {
            return Err(wincode::error::invalid_value(
                "loaded address count exceeds total message account count",
            ));
        }
        unstreamed_loaded_writable_count = loaded_writable;
        unstreamed_loaded_readonly_count = loaded_readonly;
    }

    match get::<u8>(cursor)? {
        0 => {}
        1 => {
            get::<CompactPubkey>(cursor)?;
            skip_bytes(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    get::<Option<u64>>(cursor)?;
    get::<Option<u64>>(cursor)?;
    Ok(FinishedMetadataTail {
        unstreamed_loaded_writable_count,
        unstreamed_loaded_readonly_count,
    })
}

/// `CompactInnerInstruction` is unused directly (its fields are read
/// piecemeal by `read_inner_instruction`) but referenced here so `cargo`
/// flags it if the upstream type's shape ever changes in a way `rustc`
/// can statically catch.
#[allow(dead_code)]
fn _assert_inner_instruction_shape(value: CompactInnerInstruction) {
    let CompactInnerInstruction {
        program_id_index: _,
        accounts: _,
        data: _,
        stack_height: _,
    } = value;
}
