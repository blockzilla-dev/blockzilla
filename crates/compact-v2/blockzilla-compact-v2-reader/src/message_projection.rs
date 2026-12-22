//! Bounded semantic projection of Compact V2 hot messages.
//!
//! This module decodes only the message facts needed by query adapters and
//! exact signed-message reconstruction. It does not deserialize the complete
//! Wincode message object graph. The selected generation schema is fixed for
//! the full call. The decoder does not probe or retry another schema.
//! Historical source integers may use padded LEB128 encodings; all existing
//! semantic and input bounds still apply. `Current` selects the message schema,
//! not a requirement that the source integer encoding is minimal.

use blockzilla_archive_v2::{
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstructionData,
    ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset,
    ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
};
use blockzilla_compact::{
    CompactMessageHeader, CompactTransactionConfig, OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{CompactPubkey, HistoricalSourceWincodeLeb128Config};
use smallvec::{SmallVec, smallvec};
use thiserror::Error;
use wincode::{ReadResult, SchemaRead, error::invalid_tag_encoding, io::Reader};

use crate::{
    CompactV2MessageSchema, InstructionDataCandidate, InstructionDataEncoding,
    MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, SignedMessageError, SignedTransactionConfig,
    VoteHashResolver, reconstruct_instruction_data_candidates,
};

type Cfg = HistoricalSourceWincodeLeb128Config;

/// All message account indexes are one byte wide.
pub const MAX_COMPACT_V2_MESSAGE_ACCOUNTS: usize = u8::MAX as usize + 1;

const MAX_SOLANA_SHORT_VEC_ITEMS: usize = u16::MAX as usize;
const MAX_V1_STATIC_ACCOUNTS: usize = 64;
const MAX_V1_INSTRUCTIONS: usize = 64;
const MAX_SELECTED_INSTRUCTION_DATA_PROGRAMS: usize = MAX_COMPACT_V2_MESSAGE_ACCOUNTS;

// These bounds include the fixed canonical SystemInstruction bytes around the
// string. They guarantee that ownership and exact-candidate construction happen
// only after the complete instruction is known to fit the signed u16 data bound.
const MAX_CREATE_ACCOUNT_WITH_SEED_BYTES: usize = MAX_SOLANA_SHORT_VEC_ITEMS - 92;
const MAX_ALLOCATE_WITH_SEED_BYTES: usize = MAX_SOLANA_SHORT_VEC_ITEMS - 84;
const MAX_ASSIGN_WITH_SEED_BYTES: usize = MAX_SOLANA_SHORT_VEC_ITEMS - 76;
const MAX_TRANSFER_WITH_SEED_BYTES: usize = MAX_SOLANA_SHORT_VEC_ITEMS - 52;

#[derive(Debug, Error)]
pub enum CompactV2MessageProjectionError {
    #[error("Compact V2 message wire decode failed: {0}")]
    Decode(#[from] wincode::error::ReadError),

    #[error("Compact V2 message has {0} trailing bytes")]
    TrailingBytes(usize),

    #[error("cannot reconstruct exact Compact V2 instruction data: {0}")]
    ExactInstructionData(#[from] SignedMessageError),

    #[error(
        "Compact V2 message instruction candidates exceed the {MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS}-combination limit"
    )]
    CandidateCombinationLimit,

    #[error(
        "Compact V2 message data selection has {actual} program references, above the {MAX_SELECTED_INSTRUCTION_DATA_PROGRAMS}-reference limit"
    )]
    SelectedProgramLimit { actual: usize },

    #[error(
        "Compact V2 message data selection uses registry ID {id}, outside 1..={registry_entries}"
    )]
    InvalidSelectedProgramRegistryId { id: u32, registry_entries: u32 },
}

pub type CompactV2MessageProjectionResult<T> =
    std::result::Result<T, CompactV2MessageProjectionError>;

/// A generation-bound Compact V2 message projector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2MessageProjector {
    schema: CompactV2MessageSchema,
    registry_entries: u32,
}

impl CompactV2MessageProjector {
    /// Validate the message using borrowed bytes and retain only count geometry.
    pub fn count_message(
        self,
        bytes: &[u8],
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'_>> {
        self.project_with_policy(bytes, None, InstructionDataPolicy::Counts)
    }

    /// Visit static message keys as compact references, without retaining
    /// keys, instructions or lookup descriptors. Pass the returned limits
    /// to the metadata projector to check loaded keys and token owners.
    ///
    /// The visitor does not receive lookup-table references. Discard any
    /// visitor results if the complete message fails validation.
    pub fn visit_static_account_keys(
        self,
        bytes: &[u8],
        visit: impl FnMut(CompactPubkey),
    ) -> CompactV2MessageProjectionResult<crate::CompactV2MetadataProjectionLimits> {
        self.project_visiting(bytes, None, InstructionDataPolicy::Counts, visit)
            .map(|message| message.count_limits())
    }

    /// Return validated message geometry for a miss. A static key hit returns
    /// no geometry and leaves the remaining bytes for the owned decoder.
    pub(crate) fn nonmatching_message_limits(
        self,
        bytes: &[u8],
        matches: impl FnMut(CompactPubkey) -> bool,
    ) -> CompactV2MessageProjectionResult<Option<(bool, crate::CompactV2MetadataProjectionLimits)>>
    {
        Ok(self
            .project_visiting_until_match(bytes, None, InstructionDataPolicy::Counts, matches)?
            .map(|message| {
                let is_v0 = matches!(
                    message.version(),
                    ProjectedCompactV2MessageVersion::V0 { .. }
                );
                (is_v0, message.count_limits())
            }))
    }

    /// Bind one projector to the schema and public-key registry admitted by an
    /// [`crate::ArchiveReader`].
    pub const fn new(schema: CompactV2MessageSchema, registry_entries: u32) -> Self {
        Self {
            schema,
            registry_entries,
        }
    }

    pub const fn schema(self) -> CompactV2MessageSchema {
        self.schema
    }

    pub const fn registry_entries(self) -> u32 {
        self.registry_entries
    }

    /// Decode and validate one complete message.
    ///
    /// Raw instruction account lists and V0 lookup index lists borrow from
    /// `bytes`. Static keys, projected rows, requested data candidates, and
    /// temporary structured-data values use explicit protocol bounds.
    ///
    /// A vote-hash resolver is required only when a compact vote instruction
    /// refers to `vote_hash_registry.bin`. TowerSync can return two candidates.
    /// A caller must use transaction signatures to select one candidate. It
    /// must not select a candidate by preference.
    pub fn project<'de>(
        self,
        bytes: &'de [u8],
        vote_hashes: Option<&dyn VoteHashResolver>,
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        self.project_with_policy(
            bytes,
            vote_hashes,
            InstructionDataPolicy::All { relaxed: false },
        )
    }

    /// Decode a complete message and retain clean missing vote proof as an
    /// empty selected candidate set.
    ///
    /// Malformed wire data and malformed supplied sidecars still fail. This
    /// method is for an adapter that publishes explicit non-exact instruction
    /// data coverage when its request permits that result.
    pub fn project_relaxed<'de>(
        self,
        bytes: &'de [u8],
        vote_hashes: Option<&dyn VoteHashResolver>,
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        self.project_with_policy(
            bytes,
            vote_hashes,
            InstructionDataPolicy::All { relaxed: true },
        )
    }

    /// Decode one complete message, but reconstruct instruction data only for
    /// the selected compact program references.
    ///
    /// Non-selected instructions still receive full bounds-checked wire
    /// traversal. They do not read vote-hash sidecars, produce signed-message
    /// candidates, or count towards the ambiguity limit. Their
    /// [`ProjectedCompactV2Instruction::data_candidates`] result is `None`.
    ///
    /// Compact references are generation-local. To select one logical program
    /// that can occur both inline and through `registry.bin`, the caller must
    /// include both its `Raw` reference and its admitted `Id` reference.
    pub fn project_with_instruction_data_for_programs<'de>(
        self,
        bytes: &'de [u8],
        programs: &[CompactPubkey],
        vote_hashes: Option<&dyn VoteHashResolver>,
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        if programs.len() > MAX_SELECTED_INSTRUCTION_DATA_PROGRAMS {
            return Err(CompactV2MessageProjectionError::SelectedProgramLimit {
                actual: programs.len(),
            });
        }
        for program in programs {
            if let CompactPubkey::Id(id) = program
                && (*id == 0 || *id > self.registry_entries)
            {
                return Err(
                    CompactV2MessageProjectionError::InvalidSelectedProgramRegistryId {
                        id: *id,
                        registry_entries: self.registry_entries,
                    },
                );
            }
        }
        self.project_with_policy(
            bytes,
            vote_hashes,
            InstructionDataPolicy::Programs {
                programs,
                relaxed: false,
            },
        )
    }

    /// Apply selected-program projection and retain clean missing vote proof
    /// as an empty selected candidate set.
    pub fn project_with_instruction_data_for_programs_relaxed<'de>(
        self,
        bytes: &'de [u8],
        programs: &[CompactPubkey],
        vote_hashes: Option<&dyn VoteHashResolver>,
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        if programs.len() > MAX_SELECTED_INSTRUCTION_DATA_PROGRAMS {
            return Err(CompactV2MessageProjectionError::SelectedProgramLimit {
                actual: programs.len(),
            });
        }
        for program in programs {
            if let CompactPubkey::Id(id) = program
                && (*id == 0 || *id > self.registry_entries)
            {
                return Err(
                    CompactV2MessageProjectionError::InvalidSelectedProgramRegistryId {
                        id: *id,
                        registry_entries: self.registry_entries,
                    },
                );
            }
        }
        self.project_with_policy(
            bytes,
            vote_hashes,
            InstructionDataPolicy::Programs {
                programs,
                relaxed: true,
            },
        )
    }

    fn project_with_policy<'de>(
        self,
        bytes: &'de [u8],
        vote_hashes: Option<&dyn VoteHashResolver>,
        data_policy: InstructionDataPolicy<'_>,
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        self.project_visiting(bytes, vote_hashes, data_policy, |_| {})
    }

    fn project_visiting<'de>(
        self,
        bytes: &'de [u8],
        vote_hashes: Option<&dyn VoteHashResolver>,
        data_policy: InstructionDataPolicy<'_>,
        mut visit: impl FnMut(CompactPubkey),
    ) -> CompactV2MessageProjectionResult<ProjectedCompactV2Message<'de>> {
        self.project_visiting_until_match(bytes, vote_hashes, data_policy, |key| {
            visit(key);
            false
        })
        .map(|message| message.expect("visitor requests full validation"))
    }

    fn project_visiting_until_match<'de>(
        self,
        bytes: &'de [u8],
        vote_hashes: Option<&dyn VoteHashResolver>,
        data_policy: InstructionDataPolicy<'_>,
        matches: impl FnMut(CompactPubkey) -> bool,
    ) -> CompactV2MessageProjectionResult<Option<ProjectedCompactV2Message<'de>>> {
        let mut cursor = bytes;
        let projected = match self.schema {
            CompactV2MessageSchema::Current => decode_message::<false>(
                &mut cursor,
                self.registry_entries,
                vote_hashes,
                data_policy,
                matches,
            )?,
            CompactV2MessageSchema::May24PreUnknownFallbacks => decode_message::<true>(
                &mut cursor,
                self.registry_entries,
                vote_hashes,
                data_policy,
                matches,
            )?,
        };
        if projected.is_some() && !cursor.is_empty() {
            return Err(CompactV2MessageProjectionError::TrailingBytes(cursor.len()));
        }
        Ok(projected)
    }

    /// Zero-allocation fast scan of one Compact V2 message for SPL Token and
    /// Token-2022 invocations.
    ///
    /// Writes static account keys into `accounts_out[..static_account_count]`.
    /// When `can_skip_if_no_static_token` is true and no static account matches
    /// `token_program`, returns immediately after reading static keys with
    /// `early_skipped = true` (skipping blockhash, all instructions, and V0
    /// lookup descriptors).
    #[inline]
    pub fn visit_for_token_events<'de>(
        self,
        bytes: &'de [u8],
        accounts_out: &mut [CompactPubkey; MAX_COMPACT_V2_MESSAGE_ACCOUNTS],
        can_skip_if_no_static_token: bool,
        has_loaded_addresses: bool,
        token_program: impl Fn(CompactPubkey) -> Option<u8>,
        on_outer_token_ix: impl FnMut(u16, u8, &'de [u8], &'de [u8]),
    ) -> CompactV2MessageProjectionResult<TokenMessageScan> {
        match self.schema {
            CompactV2MessageSchema::Current => visit_token_message::<false>(
                bytes,
                self.registry_entries,
                accounts_out,
                can_skip_if_no_static_token,
                has_loaded_addresses,
                token_program,
                on_outer_token_ix,
            ),
            CompactV2MessageSchema::May24PreUnknownFallbacks => visit_token_message::<true>(
                bytes,
                self.registry_entries,
                accounts_out,
                can_skip_if_no_static_token,
                has_loaded_addresses,
                token_program,
                on_outer_token_ix,
            ),
        }
    }
}

/// Summary returned by [`CompactV2MessageProjector::visit_for_token_events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenMessageScan {
    pub static_account_count: usize,
    pub instruction_count: usize,
    pub expected_loaded_writable: usize,
    pub expected_loaded_readonly: usize,
    pub has_static_token_program: bool,
    pub early_skipped: bool,
    /// Bitmask over static account indexes `0..256` whose key matched SPL Token
    /// or Token-2022.
    pub static_token_mask: [u64; 4],
}

impl TokenMessageScan {
    #[inline]
    pub const fn metadata_limits(self) -> crate::CompactV2MetadataProjectionLimits {
        crate::CompactV2MetadataProjectionLimits {
            total_message_accounts: self.static_account_count
                + self.expected_loaded_writable
                + self.expected_loaded_readonly,
            top_level_instruction_count: self.instruction_count,
            expected_loaded_writable: self.expected_loaded_writable,
            expected_loaded_readonly: self.expected_loaded_readonly,
        }
    }

    #[inline(always)]
    pub const fn is_static_token_program(self, account_index: u16) -> bool {
        let idx = account_index as usize;
        if idx >= MAX_COMPACT_V2_MESSAGE_ACCOUNTS {
            return false;
        }
        ((self.static_token_mask[idx >> 6] >> (idx & 63)) & 1) != 0
    }
}

#[cold]
fn read_leb128_u32_cold(cursor: &mut &[u8]) -> ReadResult<u32> {
    get::<u32>(cursor)
}

#[cold]
fn read_leb128_u64_cold(cursor: &mut &[u8]) -> ReadResult<u64> {
    get::<u64>(cursor)
}

#[inline(always)]
fn read_u8_fast(cursor: &mut &[u8]) -> ReadResult<u8> {
    if let Some((&b, rest)) = cursor.split_first() {
        *cursor = rest;
        Ok(b)
    } else {
        get::<u8>(cursor)
    }
}

#[inline(always)]
fn read_leb128_u32_fast(cursor: &mut &[u8]) -> ReadResult<u32> {
    let s = *cursor;
    if let Some(&b0) = s.first() {
        if b0 < 0x80 {
            *cursor = &s[1..];
            return Ok(u32::from(b0));
        }
        if s.len() >= 4 {
            let b1 = s[1];
            let v = u32::from(b0 & 0x7f) | (u32::from(b1 & 0x7f) << 7);
            if b1 < 0x80 {
                *cursor = &s[2..];
                return Ok(v);
            }
            let b2 = s[2];
            let v = v | (u32::from(b2 & 0x7f) << 14);
            if b2 < 0x80 {
                *cursor = &s[3..];
                return Ok(v);
            }
            let b3 = s[3];
            let v = v | (u32::from(b3 & 0x7f) << 21);
            if b3 < 0x80 {
                *cursor = &s[4..];
                return Ok(v);
            }
        }
    }
    read_leb128_u32_cold(cursor)
}

#[inline(always)]
fn read_leb128_u64_fast(cursor: &mut &[u8]) -> ReadResult<u64> {
    let s = *cursor;
    if let Some(&b0) = s.first() {
        if b0 < 0x80 {
            *cursor = &s[1..];
            return Ok(u64::from(b0));
        }
        if s.len() >= 2 {
            let b1 = s[1];
            if b1 < 0x80 {
                *cursor = &s[2..];
                return Ok(u64::from(b0 & 0x7f) | (u64::from(b1) << 7));
            }
        }
    }
    read_leb128_u64_cold(cursor)
}

#[inline(always)]
fn read_bounded_len_fast(
    cursor: &mut &[u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<usize> {
    let len = read_leb128_u64_fast(cursor)?;
    let len = usize::try_from(len).map_err(|_| wincode::error::pointer_sized_decode_error())?;
    if len > maximum {
        return Err(wincode::error::invalid_value(error));
    }
    Ok(len)
}

#[inline(always)]
fn read_bytes_bounded_fast<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<&'de [u8]> {
    let len = read_bounded_len_fast(cursor, maximum.min(cursor.len()), error)?;
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

#[inline(always)]
fn read_compact_pubkey_fast(
    cursor: &mut &[u8],
    registry_entries: u32,
) -> ReadResult<CompactPubkey> {
    let id = read_leb128_u32_fast(cursor)?;
    if id != 0 {
        if id > registry_entries {
            return Err(wincode::error::invalid_value(
                "pubkey registry ID is outside the admitted registry",
            ));
        }
        return Ok(CompactPubkey::Id(id));
    }
    let bytes = cursor.take_array::<32>()?;
    Ok(CompactPubkey::Raw(bytes))
}

#[inline]
fn skip_recent_blockhash_fast(cursor: &mut &[u8]) -> ReadResult<()> {
    match read_leb128_u32_fast(cursor)? {
        0 => {
            read_leb128_u32_fast(cursor)?;
            Ok(())
        }
        1 => {
            let _ = cursor.take_array::<32>()?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

#[inline]
fn skip_compute_budget_fast(cursor: &mut &[u8]) -> ReadResult<()> {
    match read_leb128_u32_fast(cursor)? {
        0 => Ok(()),
        1 | 2 | 4 => {
            read_leb128_u32_fast(cursor)?;
            Ok(())
        }
        3 => {
            read_leb128_u64_fast(cursor)?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

#[inline]
fn skip_system_instruction_fast(cursor: &mut &[u8]) -> ReadResult<()> {
    match read_leb128_u32_fast(cursor)? {
        0 | 13 => {
            read_leb128_u64_fast(cursor)?;
            read_leb128_u64_fast(cursor)?;
            let _ = cursor.take_array::<32>()?;
            Ok(())
        }
        1 | 6 | 7 => {
            let _ = cursor.take_array::<32>()?;
            Ok(())
        }
        2 | 5 | 8 => {
            read_leb128_u64_fast(cursor)?;
            Ok(())
        }
        4 | 12 => Ok(()),
        other => match other {
            3 => {
                let _ = cursor.take_array::<32>()?;
                read_string_bounded(cursor, MAX_CREATE_ACCOUNT_WITH_SEED_BYTES)?;
                read_leb128_u64_fast(cursor)?;
                read_leb128_u64_fast(cursor)?;
                let _ = cursor.take_array::<32>()?;
                Ok(())
            }
            9 => {
                let _ = cursor.take_array::<32>()?;
                read_string_bounded(cursor, MAX_ALLOCATE_WITH_SEED_BYTES)?;
                read_leb128_u64_fast(cursor)?;
                let _ = cursor.take_array::<32>()?;
                Ok(())
            }
            10 => {
                let _ = cursor.take_array::<32>()?;
                read_string_bounded(cursor, MAX_ASSIGN_WITH_SEED_BYTES)?;
                let _ = cursor.take_array::<32>()?;
                Ok(())
            }
            11 => {
                read_leb128_u64_fast(cursor)?;
                read_string_bounded(cursor, MAX_TRANSFER_WITH_SEED_BYTES)?;
                let _ = cursor.take_array::<32>()?;
                Ok(())
            }
            _ => Err(invalid_tag_encoding(other as usize)),
        },
    }
}

#[inline]
fn skip_instruction_data_fast<const MAY24: bool>(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = read_leb128_u32_fast(cursor)?;
    if MAY24 {
        match tag {
            0 => {
                read_bytes_bounded_fast(
                    cursor,
                    MAX_SOLANA_SHORT_VEC_ITEMS,
                    "instruction data length exceeds its signed-message bound or remaining input",
                )?;
                Ok(())
            }
            1 => skip_compute_budget_fast(cursor),
            2 => skip_system_instruction_fast(cursor),
            3 => skip_vote_state_update(cursor),
            4 => {
                skip_vote_state_update(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)
            }
            5 => skip_vote_tower_sync(cursor),
            6 => {
                skip_vote_tower_sync(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)
            }
            other => Err(invalid_tag_encoding(other as usize)),
        }
    } else {
        match tag {
            0..=2 => {
                read_bytes_bounded_fast(
                    cursor,
                    MAX_SOLANA_SHORT_VEC_ITEMS,
                    "instruction data length exceeds its signed-message bound or remaining input",
                )?;
                Ok(())
            }
            3 => skip_compute_budget_fast(cursor),
            4 => skip_system_instruction_fast(cursor),
            5 => skip_vote_state_update(cursor),
            6 => {
                skip_vote_state_update(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)
            }
            7 => skip_vote_tower_sync(cursor),
            8 => {
                skip_vote_tower_sync(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)
            }
            other => Err(invalid_tag_encoding(other as usize)),
        }
    }
}

fn visit_token_message<'de, const MAY24: bool>(
    bytes: &'de [u8],
    registry_entries: u32,
    accounts_out: &mut [CompactPubkey; MAX_COMPACT_V2_MESSAGE_ACCOUNTS],
    can_skip_if_no_static_token: bool,
    has_loaded_addresses: bool,
    token_program: impl Fn(CompactPubkey) -> Option<u8>,
    mut on_outer_token_ix: impl FnMut(u16, u8, &'de [u8], &'de [u8]),
) -> CompactV2MessageProjectionResult<TokenMessageScan> {
    let mut cursor = bytes;
    let kind = match read_leb128_u32_fast(&mut cursor)? {
        0 => MessageKind::Legacy,
        1 => MessageKind::V0,
        2 if !MAY24 => MessageKind::V1,
        other => return Err(invalid_tag_encoding(other as usize).into()),
    };
    let header_bytes = cursor
        .take_array::<3>()
        .map_err(wincode::error::ReadError::from)?;
    let header = CompactMessageHeader {
        num_required_signatures: header_bytes[0],
        num_readonly_signed_accounts: header_bytes[1],
        num_readonly_unsigned_accounts: header_bytes[2],
    };
    if kind == MessageKind::V1 {
        let _ = get::<CompactTransactionConfig>(&mut cursor)?;
    }
    let maximum_static_accounts = if kind == MessageKind::V1 {
        MAX_V1_STATIC_ACCOUNTS
    } else {
        MAX_COMPACT_V2_MESSAGE_ACCOUNTS
    };
    let max_static = maximum_static_accounts.min(cursor.len());
    let static_account_count = read_bounded_len_fast(
        &mut cursor,
        max_static,
        "static account count exceeds its message bound or remaining input",
    )?;

    let mut has_static_token_program = false;
    let mut static_token_mask = [0u64; 4];
    for (idx, slot) in accounts_out[..static_account_count].iter_mut().enumerate() {
        let key = read_compact_pubkey_fast(&mut cursor, registry_entries)?;
        *slot = key;
        if token_program(key).is_some() {
            has_static_token_program = true;
            static_token_mask[idx >> 6] |= 1u64 << (idx & 63);
        }
    }

    if !has_static_token_program && can_skip_if_no_static_token {
        return Ok(TokenMessageScan {
            static_account_count,
            instruction_count: 0,
            expected_loaded_writable: 0,
            expected_loaded_readonly: 0,
            has_static_token_program: false,
            early_skipped: true,
            static_token_mask,
        });
    }

    validate_header(kind, header, static_account_count)?;
    skip_recent_blockhash_fast(&mut cursor)?;

    let maximum_instructions = if kind == MessageKind::V1 {
        MAX_V1_INSTRUCTIONS
    } else {
        MAX_SOLANA_SHORT_VEC_ITEMS
    };
    let max_ix = maximum_instructions.min(cursor.len());
    let instruction_count = read_bounded_len_fast(
        &mut cursor,
        max_ix,
        "top-level instruction count exceeds its signed-message bound or remaining input",
    )?;

    let account_limit = if kind == MessageKind::V1 {
        u8::MAX as usize
    } else {
        MAX_SOLANA_SHORT_VEC_ITEMS
    };
    for outer_idx in 0..instruction_count {
        let program_id_index = read_u8_fast(&mut cursor)?;
        if program_id_index == 0 || usize::from(program_id_index) >= static_account_count {
            return Err(wincode::error::invalid_value(
                "instruction program ID is not a non-payer static account",
            )
            .into());
        }
        let ix_accounts = read_bytes_bounded_fast(
            &mut cursor,
            account_limit,
            "instruction account count exceeds its signed-message bound or remaining input",
        )?;
        let prog_usize = usize::from(program_id_index);
        if has_static_token_program
            && ((static_token_mask[prog_usize >> 6] >> (prog_usize & 63)) & 1) != 0
            && let Some(prog_tag) = token_program(accounts_out[prog_usize])
        {
            let tag = read_leb128_u32_fast(&mut cursor)?;
            let is_raw = if MAY24 { tag == 0 } else { tag <= 2 };
            if !is_raw {
                return Err(wincode::error::invalid_value(
                    "token program instruction payload is not raw",
                )
                .into());
            }
            let ix_data = read_bytes_bounded_fast(
                &mut cursor,
                MAX_SOLANA_SHORT_VEC_ITEMS,
                "instruction data length exceeds its signed-message bound or remaining input",
            )?;
            let outer_u16 = u16::try_from(outer_idx).map_err(|_| {
                wincode::error::invalid_value("outer instruction index exceeds u16")
            })?;
            on_outer_token_ix(outer_u16, prog_tag, ix_accounts, ix_data);
        } else {
            skip_instruction_data_fast::<MAY24>(&mut cursor)?;
        }
    }

    let mut expected_loaded_writable = 0usize;
    let mut expected_loaded_readonly = 0usize;
    if kind == MessageKind::V0 && has_loaded_addresses {
        let max_lookups = MAX_COMPACT_V2_MESSAGE_ACCOUNTS.min(cursor.len());
        let lookup_count = read_bounded_len_fast(
            &mut cursor,
            max_lookups,
            "address-table lookup count exceeds its message bound or remaining input",
        )?;
        for _ in 0..lookup_count {
            let _ = read_compact_pubkey_fast(&mut cursor, registry_entries)?;
            let writable_indexes = read_bytes_bounded_fast(
                &mut cursor,
                MAX_COMPACT_V2_MESSAGE_ACCOUNTS,
                "writable lookup index count exceeds the message account bound or remaining input",
            )?;
            let readonly_indexes = read_bytes_bounded_fast(
                &mut cursor,
                MAX_COMPACT_V2_MESSAGE_ACCOUNTS,
                "readonly lookup index count exceeds the message account bound or remaining input",
            )?;
            expected_loaded_writable = expected_loaded_writable
                .checked_add(writable_indexes.len())
                .ok_or_else(|| {
                    wincode::error::invalid_value("loaded writable account count overflow")
                })?;
            expected_loaded_readonly = expected_loaded_readonly
                .checked_add(readonly_indexes.len())
                .ok_or_else(|| {
                    wincode::error::invalid_value("loaded readonly account count overflow")
                })?;
            let total_accounts = static_account_count
                .checked_add(expected_loaded_writable)
                .and_then(|count| count.checked_add(expected_loaded_readonly))
                .ok_or_else(|| wincode::error::invalid_value("message account count overflow"))?;
            if total_accounts > MAX_COMPACT_V2_MESSAGE_ACCOUNTS {
                return Err(wincode::error::invalid_value(
                    "static and loaded account count exceeds the message account bound",
                )
                .into());
            }
        }
    }

    Ok(TokenMessageScan {
        static_account_count,
        instruction_count,
        expected_loaded_writable,
        expected_loaded_readonly,
        has_static_token_program,
        early_skipped: false,
        static_token_mask,
    })
}

/// The message version and its version-specific signed fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectedCompactV2MessageVersion<'de> {
    Legacy,
    V0 {
        address_table_lookups: Vec<ProjectedCompactV2AddressTableLookup<'de>>,
    },
    V1 {
        config: SignedTransactionConfig,
    },
}

/// One V0 lookup descriptor. The table key is a registry reference. The two
/// index lists borrow their exact Compact V2 payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedCompactV2AddressTableLookup<'de> {
    account_key: CompactPubkey,
    writable_indexes: &'de [u8],
    readonly_indexes: &'de [u8],
}

impl<'de> ProjectedCompactV2AddressTableLookup<'de> {
    pub const fn account_key(&self) -> CompactPubkey {
        self.account_key
    }

    pub const fn writable_indexes(&self) -> &'de [u8] {
        self.writable_indexes
    }

    pub const fn readonly_indexes(&self) -> &'de [u8] {
        self.readonly_indexes
    }
}

/// One top-level instruction with all exact on-chain data candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedCompactV2Instruction<'de> {
    program_id_index: u8,
    accounts: &'de [u8],
    data_candidates: Option<SmallVec<[InstructionDataCandidate<'de>; 1]>>,
}

impl<'de> ProjectedCompactV2Instruction<'de> {
    pub const fn program_id_index(&self) -> u8 {
        self.program_id_index
    }

    pub const fn accounts(&self) -> &'de [u8] {
        self.accounts
    }

    /// Return all possible exact on-chain data forms when this instruction's
    /// program was selected. `None` means that data was not requested. An
    /// empty slice means that relaxed projection could not obtain a required
    /// vote-hash proof.
    pub fn data_candidates(&self) -> Option<&[InstructionDataCandidate<'de>]> {
        self.data_candidates.as_deref()
    }
}

/// The minimum semantic message graph needed for exact query projection and
/// later signature-based candidate selection.
#[derive(Debug, Clone)]
pub struct ProjectedCompactV2Message<'de> {
    static_account_count: usize,
    instruction_count: usize,
    version: ProjectedCompactV2MessageVersion<'de>,
    header: CompactMessageHeader,
    static_account_keys: smallvec::SmallVec<[CompactPubkey; 8]>,
    recent_blockhash: OwnedCompactRecentBlockhash,
    instructions: smallvec::SmallVec<[ProjectedCompactV2Instruction<'de>; 4]>,
    expected_loaded_writable: usize,
    expected_loaded_readonly: usize,
}

impl<'de> ProjectedCompactV2Message<'de> {
    pub fn count_limits(&self) -> crate::CompactV2MetadataProjectionLimits {
        crate::CompactV2MetadataProjectionLimits {
            total_message_accounts: self.static_account_count + self.expected_loaded_addresses(),
            top_level_instruction_count: self.instruction_count,
            expected_loaded_writable: self.expected_loaded_writable,
            expected_loaded_readonly: self.expected_loaded_readonly,
        }
    }
    pub const fn version(&self) -> &ProjectedCompactV2MessageVersion<'_> {
        &self.version
    }

    pub const fn header(&self) -> CompactMessageHeader {
        self.header
    }

    pub fn static_account_keys(&self) -> &[CompactPubkey] {
        &self.static_account_keys
    }

    pub const fn recent_blockhash(&self) -> &OwnedCompactRecentBlockhash {
        &self.recent_blockhash
    }

    pub fn instructions(&self) -> &[ProjectedCompactV2Instruction<'de>] {
        &self.instructions
    }

    /// Required signers are the exact static-account prefix selected by the
    /// message header.
    pub fn required_signers(&self) -> &[CompactPubkey] {
        let required = usize::from(self.header.num_required_signatures);
        &self.static_account_keys[..required]
    }

    pub const fn expected_loaded_writable(&self) -> usize {
        self.expected_loaded_writable
    }

    pub const fn expected_loaded_readonly(&self) -> usize {
        self.expected_loaded_readonly
    }

    pub const fn expected_loaded_addresses(&self) -> usize {
        self.expected_loaded_writable + self.expected_loaded_readonly
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    Legacy,
    V0,
    V1,
}

#[derive(Debug, Clone, Copy)]
enum InstructionDataPolicy<'a> {
    Counts,
    All {
        relaxed: bool,
    },
    Programs {
        programs: &'a [CompactPubkey],
        relaxed: bool,
    },
}

impl InstructionDataPolicy<'_> {
    fn includes(self, program: CompactPubkey) -> bool {
        match self {
            Self::Counts => false,
            Self::All { .. } => true,
            Self::Programs { programs, .. } => programs.contains(&program),
        }
    }

    fn relaxed(self) -> bool {
        match self {
            Self::Counts => false,
            Self::All { relaxed } | Self::Programs { relaxed, .. } => relaxed,
        }
    }
}

#[inline]
fn get<'de, T: SchemaRead<'de, Cfg>>(cursor: &mut &'de [u8]) -> ReadResult<T::Dst> {
    T::get(&mut *cursor)
}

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

#[inline]
fn read_bytes_bounded<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<&'de [u8]> {
    let len = read_bounded_len(cursor, maximum.min(cursor.len()), error)?;
    Ok(cursor.take_borrowed(len)?)
}

#[inline]
fn read_string_bounded<'de>(cursor: &mut &'de [u8], maximum: usize) -> ReadResult<&'de str> {
    let bytes = read_bytes_bounded(
        cursor,
        maximum,
        "system instruction seed length exceeds its signed-data bound or remaining input",
    )?;
    std::str::from_utf8(bytes)
        .map_err(|_| wincode::error::invalid_value("system instruction seed is not valid UTF-8"))
}

#[inline]
fn validate_pubkey(value: CompactPubkey, registry_entries: u32) -> ReadResult<CompactPubkey> {
    if let CompactPubkey::Id(id) = value
        && (id == 0 || id > registry_entries)
    {
        return Err(wincode::error::invalid_value(
            "pubkey registry ID is outside the admitted registry",
        ));
    }
    Ok(value)
}

fn validate_header(
    kind: MessageKind,
    header: CompactMessageHeader,
    static_account_count: usize,
) -> ReadResult<()> {
    let required = usize::from(header.num_required_signatures);
    let readonly_signed = usize::from(header.num_readonly_signed_accounts);
    let readonly_unsigned = usize::from(header.num_readonly_unsigned_accounts);
    if required == 0
        || required > static_account_count
        || readonly_signed >= required
        || readonly_unsigned > static_account_count.saturating_sub(required)
    {
        return Err(wincode::error::invalid_value(
            "message header does not describe a writable fee payer and valid account partitions",
        ));
    }
    if kind == MessageKind::Legacy && header.num_required_signatures & 0x80 != 0 {
        return Err(wincode::error::invalid_value(
            "legacy required-signature count sets the version prefix bit",
        ));
    }
    Ok(())
}

fn decode_message<'de, const MAY24: bool>(
    cursor: &mut &'de [u8],
    registry_entries: u32,
    vote_hashes: Option<&dyn VoteHashResolver>,
    data_policy: InstructionDataPolicy<'_>,
    mut matches: impl FnMut(CompactPubkey) -> bool,
) -> CompactV2MessageProjectionResult<Option<ProjectedCompactV2Message<'de>>> {
    let count_only = matches!(data_policy, InstructionDataPolicy::Counts);
    let kind = match get::<u32>(cursor)? {
        0 => MessageKind::Legacy,
        1 => MessageKind::V0,
        2 if !MAY24 => MessageKind::V1,
        other => return Err(invalid_tag_encoding(other as usize).into()),
    };
    let header = get::<CompactMessageHeader>(cursor)?;
    let v1_config = if kind == MessageKind::V1 {
        let config = get::<CompactTransactionConfig>(cursor)?;
        Some(SignedTransactionConfig {
            priority_fee: config.priority_fee,
            compute_unit_limit: config.compute_unit_limit,
            loaded_accounts_data_size_limit: config.loaded_accounts_data_size_limit,
            heap_size: config.heap_size,
        })
    } else {
        None
    };

    let maximum_static_accounts = if kind == MessageKind::V1 {
        MAX_V1_STATIC_ACCOUNTS
    } else {
        MAX_COMPACT_V2_MESSAGE_ACCOUNTS
    };
    let static_account_count = read_bounded_len(
        cursor,
        maximum_static_accounts.min(cursor.len()),
        "static account count exceeds its message bound or remaining input",
    )?;
    let mut static_account_keys =
        smallvec::SmallVec::<[CompactPubkey; 8]>::with_capacity(if count_only {
            0
        } else {
            static_account_count
        });
    for _ in 0..static_account_count {
        let key = validate_pubkey(get::<CompactPubkey>(cursor)?, registry_entries)?;
        if matches(key) {
            return Ok(None);
        }
        if !count_only {
            static_account_keys.push(key);
        }
    }
    validate_header(kind, header, static_account_count)?;
    let recent_blockhash = get::<OwnedCompactRecentBlockhash>(cursor)?;

    let maximum_instructions = if kind == MessageKind::V1 {
        MAX_V1_INSTRUCTIONS
    } else {
        MAX_SOLANA_SHORT_VEC_ITEMS
    };
    let instruction_count = read_bounded_len(
        cursor,
        maximum_instructions.min(cursor.len()),
        "top-level instruction count exceeds its signed-message bound or remaining input",
    )?;
    let mut instructions =
        smallvec::SmallVec::<[ProjectedCompactV2Instruction<'_>; 4]>::with_capacity(
            if count_only { 0 } else { instruction_count },
        );
    let mut maximum_account_index = None::<u8>;
    let mut candidate_combinations = 1_usize;
    for _ in 0..instruction_count {
        let instruction = read_instruction::<MAY24>(
            cursor,
            kind,
            &static_account_keys,
            static_account_count,
            vote_hashes,
            data_policy,
        )?;
        if let Some(candidates) = &instruction.data_candidates
            && candidates.len() > 1
        {
            let next = candidate_combinations
                .checked_mul(candidates.len())
                .filter(|count| *count <= MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS);
            if let Some(next) = next {
                candidate_combinations = next;
            } else if data_policy.relaxed() {
                candidate_combinations = MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS + 1;
            } else {
                return Err(CompactV2MessageProjectionError::CandidateCombinationLimit);
            }
        }
        if count_only {
            maximum_account_index =
                fold_maximum_account_index(maximum_account_index, instruction.accounts);
        } else {
            instructions.push(instruction);
        }
    }

    let mut expected_loaded_writable = 0_usize;
    let mut expected_loaded_readonly = 0_usize;
    let version = match kind {
        MessageKind::Legacy => ProjectedCompactV2MessageVersion::Legacy,
        MessageKind::V1 => ProjectedCompactV2MessageVersion::V1 {
            config: v1_config.expect("V1 config was decoded"),
        },
        MessageKind::V0 => {
            let lookup_count = read_bounded_len(
                cursor,
                MAX_COMPACT_V2_MESSAGE_ACCOUNTS.min(cursor.len()),
                "address-table lookup count exceeds its message bound or remaining input",
            )?;
            let mut address_table_lookups =
                Vec::with_capacity(if count_only { 0 } else { lookup_count });
            for _ in 0..lookup_count {
                let account_key = validate_pubkey(get::<CompactPubkey>(cursor)?, registry_entries)?;
                let writable_indexes = read_bytes_bounded(
                    cursor,
                    MAX_COMPACT_V2_MESSAGE_ACCOUNTS,
                    "writable lookup index count exceeds the message account bound or remaining input",
                )?;
                let readonly_indexes = read_bytes_bounded(
                    cursor,
                    MAX_COMPACT_V2_MESSAGE_ACCOUNTS,
                    "readonly lookup index count exceeds the message account bound or remaining input",
                )?;
                if writable_indexes.is_empty() && readonly_indexes.is_empty() {
                    return Err(wincode::error::invalid_value(
                        "address-table lookup has no writable or readonly indexes",
                    )
                    .into());
                }
                expected_loaded_writable = expected_loaded_writable
                    .checked_add(writable_indexes.len())
                    .ok_or_else(|| {
                        wincode::error::invalid_value("loaded writable account count overflow")
                    })?;
                expected_loaded_readonly = expected_loaded_readonly
                    .checked_add(readonly_indexes.len())
                    .ok_or_else(|| {
                        wincode::error::invalid_value("loaded readonly account count overflow")
                    })?;
                let total_accounts = static_account_count
                    .checked_add(expected_loaded_writable)
                    .and_then(|count| count.checked_add(expected_loaded_readonly))
                    .ok_or_else(|| {
                        wincode::error::invalid_value("message account count overflow")
                    })?;
                if total_accounts > MAX_COMPACT_V2_MESSAGE_ACCOUNTS {
                    return Err(wincode::error::invalid_value(
                        "static and loaded account count exceeds the message account bound",
                    )
                    .into());
                }
                if !count_only {
                    address_table_lookups.push(ProjectedCompactV2AddressTableLookup {
                        account_key,
                        writable_indexes,
                        readonly_indexes,
                    });
                }
            }
            ProjectedCompactV2MessageVersion::V0 {
                address_table_lookups,
            }
        }
    };

    let total_accounts = static_account_count
        .checked_add(expected_loaded_writable)
        .and_then(|count| count.checked_add(expected_loaded_readonly))
        .ok_or_else(|| wincode::error::invalid_value("message account count overflow"))?;
    for instruction in &instructions {
        if instruction
            .accounts
            .iter()
            .any(|index| usize::from(*index) >= total_accounts)
        {
            return Err(wincode::error::invalid_value(
                "instruction account index is outside the resolved message accounts",
            )
            .into());
        }
    }

    if maximum_account_index.is_some_and(|index| usize::from(index) >= total_accounts) {
        return Err(wincode::error::invalid_value(
            "instruction account index is outside the resolved message accounts",
        )
        .into());
    }

    Ok(Some(ProjectedCompactV2Message {
        static_account_count,
        instruction_count,
        version,
        header,
        static_account_keys,
        recent_blockhash,
        instructions,
        expected_loaded_writable,
        expected_loaded_readonly,
    }))
}

/// Return `current.max(accounts.iter().copied().max())` with the same value.
///
/// `None` orders below each `Some`, so an empty list keeps `current`. A plain
/// `u8` fold can vectorize. The `Option` reduction cannot.
#[inline]
fn fold_maximum_account_index(current: Option<u8>, accounts: &[u8]) -> Option<u8> {
    let Some((&first, rest)) = accounts.split_first() else {
        return current;
    };
    let instruction_maximum = rest
        .iter()
        .fold(first, |maximum, &index| maximum.max(index));
    Some(current.map_or(instruction_maximum, |current| {
        current.max(instruction_maximum)
    }))
}

fn read_instruction<'de, const MAY24: bool>(
    cursor: &mut &'de [u8],
    kind: MessageKind,
    static_account_keys: &[CompactPubkey],
    static_account_count: usize,
    vote_hashes: Option<&dyn VoteHashResolver>,
    data_policy: InstructionDataPolicy<'_>,
) -> CompactV2MessageProjectionResult<ProjectedCompactV2Instruction<'de>> {
    let program_id_index = get::<u8>(cursor)?;
    if program_id_index == 0 || usize::from(program_id_index) >= static_account_count {
        return Err(wincode::error::invalid_value(
            "instruction program ID is not a non-payer static account",
        )
        .into());
    }
    let account_limit = if kind == MessageKind::V1 {
        u8::MAX as usize
    } else {
        MAX_SOLANA_SHORT_VEC_ITEMS
    };
    let accounts = read_bytes_bounded(
        cursor,
        account_limit,
        "instruction account count exceeds its signed-message bound or remaining input",
    )?;
    let data_candidates = if !matches!(data_policy, InstructionDataPolicy::Counts)
        && data_policy.includes(static_account_keys[usize::from(program_id_index)])
    {
        let candidates = match read_instruction_data::<MAY24>(cursor, vote_hashes) {
            Ok(candidates) => candidates,
            Err(error) if data_policy.relaxed() && is_missing_vote_proof(&error) => SmallVec::new(),
            Err(error) => return Err(error),
        };
        let data_limit = u16::MAX as usize;
        if candidates
            .iter()
            .any(|candidate| candidate.bytes.len() > data_limit)
        {
            return Err(wincode::error::invalid_value(
                "instruction data exceeds its signed-message bound",
            )
            .into());
        }
        Some(candidates)
    } else {
        skip_instruction_data::<MAY24>(cursor)?;
        None
    };
    Ok(ProjectedCompactV2Instruction {
        program_id_index,
        accounts,
        data_candidates,
    })
}

fn is_missing_vote_proof(error: &CompactV2MessageProjectionError) -> bool {
    matches!(
        error,
        CompactV2MessageProjectionError::ExactInstructionData(
            SignedMessageError::MissingVoteHashResolver { .. }
        )
    )
}

fn read_instruction_data<'de, const MAY24: bool>(
    cursor: &mut &'de [u8],
    vote_hashes: Option<&dyn VoteHashResolver>,
) -> CompactV2MessageProjectionResult<SmallVec<[InstructionDataCandidate<'de>; 1]>> {
    let tag = get::<u32>(cursor)?;
    if MAY24 {
        match tag {
            0 => raw_candidate(cursor),
            1 => reconstruct(
                ArchiveV2HotInstructionData::ComputeBudget(get::<
                    ArchiveV2ComputeBudgetInstructionData,
                >(cursor)?),
                vote_hashes,
            ),
            2 => reconstruct(
                ArchiveV2HotInstructionData::System(read_system_instruction(cursor)?),
                vote_hashes,
            ),
            3 => reconstruct(
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(read_vote_state_update(
                    cursor,
                )?),
                vote_hashes,
            ),
            4 => reconstruct(
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                    update: read_vote_state_update(cursor)?,
                    switch_proof_hash: get::<ArchiveV2VoteHashRef>(cursor)?,
                },
                vote_hashes,
            ),
            5 => reconstruct(
                ArchiveV2HotInstructionData::VoteTowerSync(read_vote_tower_sync(cursor)?),
                vote_hashes,
            ),
            6 => reconstruct(
                ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                    tower: read_vote_tower_sync(cursor)?,
                    switch_proof_hash: get::<ArchiveV2VoteHashRef>(cursor)?,
                },
                vote_hashes,
            ),
            other => Err(invalid_tag_encoding(other as usize).into()),
        }
    } else {
        match tag {
            0..=2 => raw_candidate(cursor),
            3 => reconstruct(
                ArchiveV2HotInstructionData::ComputeBudget(get::<
                    ArchiveV2ComputeBudgetInstructionData,
                >(cursor)?),
                vote_hashes,
            ),
            4 => reconstruct(
                ArchiveV2HotInstructionData::System(read_system_instruction(cursor)?),
                vote_hashes,
            ),
            5 => reconstruct(
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(read_vote_state_update(
                    cursor,
                )?),
                vote_hashes,
            ),
            6 => reconstruct(
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                    update: read_vote_state_update(cursor)?,
                    switch_proof_hash: get::<ArchiveV2VoteHashRef>(cursor)?,
                },
                vote_hashes,
            ),
            7 => reconstruct(
                ArchiveV2HotInstructionData::VoteTowerSync(read_vote_tower_sync(cursor)?),
                vote_hashes,
            ),
            8 => reconstruct(
                ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                    tower: read_vote_tower_sync(cursor)?,
                    switch_proof_hash: get::<ArchiveV2VoteHashRef>(cursor)?,
                },
                vote_hashes,
            ),
            other => Err(invalid_tag_encoding(other as usize).into()),
        }
    }
}

fn raw_candidate<'de>(
    cursor: &mut &'de [u8],
) -> CompactV2MessageProjectionResult<SmallVec<[InstructionDataCandidate<'de>; 1]>> {
    let bytes = read_bytes_bounded(
        cursor,
        MAX_SOLANA_SHORT_VEC_ITEMS,
        "instruction data length exceeds its signed-message bound or remaining input",
    )?;
    Ok(smallvec![InstructionDataCandidate {
        encoding: InstructionDataEncoding::Raw,
        bytes: std::borrow::Cow::Borrowed(bytes),
    }])
}

#[test]
fn raw_candidate_borrows_payload_and_keeps_one_candidate_inline() {
    let wire = [3, 7, 8, 9];
    let mut cursor = wire.as_slice();
    let candidates = raw_candidate(&mut cursor).unwrap();
    assert!(!candidates.spilled());
    assert!(matches!(candidates[0].bytes, std::borrow::Cow::Borrowed(_)));
    assert_eq!(candidates[0].bytes.as_ptr(), wire[1..].as_ptr());
    assert!(cursor.is_empty());
}

fn reconstruct<'de>(
    data: ArchiveV2HotInstructionData,
    vote_hashes: Option<&dyn VoteHashResolver>,
) -> CompactV2MessageProjectionResult<SmallVec<[InstructionDataCandidate<'de>; 1]>> {
    reconstruct_instruction_data_candidates(&data, vote_hashes)
        .map(|values| {
            values
                .into_iter()
                .map(|value| InstructionDataCandidate {
                    encoding: value.encoding,
                    bytes: value.bytes,
                })
                .collect()
        })
        .map_err(Into::into)
}

fn read_system_instruction(cursor: &mut &[u8]) -> ReadResult<ArchiveV2SystemInstructionData> {
    let value = match get::<u32>(cursor)? {
        0 => ArchiveV2SystemInstructionData::CreateAccount {
            lamports: get::<u64>(cursor)?,
            space: get::<u64>(cursor)?,
            owner: get::<[u8; 32]>(cursor)?,
        },
        1 => ArchiveV2SystemInstructionData::Assign {
            owner: get::<[u8; 32]>(cursor)?,
        },
        2 => ArchiveV2SystemInstructionData::Transfer {
            lamports: get::<u64>(cursor)?,
        },
        3 => ArchiveV2SystemInstructionData::CreateAccountWithSeed {
            base: get::<[u8; 32]>(cursor)?,
            seed: read_string_bounded(cursor, MAX_CREATE_ACCOUNT_WITH_SEED_BYTES)?.to_owned(),
            lamports: get::<u64>(cursor)?,
            space: get::<u64>(cursor)?,
            owner: get::<[u8; 32]>(cursor)?,
        },
        4 => ArchiveV2SystemInstructionData::AdvanceNonceAccount,
        5 => ArchiveV2SystemInstructionData::WithdrawNonceAccount {
            lamports: get::<u64>(cursor)?,
        },
        6 => ArchiveV2SystemInstructionData::InitializeNonceAccount {
            authority: get::<[u8; 32]>(cursor)?,
        },
        7 => ArchiveV2SystemInstructionData::AuthorizeNonceAccount {
            authority: get::<[u8; 32]>(cursor)?,
        },
        8 => ArchiveV2SystemInstructionData::Allocate {
            space: get::<u64>(cursor)?,
        },
        9 => ArchiveV2SystemInstructionData::AllocateWithSeed {
            base: get::<[u8; 32]>(cursor)?,
            seed: read_string_bounded(cursor, MAX_ALLOCATE_WITH_SEED_BYTES)?.to_owned(),
            space: get::<u64>(cursor)?,
            owner: get::<[u8; 32]>(cursor)?,
        },
        10 => ArchiveV2SystemInstructionData::AssignWithSeed {
            base: get::<[u8; 32]>(cursor)?,
            seed: read_string_bounded(cursor, MAX_ASSIGN_WITH_SEED_BYTES)?.to_owned(),
            owner: get::<[u8; 32]>(cursor)?,
        },
        11 => ArchiveV2SystemInstructionData::TransferWithSeed {
            lamports: get::<u64>(cursor)?,
            from_seed: read_string_bounded(cursor, MAX_TRANSFER_WITH_SEED_BYTES)?.to_owned(),
            from_owner: get::<[u8; 32]>(cursor)?,
        },
        12 => ArchiveV2SystemInstructionData::UpgradeNonceAccount,
        13 => ArchiveV2SystemInstructionData::CreateAccountAllowPrefund {
            lamports: get::<u64>(cursor)?,
            space: get::<u64>(cursor)?,
            owner: get::<[u8; 32]>(cursor)?,
        },
        other => return Err(invalid_tag_encoding(other as usize)),
    };
    Ok(value)
}

fn skip_instruction_data<const MAY24: bool>(cursor: &mut &[u8]) -> ReadResult<()> {
    let tag = get::<u32>(cursor)?;
    if MAY24 {
        match tag {
            0 => skip_raw_instruction_data(cursor)?,
            1 => {
                get::<ArchiveV2ComputeBudgetInstructionData>(cursor)?;
            }
            2 => skip_system_instruction(cursor)?,
            3 => skip_vote_state_update(cursor)?,
            4 => {
                skip_vote_state_update(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)?;
            }
            5 => skip_vote_tower_sync(cursor)?,
            6 => {
                skip_vote_tower_sync(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)?;
            }
            other => return Err(invalid_tag_encoding(other as usize)),
        }
    } else {
        match tag {
            0..=2 => skip_raw_instruction_data(cursor)?,
            3 => {
                get::<ArchiveV2ComputeBudgetInstructionData>(cursor)?;
            }
            4 => skip_system_instruction(cursor)?,
            5 => skip_vote_state_update(cursor)?,
            6 => {
                skip_vote_state_update(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)?;
            }
            7 => skip_vote_tower_sync(cursor)?,
            8 => {
                skip_vote_tower_sync(cursor)?;
                validate_auxiliary_vote_hash(get::<ArchiveV2VoteHashRef>(cursor)?)?;
            }
            other => return Err(invalid_tag_encoding(other as usize)),
        }
    }
    Ok(())
}

fn skip_raw_instruction_data(cursor: &mut &[u8]) -> ReadResult<()> {
    read_bytes_bounded(
        cursor,
        MAX_SOLANA_SHORT_VEC_ITEMS,
        "instruction data length exceeds its signed-message bound or remaining input",
    )?;
    Ok(())
}

fn skip_system_instruction(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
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
            read_string_bounded(cursor, MAX_CREATE_ACCOUNT_WITH_SEED_BYTES)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        4 | 12 => {}
        9 => {
            get::<[u8; 32]>(cursor)?;
            read_string_bounded(cursor, MAX_ALLOCATE_WITH_SEED_BYTES)?;
            get::<u64>(cursor)?;
            get::<[u8; 32]>(cursor)?;
        }
        10 => {
            get::<[u8; 32]>(cursor)?;
            read_string_bounded(cursor, MAX_ASSIGN_WITH_SEED_BYTES)?;
            get::<[u8; 32]>(cursor)?;
        }
        11 => {
            get::<u64>(cursor)?;
            read_string_bounded(cursor, MAX_TRANSFER_WITH_SEED_BYTES)?;
            get::<[u8; 32]>(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_vote_state_update(cursor: &mut &[u8]) -> ReadResult<()> {
    get::<Option<u64>>(cursor)?;
    let lockout_count = read_bounded_len(
        cursor,
        MAX_SOLANA_SHORT_VEC_ITEMS.min(cursor.len() / 2),
        "vote lockout count exceeds its canonical or remaining-input bound",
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

fn validate_auxiliary_vote_hash(value: ArchiveV2VoteHashRef) -> ReadResult<()> {
    if let ArchiveV2VoteHashRef::Block(_) = value {
        return Err(wincode::error::invalid_value(
            "switch-proof hash cannot refer to the vote-hash registry",
        ));
    }
    Ok(())
}

fn read_vote_state_update(cursor: &mut &[u8]) -> ReadResult<ArchiveV2VoteStateUpdate> {
    let root = get::<Option<u64>>(cursor)?;
    let lockout_count = read_bounded_len(
        cursor,
        MAX_SOLANA_SHORT_VEC_ITEMS.min(cursor.len() / 2),
        "vote lockout count exceeds its canonical or remaining-input bound",
    )?;
    let mut lockout_offsets = Vec::with_capacity(lockout_count);
    for _ in 0..lockout_count {
        lockout_offsets.push(ArchiveV2VoteLockoutOffset {
            offset: get::<u64>(cursor)?,
            confirmation_count: get::<u8>(cursor)?,
        });
    }
    Ok(ArchiveV2VoteStateUpdate {
        root,
        lockout_offsets,
        hash: get::<ArchiveV2VoteHashRef>(cursor)?,
        timestamp: get::<Option<i64>>(cursor)?,
    })
}

fn read_vote_tower_sync(cursor: &mut &[u8]) -> ReadResult<ArchiveV2VoteTowerSync> {
    Ok(ArchiveV2VoteTowerSync {
        update: read_vote_state_update(cursor)?,
        block_id_hash: get::<ArchiveV2VoteHashRef>(cursor)?,
    })
}
