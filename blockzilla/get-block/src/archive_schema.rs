//! Exact Compact V2 message and metadata wire grammars for the edge reader.
//!
//! The frozen compatibility definitions come from
//! `blockzilla-compact-v2-reader/src/{message_schema,metadata_schema}.rs`.
//! Keep their enum order and field order identical to those definitions.
//! `Vec` has the same Wincode sequence grammar as the historical `SmallVec`.
//! This module contains no native range source, thread, or zstd dependency.
//! Callers select each grammar once for the complete archive generation.

use blockzilla_archive_v2::{
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotV0Message,
    ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef, ArchiveV2VoteStateUpdate,
    ArchiveV2VoteTowerSync,
};
use blockzilla_compact::{
    CompactInnerInstructions, CompactLogStream, CompactMessageHeader, CompactMetaV1,
    CompactReturnData, CompactReward, CompactTokenBalance, CompactTransactionError,
    OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{CompactPubkey, bounded_historical_source_wincode_leb128_config};
use wincode::{SchemaRead, SchemaWrite};

pub const CURRENT_MESSAGE_MARKER_FILE: &str = "archive-v2-message-schema-current-v1.marker";
pub const MAY24_MESSAGE_MARKER_FILE: &str =
    "archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker";
pub const LEGACY_METADATA_MARKER_FILE: &str =
    "archive-v2-metadata-schema-legacy-raw-error-v1.marker";
pub const CURRENT_MESSAGE_MARKER_BYTES: &[u8; 52] = include_bytes!(
    "../../../crates/compact-v2/blockzilla-compact-v2-reader/assets/archive-v2-message-schema-current-v1.marker"
);
pub const MAY24_MESSAGE_MARKER_BYTES: &[u8; 87] = include_bytes!(
    "../../../crates/compact-v2/blockzilla-compact-v2-reader/assets/archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker"
);
pub const LEGACY_METADATA_MARKER_BYTES: &[u8; 58] = include_bytes!(
    "../../../crates/compact-v2/blockzilla-compact-v2-reader/assets/archive-v2-metadata-schema-legacy-raw-error-v1.marker"
);

/// Bounds admission without changing the wire grammar or source integer form.
pub const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;

const _: () = assert!(
    blockzilla_program_logs::KNOWN_PROGRAM_LOGS_ENABLED,
    "the Worker must decode the complete stored program-log enum"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageSchema {
    Current,
    May24,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataSchema {
    Current,
    Legacy,
}

/// Explicit source declarations for an operator-pinned archive generation.
/// These never infer a grammar from individual transaction records.
pub(crate) fn message_schema_overrides(
    text: Option<&str>,
) -> Result<std::collections::BTreeMap<u64, MessageSchema>, String> {
    let Some(text) = text else {
        return Ok(Default::default());
    };
    if text.len() > 8192 {
        return Err("message schema declarations exceed 8192 bytes".into());
    }
    let values: std::collections::BTreeMap<String, String> =
        serde_json::from_str(text).map_err(|_| {
            "BZ_MESSAGE_SCHEMA_OVERRIDES must be an epoch-to-schema JSON object".to_string()
        })?;
    values
        .into_iter()
        .map(|(epoch, name)| {
            let number = epoch
                .parse::<u64>()
                .map_err(|_| "message schema epoch is invalid".to_string())?;
            if number.to_string() != epoch {
                return Err("message schema epoch must use canonical decimal digits".into());
            }
            let schema = match name.as_str() {
                "current" => MessageSchema::Current,
                "may24" => MessageSchema::May24,
                _ => return Err("message schema must be current or may24".into()),
            };
            Ok((number, schema))
        })
        .collect()
}

pub(crate) fn metadata_schema_override(
    text: Option<&str>,
) -> Result<Option<MetadataSchema>, String> {
    match text {
        None | Some("markers") => Ok(None),
        Some("current") => Ok(Some(MetadataSchema::Current)),
        Some("legacy") => Ok(Some(MetadataSchema::Legacy)),
        _ => Err("BZ_METADATA_SCHEMA must be markers, current or legacy".into()),
    }
}

/// Decode the selected grammar exactly. Source integers can contain padding.
/// A parse failure never causes a retry with another grammar.
pub fn decode_message(
    schema: MessageSchema,
    bytes: &[u8],
) -> Result<ArchiveV2HotMessagePayload, String> {
    check_record_size(bytes)?;
    let config = bounded_historical_source_wincode_leb128_config::<MAX_RECORD_BYTES>();
    match schema {
        MessageSchema::Current => wincode::config::deserialize_exact(bytes, config)
            .map_err(|error| format!("decode {schema:?} Compact V2 message: {error}")),
        MessageSchema::May24 => {
            let historical: May24Message = wincode::config::deserialize_exact(bytes, config)
                .map_err(|error| format!("decode {schema:?} Compact V2 message: {error}"))?;
            Ok(historical.into())
        }
    }
}

/// Decode the selected metadata grammar, including failed legacy transactions.
pub fn decode_metadata(schema: MetadataSchema, bytes: &[u8]) -> Result<CompactMetaV1, String> {
    check_record_size(bytes)?;
    let config = bounded_historical_source_wincode_leb128_config::<MAX_RECORD_BYTES>();
    match schema {
        MetadataSchema::Current => wincode::config::deserialize_exact(bytes, config)
            .map_err(|error| format!("decode {schema:?} Compact V2 metadata: {error}")),
        MetadataSchema::Legacy => {
            let historical: LegacyMetadata = wincode::config::deserialize_exact(bytes, config)
                .map_err(|error| format!("decode {schema:?} Compact V2 metadata: {error}"))?;
            historical.try_into()
        }
    }
}

fn check_record_size(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(format!(
            "Compact V2 record exceeds {MAX_RECORD_BYTES} bytes"
        ));
    }
    Ok(())
}

#[derive(Debug, SchemaRead, SchemaWrite)]
enum May24Message {
    Legacy(May24LegacyMessage),
    V0(May24V0Message),
}

#[derive(Debug, SchemaRead, SchemaWrite)]
struct May24LegacyMessage {
    header: CompactMessageHeader,
    account_keys: Vec<CompactPubkey>,
    recent_blockhash: OwnedCompactRecentBlockhash,
    instructions: Vec<May24Instruction>,
}

#[derive(Debug, SchemaRead, SchemaWrite)]
struct May24V0Message {
    header: CompactMessageHeader,
    account_keys: Vec<CompactPubkey>,
    recent_blockhash: OwnedCompactRecentBlockhash,
    instructions: Vec<May24Instruction>,
    address_table_lookups: Vec<OwnedCompactAddressTableLookup>,
}

#[derive(Debug, SchemaRead, SchemaWrite)]
struct May24Instruction {
    program_id_index: u8,
    accounts: Vec<u8>,
    data: May24InstructionData,
}

/// Frozen pre-2026-06-25 enum order. Do not insert current fallback variants.
#[derive(Debug, SchemaRead, SchemaWrite)]
enum May24InstructionData {
    Raw(Vec<u8>),
    ComputeBudget(ArchiveV2ComputeBudgetInstructionData),
    System(ArchiveV2SystemInstructionData),
    VoteCompactUpdateVoteState(ArchiveV2VoteStateUpdate),
    VoteCompactUpdateVoteStateSwitch {
        update: ArchiveV2VoteStateUpdate,
        switch_proof_hash: ArchiveV2VoteHashRef,
    },
    VoteTowerSync(ArchiveV2VoteTowerSync),
    VoteTowerSyncSwitch {
        tower: ArchiveV2VoteTowerSync,
        switch_proof_hash: ArchiveV2VoteHashRef,
    },
}

impl From<May24Message> for ArchiveV2HotMessagePayload {
    fn from(value: May24Message) -> Self {
        match value {
            May24Message::Legacy(message) => Self::Legacy(ArchiveV2HotLegacyMessage {
                header: message.header,
                account_keys: message.account_keys,
                recent_blockhash: message.recent_blockhash,
                instructions: message.instructions.into_iter().map(Into::into).collect(),
            }),
            May24Message::V0(message) => Self::V0(ArchiveV2HotV0Message {
                header: message.header,
                account_keys: message.account_keys,
                recent_blockhash: message.recent_blockhash,
                instructions: message.instructions.into_iter().map(Into::into).collect(),
                address_table_lookups: message.address_table_lookups,
            }),
        }
    }
}

impl From<May24Instruction> for ArchiveV2HotInstruction {
    fn from(value: May24Instruction) -> Self {
        Self {
            program_id_index: value.program_id_index,
            accounts: value.accounts,
            data: value.data.into(),
        }
    }
}

impl From<May24InstructionData> for ArchiveV2HotInstructionData {
    fn from(value: May24InstructionData) -> Self {
        match value {
            May24InstructionData::Raw(bytes) => Self::Raw(bytes),
            May24InstructionData::ComputeBudget(data) => Self::ComputeBudget(data),
            May24InstructionData::System(data) => Self::System(data),
            May24InstructionData::VoteCompactUpdateVoteState(update) => {
                Self::VoteCompactUpdateVoteState(update)
            }
            May24InstructionData::VoteCompactUpdateVoteStateSwitch {
                update,
                switch_proof_hash,
            } => Self::VoteCompactUpdateVoteStateSwitch {
                update,
                switch_proof_hash,
            },
            May24InstructionData::VoteTowerSync(tower) => Self::VoteTowerSync(tower),
            May24InstructionData::VoteTowerSyncSwitch {
                tower,
                switch_proof_hash,
            } => Self::VoteTowerSyncSwitch {
                tower,
                switch_proof_hash,
            },
        }
    }
}

/// Frozen field order before the error field became typed.
#[derive(Debug, SchemaRead, SchemaWrite)]
struct LegacyMetadata {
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

impl TryFrom<LegacyMetadata> for CompactMetaV1 {
    type Error = String;

    fn try_from(value: LegacyMetadata) -> Result<Self, Self::Error> {
        let err = value
            .err
            .as_deref()
            .map(CompactTransactionError::from_stored_wincode_bytes)
            .transpose()
            .map_err(|error| format!("decode stored legacy transaction error: {error}"))?;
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
