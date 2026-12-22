//! Canonical Solana RPC JSON and first-class binary Wincode (`SingleTxBundleV1`) renderers
//! shared by both the Cloudflare Worker (`blockzilla-get-block`) and native NAS/Axum (`tx-resolver` / `tx-server`).

use crate::{
    error::{write_optional_transaction_error, write_transaction_status},
    ix_reconstruct::{write_owned_instruction_data_base58, write_scratch_instruction_data_base58},
    logs::write_log_messages,
    resolver::RpcKeyResolver,
    writer::JsonByteWriter,
};
use blockzilla_archive_v2::{
    ArchiveV2HotInstruction, ArchiveV2HotMessagePayload, ArchiveV2HotRewards,
    wire_decode::{
        MessageKind, MessageScratch, MetaScratch, RefScanScratch, scan_metadata_refs_current,
    },
};
use blockzilla_compact::{
    CompactInnerInstructions, CompactMessageHeader, CompactMetaV1, CompactReward,
    CompactTokenBalance, CompactTransactionConfig, OwnedCompactAddressTableLookup,
    OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tx_locator_wire::{
    Pubkey32, SINGLE_TX_FLAG_HAS_ERROR, SINGLE_TX_FLAG_HAS_METADATA, SINGLE_TX_FLAG_MESSAGE_V0,
    SINGLE_TX_FLAG_MESSAGE_V1, SINGLE_TX_FLAG_META_SCHEMA_LEGACY, WIRE_VERSION_V1,
};

pub const SIGNATURE_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransactionEncoding {
    #[default]
    Json,
    Base64,
}

impl TransactionEncoding {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "base64" => Ok(Self::Base64),
            other => Err(format!(
                "unsupported encoding '{other}'; expected 'json' or 'base64'"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Base64 => "base64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransactionDetails {
    #[default]
    Full,
    Signatures,
    Accounts,
    None,
}

impl TransactionDetails {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "full" => Ok(Self::Full),
            "signatures" => Ok(Self::Signatures),
            "accounts" => Ok(Self::Accounts),
            "none" => Ok(Self::None),
            other => Err(format!(
                "unsupported transactionDetails '{other}'; expected 'full', 'signatures', 'accounts', or 'none'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetBlockOptions {
    pub encoding: TransactionEncoding,
    pub transaction_details: TransactionDetails,
    pub rewards: bool,
    pub max_supported_transaction_version: Option<u8>,
}

impl Default for GetBlockOptions {
    fn default() -> Self {
        Self {
            encoding: TransactionEncoding::Json,
            transaction_details: TransactionDetails::Full,
            rewards: true,
            max_supported_transaction_version: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxRenderOptions {
    pub encoding: TransactionEncoding,
    pub max_supported_transaction_version: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxRenderError {
    UnsupportedVersion {
        version: u8,
        max_supported: Option<u8>,
    },
    Internal(String),
}

impl TxRenderError {
    pub fn message(&self) -> String {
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

impl std::fmt::Display for TxRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for TxRenderError {}

#[inline]
pub fn message_kind(message: &ArchiveV2HotMessagePayload) -> MessageKind {
    match message {
        ArchiveV2HotMessagePayload::Legacy(_) => MessageKind::Legacy,
        ArchiveV2HotMessagePayload::V0(_) => MessageKind::V0,
        ArchiveV2HotMessagePayload::V1(_) => MessageKind::V1,
    }
}

#[inline]
pub fn message_kind_version_number(kind: MessageKind) -> Option<u8> {
    match kind {
        MessageKind::Legacy => None,
        MessageKind::V0 => Some(0),
        MessageKind::V1 => Some(1),
    }
}

/// Zero-allocation O(1) version tag peek on a `Current`-schema Compact V2 message byte slice.
/// Allows callers to validate `maxSupportedTransactionVersion` across an entire block before
/// committing HTTP `200 OK` streaming headers.
#[inline]
pub fn peek_current_message_kind(msg_slice: &[u8]) -> Result<MessageKind, String> {
    match msg_slice.first().copied() {
        Some(0) => Ok(MessageKind::Legacy),
        Some(1) => Ok(MessageKind::V0),
        Some(2) => Ok(MessageKind::V1),
        Some(other) => Err(format!(
            "decode Current Compact V2 message: invalid variant {other}"
        )),
        None => Err("unexpected EOF reading Current Compact V2 message variant".to_string()),
    }
}

#[inline]
pub fn check_supported_version(
    kind: MessageKind,
    max_supported: Option<u8>,
) -> Result<(), TxRenderError> {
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

/// Normalize Compact V2 `block_time` (where `Some(0)` denotes missing timestamp in early epochs).
#[inline]
pub fn rpc_block_time(block_time: Option<i64>) -> Option<i64> {
    block_time.filter(|&v| v != 0)
}

#[inline]
pub fn write_version_field(w: &mut JsonByteWriter, kind: MessageKind) {
    w.raw(b",\"version\":");
    match kind {
        MessageKind::Legacy => w.raw(br#""legacy""#),
        MessageKind::V0 => w.raw(b"0"),
        MessageKind::V1 => w.raw(b"1"),
    }
}

#[inline]
pub fn write_json_rpc_success_prefix(w: &mut JsonByteWriter) {
    w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":");
}

#[inline]
pub fn write_json_rpc_success_suffix(w: &mut JsonByteWriter, id: &Value) -> Result<(), String> {
    w.raw(b",\"id\":");
    w.json(id)
        .map_err(|err| format!("encode JSON-RPC id: {err}"))?;
    w.raw(b"}");
    Ok(())
}

#[inline]
pub fn write_json_rpc_success_suffix_raw_id(w: &mut JsonByteWriter, raw_id: &[u8]) {
    w.raw(b",\"id\":");
    w.raw(raw_id);
    w.raw(b"}");
}

/// Write the opening fields of a canonical Solana RPC `getBlock` JSON object:
/// `{"blockhash":...,"previousBlockhash":...,"parentSlot":...,"blockTime":...,"blockHeight":...`
#[inline]
pub fn write_block_header_fields(
    w: &mut JsonByteWriter,
    blockhash: &[u8; 32],
    previous_blockhash: &[u8; 32],
    parent_slot: u64,
    block_time: Option<i64>,
    block_height: Option<u64>,
) {
    w.raw(b"{\"blockhash\":");
    w.base58_32(blockhash);
    w.raw(b",\"previousBlockhash\":");
    w.base58_32(previous_blockhash);
    w.raw(b",\"parentSlot\":");
    w.u64(parent_slot);
    w.raw(b",\"blockTime\":");
    w.option_i64(rpc_block_time(block_time));
    w.raw(b",\"blockHeight\":");
    w.option_u64(block_height);
}

#[inline]
pub fn write_reward_partitions(w: &mut JsonByteWriter, rewards: Option<&ArchiveV2HotRewards>) {
    w.raw(b",\"numRewardPartitions\":");
    w.option_u64(rewards.and_then(|rewards| rewards.num_partitions));
}

#[inline]
pub fn write_compact_reward<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    reward: &CompactReward,
) -> Result<(), String> {
    w.raw(b"{\"pubkey\":");
    resolver.write_quoted_pubkey(w, reward.pubkey)?;
    w.raw(b",\"lamports\":");
    w.i64(reward.lamports);
    w.raw(b",\"postBalance\":");
    w.u64(reward.post_balance);
    w.raw(b",\"rewardType\":");
    match reward.reward_type {
        1 => w.raw(br#""Fee""#),
        2 => w.raw(br#""Rent""#),
        3 => w.raw(br#""Staking""#),
        4 => w.raw(br#""Voting""#),
        5 => w.raw(br#""DeactivatedStake""#),
        6 => w.raw(br#""VATDebit""#),
        _ => w.raw(b"null"),
    }
    w.raw(b",\"commission\":");
    w.option_u8(reward.commission);
    if let Some(bps) = reward.commission_bps {
        w.raw(b",\"commissionBps\":");
        w.u64(u64::from(bps));
    }
    w.raw(b"}");
    Ok(())
}

pub fn write_compact_rewards<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    rewards: &[CompactReward],
) -> Result<(), String> {
    if rewards.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    w.raw(b"[");
    for (index, reward) in rewards.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        write_compact_reward(w, resolver, reward)?;
    }
    w.raw(b"]");
    Ok(())
}

/// Write a JSON array of Base58-encoded 64-byte signatures directly from a raw byte window.
#[inline]
pub fn write_signatures_array(w: &mut JsonByteWriter, signatures: &[u8]) -> Result<(), String> {
    if signatures.len() % SIGNATURE_BYTES != 0 {
        return Err("transaction signature window is not 64-byte aligned".to_string());
    }
    w.raw(b"[");
    for (index, signature) in signatures.chunks_exact(SIGNATURE_BYTES).enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.base58_64(signature.try_into().expect("checked signature len"));
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
pub fn is_reserved_readonly_account_bytes(pubkey: &[u8]) -> bool {
    matches!(
        pubkey,
        b"11111111111111111111111111111111"
            | b"SysvarC1ock11111111111111111111111111111111"
            | b"SysvarEpochSchedu1e111111111111111111111111"
            | b"SysvarFees111111111111111111111111111111111"
            | b"SysvarRecentB1ockHashes11111111111111111111"
            | b"SysvarRent111111111111111111111111111111111"
            | b"SysvarRewards111111111111111111111111111111"
            | b"SysvarS1otHashes111111111111111111111111111"
            | b"SysvarS1otHistory11111111111111111111111111"
            | b"SysvarStakeHistory1111111111111111111111111"
            | b"Sysvar1nstructions1111111111111111111111111"
            | b"SysvarLastRestartS1ot1111111111111111111111"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn write_account_key_objects<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    header: CompactMessageHeader,
    keys: &[CompactPubkey],
    program_id_indices: &[u8],
    loaded_writable_addresses: &[CompactPubkey],
    loaded_readonly_addresses: &[CompactPubkey],
) -> Result<(), String> {
    let required_signatures = header.num_required_signatures as usize;
    let readonly_signed = header.num_readonly_signed_accounts as usize;
    let readonly_unsigned = header.num_readonly_unsigned_accounts as usize;
    let signed_writable = required_signatures.saturating_sub(readonly_signed);
    let unsigned_writable_end = keys.len().saturating_sub(readonly_unsigned);

    w.raw(b"[");
    let mut first = true;
    for (index, key) in keys.iter().enumerate() {
        let signer = index < required_signatures;
        let header_writable = if signer {
            index < signed_writable
        } else {
            index < unsigned_writable_end
        };
        let writable = header_writable
            && (program_id_indices.is_empty()
                || u8::try_from(index)
                    .ok()
                    .is_none_or(|idx| !program_id_indices.contains(&idx)));
        write_account_key_object(w, resolver, *key, signer, true, writable, &mut first)?;
    }
    for key in loaded_writable_addresses {
        write_account_key_object(w, resolver, *key, false, false, true, &mut first)?;
    }
    for key in loaded_readonly_addresses {
        write_account_key_object(w, resolver, *key, false, false, false, &mut first)?;
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
pub fn write_account_key_object<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    key: CompactPubkey,
    signer: bool,
    is_transaction: bool,
    writable: bool,
    first: &mut bool,
) -> Result<(), String> {
    let was_first = *first;
    *first = false;
    let mut raw_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN + 2];
    let quoted = resolver.resolve_pubkey_quoted(key, &mut raw_buf)?;
    let writable = writable && !is_reserved_readonly_account_bytes(&quoted[1..quoted.len() - 1]);
    let suffix: &[u8] = match (signer, is_transaction, writable) {
        (true, true, true) => br#","signer":true,"source":"transaction","writable":true}"#,
        (true, true, false) => br#","signer":true,"source":"transaction","writable":false}"#,
        (false, true, true) => br#","signer":false,"source":"transaction","writable":true}"#,
        (false, true, false) => br#","signer":false,"source":"transaction","writable":false}"#,
        (false, false, true) => br#","signer":false,"source":"lookupTable","writable":true}"#,
        (false, false, false) => br#","signer":false,"source":"lookupTable","writable":false}"#,
        (true, false, true) => br#","signer":true,"source":"lookupTable","writable":true}"#,
        (true, false, false) => br#","signer":true,"source":"lookupTable","writable":false}"#,
    };
    w.with_buf(|buf| {
        buf.reserve(quoted.len() + suffix.len() + 12);
        if !was_first {
            buf.push(b',');
        }
        buf.extend_from_slice(b"{\"pubkey\":");
        buf.extend_from_slice(quoted);
        buf.extend_from_slice(suffix);
    });
    Ok(())
}

#[inline]
pub fn write_transaction_config(w: &mut JsonByteWriter, config: &CompactTransactionConfig) {
    w.raw(b"{\"computeUnitLimit\":");
    w.option_u64(config.compute_unit_limit.map(u64::from));
    w.raw(b",\"heapSize\":");
    w.option_u64(config.heap_size.map(u64::from));
    w.raw(b",\"loadedAccountsDataSizeLimit\":");
    w.option_u64(config.loaded_accounts_data_size_limit.map(u64::from));
    w.raw(b",\"priorityFee\":");
    w.option_u64(config.priority_fee);
    w.raw(b"}");
}

#[inline]
pub fn write_compact_pubkey_array<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    keys: &[CompactPubkey],
) -> Result<(), String> {
    w.raw(b"[");
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        resolver.write_quoted_pubkey(w, *key)?;
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
pub fn write_resolved_recent_blockhash<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    value: &OwnedCompactRecentBlockhash,
) -> Result<(), String> {
    let bytes = resolver.resolve_recent_blockhash(value)?;
    w.base58_32(&bytes);
    Ok(())
}

pub fn write_message_owned<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    message: &ArchiveV2HotMessagePayload,
    account_objects: bool,
    top_level_stack_height_null: bool,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    match message {
        ArchiveV2HotMessagePayload::Legacy(message) => write_message_fields_owned(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            None,
            account_objects,
            top_level_stack_height_null,
            None,
            ix_scratch,
        ),
        ArchiveV2HotMessagePayload::V0(message) => write_message_fields_owned(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            Some(&message.address_table_lookups),
            account_objects,
            top_level_stack_height_null,
            None,
            ix_scratch,
        ),
        ArchiveV2HotMessagePayload::V1(message) => write_message_fields_owned(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            None,
            account_objects,
            top_level_stack_height_null,
            Some(&message.config),
            ix_scratch,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_message_fields_owned<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    header: CompactMessageHeader,
    account_keys: &[CompactPubkey],
    recent_blockhash: &OwnedCompactRecentBlockhash,
    instructions: &[ArchiveV2HotInstruction],
    address_table_lookups: Option<&[OwnedCompactAddressTableLookup]>,
    account_objects: bool,
    top_level_stack_height_null: bool,
    transaction_config: Option<&CompactTransactionConfig>,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    w.raw(b"{\"accountKeys\":");
    if account_objects {
        write_account_key_objects(w, resolver, header, account_keys, &[], &[], &[])?;
    } else {
        write_compact_pubkey_array(w, resolver, account_keys)?;
    }
    w.raw(b",\"instructions\":[");
    for (index, instruction) in instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"programIdIndex\":");
        w.u64(u64::from(instruction.program_id_index));
        w.raw(b",\"accounts\":");
        w.u8_array(&instruction.accounts);
        w.raw(b",\"data\":");
        write_owned_instruction_data_base58(w, &instruction.data, Some(resolver), ix_scratch)?;
        if top_level_stack_height_null {
            w.raw(b",\"stackHeight\":null}");
        } else {
            w.raw(b",\"stackHeight\":1}");
        }
    }
    w.raw(b"],\"recentBlockhash\":");
    write_resolved_recent_blockhash(w, resolver, recent_blockhash)?;
    w.raw(b",\"header\":{\"numRequiredSignatures\":");
    w.u64(u64::from(header.num_required_signatures));
    w.raw(b",\"numReadonlySignedAccounts\":");
    w.u64(u64::from(header.num_readonly_signed_accounts));
    w.raw(b",\"numReadonlyUnsignedAccounts\":");
    w.u64(u64::from(header.num_readonly_unsigned_accounts));
    w.raw(b"}");
    if let Some(lookups) = address_table_lookups {
        w.raw(b",\"addressTableLookups\":[");
        for (index, lookup) in lookups.iter().enumerate() {
            if index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"accountKey\":");
            resolver.write_quoted_pubkey(w, lookup.account_key)?;
            w.raw(b",\"writableIndexes\":");
            w.u8_array(&lookup.writable_indexes);
            w.raw(b",\"readonlyIndexes\":");
            w.u8_array(&lookup.readonly_indexes);
            w.raw(b"}");
        }
        w.raw(b"]");
    }
    if let Some(config) = transaction_config {
        w.raw(b",\"transactionConfig\":");
        write_transaction_config(w, config);
    }
    w.raw(b"}");
    Ok(())
}

/// Zero-allocation Solana RPC JSON message writer reading directly from `MessageScratch`.
pub fn write_message_scratch<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    msg: &MessageScratch<'_>,
    account_objects: bool,
    top_level_stack_height_null: bool,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    w.raw(b"{\"accountKeys\":");
    if account_objects {
        write_account_key_objects(w, resolver, msg.header, &msg.account_keys, &[], &[], &[])?;
    } else {
        write_compact_pubkey_array(w, resolver, &msg.account_keys)?;
    }
    w.raw(b",\"instructions\":[");
    for (index, instruction) in msg.instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"programIdIndex\":");
        w.u64(u64::from(instruction.program_id_index));
        w.raw(b",\"accounts\":");
        w.u8_array(instruction.accounts);
        w.raw(b",\"data\":");
        write_scratch_instruction_data_base58(
            w,
            &instruction.data,
            &msg.lockouts,
            resolver,
            ix_scratch,
        )?;
        if top_level_stack_height_null {
            w.raw(b",\"stackHeight\":null}");
        } else {
            w.raw(b",\"stackHeight\":1}");
        }
    }
    w.raw(b"],\"recentBlockhash\":");
    write_resolved_recent_blockhash(w, resolver, &msg.recent_blockhash)?;
    w.raw(b",\"header\":{\"numRequiredSignatures\":");
    w.u64(u64::from(msg.header.num_required_signatures));
    w.raw(b",\"numReadonlySignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_signed_accounts));
    w.raw(b",\"numReadonlyUnsignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_unsigned_accounts));
    w.raw(b"}");
    if msg.kind == MessageKind::V0 {
        w.raw(b",\"addressTableLookups\":[");
        for (index, lookup) in msg.lookups.iter().enumerate() {
            if index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"accountKey\":");
            resolver.write_quoted_pubkey(w, lookup.account_key)?;
            w.raw(b",\"writableIndexes\":");
            w.u8_array(lookup.writable_indexes);
            w.raw(b",\"readonlyIndexes\":");
            w.u8_array(lookup.readonly_indexes);
            w.raw(b"}");
        }
        w.raw(b"]");
    }
    if let Some(config) = &msg.config {
        w.raw(b",\"transactionConfig\":");
        write_transaction_config(w, config);
    }
    w.raw(b"}");
    Ok(())
}

/// Owned `CompactMetaV1` JSON writer (used for legacy metadata schemas and single-block fixtures).
pub fn write_metadata_owned<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    meta: Option<&CompactMetaV1>,
    include_rewards: bool,
    log_buf: &mut String,
) -> Result<(), String> {
    let Some(meta) = meta else {
        w.raw(b"null");
        return Ok(());
    };
    let decoded_err = meta.err.as_ref();

    w.raw(b"{\"err\":");
    write_optional_transaction_error(w, decoded_err)?;
    w.raw(b",\"status\":");
    write_transaction_status(w, decoded_err)?;
    w.raw(b",\"fee\":");
    w.u64(meta.fee);
    w.raw(b",\"preBalances\":");
    w.u64_array(&meta.pre_balances);
    w.raw(b",\"postBalances\":");
    w.u64_array(&meta.post_balances);
    w.raw(b",\"preTokenBalances\":");
    write_token_balances(w, resolver, &meta.pre_token_balances)?;
    w.raw(b",\"postTokenBalances\":");
    write_token_balances(w, resolver, &meta.post_token_balances)?;
    w.raw(b",\"logMessages\":");
    write_log_messages(w, resolver, meta.logs.as_ref(), log_buf)?;
    w.raw(b",\"innerInstructions\":");
    write_inner_instructions_owned(w, meta.inner_instructions.as_deref());
    w.raw(b",\"loadedAddresses\":{\"writable\":");
    write_compact_pubkey_array(w, resolver, &meta.loaded_writable_addresses)?;
    w.raw(b",\"readonly\":");
    write_compact_pubkey_array(w, resolver, &meta.loaded_readonly_addresses)?;
    w.raw(b"}");
    if let Some(return_data) = &meta.return_data {
        w.raw(b",\"returnData\":");
        write_return_data(w, resolver, return_data.program_id, &return_data.data)?;
    }
    w.raw(b",\"rewards\":");
    if include_rewards {
        write_compact_rewards(w, resolver, &meta.rewards)?;
    } else {
        w.raw(b"null");
    }
    if let Some(value) = meta.compute_units_consumed {
        w.raw(b",\"computeUnitsConsumed\":");
        w.u64(value);
    }
    if let Some(value) = meta.cost_units {
        w.raw(b",\"costUnits\":");
        w.u64(value);
    }
    w.raw(b"}");
    Ok(())
}

/// Zero-allocation Solana RPC JSON metadata writer reading directly from `MetaScratch`.
pub fn write_metadata_scratch<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    meta: &MetaScratch<'_>,
    include_rewards: bool,
    log_buf: &mut String,
) -> Result<(), String> {
    let decoded_err = meta.err.as_ref();

    w.raw(b"{\"err\":");
    write_optional_transaction_error(w, decoded_err)?;
    w.raw(b",\"status\":");
    write_transaction_status(w, decoded_err)?;
    w.raw(b",\"fee\":");
    w.u64(meta.fee);
    w.raw(b",\"preBalances\":");
    w.u64_array(&meta.pre_balances);
    w.raw(b",\"postBalances\":");
    w.u64_array(&meta.post_balances);
    w.raw(b",\"preTokenBalances\":");
    write_token_balances(w, resolver, &meta.pre_token_balances)?;
    w.raw(b",\"postTokenBalances\":");
    write_token_balances(w, resolver, &meta.post_token_balances)?;
    w.raw(b",\"logMessages\":");
    write_log_messages(w, resolver, meta.has_logs.then_some(&meta.logs), log_buf)?;
    w.raw(b",\"innerInstructions\":");
    if !meta.has_inner_instructions {
        w.raw(b"null");
    } else {
        w.raw(b"[");
        for (index, group) in meta.inner_groups.iter().enumerate() {
            if index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"index\":");
            w.u64(u64::from(group.index));
            w.raw(b",\"instructions\":[");
            let start = group.ix_start as usize;
            let end = start + group.ix_len as usize;
            for (ix_idx, ix) in meta.inner_ixs[start..end].iter().enumerate() {
                if ix_idx > 0 {
                    w.raw(b",");
                }
                w.raw(b"{\"programIdIndex\":");
                w.u64(u64::from(ix.program_id_index));
                w.raw(b",\"accounts\":");
                w.u8_array(ix.accounts);
                w.raw(b",\"data\":");
                w.quoted_base58_bytes(meta.inner_ix_data(ix));
                w.raw(b",\"stackHeight\":");
                w.option_u64(ix.stack_height.map(u64::from));
                w.raw(b"}");
            }
            w.raw(b"]}");
        }
        w.raw(b"]");
    }
    w.raw(b",\"loadedAddresses\":{\"writable\":");
    write_compact_pubkey_array(w, resolver, &meta.loaded_writable_addresses)?;
    w.raw(b",\"readonly\":");
    write_compact_pubkey_array(w, resolver, &meta.loaded_readonly_addresses)?;
    w.raw(b"}");
    if let Some((program_id, data)) = meta.return_data {
        w.raw(b",\"returnData\":");
        write_return_data(w, resolver, program_id, data)?;
    }
    w.raw(b",\"rewards\":");
    if include_rewards {
        write_compact_rewards(w, resolver, &meta.rewards)?;
    } else {
        w.raw(b"null");
    }
    if let Some(value) = meta.compute_units_consumed {
        w.raw(b",\"computeUnitsConsumed\":");
        w.u64(value);
    }
    if let Some(value) = meta.cost_units {
        w.raw(b",\"costUnits\":");
        w.u64(value);
    }
    w.raw(b"}");
    Ok(())
}

pub fn write_return_data<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    program_id: CompactPubkey,
    data: &[u8],
) -> Result<(), String> {
    w.raw(b"{\"programId\":");
    resolver.write_quoted_pubkey(w, program_id)?;
    w.raw(b",\"data\":[\"");
    w.base64_bytes(data)
        .map_err(|err| format!("encode returnData base64: {err}"))?;
    w.raw(br#"","base64"]}"#);
    Ok(())
}

pub fn write_token_balances<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    balances: &[CompactTokenBalance],
) -> Result<(), String> {
    w.raw(b"[");
    for (index, balance) in balances.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"accountIndex\":");
        w.u64(u64::from(balance.account_index));
        if let Some(mint) = balance.mint {
            w.raw(b",\"mint\":");
            resolver.write_quoted_pubkey(w, mint)?;
        }
        if let Some(owner) = balance.owner {
            w.raw(b",\"owner\":");
            resolver.write_quoted_pubkey(w, owner)?;
        }
        if let Some(program_id) = balance.program_id {
            w.raw(b",\"programId\":");
            resolver.write_quoted_pubkey(w, program_id)?;
        }
        w.raw(b",\"uiTokenAmount\":");
        write_ui_token_amount(w, balance.amount, balance.decimals)?;
        w.raw(b"}");
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
pub fn ui_amount_number(amount: u64, decimals: u8) -> f64 {
    const POW10: [f64; 20] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19,
    ];
    let scale = if let Some(&p) = POW10.get(usize::from(decimals)) {
        p
    } else {
        10f64.powi(i32::from(decimals))
    };
    (amount as f64) / scale
}

#[inline]
pub fn write_ui_token_amount(
    w: &mut JsonByteWriter,
    amount: u64,
    decimals: u8,
) -> Result<(), String> {
    let mut buffer = itoa::Buffer::new();
    let digits = buffer.format(amount).as_bytes();
    w.raw(b"{\"amount\":\"");
    w.raw(digits);
    w.raw(b"\",\"decimals\":");
    w.u64(u64::from(decimals));
    w.raw(b",\"uiAmount\":");
    if amount == 0 {
        w.raw(b"null");
    } else {
        w.json(&ui_amount_number(amount, decimals))?;
    }
    w.raw(b",\"uiAmountString\":");
    w.quoted_ui_amount(digits, decimals);
    w.raw(b"}");
    Ok(())
}

pub fn write_inner_instructions_owned(
    w: &mut JsonByteWriter,
    inner_instructions: Option<&[CompactInnerInstructions]>,
) {
    let Some(inner_instructions) = inner_instructions else {
        w.raw(b"null");
        return;
    };
    w.raw(b"[");
    for (index, group) in inner_instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"index\":");
        w.u64(u64::from(group.index));
        w.raw(b",\"instructions\":[");
        for (instruction_index, instruction) in group.instructions.iter().enumerate() {
            if instruction_index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"programIdIndex\":");
            w.u64(u64::from(instruction.program_id_index));
            w.raw(b",\"accounts\":");
            w.u8_array(&instruction.accounts);
            w.raw(b",\"data\":");
            w.quoted_base58_bytes(&instruction.data);
            w.raw(b",\"stackHeight\":");
            w.option_u64(instruction.stack_height.map(u64::from));
            w.raw(b"}");
        }
        w.raw(b"]}");
    }
    w.raw(b"]");
}

/// Collect unique `CompactPubkey::Id(id)` values from an owned `CompactMetaV1` (used when encoding
/// `SingleTxBundleV1` for legacy metadata schemas).
pub fn collect_owned_metadata_pubkey_ids(meta: &CompactMetaV1, out: &mut Vec<u32>) {
    let mut push = |pk: CompactPubkey| {
        if let CompactPubkey::Id(id) = pk
            && id != 0
        {
            out.push(id);
        }
    };
    for k in meta
        .loaded_writable_addresses
        .iter()
        .chain(&meta.loaded_readonly_addresses)
    {
        push(*k);
    }
    for b in meta
        .pre_token_balances
        .iter()
        .chain(&meta.post_token_balances)
    {
        for k in [b.mint, b.owner, b.program_id].into_iter().flatten() {
            push(k);
        }
    }
    for r in &meta.rewards {
        push(r.pubkey);
    }
    if let Some(rd) = &meta.return_data {
        push(rd.program_id);
    }
    if let Some(logs) = &meta.logs {
        let _ = logs.try_for_each_pubkey(|k| {
            push(k);
            Ok::<(), ()>(())
        });
    }
}

/// Single-pass zero-copy `SingleTxBundleV1` Wincode serializer shared by Worker
/// (`/v1/block/:slot/:txIndex.bin`) and Native Axum (`/v1/tx/:slot/:txIndex.bin` & `/v1/block/:slot/:txIndex.bin`).
///
/// - When `current_meta_slice` is `Some(bytes)`, scans `Current`-schema metadata references
///   zero-copy via `scan_metadata_refs_current`.
/// - When `legacy_meta` is `Some((raw_bytes, decoded))`, preserves the raw legacy bytes and
///   sets `SINGLE_TX_FLAG_META_SCHEMA_LEGACY`.
#[allow(clippy::too_many_arguments)]
pub fn encode_single_tx_bundle_v1<R: RpcKeyResolver>(
    slot: u64,
    block_time: Option<i64>,
    tx_index: u32,
    kind: MessageKind,
    signatures: &[u8],
    wire_message: &[u8],
    current_meta_slice: Option<&[u8]>,
    legacy_meta: Option<(&[u8], &CompactMetaV1)>,
    resolver: &R,
) -> Result<Vec<u8>, String> {
    let mut flags = 0u8;
    match kind {
        MessageKind::Legacy => {}
        MessageKind::V0 => flags |= SINGLE_TX_FLAG_MESSAGE_V0,
        MessageKind::V1 => flags |= SINGLE_TX_FLAG_MESSAGE_V1,
    }

    let mut pubkey_ids: Vec<u32> = Vec::with_capacity(32);
    let meta_slice: &[u8] = if let Some(slice) = current_meta_slice {
        flags |= SINGLE_TX_FLAG_HAS_METADATA;
        if slice.first() == Some(&1) {
            flags |= SINGLE_TX_FLAG_HAS_ERROR;
        }
        thread_local! {
            static META_SCAN_SCRATCH: std::cell::RefCell<RefScanScratch> =
                std::cell::RefCell::new(RefScanScratch::default());
        }
        META_SCAN_SCRATCH.with(|cell| {
            let mut scan_scratch = cell.borrow_mut();
            scan_metadata_refs_current(slice, &mut scan_scratch, |pk| {
                if let CompactPubkey::Id(id) = pk
                    && id != 0
                {
                    pubkey_ids.push(id);
                }
                Ok(())
            })
        })?;
        slice
    } else if let Some((slice, meta)) = legacy_meta {
        flags |= SINGLE_TX_FLAG_HAS_METADATA | SINGLE_TX_FLAG_META_SCHEMA_LEGACY;
        if meta.err.is_some() {
            flags |= SINGLE_TX_FLAG_HAS_ERROR;
        }
        collect_owned_metadata_pubkey_ids(meta, &mut pubkey_ids);
        slice
    } else {
        &[]
    };

    pubkey_ids.sort_unstable();
    pubkey_ids.dedup();
    let mut metadata_pubkeys: Vec<(u32, Pubkey32)> = Vec::with_capacity(pubkey_ids.len());
    for id in pubkey_ids {
        let pk = resolver
            .resolve_pubkey(id)
            .ok_or_else(|| format!("missing pubkey id {id} while encoding SingleTxBundleV1"))?;
        metadata_pubkeys.push((id, pk));
    }

    let borrowed = (
        WIRE_VERSION_V1,
        flags,
        slot,
        rpc_block_time(block_time),
        tx_index,
        signatures,
        wire_message,
        meta_slice,
        metadata_pubkeys.as_slice(),
    );
    let est =
        64 + signatures.len() + wire_message.len() + meta_slice.len() + metadata_pubkeys.len() * 36;
    let mut out = Vec::with_capacity(est);
    wincode::config::serialize_into(&mut out, &borrowed, wincode_leb128_config())
        .map_err(|e| format!("encode SingleTxBundleV1: {e}"))?;
    Ok(out)
}

struct RpcKeyResolverTxLookup<'a, R: RpcKeyResolver>(&'a mut R);

impl<R: RpcKeyResolver> blockzilla_archive_v2::V3TxResolveLookup for RpcKeyResolverTxLookup<'_, R> {
    #[inline]
    fn resolve_pubkey(&mut self, pk: CompactPubkey) -> Result<[u8; 32], String> {
        self.0.resolve_compact_pubkey(pk)
    }

    #[inline]
    fn resolve_recent_blockhash_id(&mut self, id: i32) -> Result<[u8; 32], String> {
        self.0
            .resolve_recent_blockhash(&OwnedCompactRecentBlockhash::Id(id))
    }

    #[inline]
    fn resolve_vote_hash_block_id(
        &self,
        block_id: u32,
        is_block_id_hash: bool,
        collect: bool,
    ) -> Result<[u8; 32], String> {
        let kind = if is_block_id_hash {
            crate::VoteHashKind::BlockId
        } else if collect {
            crate::VoteHashKind::Bank
        } else {
            crate::VoteHashKind::Aux
        };
        self.0.resolve_vote_hash_ref(
            blockzilla_archive_v2::ArchiveV2VoteHashRef::Block(block_id),
            kind,
        )
    }
}

/// Single-pass V3 unresolved single-transaction bundle (`BZV3TX01`) serializer shared by the
/// Cloudflare Worker (`GET /v1/block/:slot/:txIndex.bin`) and live transaction streams.
///
/// Leaves both `message_bytes` and `metadata_bytes` in compact unresolved form, rewriting all
/// pubkey IDs to dense 1-based tx-local indices (`1..=S` = `static_account_keys` in exact order,
/// `S+1..=K` = extra ALT/loaded/metadata keys) with a flat `[u8; 32]` `V3TxResolveInfo` sidecar
/// — zero `u32`/`i32` IDs on the wire, zero `wire_message` reconstruction, and zero Ed25519 work.
///
/// Pass `resolver = None` for `?resolve=skip` / `?access=skip` (preserves global epoch IDs).
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_tx_bundle_unresolved<R: RpcKeyResolver>(
    slot: u64,
    block_time: Option<i64>,
    tx_index: u32,
    signature_count: u8,
    signatures: &[u8],
    current_message_slice: &[u8],
    current_meta_slice: Option<&[u8]>,
    resolver: Option<&mut R>,
) -> Result<Vec<u8>, String> {
    let mut adapter = resolver.map(RpcKeyResolverTxLookup);
    blockzilla_archive_v2::build_v3_tx_bundle_from_current_slices(
        slot,
        rpc_block_time(block_time),
        tx_index,
        signature_count,
        signatures,
        current_message_slice,
        current_meta_slice,
        adapter.as_mut(),
    )
}
