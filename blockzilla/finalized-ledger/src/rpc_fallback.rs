//! Degraded RPC `getBlock` fallback for temporary `getBlock` availability.
//!
//! IMPORTANT: Standard Solana JSON-RPC `getBlock` does NOT return PoH entries,
//! shredding boundaries, Alpenglow `consensus_block_id`, or `block_markers`.
//! Every chunk sealed from this module MUST be tagged with
//! [`blockzilla_finalized_chunks::DEGRADED_SOURCE_RPC_ONLY`] so epoch
//! compaction refuses it until canonical CAR or local replay replaces it.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use blockzilla_account_bridge_protocol::{ArchiveBlockPayloadV1, ArchiveEntry, ArchiveTransaction};
use blockzilla_finalized_chunks::{
    ChunkBuilder, DEGRADED_SOURCE_RPC_ONLY, SealedChunk, chunk_window_end, encode_archive_payload,
};
use blockzilla_solana_wire::confirmed_block::{
    InnerInstruction, InnerInstructions, NumPartitions, ReturnData, Reward, RewardType, Rewards,
    TokenBalance, TransactionError, TransactionStatusMeta, UiTokenAmount,
};
use blockzilla_solana_wire::stored_transaction::{InstructionError, StoredTransactionError};
use prost::Message as ProstMessage;
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{Value, json};

const RPC_ERROR_SLOT_SKIPPED: i64 = -32007;
const RPC_ERROR_SLOT_MISSING_LONG_TERM: i64 = -32009;

#[derive(Debug)]
pub enum RpcBlockResult {
    Block(ArchiveBlockPayloadV1),
    Skipped,
}

pub struct RpcFallbackClient {
    rpc_url: String,
    http: Client,
}

impl RpcFallbackClient {
    pub fn new(rpc_url: String, timeout: Duration) -> Result<Self> {
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(timeout)
            .build()
            .context("build RPC fallback HTTP client")?;
        Ok(Self { rpc_url, http })
    }

    pub fn fetch_block(&self, slot: u64) -> Result<RpcBlockResult> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getBlock",
            "params": [
                slot,
                {
                    "encoding": "base64",
                    "transactionDetails": "full",
                    "rewards": true,
                    "maxSupportedTransactionVersion": 1,
                    "commitment": "finalized"
                }
            ]
        });

        let response = self
            .http
            .post(&self.rpc_url)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&request).context("serialize getBlock RPC request")?)
            .send()
            .with_context(|| format!("POST getBlock({slot}) to {}", self.rpc_url))?;
        let status = response.status();
        let body = response
            .bytes()
            .with_context(|| format!("read getBlock({slot}) response body"))?;
        if !status.is_success() {
            bail!(
                "RPC getBlock({slot}) returned HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }

        let envelope: JsonRpcResponse =
            serde_json::from_slice(&body).with_context(|| format!("parse getBlock({slot}) JSON"))?;
        if let Some(err) = envelope.error {
            if err.code == RPC_ERROR_SLOT_SKIPPED || err.code == RPC_ERROR_SLOT_MISSING_LONG_TERM {
                return Ok(RpcBlockResult::Skipped);
            }
            bail!(
                "RPC getBlock({slot}) failed (code {}): {}",
                err.code,
                err.message
            );
        }

        let Some(result) = envelope.result else {
            return Ok(RpcBlockResult::Skipped);
        };
        if result.is_null() {
            return Ok(RpcBlockResult::Skipped);
        }

        let block: RpcConfirmedBlock = serde_json::from_value(result)
            .with_context(|| format!("decode UiConfirmedBlock JSON for slot {slot}"))?;
        let payload = convert_rpc_block(slot, block)?;
        Ok(RpcBlockResult::Block(payload))
    }
}

/// Backfill `[gap_start..=gap_end]` into degraded RPC-only finalized chunks
/// aligned to `chunk_slots` (never crossing epoch boundaries).
pub fn seal_rpc_fallback_gap(
    rpc_url: &str,
    timeout: Duration,
    output_dir: &Path,
    gap_start: u64,
    gap_end: u64,
    chunk_slots: u64,
    zstd_level: i32,
) -> Result<Vec<SealedChunk>> {
    ensure!(gap_start <= gap_end, "invalid RPC backfill gap range");
    let client = RpcFallbackClient::new(rpc_url.to_owned(), timeout)?;
    let mut sealed_chunks = Vec::new();
    let mut cursor = gap_start;

    while cursor <= gap_end {
        let window_end = chunk_window_end(cursor, chunk_slots)?.min(gap_end);
        let mut builder = ChunkBuilder::create(output_dir, cursor, window_end, zstd_level)?;
        builder.set_degraded_source(DEGRADED_SOURCE_RPC_ONLY);

        for slot in cursor..=window_end {
            match client.fetch_block(slot)? {
                RpcBlockResult::Block(payload) => {
                    let encoded = encode_archive_payload(&payload, zstd_level)?;
                    builder.add_block(&encoded)?;
                }
                RpcBlockResult::Skipped => {
                    builder.add_skip(slot)?;
                }
            }
        }

        let sealed = builder.finish()?;
        sealed_chunks.push(sealed);
        cursor = window_end
            .checked_add(1)
            .context("RPC backfill cursor overflow")?;
    }

    Ok(sealed_chunks)
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    result: Option<Value>,
    error: Option<JsonRpcError>,
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcConfirmedBlock {
    previous_blockhash: String,
    blockhash: String,
    parent_slot: u64,
    #[serde(default)]
    transactions: Vec<RpcEncodedTransactionWithMeta>,
    #[serde(default)]
    rewards: Vec<RpcReward>,
    #[serde(default)]
    num_reward_partitions: Option<u64>,
    #[serde(default)]
    block_time: Option<i64>,
    #[serde(default)]
    block_height: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcEncodedTransactionWithMeta {
    transaction: Value,
    meta: Option<RpcTransactionStatusMeta>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcTransactionStatusMeta {
    #[serde(default)]
    err: Option<Value>,
    fee: u64,
    #[serde(default)]
    pre_balances: Vec<u64>,
    #[serde(default)]
    post_balances: Vec<u64>,
    #[serde(default)]
    inner_instructions: Option<Vec<RpcInnerInstructions>>,
    #[serde(default)]
    log_messages: Option<Vec<String>>,
    #[serde(default)]
    pre_token_balances: Option<Vec<RpcTokenBalance>>,
    #[serde(default)]
    post_token_balances: Option<Vec<RpcTokenBalance>>,
    #[serde(default)]
    rewards: Option<Vec<RpcReward>>,
    #[serde(default)]
    loaded_addresses: Option<RpcLoadedAddresses>,
    #[serde(default)]
    return_data: Option<RpcReturnData>,
    #[serde(default)]
    compute_units_consumed: Option<u64>,
    #[serde(default)]
    cost_units: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcInnerInstructions {
    index: u32,
    instructions: Vec<RpcCompiledInstruction>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcCompiledInstruction {
    program_id_index: u32,
    accounts: Vec<u8>,
    data: String,
    #[serde(default)]
    stack_height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcTokenBalance {
    account_index: u32,
    mint: String,
    ui_token_amount: RpcUiTokenAmount,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    program_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcUiTokenAmount {
    #[serde(default)]
    ui_amount: Option<f64>,
    decimals: u32,
    amount: String,
    #[serde(default)]
    ui_amount_string: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcLoadedAddresses {
    #[serde(default)]
    writable: Vec<String>,
    #[serde(default)]
    readonly: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReturnData {
    program_id: String,
    data: (String, String),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReward {
    pubkey: String,
    lamports: i64,
    post_balance: u64,
    #[serde(default)]
    reward_type: Option<String>,
    #[serde(default)]
    commission: Option<u8>,
    #[serde(default)]
    commission_bps: Option<u16>,
}

fn convert_rpc_block(slot: u64, block: RpcConfirmedBlock) -> Result<ArchiveBlockPayloadV1> {
    let blockhash = decode_hash32(&block.blockhash, "blockhash")?;
    let previous_blockhash = decode_hash32(&block.previous_blockhash, "previousBlockhash")?;

    let rewards_proto = Rewards {
        rewards: block.rewards.into_iter().map(convert_reward).collect(),
        num_partitions: block
            .num_reward_partitions
            .map(|num_partitions| NumPartitions { num_partitions }),
    }
    .encode_to_vec();

    let mut transactions = Vec::with_capacity(block.transactions.len());
    for (tx_idx, item) in block.transactions.into_iter().enumerate() {
        let wire_bytes = decode_base64_tx(&item.transaction)
            .with_context(|| format!("decode base64 tx {tx_idx} in slot {slot}"))?;
        let meta = item
            .meta
            .with_context(|| format!("RPC getBlock({slot}) tx {tx_idx} is missing meta"))?;
        let status_proto = convert_meta(meta)
            .with_context(|| format!("encode status meta for tx {tx_idx} in slot {slot}"))?
            .encode_to_vec();
        transactions.push(ArchiveTransaction {
            wire_bytes,
            status_proto,
        });
    }

    // RPC getBlock does NOT expose PoH entries, shredding boundaries, Alpenglow
    // consensus_block_id, or block_markers. Provide one placeholder entry matching
    // transactions.len() so ArchiveBlockPayloadV1 encodes the getBlock bundle;
    // the chunk manifest is ALWAYS tagged DEGRADED_SOURCE_RPC_ONLY so compaction
    // refuses it until canonical CAR or local replay replaces this range.
    let entries = if transactions.is_empty() {
        vec![]
    } else {
        let tx_count =
            u32::try_from(transactions.len()).context("RPC block transaction count overflows u32")?;
        vec![ArchiveEntry {
            num_hashes: 0,
            hash: blockhash,
            tx_count,
            signature_count: 0,
        }]
    };

    Ok(ArchiveBlockPayloadV1 {
        slot,
        parent_slot: block.parent_slot,
        blockhash,
        previous_blockhash,
        block_time: block.block_time,
        block_height: block.block_height,
        consensus_block_id: [0; 32],
        markers: vec![],
        rewards_proto,
        entries,
        shredding: vec![],
        transactions,
    })
}

fn decode_hash32(s: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = bs58::decode(s)
        .into_vec()
        .with_context(|| format!("decode base58 {label} '{s}'"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("base58 {label} '{s}' is not 32 bytes"))
}

fn decode_base64_tx(value: &Value) -> Result<Vec<u8>> {
    let arr = value
        .as_array()
        .context("expected [base64, \"base64\"] array for RPC transaction")?;
    ensure!(
        arr.len() >= 2 && arr[1].as_str() == Some("base64"),
        "expected base64 encoding for RPC transaction"
    );
    let encoded = arr[0]
        .as_str()
        .context("expected base64 string in transaction[0]")?;
    STANDARD
        .decode(encoded)
        .context("decode transaction base64 bytes")
}

fn convert_reward(r: RpcReward) -> Reward {
    let reward_type = match r.reward_type.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("fee") => RewardType::Fee as i32,
        Some("rent") => RewardType::Rent as i32,
        Some("staking") => RewardType::Staking as i32,
        Some("voting") => RewardType::Voting as i32,
        Some("deactivatedstake") => RewardType::DeactivatedStake as i32,
        Some("vatdebit") => RewardType::VatDebit as i32,
        _ => RewardType::Unspecified as i32,
    };
    Reward {
        pubkey: r.pubkey,
        lamports: r.lamports,
        post_balance: r.post_balance,
        reward_type,
        commission: r.commission.map(|c| c.to_string()).unwrap_or_default(),
        commission_bps: r.commission_bps.map(|c| c.to_string()).unwrap_or_default(),
    }
}

fn convert_token_balance(tb: RpcTokenBalance) -> TokenBalance {
    let ui_amount = tb.ui_token_amount.ui_amount.unwrap_or(0.0);
    let ui_amount_string = tb
        .ui_token_amount
        .ui_amount_string
        .unwrap_or_else(|| ui_amount.to_string());
    TokenBalance {
        account_index: tb.account_index,
        mint: tb.mint,
        ui_token_amount: Some(UiTokenAmount {
            ui_amount,
            decimals: tb.ui_token_amount.decimals,
            amount: tb.ui_token_amount.amount,
            ui_amount_string,
        }),
        owner: tb.owner.unwrap_or_default(),
        program_id: tb.program_id.unwrap_or_default(),
    }
}

fn convert_meta(meta: RpcTransactionStatusMeta) -> Result<TransactionStatusMeta> {
    let err = match meta.err {
        None | Some(Value::Null) => None,
        Some(err_val) => {
            let stored = parse_rpc_transaction_error(&err_val)?;
            let bytes = wincode::serialize(&stored).context("serialize StoredTransactionError")?;
            Some(TransactionError { err: bytes })
        }
    };

    let (inner_instructions, inner_instructions_none) = match meta.inner_instructions {
        None => (Vec::new(), true),
        Some(list) => {
            let mut converted = Vec::with_capacity(list.len());
            for group in list {
                let mut ixs = Vec::with_capacity(group.instructions.len());
                for ix in group.instructions {
                    let data = bs58::decode(&ix.data)
                        .into_vec()
                        .with_context(|| format!("decode inner ix base58 data '{}'", ix.data))?;
                    ixs.push(InnerInstruction {
                        program_id_index: ix.program_id_index,
                        accounts: ix.accounts,
                        data,
                        stack_height: ix.stack_height,
                    });
                }
                converted.push(InnerInstructions {
                    index: group.index,
                    instructions: ixs,
                });
            }
            (converted, false)
        }
    };

    let (log_messages, log_messages_none) = match meta.log_messages {
        None => (Vec::new(), true),
        Some(logs) => (logs, false),
    };

    let pre_token_balances = meta
        .pre_token_balances
        .unwrap_or_default()
        .into_iter()
        .map(convert_token_balance)
        .collect();
    let post_token_balances = meta
        .post_token_balances
        .unwrap_or_default()
        .into_iter()
        .map(convert_token_balance)
        .collect();
    let rewards = meta
        .rewards
        .unwrap_or_default()
        .into_iter()
        .map(convert_reward)
        .collect();

    let (loaded_writable_addresses, loaded_readonly_addresses) = match meta.loaded_addresses {
        None => (Vec::new(), Vec::new()),
        Some(loaded) => {
            let mut writable = Vec::with_capacity(loaded.writable.len());
            for key in loaded.writable {
                writable.push(decode_hash32(&key, "loadedAddresses.writable")?.to_vec());
            }
            let mut readonly = Vec::with_capacity(loaded.readonly.len());
            for key in loaded.readonly {
                readonly.push(decode_hash32(&key, "loadedAddresses.readonly")?.to_vec());
            }
            (writable, readonly)
        }
    };

    let (return_data, return_data_none) = match meta.return_data {
        None => (None, true),
        Some(rd) => {
            ensure!(
                rd.data.1 == "base64",
                "unsupported returnData encoding '{}'",
                rd.data.1
            );
            let program_id = decode_hash32(&rd.program_id, "returnData.programId")?.to_vec();
            let data = STANDARD
                .decode(&rd.data.0)
                .context("decode returnData base64")?;
            (Some(ReturnData { program_id, data }), false)
        }
    };

    Ok(TransactionStatusMeta {
        err,
        fee: meta.fee,
        pre_balances: meta.pre_balances,
        post_balances: meta.post_balances,
        inner_instructions,
        inner_instructions_none,
        log_messages,
        log_messages_none,
        pre_token_balances,
        post_token_balances,
        rewards,
        loaded_writable_addresses,
        loaded_readonly_addresses,
        return_data,
        return_data_none,
        compute_units_consumed: meta.compute_units_consumed,
        cost_units: meta.cost_units,
    })
}

fn parse_rpc_transaction_error(value: &Value) -> Result<StoredTransactionError> {
    if let Some(name) = value.as_str() {
        return match name {
            "AccountInUse" => Ok(StoredTransactionError::AccountInUse),
            "AccountLoadedTwice" => Ok(StoredTransactionError::AccountLoadedTwice),
            "AccountNotFound" => Ok(StoredTransactionError::AccountNotFound),
            "ProgramAccountNotFound" => Ok(StoredTransactionError::ProgramAccountNotFound),
            "InsufficientFundsForFee" => Ok(StoredTransactionError::InsufficientFundsForFee),
            "InvalidAccountForFee" => Ok(StoredTransactionError::InvalidAccountForFee),
            "AlreadyProcessed" => Ok(StoredTransactionError::AlreadyProcessed),
            "BlockhashNotFound" => Ok(StoredTransactionError::BlockhashNotFound),
            "CallChainTooDeep" => Ok(StoredTransactionError::CallChainTooDeep),
            "MissingSignatureForFee" => Ok(StoredTransactionError::MissingSignatureForFee),
            "InvalidAccountIndex" => Ok(StoredTransactionError::InvalidAccountIndex),
            "SignatureFailure" => Ok(StoredTransactionError::SignatureFailure),
            "InvalidProgramForExecution" => Ok(StoredTransactionError::InvalidProgramForExecution),
            "SanitizeFailure" => Ok(StoredTransactionError::SanitizeFailure),
            "ClusterMaintenance" => Ok(StoredTransactionError::ClusterMaintenance),
            "AccountBorrowOutstanding" => Ok(StoredTransactionError::AccountBorrowOutstanding),
            "WouldExceedMaxBlockCostLimit" => {
                Ok(StoredTransactionError::WouldExceedMaxBlockCostLimit)
            }
            "UnsupportedVersion" => Ok(StoredTransactionError::UnsupportedVersion),
            "InvalidWritableAccount" => Ok(StoredTransactionError::InvalidWritableAccount),
            "WouldExceedMaxAccountCostLimit" => {
                Ok(StoredTransactionError::WouldExceedMaxAccountCostLimit)
            }
            "WouldExceedAccountDataBlockLimit" => {
                Ok(StoredTransactionError::WouldExceedAccountDataBlockLimit)
            }
            "TooManyAccountLocks" => Ok(StoredTransactionError::TooManyAccountLocks),
            "AddressLookupTableNotFound" => Ok(StoredTransactionError::AddressLookupTableNotFound),
            "InvalidAddressLookupTableOwner" => {
                Ok(StoredTransactionError::InvalidAddressLookupTableOwner)
            }
            "InvalidAddressLookupTableData" => {
                Ok(StoredTransactionError::InvalidAddressLookupTableData)
            }
            "InvalidAddressLookupTableIndex" => {
                Ok(StoredTransactionError::InvalidAddressLookupTableIndex)
            }
            "InvalidRentPayingAccount" => Ok(StoredTransactionError::InvalidRentPayingAccount),
            "WouldExceedMaxVoteCostLimit" => {
                Ok(StoredTransactionError::WouldExceedMaxVoteCostLimit)
            }
            "WouldExceedAccountDataTotalLimit" => {
                Ok(StoredTransactionError::WouldExceedAccountDataTotalLimit)
            }
            "MaxLoadedAccountsDataSizeExceeded" => {
                Ok(StoredTransactionError::MaxLoadedAccountsDataSizeExceeded)
            }
            "InvalidLoadedAccountsDataSizeLimit" => {
                Ok(StoredTransactionError::InvalidLoadedAccountsDataSizeLimit)
            }
            "ResanitizationNeeded" => Ok(StoredTransactionError::ResanitizationNeeded),
            "UnbalancedTransaction" => Ok(StoredTransactionError::UnbalancedTransaction),
            "ProgramCacheHitMaxLimit" => Ok(StoredTransactionError::ProgramCacheHitMaxLimit),
            "CommitCancelled" => Ok(StoredTransactionError::CommitCancelled),
            other => bail!("unsupported RPC TransactionError variant '{other}'"),
        };
    }

    let obj = value
        .as_object()
        .with_context(|| format!("unexpected RPC TransactionError JSON: {value}"))?;
    if let Some(arr) = obj.get("InstructionError").and_then(Value::as_array) {
        ensure!(
            arr.len() == 2,
            "InstructionError JSON must be a 2-element array: {value}"
        );
        let idx = u8::try_from(
            arr[0]
                .as_u64()
                .context("InstructionError index must be integer")?,
        )
        .context("InstructionError index overflows u8")?;
        let ix_err = parse_rpc_instruction_error(&arr[1])?;
        return Ok(StoredTransactionError::InstructionError(idx, ix_err));
    }
    if let Some(idx) = obj.get("DuplicateInstruction").and_then(Value::as_u64) {
        return Ok(StoredTransactionError::DuplicateInstruction(
            u8::try_from(idx).context("DuplicateInstruction overflows u8")?,
        ));
    }
    if let Some(inner) = obj.get("InsufficientFundsForRent").and_then(Value::as_object) {
        let idx = inner
            .get("account_index")
            .and_then(Value::as_u64)
            .context("InsufficientFundsForRent missing account_index")?;
        return Ok(StoredTransactionError::InsufficientFundsForRent {
            account_index: u8::try_from(idx).context("account_index overflows u8")?,
        });
    }
    if let Some(inner) = obj
        .get("ProgramExecutionTemporarilyRestricted")
        .and_then(Value::as_object)
    {
        let idx = inner
            .get("account_index")
            .and_then(Value::as_u64)
            .context("ProgramExecutionTemporarilyRestricted missing account_index")?;
        return Ok(StoredTransactionError::ProgramExecutionTemporarilyRestricted {
            account_index: u8::try_from(idx).context("account_index overflows u8")?,
        });
    }
    bail!("unsupported RPC TransactionError object: {value}")
}

fn parse_rpc_instruction_error(value: &Value) -> Result<InstructionError> {
    if let Some(name) = value.as_str() {
        return match name {
            "GenericError" => Ok(InstructionError::GenericError),
            "InvalidArgument" => Ok(InstructionError::InvalidArgument),
            "InvalidInstructionData" => Ok(InstructionError::InvalidInstructionData),
            "InvalidAccountData" => Ok(InstructionError::InvalidAccountData),
            "AccountDataTooSmall" => Ok(InstructionError::AccountDataTooSmall),
            "InsufficientFunds" => Ok(InstructionError::InsufficientFunds),
            "IncorrectProgramId" => Ok(InstructionError::IncorrectProgramId),
            "MissingRequiredSignature" => Ok(InstructionError::MissingRequiredSignature),
            "AccountAlreadyInitialized" => Ok(InstructionError::AccountAlreadyInitialized),
            "UninitializedAccount" => Ok(InstructionError::UninitializedAccount),
            "UnbalancedInstruction" => Ok(InstructionError::UnbalancedInstruction),
            "ModifiedProgramId" => Ok(InstructionError::ModifiedProgramId),
            "ExternalAccountLamportSpend" => Ok(InstructionError::ExternalAccountLamportSpend),
            "ExternalAccountDataModified" => Ok(InstructionError::ExternalAccountDataModified),
            "ReadonlyLamportChange" => Ok(InstructionError::ReadonlyLamportChange),
            "ReadonlyDataModified" => Ok(InstructionError::ReadonlyDataModified),
            "DuplicateAccountIndex" => Ok(InstructionError::DuplicateAccountIndex),
            "ExecutableModified" => Ok(InstructionError::ExecutableModified),
            "RentEpochModified" => Ok(InstructionError::RentEpochModified),
            "NotEnoughAccountKeys" => Ok(InstructionError::NotEnoughAccountKeys),
            "AccountDataSizeChanged" => Ok(InstructionError::AccountDataSizeChanged),
            "AccountNotExecutable" => Ok(InstructionError::AccountNotExecutable),
            "AccountBorrowFailed" => Ok(InstructionError::AccountBorrowFailed),
            "AccountBorrowOutstanding" => Ok(InstructionError::AccountBorrowOutstanding),
            "DuplicateAccountOutOfSync" => Ok(InstructionError::DuplicateAccountOutOfSync),
            "InvalidError" => Ok(InstructionError::InvalidError),
            "ExecutableDataModified" => Ok(InstructionError::ExecutableDataModified),
            "ExecutableLamportChange" => Ok(InstructionError::ExecutableLamportChange),
            "ExecutableAccountNotRentExempt" => {
                Ok(InstructionError::ExecutableAccountNotRentExempt)
            }
            "UnsupportedProgramId" => Ok(InstructionError::UnsupportedProgramId),
            "CallDepth" => Ok(InstructionError::CallDepth),
            "MissingAccount" => Ok(InstructionError::MissingAccount),
            "ReentrancyNotAllowed" => Ok(InstructionError::ReentrancyNotAllowed),
            "MaxSeedLengthExceeded" => Ok(InstructionError::MaxSeedLengthExceeded),
            "InvalidSeeds" => Ok(InstructionError::InvalidSeeds),
            "InvalidRealloc" => Ok(InstructionError::InvalidRealloc),
            "ComputationalBudgetExceeded" => Ok(InstructionError::ComputationalBudgetExceeded),
            "PrivilegeEscalation" => Ok(InstructionError::PrivilegeEscalation),
            "ProgramEnvironmentSetupFailure" => {
                Ok(InstructionError::ProgramEnvironmentSetupFailure)
            }
            "ProgramFailedToComplete" => Ok(InstructionError::ProgramFailedToComplete),
            "ProgramFailedToCompile" => Ok(InstructionError::ProgramFailedToCompile),
            "Immutable" => Ok(InstructionError::Immutable),
            "IncorrectAuthority" => Ok(InstructionError::IncorrectAuthority),
            "AccountNotRentExempt" => Ok(InstructionError::AccountNotRentExempt),
            "InvalidAccountOwner" => Ok(InstructionError::InvalidAccountOwner),
            "ArithmeticOverflow" => Ok(InstructionError::ArithmeticOverflow),
            "UnsupportedSysvar" => Ok(InstructionError::UnsupportedSysvar),
            "IllegalOwner" => Ok(InstructionError::IllegalOwner),
            "MaxAccountsDataAllocationsExceeded" => {
                Ok(InstructionError::MaxAccountsDataAllocationsExceeded)
            }
            "MaxAccountsExceeded" => Ok(InstructionError::MaxAccountsExceeded),
            "MaxInstructionTraceLengthExceeded" => {
                Ok(InstructionError::MaxInstructionTraceLengthExceeded)
            }
            "BuiltinProgramsMustConsumeComputeUnits" => {
                Ok(InstructionError::BuiltinProgramsMustConsumeComputeUnits)
            }
            other => bail!("unsupported RPC InstructionError variant '{other}'"),
        };
    }

    let obj = value
        .as_object()
        .with_context(|| format!("unexpected RPC InstructionError JSON: {value}"))?;
    if let Some(code) = obj.get("Custom").and_then(Value::as_u64) {
        return Ok(InstructionError::Custom(
            u32::try_from(code).context("Custom InstructionError overflows u32")?,
        ));
    }
    if let Some(msg) = obj.get("BorshIoError").and_then(Value::as_str) {
        return Ok(InstructionError::BorshIoError(msg.to_owned()));
    }
    bail!("unsupported RPC InstructionError object: {value}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reward_keeps_each_known_type() {
        // The validator writes these names (`solana_reward_info::RewardType`).
        for (name, expected) in [
            ("Fee", RewardType::Fee),
            ("Rent", RewardType::Rent),
            ("Staking", RewardType::Staking),
            ("Voting", RewardType::Voting),
            ("DeactivatedStake", RewardType::DeactivatedStake),
            ("VATDebit", RewardType::VatDebit),
        ] {
            let reward = convert_reward(
                serde_json::from_value(json!({
                    "pubkey": "Vote111111111111111111111111111111111111111",
                    "lamports": -5,
                    "postBalance": 7,
                    "rewardType": name,
                }))
                .unwrap(),
            );
            assert_eq!(reward.reward_type, expected as i32, "{name}");
        }
    }

    #[test]
    fn a_reward_keeps_both_commission_units() {
        let mut row = json!({
            "pubkey": "Vote111111111111111111111111111111111111111",
            "lamports": 2_500,
            "postBalance": 7_000_000,
            "rewardType": "Voting",
            "commission": 7,
        });
        let expected = Reward {
            pubkey: "Vote111111111111111111111111111111111111111".into(),
            lamports: 2_500,
            post_balance: 7_000_000,
            reward_type: RewardType::Voting as i32,
            commission: "7".into(),
            commission_bps: String::new(),
        };
        assert_eq!(
            convert_reward(serde_json::from_value(row.clone()).unwrap()),
            expected
        );

        row["commissionBps"] = json!(725);
        assert_eq!(
            convert_reward(serde_json::from_value(row).unwrap()),
            Reward {
                commission_bps: "725".into(),
                ..expected
            }
        );
    }
}
