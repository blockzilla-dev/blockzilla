//! Convert a native-bridge [`ArchiveBlockPayloadV1`] into a seekable
//! `BlockzillaGetBlockBundleV1`, PoH/shredding sidecar, and registry-eligible
//! pubkey counts matching `ledger-archive` identically.

use std::collections::HashMap;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_account_bridge_protocol::ArchiveBlockPayloadV1;
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash,
    ArchiveV2BlockAccessPubkey, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotRewards, ArchiveV2HotTxRow,
    ArchiveV2HotV0Message, ArchiveV2HotV1Message, BlockzillaGetBlockBlobEncoding,
    BlockzillaGetBlockBundleV1, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    compact_hot_instruction_data, is_compact_vote_instruction_data,
};
use blockzilla_compact::{
    CompactMessageHeader, CompactMetaV1, CompactPohEntry, CompactReward, CompactShredding,
    CompactTransactionConfig, OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
    compact_meta_from_proto,
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use blockzilla_registry::KeyIndex;
use blockzilla_solana_wire::confirmed_block::{
    Reward as ProtoReward, Rewards as ProtoRewards, TransactionStatusMeta as ProtoStatusMeta,
};
use blockzilla_solana_wire::versioned_transaction::{
    CompiledInstruction, VersionedMessage, VersionedTransactionReuse,
};
use prost::Message;
use sha2::{Digest, Sha256};

use crate::format::ChunkExtrasRecord;

pub const DEFAULT_ZSTD_LEVEL: i32 = 1;
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HOT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TRANSACTIONS: usize = 65_536;
const MAX_SIGNATURES_BYTES: usize = 8 * 1024 * 1024;
const MAX_LOCAL_REGISTRY_KEYS: usize = 65_536;

pub type PubkeyCounts = HashMap<[u8; 32], u32>;

#[derive(Clone, Debug)]
pub struct EncodedChunkBlock {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub hot: ArchiveV2HotBlockIndexRow,
    pub bundle_bytes: Vec<u8>,
    pub bundle_sha256: [u8; 32],
    pub extras: ChunkExtrasRecord,
    pub pubkey_counts: PubkeyCounts,
}

pub(crate) fn compute_budget_program_id() -> [u8; 32] {
    let bytes = bs58::decode("ComputeBudget111111111111111111111111111111")
        .into_vec()
        .expect("ComputeBudget program id is valid base58");
    bytes
        .as_slice()
        .try_into()
        .expect("ComputeBudget program id is 32 bytes")
}

pub(crate) struct OrderedRegistry {
    pub keys: Vec<[u8; 32]>,
    pub counts: Vec<u32>,
}

/// Deterministic frequency-sorted pubkey ordering matching `ledger-archive`.
pub(crate) fn ordered_registry(counts: PubkeyCounts) -> OrderedRegistry {
    let mut items: Vec<([u8; 32], u32)> = counts.into_iter().collect();
    items.sort_unstable_by(|(left_key, left_count), (right_key, right_count)| {
        right_count
            .cmp(left_count)
            .then_with(|| left_key.cmp(right_key))
    });
    let compute_budget = compute_budget_program_id();
    let mut keys = Vec::with_capacity(items.len() + 1);
    let mut counts_in_order = Vec::with_capacity(items.len() + 1);
    if !items.iter().any(|(key, _)| *key == compute_budget) {
        keys.push(compute_budget);
        counts_in_order.push(0);
    }
    for (key, count) in items {
        keys.push(key);
        counts_in_order.push(count);
    }
    OrderedRegistry {
        keys,
        counts: counts_in_order,
    }
}

/// Encode one validated [`ArchiveBlockPayloadV1`] into a `BlockzillaGetBlockBundleV1`
/// (with block-local pubkey IDs and inline recent blockhashes), its PoH + shredding
/// sidecar, and its registry-eligible pubkey counts.
pub fn encode_archive_payload(
    payload: &ArchiveBlockPayloadV1,
    zstd_level: i32,
) -> Result<EncodedChunkBlock> {
    payload
        .validate()
        .context("validate archive block payload")?;
    ensure!(
        payload.transactions.len() <= MAX_TRANSACTIONS,
        "slot {} has {} transactions, limit is {MAX_TRANSACTIONS}",
        payload.slot,
        payload.transactions.len()
    );

    let rewards_proto = ProtoRewards::decode(payload.rewards_proto.as_slice())
        .with_context(|| format!("decode block rewards protobuf for slot {}", payload.slot))?;

    let mut tx_reuse = VersionedTransactionReuse::default();
    let mut decoded_statuses = Vec::with_capacity(payload.transactions.len());
    let mut counts = PubkeyCounts::new();
    let mut total_signatures = 0usize;

    for (tx_index, tx) in payload.transactions.iter().enumerate() {
        let parsed = tx_reuse
            .deserialize_transaction(&tx.wire_bytes)
            .map_err(|err| {
                anyhow::anyhow!("decode tx {tx_index} in slot {}: {err}", payload.slot)
            })?;
        ensure!(
            parsed.signatures.len() <= usize::from(u8::MAX),
            "slot {} tx {tx_index} has more than 255 signatures",
            payload.slot
        );
        total_signatures = total_signatures
            .checked_add(parsed.signatures.len())
            .context("signature count overflows")?;
        count_message_keys(&parsed.message, &mut counts);
        tx_reuse.recycle_transaction(parsed);

        let status = ProtoStatusMeta::decode(tx.status_proto.as_slice()).with_context(|| {
            format!(
                "decode tx {tx_index} status protobuf in slot {}",
                payload.slot
            )
        })?;
        count_status_keys(&status, &mut counts)?;
        decoded_statuses.push(status);
    }

    ensure!(
        total_signatures <= MAX_SIGNATURES_BYTES / 64,
        "slot {} signatures exceed byte limit",
        payload.slot
    );

    let ordered = ordered_registry(counts.clone());
    ensure!(
        ordered.keys.len() <= MAX_LOCAL_REGISTRY_KEYS,
        "slot {} has {} local registry keys, limit is {MAX_LOCAL_REGISTRY_KEYS}",
        payload.slot,
        ordered.keys.len()
    );
    let key_index = KeyIndex::build_from_slice_low_memory(&ordered.keys);

    let mut rows = Vec::with_capacity(payload.transactions.len());
    let mut message_bytes = Vec::new();
    let mut metadata_bytes = Vec::new();
    let mut signatures = Vec::with_capacity(total_signatures * 64);
    let mut signature_counts = Vec::with_capacity(payload.transactions.len());

    for (tx_index, (tx, proto_status)) in payload
        .transactions
        .iter()
        .zip(decoded_statuses.iter())
        .enumerate()
    {
        let parsed = tx_reuse
            .deserialize_transaction(&tx.wire_bytes)
            .map_err(|err| {
                anyhow::anyhow!("decode tx {tx_index} in slot {}: {err}", payload.slot)
            })?;
        let sig_count = u8::try_from(parsed.signatures.len())
            .context("transaction has more than 255 signatures")?;
        signature_counts.push(sig_count);
        for sig in &parsed.signatures {
            signatures.extend_from_slice(*sig);
        }

        let (msg_payload, mut flags) = encode_message(&parsed.message, &key_index);
        tx_reuse.recycle_transaction(parsed);

        let compact_meta = compact_meta_from_proto(proto_status, &key_index)
            .with_context(|| format!("compact tx {tx_index} status in slot {}", payload.slot))?;
        flags |= metadata_flags(&compact_meta);

        let msg_encoded = wincode::config::serialize(&msg_payload, wincode_leb128_config())
            .context("serialize hot message")?;
        let meta_encoded = wincode::config::serialize(&compact_meta, wincode_leb128_config())
            .context("serialize hot metadata")?;

        let message_offset =
            u32::try_from(message_bytes.len()).context("message region exceeds u32")?;
        let message_len = u32::try_from(msg_encoded.len()).context("message exceeds u32")?;
        let metadata_offset =
            u32::try_from(metadata_bytes.len()).context("metadata region exceeds u32")?;
        let metadata_len = u32::try_from(meta_encoded.len()).context("metadata exceeds u32")?;
        message_bytes.extend_from_slice(&msg_encoded);
        metadata_bytes.extend_from_slice(&meta_encoded);

        rows.push(ArchiveV2HotTxRow {
            tx_index: u32::try_from(tx_index).context("tx_index exceeds u32")?,
            flags,
            message_offset,
            message_len,
            metadata_offset,
            metadata_len,
            signature_count: sig_count,
            reserved: [0; 3],
        });
    }

    ensure!(
        signatures.len() <= MAX_SIGNATURES_BYTES,
        "slot {} signatures exceed byte limit",
        payload.slot
    );

    let num_partitions = rewards_proto.num_partitions.map(|p| p.num_partitions);
    let rewards = if rewards_proto.rewards.is_empty() && num_partitions.is_none() {
        None
    } else {
        let decoded = rewards_proto
            .rewards
            .iter()
            .map(|reward| compact_proto_reward(reward, &key_index))
            .collect::<Result<Vec<_>>>()?;
        Some(ArchiveV2HotRewards {
            num_partitions,
            decoded,
        })
    };

    let hot_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: payload.slot,
            parent_slot: payload.parent_slot,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: payload.block_time,
            block_height: payload.block_height,
            rewards,
        },
        tx_count: u32::try_from(payload.transactions.len()).context("tx_count exceeds u32")?,
        tx_rows: rows,
        message_bytes,
        metadata_bytes,
        consensus_block_id: Some(payload.consensus_block_id),
        block_markers: payload.markers.clone(),
    };
    let uncompressed = wincode::config::serialize(&hot_blob, wincode_leb128_config())
        .context("serialize hot block blob")?;
    ensure!(
        uncompressed.len() <= MAX_HOT_BYTES,
        "slot {} hot block exceeds byte limit",
        payload.slot
    );
    let compressed = zstd::bulk::compress(&uncompressed, zstd_level)
        .with_context(|| format!("compress slot {} hot block", payload.slot))?;
    let uncompressed_len = u32::try_from(uncompressed.len()).context("hot block exceeds u32")?;
    let compressed_len = u32::try_from(compressed.len()).context("compressed block exceeds u32")?;

    let access = ArchiveV2BlockAccessBlob {
        version: blockzilla_archive_v2::WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: payload.blockhash,
        previous_blockhash: payload.previous_blockhash,
        signature_counts,
        signatures,
        pubkeys: ordered
            .keys
            .into_iter()
            .enumerate()
            .map(|(index, pubkey)| ArchiveV2BlockAccessPubkey {
                id: index as u32 + 1,
                pubkey,
            })
            .collect(),
        blockhashes: vec![
            ArchiveV2BlockAccessBlockhash {
                id: 0,
                blockhash: payload.previous_blockhash,
            },
            ArchiveV2BlockAccessBlockhash {
                id: 1,
                blockhash: payload.blockhash,
            },
        ],
        vote_hashes: Vec::new(),
    };
    debug_assert_eq!(access.version, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION);
    let access_bytes = wincode::config::serialize(&access, wincode_leb128_config())
        .context("serialize block access")?;
    ensure!(
        compressed.len().saturating_add(access_bytes.len()) <= MAX_BUNDLE_BYTES,
        "slot {} bundle exceeds byte limit",
        payload.slot
    );

    let bundle = BlockzillaGetBlockBundleV1 {
        version: 1,
        slot: payload.slot,
        hot_block_encoding: BlockzillaGetBlockBlobEncoding::ZstdWincode,
        hot_block: compressed,
        block_access_encoding: BlockzillaGetBlockBlobEncoding::Wincode,
        block_access: Some(access_bytes),
    };
    let bundle_bytes = wincode::config::serialize(&bundle, wincode_leb128_config())
        .context("serialize getBlock bundle")?;
    ensure!(
        bundle_bytes.len() <= MAX_BUNDLE_BYTES,
        "slot {} bundle exceeds byte limit",
        payload.slot
    );
    let bundle_sha256: [u8; 32] = Sha256::digest(&bundle_bytes).into();
    let signature_count = u32::try_from(total_signatures).context("signature_count exceeds u32")?;

    let hot = ArchiveV2HotBlockIndexRow {
        block_id: 1,
        slot: payload.slot,
        compressed_offset: 0,
        compressed_len,
        uncompressed_len,
        tx_count: u32::try_from(payload.transactions.len()).context("tx_count exceeds u32")?,
        first_tx_ordinal: 0,
        first_signature_ordinal: 0,
        signature_count,
    };

    let extras = ChunkExtrasRecord {
        slot: payload.slot,
        poh: payload
            .entries
            .iter()
            .map(|entry| CompactPohEntry {
                num_hashes: entry.num_hashes,
                hash: entry.hash,
                tx_count: entry.tx_count,
                signature_count: entry.signature_count,
            })
            .collect(),
        shredding: payload
            .shredding
            .iter()
            .map(|group| CompactShredding {
                entry_end_idx: group.entry_end_idx,
                shred_end_idx: group.shred_end_idx,
            })
            .collect(),
    };

    Ok(EncodedChunkBlock {
        slot: payload.slot,
        parent_slot: payload.parent_slot,
        blockhash: payload.blockhash,
        previous_blockhash: payload.previous_blockhash,
        block_time: payload.block_time,
        block_height: payload.block_height,
        hot,
        bundle_bytes,
        bundle_sha256,
        extras,
        pubkey_counts: counts,
    })
}

fn bump_key(counts: &mut PubkeyCounts, key: [u8; 32]) {
    let entry = counts.entry(key).or_insert(0);
    *entry = entry.saturating_add(1);
}

fn count_message_keys(message: &VersionedMessage<'_>, counts: &mut PubkeyCounts) {
    match message {
        VersionedMessage::Legacy(msg) => {
            for key in &msg.account_keys {
                bump_key(counts, **key);
            }
        }
        VersionedMessage::V0(msg) => {
            for key in &msg.account_keys {
                bump_key(counts, **key);
            }
            for lookup in &msg.address_table_lookups {
                bump_key(counts, *lookup.account_key);
            }
        }
        VersionedMessage::V1(msg) => {
            for key in &msg.account_keys {
                bump_key(counts, **key);
            }
        }
    }
}

fn count_status_keys(meta: &ProtoStatusMeta, counts: &mut PubkeyCounts) -> Result<()> {
    for raw in &meta.loaded_writable_addresses {
        bump_key(counts, copy32(raw, "loaded writable address")?);
    }
    for raw in &meta.loaded_readonly_addresses {
        bump_key(counts, copy32(raw, "loaded readonly address")?);
    }
    for tb in meta
        .pre_token_balances
        .iter()
        .chain(meta.post_token_balances.iter())
    {
        bump_key(counts, decode_bs58_key(&tb.mint, "token mint")?);
        if !tb.owner.is_empty() {
            bump_key(counts, decode_bs58_key(&tb.owner, "token owner")?);
        }
        if !tb.program_id.is_empty() {
            bump_key(counts, decode_bs58_key(&tb.program_id, "token program")?);
        }
    }
    for reward in &meta.rewards {
        bump_key(counts, decode_bs58_key(&reward.pubkey, "reward pubkey")?);
    }
    if !meta.return_data_none
        && let Some(rd) = &meta.return_data
    {
        bump_key(counts, copy32(&rd.program_id, "return_data program_id")?);
    }
    Ok(())
}

fn encode_message(
    message: &VersionedMessage<'_>,
    key_index: &KeyIndex,
) -> (ArchiveV2HotMessagePayload, u32) {
    match message {
        VersionedMessage::Legacy(msg) => {
            let (instructions, has_compact_vote) =
                map_instructions(&msg.instructions, &msg.account_keys);
            let flags = if has_compact_vote {
                ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
            } else {
                0
            };
            (
                ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                    header: CompactMessageHeader {
                        num_required_signatures: msg.header.num_required_signatures,
                        num_readonly_signed_accounts: msg.header.num_readonly_signed_accounts,
                        num_readonly_unsigned_accounts: msg.header.num_readonly_unsigned_accounts,
                    },
                    account_keys: msg
                        .account_keys
                        .iter()
                        .map(|k| key_index.compact(k))
                        .collect(),
                    recent_blockhash: OwnedCompactRecentBlockhash::Nonce(*msg.recent_blockhash),
                    instructions,
                }),
                flags,
            )
        }
        VersionedMessage::V0(msg) => {
            let (instructions, has_compact_vote) =
                map_instructions(&msg.instructions, &msg.account_keys);
            let mut flags = ARCHIVE_V2_TX_FLAG_MESSAGE_V0;
            if has_compact_vote {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
            }
            (
                ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                    header: CompactMessageHeader {
                        num_required_signatures: msg.header.num_required_signatures,
                        num_readonly_signed_accounts: msg.header.num_readonly_signed_accounts,
                        num_readonly_unsigned_accounts: msg.header.num_readonly_unsigned_accounts,
                    },
                    account_keys: msg
                        .account_keys
                        .iter()
                        .map(|k| key_index.compact(k))
                        .collect(),
                    recent_blockhash: OwnedCompactRecentBlockhash::Nonce(*msg.recent_blockhash),
                    instructions,
                    address_table_lookups: msg
                        .address_table_lookups
                        .iter()
                        .map(|lookup| OwnedCompactAddressTableLookup {
                            account_key: key_index.compact(lookup.account_key),
                            writable_indexes: lookup.writable_indexes.clone(),
                            readonly_indexes: lookup.readonly_indexes.clone(),
                        })
                        .collect(),
                }),
                flags,
            )
        }
        VersionedMessage::V1(msg) => {
            let (instructions, has_compact_vote) =
                map_instructions(&msg.instructions, &msg.account_keys);
            let flags = if has_compact_vote {
                ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
            } else {
                0
            };
            (
                ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
                    header: CompactMessageHeader {
                        num_required_signatures: msg.header.num_required_signatures,
                        num_readonly_signed_accounts: msg.header.num_readonly_signed_accounts,
                        num_readonly_unsigned_accounts: msg.header.num_readonly_unsigned_accounts,
                    },
                    config: CompactTransactionConfig {
                        priority_fee: msg.config.priority_fee,
                        compute_unit_limit: msg.config.compute_unit_limit,
                        loaded_accounts_data_size_limit: msg.config.loaded_accounts_data_size_limit,
                        heap_size: msg.config.heap_size,
                    },
                    account_keys: msg
                        .account_keys
                        .iter()
                        .map(|k| key_index.compact(k))
                        .collect(),
                    recent_blockhash: OwnedCompactRecentBlockhash::Nonce(*msg.recent_blockhash),
                    instructions,
                }),
                flags,
            )
        }
    }
}

fn map_instructions(
    instructions: &[CompiledInstruction],
    account_keys: &[&[u8; 32]],
) -> (Vec<ArchiveV2HotInstruction>, bool) {
    let mut has_compact_vote = false;
    let out = instructions
        .iter()
        .map(|ix| {
            let data = account_keys
                .get(usize::from(ix.program_id_index))
                .map(|prog_id| compact_hot_instruction_data(prog_id, &ix.data))
                .unwrap_or_else(|| ArchiveV2HotInstructionData::Raw(ix.data.clone()));
            if is_compact_vote_instruction_data(&data) {
                has_compact_vote = true;
            }
            ArchiveV2HotInstruction {
                program_id_index: ix.program_id_index,
                accounts: ix.accounts.clone(),
                data,
            }
        })
        .collect();
    (out, has_compact_vote)
}

fn metadata_flags(meta: &CompactMetaV1) -> u32 {
    let mut flags = ARCHIVE_V2_TX_FLAG_HAS_METADATA;
    if meta.err.is_some() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
    }
    if meta.return_data.is_some() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA;
    }
    if meta.logs.is_some() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_LOGS;
    }
    if meta.inner_instructions.is_some() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
    }
    if !meta.pre_token_balances.is_empty() || !meta.post_token_balances.is_empty() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES;
    }
    if !meta.loaded_writable_addresses.is_empty() || !meta.loaded_readonly_addresses.is_empty() {
        flags |= ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES;
    }
    flags
}

fn compact_proto_reward(reward: &ProtoReward, key_index: &KeyIndex) -> Result<CompactReward> {
    let pubkey_bytes = decode_bs58_key(&reward.pubkey, "block reward pubkey")?;
    let commission = if reward.commission.is_empty() {
        None
    } else {
        Some(
            reward
                .commission
                .parse::<u8>()
                .with_context(|| format!("invalid reward commission '{}'", reward.commission))?,
        )
    };
    let commission_bps = if reward.commission_bps.is_empty() {
        None
    } else {
        Some(reward.commission_bps.parse::<u16>().with_context(|| {
            format!("invalid reward commission_bps '{}'", reward.commission_bps)
        })?)
    };
    Ok(CompactReward {
        pubkey: key_index.compact(&pubkey_bytes),
        lamports: reward.lamports,
        post_balance: reward.post_balance,
        reward_type: reward.reward_type,
        commission,
        commission_bps,
    })
}

fn decode_bs58_key(value: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = bs58::decode(value)
        .into_vec()
        .with_context(|| format!("decode base58 {label}"))?;
    copy32(&bytes, label)
}

fn copy32(bytes: &[u8], label: &str) -> Result<[u8; 32]> {
    if bytes.len() != 32 {
        bail!("{label} has {} bytes, expected 32", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Helper to remap a [`CompactPubkey`] using a block-local lookup table plus the
/// epoch-wide [`KeyIndex`].
pub(crate) fn remap_pubkey(
    pubkey: CompactPubkey,
    local_to_global: &[CompactPubkey],
    epoch_key_index: &KeyIndex,
) -> Result<CompactPubkey> {
    match pubkey {
        CompactPubkey::Id(local_id) => {
            let idx = usize::try_from(local_id.checked_sub(1).context("reserved pubkey ID 0")?)
                .context("pubkey ID overflows usize")?;
            local_to_global
                .get(idx)
                .copied()
                .with_context(|| format!("local pubkey ID {local_id} out of range"))
        }
        CompactPubkey::Raw(bytes) => Ok(epoch_key_index.compact(&bytes)),
    }
}
