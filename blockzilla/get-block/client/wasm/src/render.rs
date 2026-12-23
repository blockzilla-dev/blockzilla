//! Client-side Compact V2 hot-block decoder, canonical Solana wire serializer,
//! exact RPC JSON renderer, lazy single-tx extractor, and in-WASM transaction filter.
//!
//! ## No-Ed25519 Serving Invariant
//! Both the Cloudflare Worker and this client WASM crate omit `ed25519-dalek`. `VoteTowerSync` /
//! `VoteTowerSyncSwitch` instructions are reconstructed strictly in their canonical wire form,
//! giving 100% byte-exact signed wire parity across all mainnet V2 (`0..=1121`, with the two
//! historical votes in epochs 935 and 947 patched to verbatim `UnknownVote`) and Definitive V3.

#[allow(dead_code)]
#[path = "../../../../../crates/compact-v2/blockzilla-compact-v2-reader/src/signed_message_wire.rs"]
pub(crate) mod signed_message_wire;

use std::borrow::Cow;
use std::collections::HashSet;

use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash,
    ArchiveV2BlockAccessPubkey, ArchiveV2BlockAccessVoteHash,
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotRewards, ArchiveV2HotTxRow, ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef,
    ArchiveV2VoteLockoutOffset, ArchiveV3Frame0V6, V3KeySource, V6BlockContext, V6DirectCursor,
    V6DirectCursorMode, V6RewardsStream, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    decode_v3_tx_bundle_borrowed, decode_v6_frames_selective_into,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
    interleave_sigs_by_vote_bitmap,
    wire_decode::{MessageKind, MessageScratch, MetaScratch, ScratchIxData},
};
use blockzilla_compact::{
    CompactInstructionError, CompactLogStream, CompactReward, CompactTokenBalance,
    CompactTransactionError, LogEvent, OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{
    CompactPubkey, PubkeyResolver, StringTable, historical_source_wincode_leb128_config,
};
use blockzilla_program_logs::{self as program_logs, ProgramLog};
use serde::Deserialize;

use crate::json_writer::JsonByteWriter;
use signed_message_wire::{
    SignedInstruction, SignedMessage, SignedMessageError, SignedMessageVersion,
    SignedTransactionConfig, serialize_signed_message,
};

const SIGNATURE_BYTES: usize = 64;
const MAX_TRANSACTION_WIRE_BYTES: usize = 65_536;
const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V0_MESSAGE_VERSION: u8 = 0;

pub(crate) struct V6DirectBlock {
    pub(crate) f0: ArchiveV3Frame0V6,
    pub(crate) ctx: V6BlockContext,
    pub(crate) f1a_raw: Vec<u8>,
    pub(crate) f2_raw: Option<Vec<u8>>,
    pub(crate) f1b_raw: Vec<u8>,
    pub(crate) f3_raw: Option<Vec<u8>>,
    pub(crate) c_raw: Option<Vec<u8>>,
    pub(crate) include_votes: bool,
    pub(crate) has_vote_pubkeys: bool,
    pub(crate) has_reward_pubkeys: bool,
    pub(crate) discard_rewards: bool,
    pub(crate) packed_pubkeys: Vec<[u8; 32]>,
    pub(crate) main_signatures: Vec<u8>,
    pub(crate) vote_signatures: Vec<u8>,
}

pub(crate) struct OpenedBlock {
    pub(crate) slot: u64,
    pub(crate) uncompressed_len: usize,
    pub(crate) header: ArchiveV2HotBlockHeader,
    pub(crate) tx_count: u32,
    pub(crate) tx_rows: Vec<ArchiveV2HotTxRow>,
    pub(crate) sig_offsets: Vec<u32>,
    pub(crate) message_bytes: Vec<u8>,
    pub(crate) metadata_bytes: Vec<u8>,
    pub(crate) access: ArchiveV2BlockAccessBlob,
    pub(crate) v6_direct: Option<V6DirectBlock>,
}

impl OpenedBlock {
    #[allow(dead_code)]
    pub(crate) fn from_hot_blob(
        expected_slot: u64,
        uncompressed_len: usize,
        blob: ArchiveV2HotBlockBlob,
        access_bytes: &[u8],
    ) -> Result<Self, String> {
        Self::from_parts(
            expected_slot,
            uncompressed_len,
            blob.header,
            blob.tx_count,
            blob.tx_rows,
            blob.message_bytes,
            blob.metadata_bytes,
            access_bytes,
        )
    }

    pub(crate) fn from_hot_blob_with_access(
        expected_slot: u64,
        uncompressed_len: usize,
        blob: ArchiveV2HotBlockBlob,
        access: ArchiveV2BlockAccessBlob,
    ) -> Result<Self, String> {
        Self::from_parts_with_access(
            expected_slot,
            uncompressed_len,
            blob.header,
            blob.tx_count,
            blob.tx_rows,
            blob.message_bytes,
            blob.metadata_bytes,
            access,
        )
    }

    pub(crate) fn from_raw(
        expected_slot: u64,
        hot_uncompressed: Vec<u8>,
        access_bytes: &[u8],
    ) -> Result<Self, String> {
        let uncompressed_len = hot_uncompressed.len();
        let (header, tx_count, tx_rows, message_bytes, metadata_bytes) =
            match deserialize_archive_v2_hot_block_blob_borrowed_current(&hot_uncompressed) {
                Ok(borrowed) => {
                    let rows = borrowed.tx_rows().collect::<Vec<_>>();
                    let messages = borrowed.message_bytes.to_vec();
                    let metadata = borrowed.metadata_bytes.to_vec();
                    (borrowed.header, borrowed.tx_count, rows, messages, metadata)
                }
                Err(_) => {
                    let owned = deserialize_archive_v2_hot_block_blob(&hot_uncompressed)
                        .map_err(|err| format!("decode hot block: {err}"))?;
                    (
                        owned.header,
                        owned.tx_count,
                        owned.tx_rows,
                        owned.message_bytes,
                        owned.metadata_bytes,
                    )
                }
            };
        Self::from_parts(
            expected_slot,
            uncompressed_len,
            header,
            tx_count,
            tx_rows,
            message_bytes,
            metadata_bytes,
            access_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        expected_slot: u64,
        uncompressed_len: usize,
        header: ArchiveV2HotBlockHeader,
        tx_count: u32,
        tx_rows: Vec<ArchiveV2HotTxRow>,
        message_bytes: Vec<u8>,
        metadata_bytes: Vec<u8>,
        access_bytes: &[u8],
    ) -> Result<Self, String> {
        let mut access: ArchiveV2BlockAccessBlob =
            wincode::config::deserialize(access_bytes, historical_source_wincode_leb128_config())
                .map_err(|err| format!("decode block access: {err}"))?;
        if !access.pubkeys.windows(2).all(|w| w[0].id <= w[1].id) {
            access.pubkeys.sort_unstable_by_key(|e| e.id);
        }
        if !access.blockhashes.windows(2).all(|w| w[0].id <= w[1].id) {
            access.blockhashes.sort_unstable_by_key(|e| e.id);
        }
        if !access
            .vote_hashes
            .windows(2)
            .all(|w| w[0].block_id <= w[1].block_id)
        {
            access.vote_hashes.sort_unstable_by_key(|e| e.block_id);
        }
        Self::from_parts_with_access(
            expected_slot,
            uncompressed_len,
            header,
            tx_count,
            tx_rows,
            message_bytes,
            metadata_bytes,
            access,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_with_access(
        expected_slot: u64,
        uncompressed_len: usize,
        header: ArchiveV2HotBlockHeader,
        tx_count: u32,
        tx_rows: Vec<ArchiveV2HotTxRow>,
        message_bytes: Vec<u8>,
        metadata_bytes: Vec<u8>,
        access: ArchiveV2BlockAccessBlob,
    ) -> Result<Self, String> {
        if expected_slot != 0 && header.slot != expected_slot {
            return Err(format!(
                "block header slot {} differs from bundle slot {expected_slot}",
                header.slot
            ));
        }
        if tx_rows.len() != tx_count as usize {
            return Err(format!(
                "block tx_rows length {} differs from tx_count {tx_count}",
                tx_rows.len()
            ));
        }

        let mut sig_offsets = Vec::with_capacity(tx_rows.len());
        let mut sig_cursor = 0u32;
        for row in &tx_rows {
            sig_offsets.push(sig_cursor);
            sig_cursor = sig_cursor
                .checked_add(u32::from(row.signature_count))
                .ok_or_else(|| "signature ordinal overflow".to_string())?;
        }
        if (sig_cursor as usize)
            .checked_mul(SIGNATURE_BYTES)
            .is_none_or(|expected| expected != access.signatures.len())
        {
            return Err(format!(
                "access signature length {} does not match total signatures {sig_cursor}",
                access.signatures.len()
            ));
        }

        Ok(Self {
            slot: header.slot,
            uncompressed_len,
            header,
            tx_count,
            tx_rows,
            sig_offsets,
            message_bytes,
            metadata_bytes,
            access,
            v6_direct: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_v6_direct(
        expected_slot: u64,
        uncompressed_len: usize,
        blockhash: [u8; 32],
        previous_blockhash: [u8; 32],
        blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
        vote_hashes: Vec<ArchiveV2BlockAccessVoteHash>,
        v6: V6DirectBlock,
    ) -> Result<Self, String> {
        if expected_slot != 0 && v6.ctx.slot != expected_slot {
            return Err(format!(
                "block header slot {} differs from bundle slot {expected_slot}",
                v6.ctx.slot
            ));
        }
        let tx_count = if v6.include_votes {
            v6.f0.total_tx_count()
        } else {
            v6.f0.main_tx_count
        };
        let header = ArchiveV2HotBlockHeader {
            slot: v6.ctx.slot,
            parent_slot: v6.ctx.parent_slot,
            blockhash_id: v6.ctx.blockhash_id,
            previous_blockhash_id: v6.ctx.previous_blockhash_id,
            block_time: v6.ctx.block_time,
            block_height: v6.ctx.block_height,
            rewards: None,
        };
        let access = ArchiveV2BlockAccessBlob {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash,
            previous_blockhash,
            signature_counts: Vec::new(),
            signatures: Vec::new(),
            pubkeys: Vec::new(),
            blockhashes,
            vote_hashes,
        };
        Ok(Self {
            slot: v6.ctx.slot,
            uncompressed_len,
            header,
            tx_count,
            tx_rows: Vec::new(),
            sig_offsets: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            access,
            v6_direct: Some(v6),
        })
    }

    /// Lazily materialize `v6_direct` into `ArchiveV2HotBlockBlob` + sorted `access` when
    /// random-access single-tx (`render_tx_json`) or `filter_txs_json` is called.
    pub(crate) fn ensure_materialized(&mut self) -> Result<(), String> {
        let Some(v6) = self.v6_direct.take() else {
            return Ok(());
        };
        let k_main = v6.f0.main_pubkey_ids.len();
        let k_vote = if v6.has_vote_pubkeys {
            v6.f0.vote_only_pubkey_ids.len()
        } else {
            0
        };
        let tx_key_len = k_main + if v6.include_votes { k_vote } else { 0 };
        let mut blob = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 0,
                parent_slot: 0,
                blockhash_id: 0,
                previous_blockhash_id: 0,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 0,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        };
        crate::with_v6_scratch(|scratch| {
            decode_v6_frames_selective_into(
                &v6.f0,
                v6.ctx,
                &v6.f1a_raw,
                v6.f2_raw.as_deref(),
                &v6.f1b_raw,
                v6.f3_raw.as_deref(),
                v6.c_raw.as_deref(),
                v6.include_votes,
                v6.discard_rewards,
                Some(V3KeySource::Frame0Resolved(
                    &v6.packed_pubkeys[..tx_key_len],
                )),
                scratch,
                &mut blob,
            )
        })?;
        let mut pubkeys = Vec::with_capacity(v6.packed_pubkeys.len());
        let mut off = 0usize;
        for &id in &v6.f0.main_pubkey_ids {
            pubkeys.push(ArchiveV2BlockAccessPubkey {
                id,
                pubkey: v6.packed_pubkeys[off],
            });
            off += 1;
        }
        if v6.has_vote_pubkeys {
            for &id in &v6.f0.vote_only_pubkey_ids {
                pubkeys.push(ArchiveV2BlockAccessPubkey {
                    id,
                    pubkey: v6.packed_pubkeys[off],
                });
                off += 1;
            }
        }
        if v6.has_reward_pubkeys {
            for &id in &v6.f0.reward_only_pubkey_ids {
                pubkeys.push(ArchiveV2BlockAccessPubkey {
                    id,
                    pubkey: v6.packed_pubkeys[off],
                });
                off += 1;
            }
        }
        pubkeys.sort_unstable_by_key(|e| e.id);
        let (signature_counts, signatures) = if v6.include_votes && v6.f0.has_vote_lane() {
            let mut interleaved =
                Vec::with_capacity(v6.main_signatures.len() + v6.vote_signatures.len());
            interleave_sigs_by_vote_bitmap(
                &v6.main_signatures,
                &v6.vote_signatures,
                &v6.f0,
                &mut interleaved,
            )?;
            (v6.f0.all_sig_counts_interleaved(), interleaved)
        } else {
            (v6.f0.main_sig_counts.clone(), v6.main_signatures)
        };
        let mut sig_offsets = Vec::with_capacity(blob.tx_rows.len());
        let mut sig_cursor = 0u32;
        for row in &blob.tx_rows {
            sig_offsets.push(sig_cursor);
            sig_cursor = sig_cursor
                .checked_add(u32::from(row.signature_count))
                .ok_or_else(|| "signature ordinal overflow".to_string())?;
        }
        self.header = blob.header;
        self.tx_count = blob.tx_count;
        self.tx_rows = blob.tx_rows;
        self.sig_offsets = sig_offsets;
        self.message_bytes = blob.message_bytes;
        self.metadata_bytes = blob.metadata_bytes;
        self.access.pubkeys = pubkeys;
        self.access.signature_counts = signature_counts;
        self.access.signatures = signatures;
        Ok(())
    }

    #[inline]
    fn tx_signatures(&self, tx_index: usize) -> Result<&[u8], String> {
        let row = self
            .tx_rows
            .get(tx_index)
            .ok_or_else(|| format!("tx_index {tx_index} out of range"))?;
        let start = (self.sig_offsets[tx_index] as usize) * SIGNATURE_BYTES;
        let end = start + usize::from(row.signature_count) * SIGNATURE_BYTES;
        self.access
            .signatures
            .get(start..end)
            .ok_or_else(|| "signature window out of bounds".to_string())
    }

    #[inline]
    fn tx_message_slice(&self, row: &ArchiveV2HotTxRow) -> Result<&[u8], String> {
        let start = row.message_offset as usize;
        let end = start
            .checked_add(row.message_len as usize)
            .ok_or_else(|| "message slice overflow".to_string())?;
        self.message_bytes
            .get(start..end)
            .ok_or_else(|| format!("message slice out of bounds for tx {}", row.tx_index))
    }

    #[inline]
    fn tx_metadata_slice(&self, row: &ArchiveV2HotTxRow) -> Result<&[u8], String> {
        let start = row.metadata_offset as usize;
        let end = start
            .checked_add(row.metadata_len as usize)
            .ok_or_else(|| "metadata slice overflow".to_string())?;
        self.metadata_bytes
            .get(start..end)
            .ok_or_else(|| format!("metadata slice out of bounds for tx {}", row.tx_index))
    }
}

#[derive(Clone, Copy)]
enum VoteHashKind {
    Bank,
    BlockId,
    Aux,
}

struct AccessResolver<'a> {
    access: &'a ArchiveV2BlockAccessBlob,
    v6_packed_pubkeys: Option<&'a [[u8; 32]]>,
    v6_k_main: usize,
    v6_k_vote: usize,
    v6_has_vote_pubkeys: bool,
    log_buf: String,
}

impl<'a> AccessResolver<'a> {
    fn new(access: &'a ArchiveV2BlockAccessBlob) -> Self {
        Self {
            access,
            v6_packed_pubkeys: None,
            v6_k_main: 0,
            v6_k_vote: 0,
            v6_has_vote_pubkeys: false,
            log_buf: String::new(),
        }
    }

    fn new_v6_direct(access: &'a ArchiveV2BlockAccessBlob, v6: &'a V6DirectBlock) -> Self {
        Self {
            access,
            v6_packed_pubkeys: Some(&v6.packed_pubkeys),
            v6_k_main: v6.f0.main_pubkey_ids.len(),
            v6_k_vote: v6.f0.vote_only_pubkey_ids.len(),
            v6_has_vote_pubkeys: v6.has_vote_pubkeys,
            log_buf: String::new(),
        }
    }

    #[inline]
    fn resolve_v6_local_id(&self, lid: u32) -> Option<[u8; 32]> {
        let pks = self.v6_packed_pubkeys?;
        let idx = lid.checked_sub(1)? as usize;
        if self.v6_has_vote_pubkeys || self.v6_k_vote == 0 {
            pks.get(idx).copied()
        } else if idx < self.v6_k_main {
            pks.get(idx).copied()
        } else if idx >= self.v6_k_main + self.v6_k_vote {
            pks.get(idx - self.v6_k_vote).copied()
        } else {
            None
        }
    }

    #[inline]
    fn resolve_pubkey_bytes(&self, key: CompactPubkey) -> Result<[u8; 32], String> {
        match key {
            CompactPubkey::Raw(bytes) => Ok(bytes),
            CompactPubkey::Id(id) => {
                if self.v6_packed_pubkeys.is_some() {
                    return self
                        .resolve_v6_local_id(id)
                        .ok_or_else(|| format!("missing v6 local pubkey id {id} in block access"));
                }
                self.access
                    .pubkeys
                    .binary_search_by_key(&id, |entry| entry.id)
                    .map(|idx| self.access.pubkeys[idx].pubkey)
                    .map_err(|_| format!("missing pubkey id {id} in block access"))
            }
        }
    }

    #[inline]
    fn resolve_log_pubkey_bytes<'b>(
        &self,
        key: CompactPubkey,
        buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> Result<&'b [u8], ()> {
        let raw = self.resolve_pubkey_bytes(key).map_err(|_| ())?;
        let len = five8::encode_32(&raw, buf) as usize;
        Ok(&buf[..len])
    }

    #[inline]
    fn resolve_recent_blockhash_bytes(
        &self,
        hash: &OwnedCompactRecentBlockhash,
    ) -> Result<[u8; 32], String> {
        match hash {
            OwnedCompactRecentBlockhash::Nonce(bytes) => Ok(*bytes),
            OwnedCompactRecentBlockhash::Id(id) => self
                .access
                .blockhashes
                .binary_search_by_key(id, |entry| entry.id)
                .map(|idx| self.access.blockhashes[idx].blockhash)
                .map_err(|_| format!("missing blockhash id {id} in block access")),
        }
    }

    #[inline]
    fn resolve_vote_hash_ref(
        &self,
        hash: ArchiveV2VoteHashRef,
        kind: VoteHashKind,
    ) -> Result<[u8; 32], String> {
        match hash {
            ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
            ArchiveV2VoteHashRef::Raw(bytes) => Ok(bytes),
            ArchiveV2VoteHashRef::Block(block_id) => {
                let idx = self
                    .access
                    .vote_hashes
                    .binary_search_by_key(&block_id, |entry| entry.block_id)
                    .map_err(|_| format!("missing vote hash block_id {block_id}"))?;
                let entry = &self.access.vote_hashes[idx];
                let opt = match kind {
                    VoteHashKind::Bank => entry.bank_hash,
                    VoteHashKind::BlockId => entry.block_id_hash,
                    // `X3`: fail closed consistently with Worker & rpc-render on switch_proof_hash referencing a block id.
                    VoteHashKind::Aux => {
                        return Err(format!(
                            "aux vote hash unexpectedly references block id {block_id}"
                        ));
                    }
                };
                opt.ok_or_else(|| format!("missing vote hash payload for block_id {block_id}"))
            }
        }
    }
}

impl PubkeyResolver for AccessResolver<'_> {
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if self.v6_packed_pubkeys.is_some() {
            return self.resolve_v6_local_id(id);
        }
        self.access
            .pubkeys
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
            .map(|idx| self.access.pubkeys[idx].pubkey)
    }
}

#[derive(Default)]
struct WireScratch {
    static_keys: Vec<[u8; 32]>,
    lookup_keys: Vec<[u8; 32]>,
    reconstructed_ix: Vec<u8>,
    wire_message: Vec<u8>,
    tx_wire: Vec<u8>,
}

#[inline]
fn rpc_block_time(value: Option<i64>) -> Option<i64> {
    value.filter(|v| *v != 0)
}

pub(crate) fn render_header_json(block: &OpenedBlock) -> Vec<u8> {
    let mut w = JsonByteWriter::with_capacity(512);
    w.raw(b"{\"slot\":");
    w.u64(block.slot);
    w.raw(b",\"parentSlot\":");
    w.u64(block.header.parent_slot);
    w.raw(b",\"blockhash\":");
    w.base58_32(&block.access.blockhash);
    w.raw(b",\"previousBlockhash\":");
    w.base58_32(&block.access.previous_blockhash);
    w.raw(b",\"blockTime\":");
    w.option_i64(rpc_block_time(block.header.block_time));
    w.raw(b",\"blockHeight\":");
    w.option_u64(block.header.block_height);
    w.raw(b",\"transactionCount\":");
    w.u64(u64::from(block.tx_count));
    w.raw(b",\"signatureCount\":");
    let sig_count = if let Some(v6) = block.v6_direct.as_ref() {
        (v6.main_signatures.len()
            + if v6.include_votes {
                v6.vote_signatures.len()
            } else {
                0
            })
            / SIGNATURE_BYTES
    } else {
        block.access.signatures.len() / SIGNATURE_BYTES
    };
    w.u64(sig_count as u64);
    w.raw(b",\"rewardCount\":");
    let reward_count = if let Some(v6) = block.v6_direct.as_ref() {
        if v6.discard_rewards || v6.ctx.rewards_kind == ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE {
            0u64
        } else if let Some(f2) = v6.f2_raw.as_deref() {
            V6RewardsStream::open(v6.ctx.rewards_kind, f2).map_or(0, |s| s.total_count as u64)
        } else {
            0u64
        }
    } else {
        block
            .header
            .rewards
            .as_ref()
            .map_or(0, |r| r.decoded.len() as u64)
    };
    w.u64(reward_count);
    w.raw(b",\"uncompressedBytes\":");
    w.u64(block.uncompressed_len as u64);
    w.raw(b"}");
    w.into_inner()
}

pub(crate) fn render_rpc_json(
    block: &OpenedBlock,
    include_rewards: bool,
    rpc_envelope: bool,
) -> Result<Vec<u8>, String> {
    if let Some(v6) = block.v6_direct.as_ref() {
        return render_rpc_json_v6_direct(block, v6, include_rewards, rpc_envelope);
    }
    let cap = block
        .uncompressed_len
        .saturating_mul(6)
        .max(4096)
        .min(32 * 1024 * 1024);
    let mut w = JsonByteWriter::with_capacity(cap);
    let mut resolver = AccessResolver::new(&block.access);

    if rpc_envelope {
        w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":");
    }
    write_block_header_fields(&mut w, block);
    if include_rewards {
        w.raw(b",\"rewards\":");
        write_block_rewards(&mut w, &resolver, block.header.rewards.as_ref())?;
        w.raw(b",\"numRewardPartitions\":");
        w.option_u64(
            block
                .header
                .rewards
                .as_ref()
                .and_then(|rewards| rewards.num_partitions),
        );
    }
    w.raw(b",\"transactions\":[");

    let mut scratch = WireScratch {
        static_keys: Vec::with_capacity(64),
        lookup_keys: Vec::with_capacity(8),
        reconstructed_ix: Vec::with_capacity(128),
        wire_message: Vec::with_capacity(1232),
        tx_wire: Vec::with_capacity(1536),
    };
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();

    for (index, row) in block.tx_rows.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        render_single_tx_base64_entry(
            &mut w,
            block,
            index,
            row,
            &mut resolver,
            &mut msg_scratch,
            &mut meta_scratch,
            &mut scratch,
            include_rewards,
        )?;
    }

    w.raw(b"]}");
    if rpc_envelope {
        w.raw(b",\"id\":1}");
    }
    Ok(w.into_inner())
}

/// Zero-materialization `BZV3 v6` RPC JSON renderer: streams `V6DirectCursor` directly into
/// `JsonByteWriter` with O(1) `packed_pubkeys[lid - 1]` lookups and zero intermediate Wincode blob.
fn render_rpc_json_v6_direct(
    block: &OpenedBlock,
    v6: &V6DirectBlock,
    include_rewards: bool,
    rpc_envelope: bool,
) -> Result<Vec<u8>, String> {
    let cap = block
        .uncompressed_len
        .saturating_mul(6)
        .max(4096)
        .min(32 * 1024 * 1024);
    let mut w = JsonByteWriter::with_capacity(cap);
    let mut resolver = AccessResolver::new_v6_direct(&block.access, v6);
    let k_main = v6.f0.main_pubkey_ids.len();
    let k_vote = if v6.include_votes && v6.has_vote_pubkeys {
        v6.f0.vote_only_pubkey_ids.len()
    } else {
        0
    };
    let tx_keys_slice = &v6.packed_pubkeys[..k_main + k_vote];
    let cursor_mode = if v6.include_votes {
        V6DirectCursorMode::Full
    } else {
        V6DirectCursorMode::NoVotes
    };

    crate::with_v6_scratch(|v6_scratch| -> Result<(), String> {
        let (mut cursor, rewards_stream) = V6DirectCursor::open(
            &v6.f0,
            v6.ctx.rewards_kind,
            cursor_mode,
            &v6.f1a_raw,
            v6.f2_raw.as_deref(),
            Some(&v6.f1b_raw),
            v6.f3_raw.as_deref(),
            v6.c_raw.as_deref(),
            Some(V3KeySource::Frame0Resolved(tx_keys_slice)),
            v6_scratch,
        )?;

        if rpc_envelope {
            w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":");
        }
        write_block_header_fields(&mut w, block);
        if include_rewards {
            w.raw(b",\"rewards\":");
            if !v6.discard_rewards
                && let Some(mut rstream) = rewards_stream
                && rstream.has_envelope()
            {
                w.raw(b"[");
                let mut first_r = true;
                while let Some(reward) = rstream.next_reward()? {
                    if !first_r {
                        w.raw(b",");
                    }
                    first_r = false;
                    write_one_compact_reward(&mut w, &resolver, &reward)?;
                }
                w.raw(b"]");
                w.raw(b",\"numRewardPartitions\":");
                w.option_u64(rstream.num_partitions);
            } else {
                w.raw(b"[],\"numRewardPartitions\":null");
            }
        }
        w.raw(b",\"transactions\":[");

        let mut wire_scratch = WireScratch {
            static_keys: Vec::with_capacity(64),
            lookup_keys: Vec::with_capacity(8),
            reconstructed_ix: Vec::with_capacity(128),
            wire_message: Vec::with_capacity(1232),
            tx_wire: Vec::with_capacity(1536),
        };
        let mut msg_scratch = MessageScratch::default();
        let mut meta_scratch = MetaScratch::default();
        let mut main_sig_off = 0usize;
        let mut vote_sig_off = 0usize;
        let mut emitted = 0usize;

        while let Some(tx_meta) = cursor.next_tx_into(&mut msg_scratch, &mut meta_scratch)? {
            if emitted != 0 {
                w.raw(b",");
            }
            emitted += 1;
            let required =
                fill_message_scratch_wire_bytes(&msg_scratch, &resolver, &mut wire_scratch)?;
            if required != tx_meta.sig_count {
                return Err(format!(
                    "transaction {} signature count differs from its message header",
                    tx_meta.block_tx_index
                ));
            }
            let sig_bytes = usize::from(required) * SIGNATURE_BYTES;
            let signatures = if tx_meta.is_vote_lane {
                let end = vote_sig_off + sig_bytes;
                let s = v6
                    .vote_signatures
                    .get(vote_sig_off..end)
                    .ok_or("v6 vote signature window out of bounds")?;
                vote_sig_off = end;
                s
            } else {
                let end = main_sig_off + sig_bytes;
                let s = v6
                    .main_signatures
                    .get(main_sig_off..end)
                    .ok_or("v6 main signature window out of bounds")?;
                main_sig_off = end;
                s
            };
            w.raw(b"{\"transaction\":[\"");
            write_transaction_base64(
                &mut w,
                signatures,
                required,
                &wire_scratch.wire_message,
                msg_scratch.kind == MessageKind::V1,
                &mut wire_scratch.tx_wire,
            )?;
            w.raw(b"\",\"base64\"],\"meta\":");
            if tx_meta.has_meta {
                stream_metadata_scratch_value(
                    &mut w,
                    &mut resolver,
                    &meta_scratch,
                    include_rewards,
                )?;
            } else {
                w.raw(b"null");
            }
            w.raw(b",\"version\":");
            write_message_version(&mut w, msg_scratch.kind);
            w.raw(b"}");
        }
        if main_sig_off != v6.main_signatures.len()
            || (v6.include_votes && vote_sig_off != v6.vote_signatures.len())
        {
            return Err("v6 direct signature window has trailing bytes".into());
        }
        w.raw(b"]}");
        if rpc_envelope {
            w.raw(b",\"id\":1}");
        }
        Ok(())
    })?;
    Ok(w.into_inner())
}

/// Render a single transaction lazily (`encoding_json = false` matches `getBlock` base64 entry;
/// `encoding_json = true` returns decoded `signatures`, `message`, `meta`, `version`).
pub(crate) fn render_tx_json(
    block: &OpenedBlock,
    tx_index: usize,
    encoding_json: bool,
    include_rewards: bool,
) -> Result<Vec<u8>, String> {
    let row = block.tx_rows.get(tx_index).ok_or_else(|| {
        format!(
            "tx_index {tx_index} out of range (tx_count={})",
            block.tx_count
        )
    })?;
    let mut w = JsonByteWriter::with_capacity(4096);
    let mut resolver = AccessResolver::new(&block.access);
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut scratch = WireScratch::default();

    if !encoding_json {
        render_single_tx_base64_entry(
            &mut w,
            block,
            tx_index,
            row,
            &mut resolver,
            &mut msg_scratch,
            &mut meta_scratch,
            &mut scratch,
            include_rewards,
        )?;
    } else {
        render_single_tx_decoded_entry(
            &mut w,
            block,
            tx_index,
            row,
            &mut resolver,
            &mut msg_scratch,
            &mut meta_scratch,
            &mut scratch.reconstructed_ix,
            include_rewards,
        )?;
    }
    Ok(w.into_inner())
}

/// Decode a V3 unresolved single-transaction bundle (`BZV3TX01` + inline flat `V3TxResolveInfo`)
/// directly into canonical Solana RPC `getTransaction` JSON bytes:
/// `{"slot":...,"blockTime":...,"transaction":...,"meta":...,"version":...}`.
pub(crate) fn render_v3_tx_bundle_json(
    bundle_bytes: &[u8],
    encoding_json: bool,
    include_rewards: bool,
) -> Result<Vec<u8>, String> {
    let tx = decode_v3_tx_bundle_borrowed(bundle_bytes)?;
    let resolve = tx
        .resolve_info
        .as_ref()
        .ok_or_else(|| "BZV3TX01 bundle lacks resolve_info required for decoding".to_string())?;

    let mut pubkeys = Vec::with_capacity(resolve.pubkey_count);
    for (idx, chunk) in resolve.pubkeys_raw.chunks_exact(32).enumerate() {
        pubkeys.push(ArchiveV2BlockAccessPubkey {
            id: (idx + 1) as u32,
            pubkey: chunk.try_into().unwrap(),
        });
    }
    let blockhashes = match resolve.recent_blockhash {
        Some(bh) => vec![ArchiveV2BlockAccessBlockhash {
            id: 1,
            blockhash: bh,
        }],
        None => Vec::new(),
    };
    let vote_hashes: Vec<ArchiveV2BlockAccessVoteHash> = resolve
        .vote_hashes
        .iter()
        .enumerate()
        .map(|(idx, vh)| ArchiveV2BlockAccessVoteHash {
            block_id: (idx + 1) as u32,
            bank_hash: vh.bank_hash,
            block_id_hash: vh.block_id_hash,
        })
        .collect();

    let access = ArchiveV2BlockAccessBlob {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: [0u8; 32],
        previous_blockhash: [0u8; 32],
        signature_counts: vec![tx.signature_count],
        signatures: tx.signatures.to_vec(),
        pubkeys,
        blockhashes,
        vote_hashes,
    };

    let mut row_flags = 0u32;
    if !tx.metadata_bytes.is_empty() {
        row_flags |= ARCHIVE_V2_TX_FLAG_HAS_METADATA;
    }
    if (tx.flags & blockzilla_archive_v2::V3_TX_FLAG_HAS_ERROR) != 0 {
        row_flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
    }
    let row = ArchiveV2HotTxRow {
        tx_index: tx.tx_index,
        flags: row_flags,
        message_offset: 0,
        message_len: tx.message_bytes.len() as u32,
        metadata_offset: 0,
        metadata_len: tx.metadata_bytes.len() as u32,
        signature_count: tx.signature_count,
        reserved: [0; 3],
    };
    let header = ArchiveV2HotBlockHeader {
        slot: tx.slot,
        parent_slot: 0,
        blockhash_id: 0,
        previous_blockhash_id: 0,
        block_time: tx.block_time,
        block_height: None,
        rewards: None,
    };
    let block = OpenedBlock::from_parts_with_access(
        tx.slot,
        tx.message_bytes.len() + tx.metadata_bytes.len(),
        header,
        1,
        vec![row],
        tx.message_bytes.to_vec(),
        tx.metadata_bytes.to_vec(),
        access,
    )?;

    let inner = render_tx_json(&block, 0, encoding_json, include_rewards)?;
    let tail = inner
        .strip_prefix(b"{")
        .ok_or_else(|| "internal error: tx JSON missing opening brace".to_string())?;
    let mut out = JsonByteWriter::with_capacity(64 + inner.len());
    out.raw(b"{\"slot\":");
    out.u64(tx.slot);
    out.raw(b",\"blockTime\":");
    match tx.block_time {
        Some(bt) => out.i64(bt),
        None => out.raw(b"null"),
    }
    out.raw(b",");
    out.raw(tail);
    Ok(out.into_inner())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FilterOptions {
    #[serde(default)]
    pub(crate) programs: Vec<String>,
    #[serde(default)]
    pub(crate) accounts: Vec<String>,
    #[serde(default)]
    pub(crate) successful_only: bool,
    #[serde(default)]
    pub(crate) include_meta: bool,
    #[serde(default)]
    pub(crate) include_rewards: bool,
    #[serde(default)]
    pub(crate) encoding: Option<String>,
}

/// Scan all transactions inside WASM and return ONLY matching transactions as JSON,
/// avoiding JS object allocation / `JSON.parse()` on non-matching transactions.
pub(crate) fn filter_txs_json(
    block: &OpenedBlock,
    options: &FilterOptions,
) -> Result<Vec<u8>, String> {
    let decode_filter_keys = |list: &[String]| -> Result<HashSet<[u8; 32]>, String> {
        let mut set = HashSet::with_capacity(list.len());
        for s in list {
            let mut out = [0u8; 32];
            five8::decode_32(s, &mut out)
                .map_err(|_| format!("invalid Base58 pubkey in filter: {s}"))?;
            set.insert(out);
        }
        Ok(set)
    };
    let program_filter = decode_filter_keys(&options.programs)?;
    let account_filter = decode_filter_keys(&options.accounts)?;
    let want_base64 = options.encoding.as_deref() == Some("base64");

    let mut w = JsonByteWriter::with_capacity(16 * 1024);
    let mut resolver = AccessResolver::new(&block.access);
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();
    let mut scratch = WireScratch::default();
    let mut all_keys_buf: Vec<[u8; 32]> = Vec::with_capacity(64);

    w.raw(b"[");
    let mut emitted = 0usize;

    for (index, row) in block.tx_rows.iter().enumerate() {
        if options.successful_only && (row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0 {
            continue;
        }
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            continue;
        }

        let msg_slice = block.tx_message_slice(row)?;
        msg_scratch.decode_current(msg_slice)?;

        let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0
            && (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) == 0;
        let need_meta = has_meta
            && (options.include_meta
                || options.successful_only
                || !program_filter.is_empty()
                || !account_filter.is_empty());
        if need_meta {
            let meta_slice = block.tx_metadata_slice(row)?;
            meta_scratch.decode_current(meta_slice)?;
            if options.successful_only && meta_scratch.err.is_some() {
                continue;
            }
        }

        if !program_filter.is_empty() || !account_filter.is_empty() {
            all_keys_buf.clear();
            for &k in &msg_scratch.account_keys {
                all_keys_buf.push(resolver.resolve_pubkey_bytes(k)?);
            }
            if need_meta {
                for &k in &meta_scratch.loaded_writable_addresses {
                    all_keys_buf.push(resolver.resolve_pubkey_bytes(k)?);
                }
                for &k in &meta_scratch.loaded_readonly_addresses {
                    all_keys_buf.push(resolver.resolve_pubkey_bytes(k)?);
                }
            }
            if !account_filter.is_empty()
                && !all_keys_buf.iter().any(|k| account_filter.contains(k))
            {
                continue;
            }
            if !program_filter.is_empty() {
                let top_match = msg_scratch.instructions.iter().any(|ix| {
                    all_keys_buf
                        .get(usize::from(ix.program_id_index))
                        .is_some_and(|pk| program_filter.contains(pk))
                });
                let inner_match = !top_match
                    && need_meta
                    && meta_scratch.has_inner_instructions
                    && meta_scratch.inner_ixs.iter().any(|ix| {
                        all_keys_buf
                            .get(ix.program_id_index as usize)
                            .is_some_and(|pk| program_filter.contains(pk))
                    });
                if !top_match && !inner_match {
                    continue;
                }
            }
        }

        if emitted > 0 {
            w.raw(b",");
        }
        emitted += 1;

        if want_base64 {
            let sigs = block.tx_signatures(index)?;
            let required = fill_message_scratch_wire_bytes(&msg_scratch, &resolver, &mut scratch)?;
            w.raw(b"{\"index\":");
            w.u64(index as u64);
            w.raw(b",\"transaction\":[\"");
            write_transaction_base64(
                &mut w,
                sigs,
                required,
                &scratch.wire_message,
                msg_scratch.kind == MessageKind::V1,
                &mut scratch.tx_wire,
            )?;
            w.raw(b"\",\"base64\"],\"meta\":");
            if options.include_meta && has_meta {
                if !need_meta {
                    meta_scratch.decode_current(block.tx_metadata_slice(row)?)?;
                }
                stream_metadata_scratch_value(
                    &mut w,
                    &mut resolver,
                    &meta_scratch,
                    options.include_rewards,
                )?;
            } else {
                w.raw(b"null");
            }
            w.raw(b",\"version\":");
            write_message_version(&mut w, msg_scratch.kind);
            w.raw(b"}");
        } else {
            let sigs = block.tx_signatures(index)?;
            w.raw(b"{\"index\":");
            w.u64(index as u64);
            w.raw(b",\"signatures\":");
            write_signatures_array(&mut w, sigs)?;
            w.raw(b",\"message\":");
            write_decoded_message(
                &mut w,
                &resolver,
                &msg_scratch,
                &mut scratch.reconstructed_ix,
            )?;
            w.raw(b",\"meta\":");
            if options.include_meta && has_meta {
                if !need_meta {
                    meta_scratch.decode_current(block.tx_metadata_slice(row)?)?;
                }
                stream_metadata_scratch_value(
                    &mut w,
                    &mut resolver,
                    &meta_scratch,
                    options.include_rewards,
                )?;
            } else {
                w.raw(b"null");
            }
            w.raw(b",\"version\":");
            write_message_version(&mut w, msg_scratch.kind);
            w.raw(b"}");
        }
    }

    w.raw(b"]");
    Ok(w.into_inner())
}

#[allow(clippy::too_many_arguments)]
fn render_single_tx_base64_entry<'a>(
    w: &mut JsonByteWriter,
    block: &'a OpenedBlock,
    index: usize,
    row: &ArchiveV2HotTxRow,
    resolver: &mut AccessResolver<'a>,
    msg_scratch: &mut MessageScratch<'a>,
    meta_scratch: &mut MetaScratch<'a>,
    scratch: &mut WireScratch,
    include_rewards: bool,
) -> Result<(), String> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has unsupported raw transaction",
            row.tx_index
        ));
    }
    let signatures = block.tx_signatures(index)?;
    let msg_slice = block.tx_message_slice(row)?;
    msg_scratch
        .decode_current(msg_slice)
        .map_err(|err| format!("decode message tx_index {}: {err}", row.tx_index))?;

    // Canonical wire reconstruction (no Ed25519 signature oracle; Canonical V3 invariant).
    let required = fill_message_scratch_wire_bytes(msg_scratch, resolver, scratch)?;
    if required != row.signature_count {
        return Err(format!(
            "transaction {} signature count differs from its message header",
            row.tx_index
        ));
    }
    w.raw(b"{\"transaction\":[\"");
    write_transaction_base64(
        w,
        signatures,
        required,
        &scratch.wire_message,
        msg_scratch.kind == MessageKind::V1,
        &mut scratch.tx_wire,
    )?;
    w.raw(b"\",\"base64\"],\"meta\":");
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
        w.raw(b"null");
    } else if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has unsupported raw execution metadata",
            row.tx_index
        ));
    } else {
        let meta_slice = block.tx_metadata_slice(row)?;
        meta_scratch
            .decode_current(meta_slice)
            .map_err(|err| format!("decode metadata tx_index {}: {err}", row.tx_index))?;
        stream_metadata_scratch_value(w, resolver, meta_scratch, include_rewards)?;
    }
    w.raw(b",\"version\":");
    write_message_version(w, msg_scratch.kind);
    w.raw(b"}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_single_tx_decoded_entry<'a>(
    w: &mut JsonByteWriter,
    block: &'a OpenedBlock,
    index: usize,
    row: &ArchiveV2HotTxRow,
    resolver: &mut AccessResolver<'a>,
    msg_scratch: &mut MessageScratch<'a>,
    meta_scratch: &mut MetaScratch<'a>,
    ix_scratch: &mut Vec<u8>,
    include_rewards: bool,
) -> Result<(), String> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has unsupported raw transaction",
            row.tx_index
        ));
    }
    let signatures = block.tx_signatures(index)?;
    let msg_slice = block.tx_message_slice(row)?;
    msg_scratch.decode_current(msg_slice)?;

    w.raw(b"{\"transaction\":{\"signatures\":");
    write_signatures_array(w, signatures)?;
    w.raw(b",\"message\":");
    write_decoded_message(w, resolver, msg_scratch, ix_scratch)?;
    w.raw(b"},\"meta\":");
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
        w.raw(b"null");
    } else if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has unsupported raw execution metadata",
            row.tx_index
        ));
    } else {
        let meta_slice = block.tx_metadata_slice(row)?;
        meta_scratch.decode_current(meta_slice)?;
        stream_metadata_scratch_value(w, resolver, meta_scratch, include_rewards)?;
    }
    w.raw(b",\"version\":");
    write_message_version(w, msg_scratch.kind);
    w.raw(b"}");
    Ok(())
}

fn write_signatures_array(w: &mut JsonByteWriter, signatures: &[u8]) -> Result<(), String> {
    w.raw(b"[");
    for (idx, sig) in signatures.chunks_exact(SIGNATURE_BYTES).enumerate() {
        if idx > 0 {
            w.raw(b",");
        }
        w.base58_64(sig.try_into().unwrap());
    }
    w.raw(b"]");
    Ok(())
}

fn write_decoded_message(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
    msg: &MessageScratch<'_>,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    w.raw(b"{\"header\":{\"numRequiredSignatures\":");
    w.u64(u64::from(msg.header.num_required_signatures));
    w.raw(b",\"numReadonlySignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_signed_accounts));
    w.raw(b",\"numReadonlyUnsignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_unsigned_accounts));
    w.raw(b"},\"accountKeys\":");
    write_compact_pubkey_array(w, resolver, &msg.account_keys)?;
    w.raw(b",\"recentBlockhash\":");
    let bh = resolver.resolve_recent_blockhash_bytes(&msg.recent_blockhash)?;
    w.base58_32(&bh);
    w.raw(b",\"instructions\":[");
    for (idx, ix) in msg.instructions.iter().enumerate() {
        if idx > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"programIdIndex\":");
        w.u64(u64::from(ix.program_id_index));
        w.raw(b",\"accounts\":");
        w.u8_array(ix.accounts);
        w.raw(b",\"data\":");
        let mut cb_buf = [0u8; 9];
        let data_slice: &[u8] = match &ix.data {
            ScratchIxData::Raw(b)
            | ScratchIxData::UnknownSystem(b)
            | ScratchIxData::UnknownVote(b) => b,
            ScratchIxData::ComputeBudget(cb) => encode_compute_budget_stack(cb, &mut cb_buf),
            other => {
                ix_scratch.clear();
                reconstruct_scratch_ix_data_into(other, &msg.lockouts, resolver, ix_scratch)?;
                ix_scratch.as_slice()
            }
        };
        w.quoted_base58_bytes(data_slice);
        w.raw(b",\"stackHeight\":null}");
    }
    w.raw(b"]");
    if msg.kind == MessageKind::V0 {
        w.raw(b",\"addressTableLookups\":[");
        for (idx, lookup) in msg.lookups.iter().enumerate() {
            if idx > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"accountKey\":");
            let pk = resolver.resolve_pubkey_bytes(lookup.account_key)?;
            w.base58_32(&pk);
            w.raw(b",\"writableIndexes\":");
            w.u8_array(lookup.writable_indexes);
            w.raw(b",\"readonlyIndexes\":");
            w.u8_array(lookup.readonly_indexes);
            w.raw(b"}");
        }
        w.raw(b"]");
    }
    w.raw(b"}");
    Ok(())
}

#[inline]
fn write_message_version(w: &mut JsonByteWriter, kind: MessageKind) {
    match kind {
        MessageKind::Legacy => w.raw(br#""legacy""#),
        MessageKind::V0 => w.raw(b"0"),
        MessageKind::V1 => w.raw(b"1"),
    }
}

fn write_block_header_fields(w: &mut JsonByteWriter, block: &OpenedBlock) {
    w.raw(b"{\"blockhash\":");
    w.base58_32(&block.access.blockhash);
    w.raw(b",\"previousBlockhash\":");
    w.base58_32(&block.access.previous_blockhash);
    w.raw(b",\"parentSlot\":");
    w.u64(block.header.parent_slot);
    w.raw(b",\"blockTime\":");
    w.option_i64(rpc_block_time(block.header.block_time));
    w.raw(b",\"blockHeight\":");
    w.option_u64(block.header.block_height);
}

fn write_block_rewards(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
    rewards: Option<&ArchiveV2HotRewards>,
) -> Result<(), String> {
    let Some(rewards) = rewards else {
        w.raw(b"[]");
        return Ok(());
    };
    write_compact_rewards(w, resolver, &rewards.decoded)
}

fn write_one_compact_reward(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
    reward: &CompactReward,
) -> Result<(), String> {
    w.raw(b"{\"pubkey\":");
    let pk = resolver.resolve_pubkey_bytes(reward.pubkey)?;
    w.base58_32(&pk);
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

fn write_compact_rewards(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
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
        write_one_compact_reward(w, resolver, reward)?;
    }
    w.raw(b"]");
    Ok(())
}

fn fill_message_scratch_wire_bytes(
    msg: &MessageScratch<'_>,
    resolver: &AccessResolver<'_>,
    scratch: &mut WireScratch,
) -> Result<u8, String> {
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
    cb: &ArchiveV2ComputeBudgetInstructionData,
    buf: &'a mut [u8; 9],
) -> &'a [u8] {
    use ArchiveV2ComputeBudgetInstructionData as Cb;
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
) -> Result<(), String> {
    if signatures.len() != usize::from(count) * SIGNATURE_BYTES {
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

fn reconstruct_scratch_ix_data_into(
    data: &ScratchIxData<'_>,
    all_lockouts: &[ArchiveV2VoteLockoutOffset],
    resolver: &AccessResolver<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match data {
        ScratchIxData::Raw(bytes)
        | ScratchIxData::UnknownSystem(bytes)
        | ScratchIxData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
            Ok(())
        }
        ScratchIxData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            out.extend_from_slice(encode_compute_budget_stack(value, &mut buf));
            Ok(())
        }
        ScratchIxData::System(value) => {
            system_instruction_bytes_into(value, out);
            Ok(())
        }
        ScratchIxData::VoteCompactUpdateVoteState(update) => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                12,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )
        }
        ScratchIxData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                13,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSync {
            update,
            block_id_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                14,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSyncSwitch {
            update,
            block_id_hash,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                15,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
    }
}

fn vote_update_parts_into(
    variant: u32,
    root: Option<u64>,
    lockout_offsets: &[ArchiveV2VoteLockoutOffset],
    hash: ArchiveV2VoteHashRef,
    timestamp: Option<i64>,
    resolver: &AccessResolver<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    out.extend_from_slice(&variant.to_le_bytes());
    out.extend_from_slice(&root.unwrap_or(u64::MAX).to_le_bytes());
    push_short_vec_len(out, lockout_offsets.len(), "vote lockouts").map_err(|e| e.to_string())?;
    for lockout in lockout_offsets {
        let mut value = lockout.offset;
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
        out.push(lockout.confirmation_count);
    }
    out.extend_from_slice(&resolver.resolve_vote_hash_ref(hash, VoteHashKind::Bank)?);
    match timestamp {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        None => out.push(0),
    }
    Ok(())
}

fn system_instruction_bytes_into(data: &ArchiveV2SystemInstructionData, out: &mut Vec<u8>) {
    use ArchiveV2SystemInstructionData as SystemIx;
    let push_seed = |out: &mut Vec<u8>, seed: &str| {
        out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
        out.extend_from_slice(seed.as_bytes());
    };
    match data {
        SystemIx::CreateAccount {
            lamports,
            space,
            owner,
        } => {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
        SystemIx::Assign { owner } => {
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(owner);
        }
        SystemIx::Transfer { lamports } => {
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
        }
        SystemIx::CreateAccountWithSeed {
            base,
            seed,
            lamports,
            space,
            owner,
        } => {
            out.extend_from_slice(&3u32.to_le_bytes());
            out.extend_from_slice(base);
            push_seed(out, seed);
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
        SystemIx::AdvanceNonceAccount => out.extend_from_slice(&4u32.to_le_bytes()),
        SystemIx::WithdrawNonceAccount { lamports } => {
            out.extend_from_slice(&5u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
        }
        SystemIx::InitializeNonceAccount { authority } => {
            out.extend_from_slice(&6u32.to_le_bytes());
            out.extend_from_slice(authority);
        }
        SystemIx::AuthorizeNonceAccount { authority } => {
            out.extend_from_slice(&7u32.to_le_bytes());
            out.extend_from_slice(authority);
        }
        SystemIx::Allocate { space } => {
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&space.to_le_bytes());
        }
        SystemIx::AllocateWithSeed {
            base,
            seed,
            space,
            owner,
        } => {
            out.extend_from_slice(&9u32.to_le_bytes());
            out.extend_from_slice(base);
            push_seed(out, seed);
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
        SystemIx::AssignWithSeed { base, seed, owner } => {
            out.extend_from_slice(&10u32.to_le_bytes());
            out.extend_from_slice(base);
            push_seed(out, seed);
            out.extend_from_slice(owner);
        }
        SystemIx::TransferWithSeed {
            lamports,
            from_seed,
            from_owner,
        } => {
            out.extend_from_slice(&11u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
            push_seed(out, from_seed);
            out.extend_from_slice(from_owner);
        }
        SystemIx::UpgradeNonceAccount => out.extend_from_slice(&12u32.to_le_bytes()),
        SystemIx::CreateAccountAllowPrefund {
            lamports,
            space,
            owner,
        } => {
            out.extend_from_slice(&13u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
    }
}

fn stream_metadata_scratch_value(
    w: &mut JsonByteWriter,
    resolver: &mut AccessResolver<'_>,
    meta: &MetaScratch<'_>,
    include_rewards: bool,
) -> Result<(), String> {
    let decoded_err = meta.err.as_ref();
    w.raw(b"{\"err\":");
    stream_optional_transaction_error(w, decoded_err)?;
    w.raw(b",\"status\":");
    stream_transaction_status(w, decoded_err)?;
    w.raw(b",\"fee\":");
    w.u64(meta.fee);
    w.raw(b",\"preBalances\":");
    w.u64_array(&meta.pre_balances);
    w.raw(b",\"postBalances\":");
    w.u64_array(&meta.post_balances);
    w.raw(b",\"preTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.pre_token_balances)?;
    w.raw(b",\"postTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.post_token_balances)?;
    w.raw(b",\"logMessages\":");
    stream_log_messages_value(w, resolver, meta.has_logs.then_some(&meta.logs))?;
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
        w.raw(b",\"returnData\":{\"programId\":");
        let pk = resolver.resolve_pubkey_bytes(program_id)?;
        w.base58_32(&pk);
        w.raw(b",\"data\":[\"");
        w.base64_bytes(data)?;
        w.raw(br#"","base64"]}"#);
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

fn write_compact_pubkey_array(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
    keys: &[CompactPubkey],
) -> Result<(), String> {
    if keys.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    w.raw(b"[");
    for (idx, &k) in keys.iter().enumerate() {
        if idx > 0 {
            w.raw(b",");
        }
        let raw = resolver.resolve_pubkey_bytes(k)?;
        w.base58_32(&raw);
    }
    w.raw(b"]");
    Ok(())
}

fn stream_token_balances_value(
    w: &mut JsonByteWriter,
    resolver: &AccessResolver<'_>,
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
            w.base58_32(&resolver.resolve_pubkey_bytes(mint)?);
        }
        if let Some(owner) = balance.owner {
            w.raw(b",\"owner\":");
            w.base58_32(&resolver.resolve_pubkey_bytes(owner)?);
        }
        if let Some(program_id) = balance.program_id {
            w.raw(b",\"programId\":");
            w.base58_32(&resolver.resolve_pubkey_bytes(program_id)?);
        }
        w.raw(b",\"uiTokenAmount\":");
        let mut buffer = itoa::Buffer::new();
        let digits = buffer.format(balance.amount).as_bytes();
        w.raw(b"{\"amount\":\"");
        w.raw(digits);
        w.raw(b"\",\"decimals\":");
        w.u64(u64::from(balance.decimals));
        w.raw(b",\"uiAmount\":");
        if balance.amount == 0 {
            w.raw(b"null");
        } else {
            w.json(&ui_amount_number(balance.amount, balance.decimals))?;
        }
        w.raw(b",\"uiAmountString\":");
        w.quoted_ui_amount(digits, balance.decimals);
        w.raw(b"}}");
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
fn ui_amount_number(amount: u64, decimals: u8) -> f64 {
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

fn stream_optional_transaction_error(
    w: &mut JsonByteWriter,
    err: Option<&CompactTransactionError>,
) -> Result<(), String> {
    if let Some(err) = err {
        stream_compact_transaction_error(w, err)
    } else {
        w.raw(b"null");
        Ok(())
    }
}

fn stream_transaction_status(
    w: &mut JsonByteWriter,
    err: Option<&CompactTransactionError>,
) -> Result<(), String> {
    if let Some(err) = err {
        w.raw(b"{\"Err\":");
        stream_compact_transaction_error(w, err)?;
        w.raw(b"}");
    } else {
        w.raw(br#"{"Ok":null}"#);
    }
    Ok(())
}

fn stream_compact_transaction_error(
    w: &mut JsonByteWriter,
    err: &CompactTransactionError,
) -> Result<(), String> {
    use CompactTransactionError as E;
    let raw: &[u8] = match err {
        E::AccountInUse => br#""AccountInUse""#,
        E::AccountLoadedTwice => br#""AccountLoadedTwice""#,
        E::AccountNotFound => br#""AccountNotFound""#,
        E::ProgramAccountNotFound => br#""ProgramAccountNotFound""#,
        E::InsufficientFundsForFee => br#""InsufficientFundsForFee""#,
        E::InvalidAccountForFee => br#""InvalidAccountForFee""#,
        E::AlreadyProcessed => br#""AlreadyProcessed""#,
        E::BlockhashNotFound => br#""BlockhashNotFound""#,
        E::InstructionError(index, err) => {
            w.raw(b"{\"InstructionError\":[");
            w.u64(u64::from(*index));
            w.raw(b",");
            stream_instruction_error(w, err)?;
            w.raw(b"]}");
            return Ok(());
        }
        E::CallChainTooDeep => br#""CallChainTooDeep""#,
        E::MissingSignatureForFee => br#""MissingSignatureForFee""#,
        E::InvalidAccountIndex => br#""InvalidAccountIndex""#,
        E::SignatureFailure => br#""SignatureFailure""#,
        E::InvalidProgramForExecution => br#""InvalidProgramForExecution""#,
        E::SanitizeFailure => br#""SanitizeFailure""#,
        E::ClusterMaintenance => br#""ClusterMaintenance""#,
        E::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        E::WouldExceedMaxBlockCostLimit => br#""WouldExceedMaxBlockCostLimit""#,
        E::UnsupportedVersion => br#""UnsupportedVersion""#,
        E::InvalidWritableAccount => br#""InvalidWritableAccount""#,
        E::WouldExceedMaxAccountCostLimit => br#""WouldExceedMaxAccountCostLimit""#,
        E::WouldExceedAccountDataBlockLimit => br#""WouldExceedAccountDataBlockLimit""#,
        E::TooManyAccountLocks => br#""TooManyAccountLocks""#,
        E::AddressLookupTableNotFound => br#""AddressLookupTableNotFound""#,
        E::InvalidAddressLookupTableOwner => br#""InvalidAddressLookupTableOwner""#,
        E::InvalidAddressLookupTableData => br#""InvalidAddressLookupTableData""#,
        E::InvalidAddressLookupTableIndex => br#""InvalidAddressLookupTableIndex""#,
        E::InvalidRentPayingAccount => br#""InvalidRentPayingAccount""#,
        E::WouldExceedMaxVoteCostLimit => br#""WouldExceedMaxVoteCostLimit""#,
        E::WouldExceedAccountDataTotalLimit => br#""WouldExceedAccountDataTotalLimit""#,
        E::DuplicateInstruction(index) => {
            w.raw(b"{\"DuplicateInstruction\":");
            w.u64(u64::from(*index));
            w.raw(b"}");
            return Ok(());
        }
        E::InsufficientFundsForRent { account_index } => {
            w.raw(b"{\"InsufficientFundsForRent\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        E::MaxLoadedAccountsDataSizeExceeded => br#""MaxLoadedAccountsDataSizeExceeded""#,
        E::InvalidLoadedAccountsDataSizeLimit => br#""InvalidLoadedAccountsDataSizeLimit""#,
        E::ResanitizationNeeded => br#""ResanitizationNeeded""#,
        E::ProgramExecutionTemporarilyRestricted { account_index } => {
            w.raw(b"{\"ProgramExecutionTemporarilyRestricted\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        E::UnbalancedTransaction => br#""UnbalancedTransaction""#,
        E::ProgramCacheHitMaxLimit => br#""ProgramCacheHitMaxLimit""#,
        E::CommitCancelled => br#""CommitCancelled""#,
    };
    w.raw(raw);
    Ok(())
}

fn stream_instruction_error(
    w: &mut JsonByteWriter,
    err: &CompactInstructionError,
) -> Result<(), String> {
    use CompactInstructionError as I;
    let raw: &[u8] = match err {
        I::GenericError => br#""GenericError""#,
        I::InvalidArgument => br#""InvalidArgument""#,
        I::InvalidInstructionData => br#""InvalidInstructionData""#,
        I::InvalidAccountData => br#""InvalidAccountData""#,
        I::AccountDataTooSmall => br#""AccountDataTooSmall""#,
        I::InsufficientFunds => br#""InsufficientFunds""#,
        I::IncorrectProgramId => br#""IncorrectProgramId""#,
        I::MissingRequiredSignature => br#""MissingRequiredSignature""#,
        I::AccountAlreadyInitialized => br#""AccountAlreadyInitialized""#,
        I::UninitializedAccount => br#""UninitializedAccount""#,
        I::UnbalancedInstruction => br#""UnbalancedInstruction""#,
        I::ModifiedProgramId => br#""ModifiedProgramId""#,
        I::ExternalAccountLamportSpend => br#""ExternalAccountLamportSpend""#,
        I::ExternalAccountDataModified => br#""ExternalAccountDataModified""#,
        I::ReadonlyLamportChange => br#""ReadonlyLamportChange""#,
        I::ReadonlyDataModified => br#""ReadonlyDataModified""#,
        I::DuplicateAccountIndex => br#""DuplicateAccountIndex""#,
        I::ExecutableModified => br#""ExecutableModified""#,
        I::RentEpochModified => br#""RentEpochModified""#,
        I::NotEnoughAccountKeys => br#""NotEnoughAccountKeys""#,
        I::AccountDataSizeChanged => br#""AccountDataSizeChanged""#,
        I::AccountNotExecutable => br#""AccountNotExecutable""#,
        I::AccountBorrowFailed => br#""AccountBorrowFailed""#,
        I::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        I::DuplicateAccountOutOfSync => br#""DuplicateAccountOutOfSync""#,
        I::Custom(code) => {
            w.raw(b"{\"Custom\":");
            w.u64(u64::from(*code));
            w.raw(b"}");
            return Ok(());
        }
        I::InvalidError => br#""InvalidError""#,
        I::ExecutableDataModified => br#""ExecutableDataModified""#,
        I::ExecutableLamportChange => br#""ExecutableLamportChange""#,
        I::ExecutableAccountNotRentExempt => br#""ExecutableAccountNotRentExempt""#,
        I::UnsupportedProgramId => br#""UnsupportedProgramId""#,
        I::CallDepth => br#""CallDepth""#,
        I::MissingAccount => br#""MissingAccount""#,
        I::ReentrancyNotAllowed => br#""ReentrancyNotAllowed""#,
        I::MaxSeedLengthExceeded => br#""MaxSeedLengthExceeded""#,
        I::InvalidSeeds => br#""InvalidSeeds""#,
        I::InvalidRealloc => br#""InvalidRealloc""#,
        I::ComputationalBudgetExceeded => br#""ComputationalBudgetExceeded""#,
        I::PrivilegeEscalation => br#""PrivilegeEscalation""#,
        I::ProgramEnvironmentSetupFailure => br#""ProgramEnvironmentSetupFailure""#,
        I::ProgramFailedToComplete => br#""ProgramFailedToComplete""#,
        I::ProgramFailedToCompile => br#""ProgramFailedToCompile""#,
        I::Immutable => br#""Immutable""#,
        I::IncorrectAuthority => br#""IncorrectAuthority""#,
        I::BorshIoError(_) => br#""BorshIoError""#,
        I::AccountNotRentExempt => br#""AccountNotRentExempt""#,
        I::InvalidAccountOwner => br#""InvalidAccountOwner""#,
        I::ArithmeticOverflow => br#""ArithmeticOverflow""#,
        I::UnsupportedSysvar => br#""UnsupportedSysvar""#,
        I::IllegalOwner => br#""IllegalOwner""#,
        I::MaxAccountsDataAllocationsExceeded => br#""MaxAccountsDataAllocationsExceeded""#,
        I::MaxAccountsExceeded => br#""MaxAccountsExceeded""#,
        I::MaxInstructionTraceLengthExceeded => br#""MaxInstructionTraceLengthExceeded""#,
        I::BuiltinProgramsMustConsumeComputeUnits => br#""BuiltinProgramsMustConsumeComputeUnits""#,
    };
    w.raw(raw);
    Ok(())
}

fn stream_log_messages_value(
    w: &mut JsonByteWriter,
    resolver: &mut AccessResolver<'_>,
    logs: Option<&CompactLogStream>,
) -> Result<(), String> {
    let Some(logs) = logs else {
        w.raw(b"null");
        return Ok(());
    };
    if logs.events.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    let mark = w.mark();
    w.raw(b"[");
    let st = &logs.strings;
    let dt = &logs.data;
    let mut raw_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let mut checked_nested_pubkeys = false;

    macro_rules! resolve_pk {
        ($key:expr) => {
            match resolver.resolve_log_pubkey_bytes($key, &mut raw_b58) {
                Ok(pk) => pk,
                Err(()) => {
                    w.rollback(mark);
                    w.raw(b"[]");
                    return Ok(());
                }
            }
        };
    }

    macro_rules! ensure_nested_pubkeys {
        () => {
            if !checked_nested_pubkeys {
                if logs
                    .try_for_each_pubkey(|key| key.resolve(&*resolver).ok_or(()).map(|_| ()))
                    .is_err()
                {
                    w.rollback(mark);
                    w.raw(b"[]");
                    return Ok(());
                }
                checked_nested_pubkeys = true;
            }
        };
    }

    for (index, event) in logs.events.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        match event {
            LogEvent::Invoke { program, depth } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" invoke [");
                if *depth < 10 {
                    w.buf.push(b'0' + *depth);
                } else {
                    w.u64(u64::from(*depth));
                }
                w.raw(b"]\"");
            }
            LogEvent::BpfInvoke { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Call BPF program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" compute units\"");
            }
            LogEvent::BpfConsumed { used, limit } => {
                w.raw(b"\"BPF program consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" units\"");
            }
            LogEvent::Success { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::BpfSuccess { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::Failure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::BpfFailure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid account data for instruction\"");
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid account data for instruction\"");
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid program argument\"");
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid program argument\"");
            }
            LogEvent::FailedToComplete { reason } => {
                w.raw(b"\"Program failed to complete: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::LogTruncated => w.raw(br#""Log truncated""#),
            LogEvent::StakeMergingAccounts => w.raw(br#""Merging stake accounts""#),
            LogEvent::LoaderUpgradedProgram { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Upgraded program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"Finalized account ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::ProgramLog(log) => match log {
                ProgramLog::Empty => w.raw(br#""Program log:""#),
                ProgramLog::Token(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Program log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let s = st.resolve(*id);
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    if scratch.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(&scratch);
                        w.raw(b"\"");
                    }
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramLogError { msg } => {
                w.raw(b"\"Program log: Error: ");
                w.write_json_escaped_inner(st.resolve(*msg));
                w.raw(b"\"");
            }
            LogEvent::ProgramIdLog { program, log } => match log {
                ProgramLog::Empty => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log:\"");
                }
                ProgramLog::Token(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let pk = resolve_pk!(*program);
                    let s = st.resolve(*id);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    let pk = match resolver.resolve_log_pubkey_bytes(*program, &mut raw_b58) {
                        Ok(pk) => pk,
                        Err(()) => {
                            resolver.log_buf = scratch;
                            w.rollback(mark);
                            w.raw(b"[]");
                            return Ok(());
                        }
                    };
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if scratch.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(&scratch);
                        w.raw(b"\"");
                    }
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramPlainLog(log) => match log {
                ProgramLog::Empty => w.raw(b"\"\""),
                ProgramLog::Token(t) => w.fast_json_str(t.as_str()),
                ProgramLog::Ata(t) => w.fast_json_str(t.as_str()),
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => w.fast_json_str(st.resolve(*id)),
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    w.fast_json_str(&scratch);
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramAccountNotWritable => w.raw(br#""Program account not writeable""#),
            LogEvent::ProgramNotUpgradeable => w.raw(br#""Program not upgradeable""#),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                w.raw(br#""Program and ProgramData account mismatch""#)
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                w.raw(br#""Program was extended in this block already""#)
            }
            LogEvent::CustomProgramError { code } => {
                w.raw(b"\"custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::Return { program, data } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program return: ");
                w.raw(pk);
                w.raw(b" ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Data { data } => {
                w.raw(b"\"Program data: ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Consumption { units } => {
                w.raw(b"\"Program consumption: ");
                w.u64(u64::from(*units));
                w.raw(b" units remaining\"");
            }
            LogEvent::CbRequestUnits { units } => {
                w.raw(b"\"Program ComputeBudget111111111111111111111111111111 request units ");
                w.u64(u64::from(*units));
                w.raw(b"\"");
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not deployed\"");
                } else {
                    w.raw(br#""Program is not deployed""#);
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not cached\"");
                } else {
                    w.raw(br#""Program is not cached""#);
                }
            }
            LogEvent::UnknownProgram { program } => {
                w.raw(b"\"Unknown program ");
                w.write_json_escaped_inner(st.resolve(*program));
                w.raw(b"\"");
            }
            LogEvent::UnknownAccount { account } => {
                w.raw(b"\"Instruction references an unknown account ");
                w.write_json_escaped_inner(st.resolve(*account));
                w.raw(b"\"");
            }
            LogEvent::VerifyEd25519 => w.raw(br#""VerifyEd25519""#),
            LogEvent::VerifySecp256k1 => w.raw(br#""VerifySecp256k1""#),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s writable privilege escalated\"");
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s signer privilege escalated\"");
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"failed to verify account ");
                w.raw(pk);
                w.raw(b" instruction spent from the balance of an account it does not own\"");
            }
            LogEvent::CloseContextState => w.raw(br#""CloseContextState""#),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                w.fast_json_str(st.resolve(*text));
            }
            LogEvent::ProgramIdMismatch => w.raw(br#""Program id mismatch""#),
            LogEvent::System(system_log) => {
                ensure_nested_pubkeys!();
                let mut scratch = std::mem::take(&mut resolver.log_buf);
                scratch.clear();
                system_log.write_to(st, &*resolver, &mut scratch);
                w.fast_json_str(&scratch);
                resolver.log_buf = scratch;
            }
        }
    }
    w.raw(b"]");
    Ok(())
}

fn write_program_log_with_resolver<R: PubkeyResolver + ?Sized>(
    log: &ProgramLog,
    resolver: &R,
    strings: &StringTable,
    out: &mut String,
) {
    // `X9`: delegate verbatim to `program_logs::write_program_log` without injecting extra quotes
    // around unquoted `MemoLenAndDebug` payloads.
    program_logs::write_program_log(log, resolver, strings, out);
}
