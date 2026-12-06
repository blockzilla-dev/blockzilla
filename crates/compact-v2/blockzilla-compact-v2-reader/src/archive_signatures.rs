//! Full Ed25519 verification for admitted Archive V2 transaction messages.

use std::{
    collections::{HashMap, VecDeque},
    ops::Range,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ArchiveV2HotInstruction, ArchiveV2HotMessagePayload,
};
use blockzilla_compact::{CompactMessageHeader, OwnedCompactRecentBlockhash};
use blockzilla_primitives::CompactPubkey;
use serde::Serialize;
use thiserror::Error;

use crate::blockhash::blockhash_registry_offset;
use crate::{
    ArchiveReader, BlockhashResolver, BlockhashResolverError, BorrowedDecodedBlock,
    Error as ReaderError, OrderedParallelBlockConfig, PreviousBlockhashTail,
    PreviousBlockhashTailSchema, RangeSource, SourceError,
    archive_integrity::IntegrityReaderReport,
    manifest::SIGNATURES_FILE,
    parse_previous_blockhash_tail,
    signed_message::{
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, ResolvedAddressTableLookup,
        SignedInstructionCandidates, SignedMessageCandidates, SignedMessageError,
        SignedMessageVersion, SignedTransactionConfig, VoteHashRegistry, VoteHashResolver,
        reconstruct_instruction_data_candidates, select_signed_message_candidate_ed25519,
    },
};

const HASH_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const PREDECESSOR_TAIL_RECORDS: usize = 300;
const PREDECESSOR_TAIL_RECORD_BYTES: usize = 40;
const VOTE_HASH_RECORD_BYTES: usize = 65;
const DEFAULT_REGISTRY_CACHE_ENTRIES: usize = 16_384;
const MAX_SIGNATURE_BYTES_PER_BLOCK: usize = 256 << 20;
const MAX_TOTAL_WORKER_SIGNATURE_BYTES: usize = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveSignatureConfig {
    pub workers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveSignatureReport {
    pub blocks_verified: u64,
    pub transactions_verified: u64,
    pub signatures_verified: u64,
    pub reader: IntegrityReaderReport,
    pub elapsed_millis: u64,
    pub ed25519_signature_verification: &'static str,
    pub block_decode_worker_threads: usize,
    pub max_signature_bytes_per_block: usize,
    pub max_total_worker_signature_bytes: usize,
}

#[derive(Debug, Error)]
pub enum ArchiveSignatureError {
    #[error("Archive V2 reader error: {0}")]
    Reader(#[from] ReaderError),
    #[error("Archive V2 source error: {0}")]
    Source(#[from] SourceError),
    #[error("signed-message verification error: {0}")]
    SignedMessage(#[from] SignedMessageError),
    #[error("blockhash resolver error: {0}")]
    Blockhash(#[from] BlockhashResolverError),
    #[error("Archive V2 signature verification error: {0}")]
    Invalid(String),
}

pub type SignatureResult<T> = std::result::Result<T, ArchiveSignatureError>;

fn load_blockhash_resolver<S: RangeSource>(
    reader: &ArchiveReader<S>,
) -> SignatureResult<BlockhashResolver> {
    let current_size = reader
        .source()
        .size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?
        .ok_or_else(|| {
            ArchiveSignatureError::Invalid("blockhash registry is missing".to_owned())
        })?;
    if current_size % HASH_BYTES as u64 != 0 {
        return Err(ArchiveSignatureError::Invalid(format!(
            "blockhash registry size {current_size} is not a multiple of {HASH_BYTES}"
        )));
    }
    let maximum_records = reader.index().rows.len().checked_add(1).ok_or_else(|| {
        ArchiveSignatureError::Invalid("blockhash registry bound overflow".to_owned())
    })?;
    let maximum_bytes = maximum_records.checked_mul(HASH_BYTES).ok_or_else(|| {
        ArchiveSignatureError::Invalid("blockhash registry bound overflow".to_owned())
    })?;
    let current_size = usize::try_from(current_size).map_err(|_| {
        ArchiveSignatureError::Invalid("blockhash registry size exceeds address space".to_owned())
    })?;
    let registry_offset = blockhash_registry_offset(current_size, reader.index().rows.len())?;
    let current = reader
        .source()
        .read_all_bounded(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, maximum_bytes)?;

    let previous = if reader.epoch() == 0 || registry_offset == 1 {
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        }
    } else {
        let bytes = reader.source().read_all_bounded(
            ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
            PREDECESSOR_TAIL_RECORDS * PREDECESSOR_TAIL_RECORD_BYTES,
        )?;
        if bytes.len() != PREDECESSOR_TAIL_RECORDS * PREDECESSOR_TAIL_RECORD_BYTES {
            return Err(ArchiveSignatureError::Invalid(format!(
                "predecessor blockhash tail has {} bytes, expected {}",
                bytes.len(),
                PREDECESSOR_TAIL_RECORDS * PREDECESSOR_TAIL_RECORD_BYTES
            )));
        }
        parse_previous_blockhash_tail(&bytes, PreviousBlockhashTailSchema::CurrentHashAndSlot)?
    };
    BlockhashResolver::from_bytes(&current, previous).map_err(Into::into)
}

#[derive(Debug)]
struct SignatureWorker {
    registry: RegistryCache,
    signature_bytes: Vec<u8>,
    max_signature_bytes: usize,
}

impl SignatureWorker {
    fn new(max_signature_bytes: usize) -> Self {
        Self {
            registry: RegistryCache::new(DEFAULT_REGISTRY_CACHE_ENTRIES),
            signature_bytes: Vec::new(),
            max_signature_bytes,
        }
    }
}

#[derive(Debug)]
struct RegistryCache {
    capacity: usize,
    values: HashMap<u32, [u8; 32]>,
    order: VecDeque<u32>,
}

impl RegistryCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            values: HashMap::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
        }
    }

    fn resolve<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        reference: &CompactPubkey,
    ) -> SignatureResult<[u8; 32]> {
        let CompactPubkey::Id(id) = reference else {
            return reader.resolve_pubkey(reference).map_err(Into::into);
        };
        if let Some(value) = self.values.get(id) {
            return Ok(*value);
        }
        let value = reader.resolve_pubkey(reference)?;
        if self.capacity != 0 {
            if self.values.len() == self.capacity
                && let Some(evicted) = self.order.pop_front()
            {
                self.values.remove(&evicted);
            }
            self.values.insert(*id, value);
            self.order.push_back(*id);
        }
        Ok(value)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SignatureBlockReport {
    transactions_verified: u64,
    signatures_verified: u64,
}

/// Verify every required Ed25519 signature in one admitted Archive V2 epoch.
///
/// The first signer selects the unique exact message candidate. The verifier
/// then checks every required signer against those same bytes. Raw transaction
/// fallbacks and incomplete or invalid proofs are hard errors.
/// A successful result verifies the signatures, not source publication, and
/// retains the reader's existing source trust.
pub fn verify_archive_v2_signatures<S: RangeSource>(
    reader: &ArchiveReader<S>,
    config: ArchiveSignatureConfig,
) -> SignatureResult<ArchiveSignatureReport> {
    let started = Instant::now();
    if config.workers == 0 || config.workers > crate::MAX_ORDERED_PARALLEL_DECODE_WORKERS {
        return Err(ArchiveSignatureError::Invalid(format!(
            "signature workers must be in 1..={}",
            crate::MAX_ORDERED_PARALLEL_DECODE_WORKERS
        )));
    }
    if !reader.signatures_available() {
        return Err(ArchiveSignatureError::Invalid(
            "signatures.bin is required for Ed25519 verification".to_owned(),
        ));
    }
    let blockhashes = load_blockhash_resolver(reader)?;
    let vote_hashes = read_vote_hash_registry(reader)?;
    let retained_per_worker = (32 * 1024 * 1024)
        .min(crate::MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES / config.workers);
    let signature_bytes_per_worker =
        (MAX_TOTAL_WORKER_SIGNATURE_BYTES / config.workers).min(MAX_SIGNATURE_BYTES_PER_BLOCK);
    let mut totals = SignatureBlockReport::default();
    let stats = reader.process_borrowed_blocks_parallel_ordered(
        Range {
            start: 0,
            end: reader.index().rows.len(),
        },
        OrderedParallelBlockConfig {
            decode_workers: config.workers,
            compressed_buffer_count: config.workers.clamp(1, 3),
            max_blocks_per_batch: 1_024,
            uncompressed_batch_budget_bytes: 256 * 1024 * 1024,
            retained_decompressed_bytes_per_worker: retained_per_worker,
            discard_rewards: true,
            ..OrderedParallelBlockConfig::default()
        },
        |_| Ok(SignatureWorker::new(signature_bytes_per_worker)),
        |worker, sequence, block| {
            verify_signature_block(
                reader,
                &blockhashes,
                vote_hashes.as_ref(),
                worker,
                sequence,
                block,
            )
        },
        |_sequence, block| {
            totals.transactions_verified = totals
                .transactions_verified
                .checked_add(block.transactions_verified)
                .ok_or_else(|| {
                    ArchiveSignatureError::Invalid("verified transaction count overflow".to_owned())
                })?;
            totals.signatures_verified = totals
                .signatures_verified
                .checked_add(block.signatures_verified)
                .ok_or_else(|| {
                    ArchiveSignatureError::Invalid("verified signature count overflow".to_owned())
                })?;
            Ok(())
        },
    )?;
    Ok(ArchiveSignatureReport {
        blocks_verified: stats.block_count,
        transactions_verified: totals.transactions_verified,
        signatures_verified: totals.signatures_verified,
        reader: stats.into(),
        elapsed_millis: elapsed_millis(started.elapsed()),
        ed25519_signature_verification: "complete",
        block_decode_worker_threads: config.workers,
        max_signature_bytes_per_block: signature_bytes_per_worker,
        max_total_worker_signature_bytes: MAX_TOTAL_WORKER_SIGNATURE_BYTES,
    })
}

fn verify_signature_block<S: RangeSource>(
    reader: &ArchiveReader<S>,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    worker: &mut SignatureWorker,
    sequence: usize,
    block: BorrowedDecodedBlock<'_>,
) -> SignatureResult<SignatureBlockReport> {
    if block.index_row.block_id as usize != sequence
        || block.header().slot != block.index_row.slot
        || block.tx_count() != block.index_row.tx_count
        || block.tx_rows_len() != block.index_row.tx_count as usize
    {
        return Err(ArchiveSignatureError::Invalid(format!(
            "block {sequence} identity or transaction count differs from its index row"
        )));
    }
    let signature_len = usize::try_from(block.index_row.signature_count)
        .ok()
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or_else(|| {
            ArchiveSignatureError::Invalid(format!(
                "block {sequence} signature byte length overflow"
            ))
        })?;
    let admitted_from_rows = usize::try_from(block.index_row.tx_count)
        .ok()
        .and_then(|count| count.checked_mul(u8::MAX as usize))
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .unwrap_or(usize::MAX);
    let admitted = admitted_from_rows
        .min(MAX_SIGNATURE_BYTES_PER_BLOCK)
        .min(worker.max_signature_bytes);
    if signature_len > admitted {
        return Err(ArchiveSignatureError::Invalid(format!(
            "block {sequence} declares {signature_len} signature bytes, above admitted bound {admitted}"
        )));
    }
    let signature_offset = block
        .index_row
        .first_signature_ordinal
        .checked_mul(SIGNATURE_BYTES as u64)
        .ok_or_else(|| {
            ArchiveSignatureError::Invalid(format!(
                "block {sequence} signature byte offset overflow"
            ))
        })?;
    if signature_len == 0 {
        worker.signature_bytes.clear();
    } else {
        reader.source().read_range_into(
            SIGNATURES_FILE,
            signature_offset,
            signature_len,
            &mut worker.signature_bytes,
        )?;
    }

    let mut signature_cursor = 0usize;
    let mut report = SignatureBlockReport::default();
    for row in block.tx_rows() {
        let context = || {
            format!(
                "epoch {} slot {} transaction {}",
                reader.epoch(),
                block.index_row.slot,
                row.tx_index
            )
        };
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            return Err(ArchiveSignatureError::Invalid(format!(
                "{} is a raw transaction fallback",
                context()
            )));
        }
        let message_bytes = lane_region(
            block.message_bytes(),
            row.message_offset,
            row.message_len,
            "message",
            &context(),
        )?;
        let message = reader.decode_message(message_bytes).map_err(|error| {
            ArchiveSignatureError::Invalid(format!("decode {} message: {error}", context()))
        })?;
        let (header, _, _, _) = message_parts(&message);
        if row.signature_count != header.num_required_signatures {
            return Err(ArchiveSignatureError::Invalid(format!(
                "{} has {} sidecar signatures, but its message requires {}",
                context(),
                row.signature_count,
                header.num_required_signatures
            )));
        }
        let transaction_signature_len = usize::from(row.signature_count)
            .checked_mul(SIGNATURE_BYTES)
            .ok_or_else(|| {
                ArchiveSignatureError::Invalid(format!(
                    "{} signature byte length overflow",
                    context()
                ))
            })?;
        let signature_end = signature_cursor
            .checked_add(transaction_signature_len)
            .filter(|end| *end <= worker.signature_bytes.len())
            .ok_or_else(|| {
                ArchiveSignatureError::Invalid(format!(
                    "{} signature range exceeds its block sidecar range",
                    context()
                ))
            })?;
        let signatures = worker.signature_bytes[signature_cursor..signature_end]
            .chunks_exact(SIGNATURE_BYTES)
            .map(|bytes| bytes.try_into().expect("signature chunk is 64 bytes"))
            .collect::<Vec<[u8; 64]>>();
        verify_message(
            reader,
            &mut worker.registry,
            blockhashes,
            vote_hashes,
            &message,
            &signatures,
        )
        .map_err(|error| {
            ArchiveSignatureError::Invalid(format!("verify {}: {error}", context()))
        })?;
        signature_cursor = signature_end;
        report.transactions_verified =
            report.transactions_verified.checked_add(1).ok_or_else(|| {
                ArchiveSignatureError::Invalid(format!(
                    "block {sequence} verified transaction count overflow"
                ))
            })?;
        report.signatures_verified = report
            .signatures_verified
            .checked_add(u64::from(row.signature_count))
            .ok_or_else(|| {
                ArchiveSignatureError::Invalid(format!(
                    "block {sequence} verified signature count overflow"
                ))
            })?;
    }
    if signature_cursor != worker.signature_bytes.len() {
        return Err(ArchiveSignatureError::Invalid(format!(
            "block {sequence} transaction rows consume {signature_cursor} of {} signature bytes",
            worker.signature_bytes.len()
        )));
    }
    Ok(report)
}

fn verify_message<S: RangeSource>(
    reader: &ArchiveReader<S>,
    registry: &mut RegistryCache,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    payload: &ArchiveV2HotMessagePayload,
    signatures: &[[u8; 64]],
) -> SignatureResult<()> {
    let (header, account_keys, recent_blockhash, instructions) = message_parts(payload);
    let static_account_keys = account_keys
        .iter()
        .map(|reference| registry.resolve(reader, reference))
        .collect::<SignatureResult<Vec<_>>>()?;
    let recent_blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Id(id) => blockhashes.resolve(*id)?,
        OwnedCompactRecentBlockhash::Nonce(hash) => *hash,
    };
    let instruction_candidates = instructions
        .iter()
        .map(|instruction| {
            reconstruct_instruction_data_candidates(
                &instruction.data,
                vote_hashes.map(|resolver| resolver as &dyn VoteHashResolver),
            )
            .map(|candidates| (instruction, candidates))
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let candidate_views = instruction_candidates
        .iter()
        .map(|(instruction, candidates)| SignedInstructionCandidates {
            program_id_index: instruction.program_id_index,
            accounts: &instruction.accounts,
            data_candidates: candidates,
        })
        .collect::<Vec<_>>();
    let resolved_lookups = match payload {
        ArchiveV2HotMessagePayload::Legacy(_) | ArchiveV2HotMessagePayload::V1(_) => Vec::new(),
        ArchiveV2HotMessagePayload::V0(message) => message
            .address_table_lookups
            .iter()
            .map(|lookup| {
                registry
                    .resolve(reader, &lookup.account_key)
                    .map(|account_key| ResolvedAddressTableLookup {
                        account_key,
                        writable_indexes: &lookup.writable_indexes,
                        readonly_indexes: &lookup.readonly_indexes,
                    })
            })
            .collect::<SignatureResult<Vec<_>>>()?,
    };
    let version = match payload {
        ArchiveV2HotMessagePayload::Legacy(_) => SignedMessageVersion::Legacy,
        ArchiveV2HotMessagePayload::V0(_) => SignedMessageVersion::V0 {
            address_table_lookups: &resolved_lookups,
        },
        ArchiveV2HotMessagePayload::V1(message) => SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: message.config.priority_fee,
                compute_unit_limit: message.config.compute_unit_limit,
                loaded_accounts_data_size_limit: message.config.loaded_accounts_data_size_limit,
                heap_size: message.config.heap_size,
            },
        },
    };
    select_signed_message_candidate_ed25519(
        &SignedMessageCandidates {
            version,
            header: *header,
            static_account_keys: &static_account_keys,
            recent_blockhash,
            instructions: &candidate_views,
        },
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
        signatures,
    )?;
    Ok(())
}

fn message_parts(
    payload: &ArchiveV2HotMessagePayload,
) -> (
    &CompactMessageHeader,
    &[CompactPubkey],
    &OwnedCompactRecentBlockhash,
    &[ArchiveV2HotInstruction],
) {
    match payload {
        ArchiveV2HotMessagePayload::Legacy(message) => (
            &message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
        ),
        ArchiveV2HotMessagePayload::V0(message) => (
            &message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
        ),
        ArchiveV2HotMessagePayload::V1(message) => (
            &message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
        ),
    }
}

fn read_vote_hash_registry<S: RangeSource>(
    reader: &ArchiveReader<S>,
) -> SignatureResult<Option<VoteHashRegistry>> {
    let Some(binding_size) = reader.file_size(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE) else {
        return Ok(None);
    };
    let maximum = reader
        .index()
        .rows
        .len()
        .checked_mul(VOTE_HASH_RECORD_BYTES)
        .ok_or_else(|| {
            ArchiveSignatureError::Invalid("vote-hash registry bound overflow".to_owned())
        })?;
    let size = usize::try_from(binding_size).map_err(|_| {
        ArchiveSignatureError::Invalid("vote-hash registry exceeds address space".to_owned())
    })?;
    if size > maximum {
        return Err(ArchiveSignatureError::Invalid(format!(
            "vote-hash registry has {size} bytes, above the {maximum}-byte block bound"
        )));
    }
    let bytes = reader
        .source()
        .read_all_bounded(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, maximum)?;
    VoteHashRegistry::from_bytes(&bytes)
        .map(Some)
        .map_err(Into::into)
}

fn lane_region<'a>(
    lane: &'a [u8],
    offset: u32,
    length: u32,
    name: &'static str,
    transaction: &str,
) -> SignatureResult<&'a [u8]> {
    let start = usize::try_from(offset).map_err(|_| {
        ArchiveSignatureError::Invalid(format!("{transaction} {name} offset exceeds address space"))
    })?;
    let end = start
        .checked_add(usize::try_from(length).map_err(|_| {
            ArchiveSignatureError::Invalid(format!(
                "{transaction} {name} length exceeds address space"
            ))
        })?)
        .filter(|end| *end <= lane.len())
        .ok_or_else(|| {
            ArchiveSignatureError::Invalid(format!(
                "{transaction} {name} range {offset}+{length} exceeds {} bytes",
                lane.len()
            ))
        })?;
    if start == end {
        return Err(ArchiveSignatureError::Invalid(format!(
            "{transaction} has an empty {name} record"
        )));
    }
    Ok(&lane[start..end])
}

fn elapsed_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}
