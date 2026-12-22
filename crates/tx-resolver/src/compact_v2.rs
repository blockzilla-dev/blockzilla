//! Local zero-hop Compact V2 archive resolver & signature scanner.

use crate::render::{
    GetTransactionOptions, ResolvedTransaction, TransactionEncoding, check_supported_version,
    message_version_number, render_resolved_transaction, write_resolved_transaction_json_bytes,
};
use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ArchiveV2HotMessagePayload, WincodeArchiveV2Block, WincodeArchiveV2Payload,
};
use blockzilla_compact::{CompactMetaV1, OwnedCompactMessage, OwnedCompactRecentBlockhash};
use blockzilla_compact_v2_reader::{
    ArchiveIdentity, ArchiveReader, BlockhashResolver,
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_OPTIONAL_OBJECTS,
    COMPACT_V2_REQUIRED_OBJECTS, CompactV2MessageSchema, CompactV2MetadataSchema, HashVerification,
    OpenOptions as ReaderOptions, PinnedLocalRangeSource, RangeSource,
    detect_compact_v2_message_schema, detect_compact_v2_metadata_schema,
    manifest::{BLOCKS_FILE, GENESIS_BIN_FILE, SIGNATURES_FILE},
    signed_message::{
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, ResolvedAddressTableLookup, SignedInstruction,
        SignedInstructionCandidates, SignedMessage, SignedMessageCandidates, SignedMessageVersion,
        SignedTransactionConfig, VoteHashRegistry, VoteHashResolver,
        reconstruct_instruction_data_candidates, select_signed_message_candidate_ed25519,
        serialize_signed_message,
    },
};
use blockzilla_primitives::{CompactPubkey, PubkeyResolver, wincode_leb128_config};
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tx_index::{
    IndexEntry, MemoryAddressTxStore, MessageHash32, Pubkey32, SHRED_CHUNK_SLOTS, SLOTS_PER_EPOCH,
    Signature64, SlotTxBatchPlan, SortedTxIndex, TX_INDEX_OVERFLOW_SENTINEL, TxLocator,
    TxSliceSpec, coalesce_signature_ranges, encode_tx_index_u16,
};

const MAX_DECODED_SINGLE_BLOCK_BYTES: usize = 64 * 1024 * 1024;

/// Contiguous byte arena holding directly-rendered JSON bytes for a batch of locators.
/// Avoids per-transaction `Vec<u8>` and `serde_json::Value` AST allocations.
#[derive(Debug, Default)]
pub struct ResolvedJsonBatch {
    pub buf: Vec<u8>,
    pub ranges: Vec<Option<(usize, usize)>>,
}

impl ResolvedJsonBatch {
    #[inline]
    pub fn slice(&self, idx: usize) -> Option<&[u8]> {
        self.ranges
            .get(idx)
            .copied()
            .flatten()
            .map(|(s, e)| &self.buf[s..e])
    }

    #[inline]
    pub fn found_count(&self) -> usize {
        self.ranges.iter().filter(|r| r.is_some()).count()
    }
}

#[derive(Default)]
struct ResolveScratch {
    static_keys: Vec<[u8; 32]>,
    loaded_writable: Vec<[u8; 32]>,
    loaded_readonly: Vec<[u8; 32]>,
}

#[inline]
fn sum_sig_counts(rows: &[blockzilla_archive_v2::ArchiveV2HotTxRow]) -> u64 {
    let mut c0 = 0u64;
    let mut c1 = 0u64;
    let mut c2 = 0u64;
    let mut c3 = 0u64;
    let chunks = rows.chunks_exact(4);
    let rem = chunks.remainder();
    for ch in chunks {
        c0 += u64::from(ch[0].signature_count);
        c1 += u64::from(ch[1].signature_count);
        c2 += u64::from(ch[2].signature_count);
        c3 += u64::from(ch[3].signature_count);
    }
    let mut total = (c0 + c1) + (c2 + c3);
    for r in rem {
        total += u64::from(r.signature_count);
    }
    total
}

struct EpochArchive {
    first_slot: u64,
    last_slot_exclusive: u64,
    reader: ArchiveReader<PinnedLocalRangeSource>,
    blockhash: BlockhashResolver,
    vote_hashes: Option<VoteHashRegistry>,
}

struct LazyEpochCache {
    max_cached: usize,
    clock: u64,
    entries: HashMap<u64, (Arc<EpochArchive>, u64)>,
}

impl Default for LazyEpochCache {
    fn default() -> Self {
        Self {
            max_cached: 4,
            clock: 0,
            entries: HashMap::new(),
        }
    }
}

struct InlinePubkeyResolver;
impl PubkeyResolver for InlinePubkeyResolver {
    fn resolve_pubkey(&self, _id: u32) -> Option<[u8; 32]> {
        None
    }
}

struct ReaderPubkeyResolver<'a, S: RangeSource>(&'a ArchiveReader<S>);
impl<S: RangeSource> PubkeyResolver for ReaderPubkeyResolver<'_, S> {
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        self.0.resolve_pubkey(&CompactPubkey::Id(id)).ok()
    }
}

/// Zero-hop local Compact V2 transaction resolver supporting full epoch directories,
/// lazy `--archive-root` loading, and single-block `.compact-v2.zst` fixtures.
#[derive(Default)]
pub struct LocalCompactV2Resolver {
    epochs: Vec<Arc<EpochArchive>>,
    single_blocks: Vec<WincodeArchiveV2Block>,
    archive_root: Option<PathBuf>,
    shred_root: Option<PathBuf>,
    lazy_cache: Mutex<LazyEpochCache>,
}

fn open_epoch_archive(epoch: u64, dir: &Path, fast_open: bool) -> Result<Arc<EpochArchive>> {
    let mut allowlist = COMPACT_V2_REQUIRED_OBJECTS.to_vec();
    allowlist.extend(COMPACT_V2_OPTIONAL_OBJECTS);
    allowlist.extend([
        GENESIS_BIN_FILE,
        COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE,
        COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    ]);
    let source = PinnedLocalRangeSource::new_anchored(dir, &allowlist)?;
    let message_schema = if source
        .size(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)?
        .is_some()
        || source
            .size(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)?
            .is_some()
    {
        detect_compact_v2_message_schema(&source, epoch, "mainnet-beta")?
    } else {
        CompactV2MessageSchema::Current
    };
    let metadata_schema = if source
        .size(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE)?
        .is_some()
    {
        detect_compact_v2_metadata_schema(&source)?
    } else {
        CompactV2MetadataSchema::CurrentTypedError
    };

    let first_slot = epoch * SLOTS_PER_EPOCH;
    let mut reader_opts = ReaderOptions::default();
    if fast_open {
        reader_opts.hash_verification = HashVerification::SizesOnly;
    }
    let reader = ArchiveReader::open_pinned_with_schemas(
        source,
        ArchiveIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch,
            generation_id: format!("epoch-{epoch}"),
            first_slot,
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        reader_opts,
        message_schema,
        metadata_schema,
    )?;
    let blockhash = reader.load_blockhash_resolver()?;
    let vote_hashes = reader.load_vote_hash_registry()?;

    Ok(Arc::new(EpochArchive {
        first_slot,
        last_slot_exclusive: first_slot + SLOTS_PER_EPOCH,
        reader,
        blockhash,
        vote_hashes,
    }))
}

impl LocalCompactV2Resolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_archive_root(&mut self, root: impl AsRef<Path>, max_cached_epochs: usize) {
        self.archive_root = Some(root.as_ref().to_path_buf());
        if let Ok(mut cache) = self.lazy_cache.lock() {
            cache.max_cached = max_cached_epochs.max(1);
            cache.entries.clear();
        }
    }

    /// Optional live `shred-compact-v2` root (`epoch-N/chunk-SSSSSSSSSSSS-EEEEEEEEEEEE`)
    /// used as a fallback when a slot's full epoch archive has not sealed yet.
    pub fn set_shred_root(&mut self, root: impl AsRef<Path>) {
        self.shred_root = Some(root.as_ref().to_path_buf());
    }

    fn shred_chunk_dir_for_slot(&self, slot: u64) -> Option<PathBuf> {
        let root = self.shred_root.as_ref()?;
        let ep = slot / SLOTS_PER_EPOCH;
        let span = u64::from(SHRED_CHUNK_SLOTS);
        let start = (slot / span) * span;
        let end = start + (span - 1);
        let dir = root
            .join(format!("epoch-{ep}"))
            .join(format!("chunk-{start:012}-{end:012}"));
        if dir.join(BLOCKS_FILE).exists() {
            Some(dir)
        } else {
            None
        }
    }

    pub fn add_epoch_archive(&mut self, epoch: u64, dir: impl AsRef<Path>) -> Result<()> {
        let archive = open_epoch_archive(epoch, dir.as_ref(), false)?;
        self.epochs.push(archive);
        Ok(())
    }

    pub fn add_single_block_zst(&mut self, path: impl AsRef<Path>) -> Result<u64> {
        let block = decode_single_block_zst(path)?;
        let slot = block.header.compact.slot;
        self.single_blocks.push(block);
        Ok(slot)
    }

    fn epoch_for_slot(&self, slot: u64) -> Result<Option<Arc<EpochArchive>>> {
        if let Some(epoch) = self
            .epochs
            .iter()
            .find(|e| slot >= e.first_slot && slot < e.last_slot_exclusive)
        {
            return Ok(Some(Arc::clone(epoch)));
        }
        let ep = slot / SLOTS_PER_EPOCH;
        if let Some(ref root) = self.archive_root {
            {
                let mut cache = self
                    .lazy_cache
                    .lock()
                    .map_err(|_| anyhow::anyhow!("LocalCompactV2Resolver cache mutex poisoned"))?;
                let ts = cache.clock.wrapping_add(1);
                cache.clock = ts;
                if let Some((archive, last_used)) = cache.entries.get_mut(&ep) {
                    *last_used = ts;
                    return Ok(Some(Arc::clone(archive)));
                }
            }
            let dir = root.join(format!("epoch-{ep}"));
            if dir.join(BLOCKS_FILE).exists() {
                let opened = open_epoch_archive(ep, &dir, true)?;
                let mut cache = self
                    .lazy_cache
                    .lock()
                    .map_err(|_| anyhow::anyhow!("LocalCompactV2Resolver cache mutex poisoned"))?;
                let ts = cache.clock.wrapping_add(1);
                cache.clock = ts;
                if let Some((existing, last_used)) = cache.entries.get_mut(&ep) {
                    *last_used = ts;
                    return Ok(Some(Arc::clone(existing)));
                }
                if cache.entries.len() >= cache.max_cached
                    && let Some(evict_ep) = cache
                        .entries
                        .iter()
                        .min_by_key(|&(_, &(_, used))| used)
                        .map(|(&k, _)| k)
                {
                    cache.entries.remove(&evict_ep);
                }
                cache.entries.insert(ep, (Arc::clone(&opened), ts));
                return Ok(Some(opened));
            }
            // `I8`: Fail closed with an explicit error instead of silently returning `Ok(None)`
            // (`result: null`) if the epoch folder contains Definitive V3 files (`slot_offsets.bin`
            // / `blocks.zstd` / `blocks-000.zstd`) that this V2-only resolver cannot read yet.
            // The transaction server sends this text to its clients, so it has no local path.
            if dir.join("slot_offsets.bin").exists()
                || dir.join("blocks.zstd").exists()
                || dir.join("blocks-000.zstd").exists()
            {
                anyhow::bail!(
                    "epoch-{ep} uses Definitive V3 layout (slot_offsets.bin / blocks*.zstd), which this V2-only tx-resolver does not support; keep V3 epochs in a separate directory until tx-resolver is upgraded"
                );
            }
        }
        if let Some(chunk_dir) = self.shred_chunk_dir_for_slot(slot) {
            return Ok(Some(open_epoch_archive(ep, &chunk_dir, true)?));
        }
        Ok(None)
    }

    pub fn covers_slot(&self, slot: u64) -> bool {
        if self
            .single_blocks
            .iter()
            .any(|b| b.header.compact.slot == slot)
            || self
                .epochs
                .iter()
                .any(|e| slot >= e.first_slot && slot < e.last_slot_exclusive)
        {
            return true;
        }
        if let Some(ref root) = self.archive_root {
            let ep = slot / SLOTS_PER_EPOCH;
            if root.join(format!("epoch-{ep}")).join(BLOCKS_FILE).exists() {
                return true;
            }
        }
        self.shred_chunk_dir_for_slot(slot).is_some()
    }

    /// Zero-hop resolve by `(slot, tx_index)` and verify exact 64-byte signature BEFORE decoding message/metadata.
    pub fn resolve_by_signature(
        &self,
        slot: u64,
        tx_index: u16,
        expected_sig: &Signature64,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        if let Some(block) = self
            .single_blocks
            .iter()
            .find(|b| b.header.compact.slot == slot)
        {
            return resolve_single_block_tx(block, tx_index, Some(expected_sig), None, opts);
        }

        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(None);
        };
        resolve_epoch_tx(&epoch, slot, tx_index, None, Some(expected_sig), None, opts)
    }

    /// Zero-hop resolve by `(slot, tx_index)` and verify exact 32-byte `message_hash`.
    pub fn resolve_by_message_hash(
        &self,
        slot: u64,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        self.resolve_by_message_hash_with_sig_ordinal(slot, tx_index, None, expected_msg_hash, opts)
    }

    /// Zero-hop resolve by `(slot, tx_index[, sig_ordinal])` and verify exact 32-byte `message_hash`.
    /// When `tx_index == TX_INDEX_OVERFLOW_SENTINEL` on a mega-block (`> 65535` txs), `sig_ordinal`
    /// jumps directly to the exact `tx_index >= 65535` without scanning messages.
    pub fn resolve_by_message_hash_with_sig_ordinal(
        &self,
        slot: u64,
        tx_index: u16,
        sig_ordinal: Option<u32>,
        expected_msg_hash: &MessageHash32,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        if let Some(block) = self
            .single_blocks
            .iter()
            .find(|b| b.header.compact.slot == slot)
        {
            return resolve_single_block_tx(block, tx_index, None, Some(expected_msg_hash), opts);
        }

        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(None);
        };
        resolve_epoch_tx(
            &epoch,
            slot,
            tx_index,
            sig_ordinal,
            None,
            Some(expected_msg_hash),
            opts,
        )
    }

    /// Resolve exact `u32` `tx_index` within `slot` from an epoch/chunk `sig_ordinal`
    /// (used when `BZTX02`'s compact `u16` `tx_index` hits `TX_INDEX_OVERFLOW_SENTINEL` on mega-blocks).
    pub fn resolve_tx_index_by_sig_ordinal(
        &self,
        slot: u64,
        sig_ordinal: u32,
    ) -> Result<Option<u32>> {
        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(None);
        };
        let Ok(row_idx) = epoch
            .reader
            .index()
            .rows
            .binary_search_by_key(&slot, |r| r.slot)
        else {
            return Ok(None);
        };
        let block = epoch.reader.read_block(row_idx)?;
        let target = u64::from(sig_ordinal);
        let mut ord = block.index_row.first_signature_ordinal;
        if target < ord {
            return Ok(None);
        }
        for (idx, row) in block.block.tx_rows.iter().enumerate() {
            if ord == target {
                return Ok(u32::try_from(idx).ok());
            }
            ord += u64::from(row.signature_count);
            if ord > target {
                break;
            }
        }
        Ok(None)
    }

    /// Direct O(1) finalized transaction fetch by canonical `TxLocator(slot, tx_index)`.
    /// Zero signature/message-hash index lookup and works seamlessly past `u16::MAX`.
    pub fn resolve_by_locator(
        &self,
        locator: TxLocator,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        let slot = locator.slot();
        let tx_idx = locator.tx_index() as usize;
        if let Some(block) = self
            .single_blocks
            .iter()
            .find(|b| b.header.compact.slot == slot)
        {
            return resolve_single_block_tx_at(block, tx_idx, None, None, opts);
        }
        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(None);
        };
        let Ok(row_idx) = epoch
            .reader
            .index()
            .rows
            .binary_search_by_key(&slot, |r| r.slot)
        else {
            return Ok(None);
        };
        let block = epoch.reader.read_block(row_idx)?;
        if tx_idx >= block.block.tx_rows.len() {
            return Ok(None);
        }
        let ordinal = block.index_row.first_signature_ordinal
            + sum_sig_counts(&block.block.tx_rows[..tx_idx]);
        resolve_epoch_block_tx_at(
            &epoch, &block, slot, tx_idx, ordinal, None, None, None, None, None, opts,
        )
    }

    /// Zero-AST direct JSON byte fetch by canonical `TxLocator(slot, tx_index)`.
    /// Streams canonical Solana RPC JSON straight into one `Vec<u8>` without building a
    /// `serde_json::Value` tree, and skips wire message serialization + SHA-256 hashing when
    /// `opts.encoding == TransactionEncoding::Json`.
    pub fn resolve_by_locator_json_bytes(
        &self,
        locator: TxLocator,
        opts: GetTransactionOptions,
    ) -> Result<Option<Vec<u8>>> {
        let slot = locator.slot();
        let tx_idx = locator.tx_index() as usize;
        let mut scratch = ResolveScratch::default();
        let mut out = Vec::with_capacity(2048);
        if let Some(block) = self
            .single_blocks
            .iter()
            .find(|b| b.header.compact.slot == slot)
        {
            let mut signed_ix = Vec::new();
            let mut lookup_refs = Vec::new();
            if resolve_single_block_tx_at_json_bytes(
                block,
                tx_idx,
                opts,
                &mut scratch,
                &mut signed_ix,
                &mut lookup_refs,
                &mut out,
            )? {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(None);
        };
        let Ok(row_idx) = epoch
            .reader
            .index()
            .rows
            .binary_search_by_key(&slot, |r| r.slot)
        else {
            return Ok(None);
        };
        let block = epoch.reader.read_block(row_idx)?;
        if tx_idx >= block.block.tx_rows.len() {
            return Ok(None);
        }
        let ordinal = block.index_row.first_signature_ordinal
            + sum_sig_counts(&block.block.tx_rows[..tx_idx]);
        if resolve_epoch_block_tx_at_json_bytes(
            &epoch,
            &block,
            slot,
            tx_idx,
            ordinal,
            None,
            opts,
            &mut scratch,
            &mut out,
        )? {
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    /// Batched zero-AST direct JSON byte fetch into ONE contiguous `Vec<u8>` arena.
    /// Reuses scratch buffers across every transaction in the batch and coalesces `signatures.bin` reads.
    pub fn resolve_batch_by_locators_json_bytes(
        &self,
        locators: &[TxLocator],
        opts: GetTransactionOptions,
    ) -> Result<ResolvedJsonBatch> {
        if locators.is_empty() {
            return Ok(ResolvedJsonBatch::default());
        }
        let plan = SlotTxBatchPlan::from_locators(locators);
        let mut batch = ResolvedJsonBatch {
            buf: Vec::with_capacity(locators.len().saturating_mul(2048)),
            ranges: vec![None; locators.len()],
        };
        let mut scratch = ResolveScratch {
            static_keys: Vec::with_capacity(64),
            loaded_writable: Vec::with_capacity(16),
            loaded_readonly: Vec::with_capacity(16),
        };

        for planned in plan.slots {
            let slot = planned.slot;
            if let Some(block) = self
                .single_blocks
                .iter()
                .find(|b| b.header.compact.slot == slot)
            {
                let mut signed_ix = Vec::with_capacity(16);
                let mut lookup_refs = Vec::with_capacity(8);
                for (pos, tx_idx) in planned.targets {
                    let start = batch.buf.len();
                    if resolve_single_block_tx_at_json_bytes(
                        block,
                        tx_idx as usize,
                        opts,
                        &mut scratch,
                        &mut signed_ix,
                        &mut lookup_refs,
                        &mut batch.buf,
                    )? {
                        batch.ranges[pos] = Some((start, batch.buf.len()));
                    } else {
                        batch.buf.truncate(start);
                    }
                }
                continue;
            }
            let Some(epoch) = self.epoch_for_slot(slot)? else {
                continue;
            };
            let Ok(row_idx) = epoch
                .reader
                .index()
                .rows
                .binary_search_by_key(&slot, |r| r.slot)
            else {
                continue;
            };
            let block = epoch.reader.read_block(row_idx)?;
            let tx_rows = &block.block.tx_rows;

            let mut cur_row = 0usize;
            let mut cur_ord = block.index_row.first_signature_ordinal;
            let mut resolved_targets: Vec<(usize, usize, u64, TxSliceSpec)> =
                Vec::with_capacity(planned.targets.len());
            for &(pos, tx_idx) in &planned.targets {
                let target = tx_idx as usize;
                let Some(row) = tx_rows.get(target) else {
                    continue;
                };
                if cur_row < target {
                    cur_ord += sum_sig_counts(&tx_rows[cur_row..target]);
                    cur_row = target;
                }
                resolved_targets.push((
                    pos,
                    target,
                    cur_ord,
                    TxSliceSpec {
                        tx_index: tx_idx,
                        signature_count: row.signature_count,
                        sig_ordinal: cur_ord,
                        sig_byte_offset: cur_ord * 64,
                        sig_byte_len: usize::from(row.signature_count) * 64,
                        message_start: 0,
                        message_end: 0,
                        metadata_start: 0,
                        metadata_end: 0,
                    },
                ));
            }
            if resolved_targets.is_empty() {
                continue;
            }

            let specs: Vec<TxSliceSpec> = resolved_targets.iter().map(|t| t.3).collect();
            let coalesced = coalesce_signature_ranges(&specs, 4096, 256 * 1024);
            let mut fetched_ranges: Vec<(u64, Vec<u8>)> = Vec::with_capacity(coalesced.len());
            for r in &coalesced {
                let bytes = epoch
                    .reader
                    .source()
                    .read_range(SIGNATURES_FILE, r.offset, r.len)?;
                ensure!(bytes.len() == r.len, "short coalesced signatures.bin read");
                fetched_ranges.push((r.offset, bytes));
            }

            let mut range_idx = 0usize;
            for (pos, idx, sig_ord, spec) in resolved_targets {
                while range_idx + 1 < fetched_ranges.len()
                    && spec.sig_byte_offset
                        >= fetched_ranges[range_idx].0 + fetched_ranges[range_idx].1.len() as u64
                {
                    range_idx += 1;
                }
                let (base_off, ref buf) = fetched_ranges[range_idx];
                let rel = (spec.sig_byte_offset - base_off) as usize;
                let pre_sigs = &buf[rel..rel + spec.sig_byte_len];
                let start = batch.buf.len();
                if resolve_epoch_block_tx_at_json_bytes(
                    &epoch,
                    &block,
                    slot,
                    idx,
                    sig_ord,
                    Some(pre_sigs),
                    opts,
                    &mut scratch,
                    &mut batch.buf,
                )? {
                    batch.ranges[pos] = Some((start, batch.buf.len()));
                } else {
                    batch.buf.truncate(start);
                }
            }
        }

        Ok(batch)
    }

    /// Batched finalized fetch: groups locators by `slot` via [`SlotTxBatchPlan`] (zero `BTreeMap`)
    /// so each Compact V2 block zstd frame is decompressed **once** per unique slot and nearby
    /// `signatures.bin` reads are coalesced into 1–2 range reads.
    pub fn resolve_batch_by_locators(
        &self,
        locators: &[TxLocator],
        opts: GetTransactionOptions,
    ) -> Result<Vec<(TxLocator, Option<ResolvedTransaction>)>> {
        if locators.is_empty() {
            return Ok(Vec::new());
        }
        let plan = SlotTxBatchPlan::from_locators(locators);
        let mut results: Vec<(TxLocator, Option<ResolvedTransaction>)> =
            locators.iter().map(|&l| (l, None)).collect();

        for planned in plan.slots {
            let slot = planned.slot;
            if let Some(block) = self
                .single_blocks
                .iter()
                .find(|b| b.header.compact.slot == slot)
            {
                for (pos, tx_idx) in planned.targets {
                    results[pos].1 =
                        resolve_single_block_tx_at(block, tx_idx as usize, None, None, opts)?;
                }
                continue;
            }
            let Some(epoch) = self.epoch_for_slot(slot)? else {
                continue;
            };
            let Ok(row_idx) = epoch
                .reader
                .index()
                .rows
                .binary_search_by_key(&slot, |r| r.slot)
            else {
                continue;
            };
            let block = epoch.reader.read_block(row_idx)?;
            let tx_rows = &block.block.tx_rows;

            // Walk forward once over `planned.targets` (already sorted by `tx_index`!) to compute
            // exact signature ordinals without allocating a 68k-element `ordinals: Vec<u64>`.
            let mut cur_row = 0usize;
            let mut cur_ord = block.index_row.first_signature_ordinal;
            let mut resolved_targets: Vec<(usize, usize, u64, TxSliceSpec)> =
                Vec::with_capacity(planned.targets.len());
            for &(pos, tx_idx) in &planned.targets {
                let target = tx_idx as usize;
                let Some(row) = tx_rows.get(target) else {
                    continue;
                };
                while cur_row < target {
                    cur_ord += u64::from(tx_rows[cur_row].signature_count);
                    cur_row += 1;
                }
                resolved_targets.push((
                    pos,
                    target,
                    cur_ord,
                    TxSliceSpec {
                        tx_index: tx_idx,
                        signature_count: row.signature_count,
                        sig_ordinal: cur_ord,
                        sig_byte_offset: cur_ord * 64,
                        sig_byte_len: usize::from(row.signature_count) * 64,
                        message_start: 0,
                        message_end: 0,
                        metadata_start: 0,
                        metadata_end: 0,
                    },
                ));
            }
            if resolved_targets.is_empty() {
                continue;
            }

            // Coalesce `signatures.bin` range reads for all requested txs in this slot!
            let specs: Vec<TxSliceSpec> = resolved_targets.iter().map(|t| t.3).collect();
            let coalesced = coalesce_signature_ranges(&specs, 4096, 256 * 1024);
            let mut fetched_ranges: Vec<(u64, Vec<u8>)> = Vec::with_capacity(coalesced.len());
            for r in &coalesced {
                let bytes = epoch
                    .reader
                    .source()
                    .read_range(SIGNATURES_FILE, r.offset, r.len)?;
                ensure!(bytes.len() == r.len, "short coalesced signatures.bin read");
                fetched_ranges.push((r.offset, bytes));
            }

            let mut range_idx = 0usize;
            for (pos, idx, sig_ord, spec) in resolved_targets {
                while range_idx + 1 < fetched_ranges.len()
                    && spec.sig_byte_offset
                        >= fetched_ranges[range_idx].0 + fetched_ranges[range_idx].1.len() as u64
                {
                    range_idx += 1;
                }
                let (base_off, ref buf) = fetched_ranges[range_idx];
                let rel = (spec.sig_byte_offset - base_off) as usize;
                let pre_sigs = &buf[rel..rel + spec.sig_byte_len];
                results[pos].1 = resolve_epoch_block_tx_at(
                    &epoch,
                    &block,
                    slot,
                    idx,
                    sig_ord,
                    Some(pre_sigs),
                    None,
                    None,
                    None,
                    None,
                    opts,
                )?;
            }
        }

        Ok(results)
    }

    /// Dense-slot filtered fetch: decodes `slot` once and returns only transactions whose
    /// static account keys or loaded ALT addresses include `account` (decoding each matching
    /// transaction's message & metadata at most ONCE).
    pub fn resolve_slot_for_account(
        &self,
        slot: u64,
        account: &Pubkey32,
        opts: GetTransactionOptions,
    ) -> Result<Vec<ResolvedTransaction>> {
        if let Some(block) = self
            .single_blocks
            .iter()
            .find(|b| b.header.compact.slot == slot)
        {
            let mut out = Vec::new();
            for (tx_idx, row) in block.txs.iter().enumerate() {
                if single_block_tx_touches_account(row, account)?
                    && let Some(resolved) =
                        resolve_single_block_tx_at(block, tx_idx, None, None, opts)?
                {
                    out.push(resolved);
                }
            }
            return Ok(out);
        }

        let Some(epoch) = self.epoch_for_slot(slot)? else {
            return Ok(Vec::new());
        };
        let Ok(row_idx) = epoch
            .reader
            .index()
            .rows
            .binary_search_by_key(&slot, |r| r.slot)
        else {
            return Ok(Vec::new());
        };
        let block = epoch.reader.read_block(row_idx)?;
        let mut out = Vec::new();
        let mut ord = block.index_row.first_signature_ordinal;
        for (tx_idx, row) in block.block.tx_rows.iter().enumerate() {
            let sig_ord = ord;
            ord += u64::from(row.signature_count);
            if let Some((payload, meta)) =
                epoch_block_tx_match_account(&epoch, &block, row, account)?
                && let Some(resolved) = resolve_epoch_block_tx_at(
                    &epoch,
                    &block,
                    slot,
                    tx_idx,
                    sig_ord,
                    None,
                    Some(payload),
                    meta,
                    None,
                    None,
                    opts,
                )?
            {
                out.push(resolved);
            }
        }
        Ok(out)
    }

    /// Ingest all loaded single-block `.compact-v2.zst` fixtures into a [`MemoryAddressTxStore`]
    /// reusing ONE scratch `Vec<Pubkey32>` across the entire block (zero per-tx `Vec` allocations).
    pub fn ingest_single_blocks_into_address_store(
        &self,
        store: &mut MemoryAddressTxStore,
    ) -> Result<usize> {
        let mut txs_ingested = 0usize;
        let mut accounts_scratch: Vec<Pubkey32> = Vec::with_capacity(64);
        for block in &self.single_blocks {
            let slot = block.header.compact.slot;
            let block_time = block.header.compact.block_time;
            for (tx_idx, row) in block.txs.iter().enumerate() {
                let Some(loc) = TxLocator::try_new(
                    slot,
                    u32::try_from(tx_idx).context("tx_index exceeds u32::MAX")?,
                ) else {
                    continue;
                };
                let err = single_block_tx_accounts_and_err_into(row, &mut accounts_scratch)?;
                store.ingest_tx(loc, err, block_time, &accounts_scratch);
                txs_ingested += 1;
            }
        }
        Ok(txs_ingested)
    }
}

fn single_block_tx_accounts_and_err_into(
    row: &blockzilla_archive_v2::WincodeArchiveV2Transaction,
    accounts: &mut Vec<Pubkey32>,
) -> Result<bool> {
    accounts.clear();
    let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
        bail!("undecoded single-block transaction");
    };
    let static_keys = match &tx.message {
        OwnedCompactMessage::Legacy(m) => &m.account_keys,
        OwnedCompactMessage::V0(m) => &m.account_keys,
        OwnedCompactMessage::V1(m) => &m.account_keys,
    };
    for k in static_keys {
        accounts.push(raw_pubkey(k)?);
    }
    let mut err = false;
    if let Some(WincodeArchiveV2Payload::Decoded { value: meta, .. }) = &row.metadata {
        err = meta.err.is_some();
        for k in &meta.loaded_writable_addresses {
            accounts.push(raw_pubkey(k)?);
        }
        for k in &meta.loaded_readonly_addresses {
            accounts.push(raw_pubkey(k)?);
        }
    }
    Ok(err)
}

/// Zero-allocation account membership check on a decoded single-block transaction!
fn single_block_tx_touches_account(
    row: &blockzilla_archive_v2::WincodeArchiveV2Transaction,
    target: &Pubkey32,
) -> Result<bool> {
    let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
        bail!("undecoded single-block transaction");
    };
    let static_keys = match &tx.message {
        OwnedCompactMessage::Legacy(m) => &m.account_keys,
        OwnedCompactMessage::V0(m) => &m.account_keys,
        OwnedCompactMessage::V1(m) => &m.account_keys,
    };
    for k in static_keys {
        if &raw_pubkey(k)? == target {
            return Ok(true);
        }
    }
    if let Some(WincodeArchiveV2Payload::Decoded { value: meta, .. }) = &row.metadata {
        for k in meta
            .loaded_writable_addresses
            .iter()
            .chain(meta.loaded_readonly_addresses.iter())
        {
            if &raw_pubkey(k)? == target {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Check if an epoch block tx touches `target`, returning the already-decoded `(payload, meta)`
/// on match so the caller never decodes the message or metadata twice.
fn epoch_block_tx_match_account(
    epoch: &EpochArchive,
    block: &blockzilla_compact_v2_reader::DecodedBlock,
    row: &blockzilla_archive_v2::ArchiveV2HotTxRow,
    target: &Pubkey32,
) -> Result<Option<(ArchiveV2HotMessagePayload, Option<CompactMetaV1>)>> {
    let msg_start = row.message_offset as usize;
    let msg_end = msg_start + row.message_len as usize;
    let payload = epoch
        .reader
        .decode_message(&block.block.message_bytes[msg_start..msg_end])?;
    let account_keys = match &payload {
        ArchiveV2HotMessagePayload::Legacy(m) => &m.account_keys,
        ArchiveV2HotMessagePayload::V0(m) => &m.account_keys,
        ArchiveV2HotMessagePayload::V1(m) => &m.account_keys,
    };
    for k in account_keys {
        if &epoch.reader.resolve_pubkey(k)? == target {
            return Ok(Some((payload, None)));
        }
    }
    if row.metadata_len > 0 {
        let ms = row.metadata_offset as usize;
        let me = ms + row.metadata_len as usize;
        let meta = epoch
            .reader
            .decode_metadata(&block.block.metadata_bytes[ms..me])?;
        for k in meta
            .loaded_writable_addresses
            .iter()
            .chain(meta.loaded_readonly_addresses.iter())
        {
            if &epoch.reader.resolve_pubkey(k)? == target {
                return Ok(Some((payload, Some(meta))));
            }
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn resolve_epoch_block_tx_at(
    epoch: &EpochArchive,
    block: &blockzilla_compact_v2_reader::DecodedBlock,
    slot: u64,
    tx_idx: usize,
    ordinal: u64,
    prefetched_sig_bytes: Option<&[u8]>,
    predecoded_payload: Option<ArchiveV2HotMessagePayload>,
    predecoded_meta: Option<CompactMetaV1>,
    expected_sig: Option<&Signature64>,
    expected_msg_hash: Option<&MessageHash32>,
    opts: GetTransactionOptions,
) -> Result<Option<ResolvedTransaction>> {
    let Some(row) = block.block.tx_rows.get(tx_idx) else {
        return Ok(None);
    };
    let sig_count = usize::from(row.signature_count);
    ensure!(sig_count > 0, "transaction {tx_idx} has 0 signatures");

    let owned_sig_bytes: Vec<u8>;
    let sig_bytes: &[u8] = if let Some(pre) = prefetched_sig_bytes {
        ensure!(
            pre.len() == sig_count * 64,
            "short prefetched signatures slice"
        );
        pre
    } else {
        owned_sig_bytes =
            epoch
                .reader
                .source()
                .read_range(SIGNATURES_FILE, ordinal * 64, sig_count * 64)?;
        ensure!(
            owned_sig_bytes.len() == sig_count * 64,
            "short signatures.bin read"
        );
        &owned_sig_bytes
    };

    // Zero heap allocation for the 90%+ single-signature case!
    let mut single_sig = [[0u8; 64]; 1];
    let multi_sigs: Vec<Signature64>;
    let tx_sigs: &[Signature64] = if sig_count == 1 {
        single_sig[0].copy_from_slice(&sig_bytes[..64]);
        &single_sig
    } else {
        multi_sigs = sig_bytes
            .chunks_exact(64)
            .map(|c| c.try_into().unwrap())
            .collect();
        &multi_sigs
    };

    if let Some(exp) = expected_sig
        && &tx_sigs[0] != exp
    {
        return Ok(None);
    }

    let payload = match predecoded_payload {
        Some(p) => p,
        None => {
            let msg_start = row.message_offset as usize;
            let msg_end = msg_start + row.message_len as usize;
            epoch
                .reader
                .decode_message(&block.block.message_bytes[msg_start..msg_end])?
        }
    };
    let msg_version = message_version_number(&payload);
    if let Err(msg) = check_supported_version(msg_version, opts.max_supported_transaction_version) {
        bail!("{msg}");
    }

    let vote_dyn: Option<&dyn VoteHashResolver> = epoch
        .vote_hashes
        .as_ref()
        .map(|v| v as &dyn VoteHashResolver);
    let (header, account_keys, recent_blockhash, instructions, lookups, config) = match &payload {
        ArchiveV2HotMessagePayload::Legacy(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            None,
        ),
        ArchiveV2HotMessagePayload::V0(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            Some(&m.address_table_lookups),
            None,
        ),
        ArchiveV2HotMessagePayload::V1(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            Some(m.config),
        ),
    };
    let mut static_keys = Vec::with_capacity(account_keys.len());
    for k in account_keys {
        static_keys.push(epoch.reader.resolve_pubkey(k)?);
    }
    let blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Id(id) => epoch.blockhash.resolve(*id)?,
        OwnedCompactRecentBlockhash::Nonce(b) => *b,
    };
    let lookup_storage = lookups
        .map(|ls| {
            let mut out = Vec::with_capacity(ls.len());
            for l in ls {
                out.push(ResolvedAddressTableLookup {
                    account_key: epoch.reader.resolve_pubkey(&l.account_key)?,
                    writable_indexes: &l.writable_indexes,
                    readonly_indexes: &l.readonly_indexes,
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .transpose()?;
    let version = if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = &lookup_storage {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    };

    let mut ix_candidates = Vec::with_capacity(instructions.len());
    let mut is_ambiguous = false;
    for ix in instructions {
        let cands = reconstruct_instruction_data_candidates(&ix.data, vote_dyn)?;
        if cands.len() > 1 {
            is_ambiguous = true;
        }
        ix_candidates.push(cands);
    }

    // Borrow `Cow<'_, [u8]>` directly in the 99.9999% unambiguous path — zero `.into_owned()` copy!
    let ambiguous_ix_data: Vec<Vec<u8>>;
    let wire_msg: Vec<u8>;
    let signed_ix: Vec<SignedInstruction<'_>>;
    if !is_ambiguous {
        let mut six = Vec::with_capacity(instructions.len());
        for (ix, cands) in instructions.iter().zip(&ix_candidates) {
            six.push(SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: &cands[0].bytes,
            });
        }
        wire_msg = serialize_signed_message(&SignedMessage {
            version,
            header,
            static_account_keys: &static_keys,
            recent_blockhash: blockhash,
            instructions: &six,
        })?;
        signed_ix = six;
    } else {
        let cand_refs: Vec<SignedInstructionCandidates<'_>> = instructions
            .iter()
            .zip(&ix_candidates)
            .map(|(ix, cands)| SignedInstructionCandidates {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data_candidates: cands,
            })
            .collect();
        let selected = select_signed_message_candidate_ed25519(
            &SignedMessageCandidates {
                version,
                header,
                static_account_keys: &static_keys,
                recent_blockhash: blockhash,
                instructions: &cand_refs,
            },
            MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
            tx_sigs,
        )?;
        ambiguous_ix_data = selected.instruction_data;
        wire_msg = selected.signed_message;
        signed_ix = instructions
            .iter()
            .zip(&ambiguous_ix_data)
            .map(|(ix, d)| SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: d,
            })
            .collect();
    }

    let msg_hash = opts.hash_algo.hash_message(&wire_msg);
    if let Some(exp_msg) = expected_msg_hash
        && &msg_hash != exp_msg
    {
        return Ok(None);
    }

    let meta = match predecoded_meta {
        Some(m) => Some(m),
        None if row.metadata_len > 0 => {
            let ms = row.metadata_offset as usize;
            let me = ms + row.metadata_len as usize;
            Some(
                epoch
                    .reader
                    .decode_metadata(&block.block.metadata_bytes[ms..me])?,
            )
        }
        None => None,
    };

    let (loaded_writable, loaded_readonly) = match &meta {
        Some(m) => {
            let mut w = Vec::with_capacity(m.loaded_writable_addresses.len());
            for k in &m.loaded_writable_addresses {
                w.push(epoch.reader.resolve_pubkey(k)?);
            }
            let mut r = Vec::with_capacity(m.loaded_readonly_addresses.len());
            for k in &m.loaded_readonly_addresses {
                r.push(epoch.reader.resolve_pubkey(k)?);
            }
            (w, r)
        }
        None => (Vec::new(), Vec::new()),
    };

    let pubkey_resolver = ReaderPubkeyResolver(&epoch.reader);
    let resolved = render_resolved_transaction(
        slot,
        block.block.header.block_time,
        u32::try_from(tx_idx).context("tx_index exceeds u32::MAX")?,
        tx_sigs,
        msg_hash,
        msg_version,
        header,
        &static_keys,
        blockhash,
        &signed_ix,
        &wire_msg,
        lookup_storage.as_deref(),
        meta.as_ref(),
        &loaded_writable,
        &loaded_readonly,
        &pubkey_resolver,
        opts.encoding,
    )?;
    Ok(Some(resolved))
}

#[allow(clippy::too_many_arguments)]
fn resolve_epoch_block_tx_at_json_bytes(
    epoch: &EpochArchive,
    block: &blockzilla_compact_v2_reader::DecodedBlock,
    slot: u64,
    tx_idx: usize,
    ordinal: u64,
    prefetched_sig_bytes: Option<&[u8]>,
    opts: GetTransactionOptions,
    scratch: &mut ResolveScratch,
    out: &mut Vec<u8>,
) -> Result<bool> {
    let Some(row) = block.block.tx_rows.get(tx_idx) else {
        return Ok(false);
    };
    let sig_count = usize::from(row.signature_count);
    ensure!(sig_count > 0, "transaction {tx_idx} has 0 signatures");

    let owned_sig_bytes: Vec<u8>;
    let sig_bytes: &[u8] = if let Some(pre) = prefetched_sig_bytes {
        ensure!(
            pre.len() == sig_count * 64,
            "short prefetched signatures slice"
        );
        pre
    } else {
        owned_sig_bytes =
            epoch
                .reader
                .source()
                .read_range(SIGNATURES_FILE, ordinal * 64, sig_count * 64)?;
        ensure!(
            owned_sig_bytes.len() == sig_count * 64,
            "short signatures.bin read"
        );
        &owned_sig_bytes
    };

    let mut single_sig = [[0u8; 64]; 1];
    let multi_sigs: Vec<Signature64>;
    let tx_sigs: &[Signature64] = if sig_count == 1 {
        single_sig[0].copy_from_slice(&sig_bytes[..64]);
        &single_sig
    } else {
        multi_sigs = sig_bytes
            .chunks_exact(64)
            .map(|c| c.try_into().unwrap())
            .collect();
        &multi_sigs
    };

    let msg_start = row.message_offset as usize;
    let msg_end = msg_start + row.message_len as usize;
    let payload = epoch
        .reader
        .decode_message(&block.block.message_bytes[msg_start..msg_end])?;
    let msg_version = message_version_number(&payload);
    if let Err(msg) = check_supported_version(msg_version, opts.max_supported_transaction_version) {
        bail!("{msg}");
    }

    let vote_dyn: Option<&dyn VoteHashResolver> = epoch
        .vote_hashes
        .as_ref()
        .map(|v| v as &dyn VoteHashResolver);
    let (header, account_keys, recent_blockhash, instructions, lookups, config) = match &payload {
        ArchiveV2HotMessagePayload::Legacy(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            None,
        ),
        ArchiveV2HotMessagePayload::V0(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            Some(&m.address_table_lookups),
            None,
        ),
        ArchiveV2HotMessagePayload::V1(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            Some(m.config),
        ),
    };
    scratch.static_keys.clear();
    scratch.static_keys.reserve(account_keys.len());
    for k in account_keys {
        scratch.static_keys.push(epoch.reader.resolve_pubkey(k)?);
    }
    let blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Id(id) => epoch.blockhash.resolve(*id)?,
        OwnedCompactRecentBlockhash::Nonce(b) => *b,
    };
    let lookup_storage = lookups
        .map(|ls| {
            let mut v = Vec::with_capacity(ls.len());
            for l in ls {
                v.push(ResolvedAddressTableLookup {
                    account_key: epoch.reader.resolve_pubkey(&l.account_key)?,
                    writable_indexes: &l.writable_indexes,
                    readonly_indexes: &l.readonly_indexes,
                });
            }
            Ok::<_, anyhow::Error>(v)
        })
        .transpose()?;
    let version = if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = &lookup_storage {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    };

    let mut ix_candidates = Vec::with_capacity(instructions.len());
    let mut is_ambiguous = false;
    for ix in instructions {
        let cands = reconstruct_instruction_data_candidates(&ix.data, vote_dyn)?;
        if cands.len() > 1 {
            is_ambiguous = true;
        }
        ix_candidates.push(cands);
    }

    let ambiguous_ix_data: Vec<Vec<u8>>;
    let wire_msg: Vec<u8>;
    let signed_ix: Vec<SignedInstruction<'_>>;
    if !is_ambiguous {
        let mut six = Vec::with_capacity(instructions.len());
        for (ix, cands) in instructions.iter().zip(&ix_candidates) {
            six.push(SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: &cands[0].bytes,
            });
        }
        wire_msg = match opts.encoding {
            TransactionEncoding::Base64 => serialize_signed_message(&SignedMessage {
                version,
                header,
                static_account_keys: &scratch.static_keys,
                recent_blockhash: blockhash,
                instructions: &six,
            })?,
            TransactionEncoding::Json => Vec::new(),
        };
        signed_ix = six;
    } else {
        let cand_refs: Vec<SignedInstructionCandidates<'_>> = instructions
            .iter()
            .zip(&ix_candidates)
            .map(|(ix, cands)| SignedInstructionCandidates {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data_candidates: cands,
            })
            .collect();
        let selected = select_signed_message_candidate_ed25519(
            &SignedMessageCandidates {
                version,
                header,
                static_account_keys: &scratch.static_keys,
                recent_blockhash: blockhash,
                instructions: &cand_refs,
            },
            MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
            tx_sigs,
        )?;
        ambiguous_ix_data = selected.instruction_data;
        wire_msg = selected.signed_message;
        signed_ix = instructions
            .iter()
            .zip(&ambiguous_ix_data)
            .map(|(ix, d)| SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: d,
            })
            .collect();
    }

    let meta = if row.metadata_len > 0 {
        let ms = row.metadata_offset as usize;
        let me = ms + row.metadata_len as usize;
        Some(
            epoch
                .reader
                .decode_metadata(&block.block.metadata_bytes[ms..me])?,
        )
    } else {
        None
    };

    scratch.loaded_writable.clear();
    scratch.loaded_readonly.clear();
    if let Some(m) = &meta {
        scratch
            .loaded_writable
            .reserve(m.loaded_writable_addresses.len());
        for k in &m.loaded_writable_addresses {
            scratch
                .loaded_writable
                .push(epoch.reader.resolve_pubkey(k)?);
        }
        scratch
            .loaded_readonly
            .reserve(m.loaded_readonly_addresses.len());
        for k in &m.loaded_readonly_addresses {
            scratch
                .loaded_readonly
                .push(epoch.reader.resolve_pubkey(k)?);
        }
    }

    let pubkey_resolver = ReaderPubkeyResolver(&epoch.reader);
    write_resolved_transaction_json_bytes(
        out,
        slot,
        block.block.header.block_time,
        tx_sigs,
        msg_version,
        header,
        &scratch.static_keys,
        blockhash,
        &signed_ix,
        &wire_msg,
        lookup_storage.as_deref(),
        meta.as_ref(),
        &scratch.loaded_writable,
        &scratch.loaded_readonly,
        &pubkey_resolver,
        opts.encoding,
    )?;
    Ok(true)
}

fn resolve_epoch_tx(
    epoch: &EpochArchive,
    slot: u64,
    tx_index: u16,
    sig_ordinal_hint: Option<u32>,
    expected_sig: Option<&Signature64>,
    expected_msg_hash: Option<&MessageHash32>,
    opts: GetTransactionOptions,
) -> Result<Option<ResolvedTransaction>> {
    let Ok(row_idx) = epoch
        .reader
        .index()
        .rows
        .binary_search_by_key(&slot, |r| r.slot)
    else {
        return Ok(None);
    };
    let block = epoch.reader.read_block(row_idx)?;
    let resolve_at = |tx_idx: usize, ordinal: u64| -> Result<Option<ResolvedTransaction>> {
        resolve_epoch_block_tx_at(
            epoch,
            &block,
            slot,
            tx_idx,
            ordinal,
            None,
            None,
            None,
            expected_sig,
            expected_msg_hash,
            opts,
        )
    };

    let start_idx = usize::from(tx_index);
    if start_idx >= block.block.tx_rows.len() {
        return Ok(None);
    }

    // Compute exact signature ordinal by summing preceding signature counts (zero-hop!).
    let mut ordinal = block.index_row.first_signature_ordinal;
    for prev in &block.block.tx_rows[..start_idx] {
        ordinal += u64::from(prev.signature_count);
    }

    if tx_index != TX_INDEX_OVERFLOW_SENTINEL || block.block.tx_rows.len() == start_idx + 1 {
        return resolve_at(start_idx, ordinal);
    }

    // Mega-block sentinel path (`tx_index == u16::MAX` and block has > 65536 txs).
    if let Some(target_ord) = sig_ordinal_hint {
        let target = u64::from(target_ord);
        let mut ord = ordinal;
        for (offset, row) in block.block.tx_rows[start_idx..].iter().enumerate() {
            if ord == target {
                return resolve_at(start_idx + offset, ord);
            }
            ord += u64::from(row.signature_count);
            if ord > target {
                return Ok(None);
            }
        }
        return Ok(None);
    }

    if let Some(exp_sig) = expected_sig {
        let tail_sig_count: u64 = block.block.tx_rows[start_idx..]
            .iter()
            .map(|r| u64::from(r.signature_count))
            .sum();
        let tail_bytes = usize::try_from(tail_sig_count * 64)
            .context("mega-block tail signatures byte length overflow")?;
        let sig_buf =
            epoch
                .reader
                .source()
                .read_range(SIGNATURES_FILE, ordinal * 64, tail_bytes)?;
        ensure!(sig_buf.len() == tail_bytes, "short signatures.bin read");
        let mut cur_byte = 0usize;
        let mut ord = ordinal;
        for (offset, row) in block.block.tx_rows[start_idx..].iter().enumerate() {
            let sc = usize::from(row.signature_count);
            if sc > 0 && &sig_buf[cur_byte..cur_byte + 64] == exp_sig {
                return resolve_at(start_idx + offset, ord);
            }
            cur_byte += sc * 64;
            ord += sc as u64;
        }
        return Ok(None);
    }

    let mut ord = ordinal;
    for (offset, row) in block.block.tx_rows[start_idx..].iter().enumerate() {
        if let Some(resolved) = resolve_at(start_idx + offset, ord)? {
            return Ok(Some(resolved));
        }
        ord += u64::from(row.signature_count);
    }
    Ok(None)
}

fn resolve_single_block_tx_at(
    block: &WincodeArchiveV2Block,
    real_idx: usize,
    expected_sig: Option<&Signature64>,
    expected_msg_hash: Option<&MessageHash32>,
    opts: GetTransactionOptions,
) -> Result<Option<ResolvedTransaction>> {
    let Some(row) = block.txs.get(real_idx) else {
        return Ok(None);
    };
    let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
        bail!("undecoded transaction at tx_index {real_idx}");
    };
    ensure!(!tx.signatures.is_empty(), "tx has 0 signatures");

    // Zero heap allocation for the 90%+ single-signature case!
    let mut single_sig = [[0u8; 64]; 1];
    let multi_sigs: Vec<Signature64>;
    let tx_sigs: &[Signature64] = if tx.signatures.len() == 1 {
        single_sig[0] = tx.signatures[0].as_slice().try_into().context("sig len")?;
        &single_sig
    } else {
        multi_sigs = tx
            .signatures
            .iter()
            .map(|s| s.as_slice().try_into().context("sig len"))
            .collect::<Result<_>>()?;
        &multi_sigs
    };
    if let Some(exp) = expected_sig
        && &tx_sigs[0] != exp
    {
        return Ok(None);
    }

    let (msg_version, header, account_keys, recent_blockhash, instructions, lookups, config) =
        match &tx.message {
            OwnedCompactMessage::Legacy(m) => (
                None,
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                None,
            ),
            OwnedCompactMessage::V0(m) => (
                Some(0u8),
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                Some(&m.address_table_lookups),
                None,
            ),
            OwnedCompactMessage::V1(m) => (
                Some(1u8),
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                Some(m.config),
            ),
        };
    if let Err(msg) = check_supported_version(msg_version, opts.max_supported_transaction_version) {
        bail!("{msg}");
    }

    // Borrow `&ix.accounts`, `&ix.data`, `&l.writable_indexes`, `&l.readonly_indexes` directly —
    // zero `ArchiveV2HotMessagePayload` reconstruction and zero instruction/account cloning!
    let mut static_keys = Vec::with_capacity(account_keys.len());
    for k in account_keys {
        static_keys.push(raw_pubkey(k)?);
    }
    let blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Nonce(v) => *v,
        OwnedCompactRecentBlockhash::Id(_) => {
            bail!("single-block fixture requires inline blockhash")
        }
    };
    let mut signed_ix = Vec::with_capacity(instructions.len());
    for ix in instructions {
        signed_ix.push(SignedInstruction {
            program_id_index: ix.program_id_index,
            accounts: &ix.accounts,
            data: &ix.data,
        });
    }
    let lookup_refs = lookups
        .map(|ls| {
            let mut out = Vec::with_capacity(ls.len());
            for l in ls {
                out.push(ResolvedAddressTableLookup {
                    account_key: raw_pubkey(&l.account_key)?,
                    writable_indexes: &l.writable_indexes,
                    readonly_indexes: &l.readonly_indexes,
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .transpose()?;
    let version = if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = &lookup_refs {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    };

    // Only serialize the wire message if needed (Base64 encoding OR `message_hash` check/populate).
    let wire_msg = serialize_signed_message(&SignedMessage {
        version,
        header,
        static_account_keys: &static_keys,
        recent_blockhash: blockhash,
        instructions: &signed_ix,
    })?;
    let msg_hash = opts.hash_algo.hash_message(&wire_msg);
    if let Some(exp_msg) = expected_msg_hash
        && &msg_hash != exp_msg
    {
        return Ok(None);
    }

    let meta = match &row.metadata {
        Some(WincodeArchiveV2Payload::Decoded { value, .. }) => Some(value),
        Some(_) => bail!("undecoded metadata at tx_index {real_idx}"),
        None => None,
    };
    let (loaded_writable, loaded_readonly) = match meta {
        Some(m) => {
            let mut w = Vec::with_capacity(m.loaded_writable_addresses.len());
            for k in &m.loaded_writable_addresses {
                w.push(raw_pubkey(k)?);
            }
            let mut r = Vec::with_capacity(m.loaded_readonly_addresses.len());
            for k in &m.loaded_readonly_addresses {
                r.push(raw_pubkey(k)?);
            }
            (w, r)
        }
        None => (Vec::new(), Vec::new()),
    };

    let resolved = render_resolved_transaction(
        block.header.compact.slot,
        block.header.compact.block_time,
        u32::try_from(real_idx).context("tx_index exceeds u32::MAX")?,
        tx_sigs,
        msg_hash,
        msg_version,
        header,
        &static_keys,
        blockhash,
        &signed_ix,
        &wire_msg,
        lookup_refs.as_deref(),
        meta,
        &loaded_writable,
        &loaded_readonly,
        &InlinePubkeyResolver,
        opts.encoding,
    )?;
    Ok(Some(resolved))
}

fn resolve_single_block_tx_at_json_bytes<'b>(
    block: &'b WincodeArchiveV2Block,
    real_idx: usize,
    opts: GetTransactionOptions,
    scratch: &mut ResolveScratch,
    signed_ix: &mut Vec<SignedInstruction<'b>>,
    lookup_refs: &mut Vec<ResolvedAddressTableLookup<'b>>,
    out: &mut Vec<u8>,
) -> Result<bool> {
    let Some(row) = block.txs.get(real_idx) else {
        return Ok(false);
    };
    let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
        bail!("undecoded transaction at tx_index {real_idx}");
    };
    ensure!(!tx.signatures.is_empty(), "tx has 0 signatures");

    let mut single_sig = [[0u8; 64]; 1];
    let multi_sigs: Vec<Signature64>;
    let tx_sigs: &[Signature64] = if tx.signatures.len() == 1 {
        single_sig[0] = tx.signatures[0].as_slice().try_into().context("sig len")?;
        &single_sig
    } else {
        multi_sigs = tx
            .signatures
            .iter()
            .map(|s| s.as_slice().try_into().context("sig len"))
            .collect::<Result<_>>()?;
        &multi_sigs
    };

    let (msg_version, header, account_keys, recent_blockhash, instructions, lookups, config) =
        match &tx.message {
            OwnedCompactMessage::Legacy(m) => (
                None,
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                None,
            ),
            OwnedCompactMessage::V0(m) => (
                Some(0u8),
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                Some(&m.address_table_lookups),
                None,
            ),
            OwnedCompactMessage::V1(m) => (
                Some(1u8),
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                Some(m.config),
            ),
        };
    if let Err(msg) = check_supported_version(msg_version, opts.max_supported_transaction_version) {
        bail!("{msg}");
    }

    scratch.static_keys.clear();
    scratch.static_keys.reserve(account_keys.len());
    for k in account_keys {
        scratch.static_keys.push(raw_pubkey(k)?);
    }
    let blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Nonce(v) => *v,
        OwnedCompactRecentBlockhash::Id(_) => {
            bail!("single-block fixture requires inline blockhash")
        }
    };
    signed_ix.clear();
    signed_ix.reserve(instructions.len());
    for ix in instructions {
        signed_ix.push(SignedInstruction {
            program_id_index: ix.program_id_index,
            accounts: &ix.accounts,
            data: &ix.data,
        });
    }
    lookup_refs.clear();
    let has_lookups = if let Some(ls) = lookups {
        lookup_refs.reserve(ls.len());
        for l in ls {
            lookup_refs.push(ResolvedAddressTableLookup {
                account_key: raw_pubkey(&l.account_key)?,
                writable_indexes: &l.writable_indexes,
                readonly_indexes: &l.readonly_indexes,
            });
        }
        true
    } else {
        false
    };

    let wire_msg = match opts.encoding {
        TransactionEncoding::Base64 => {
            let version = if let Some(cfg) = config {
                SignedMessageVersion::V1 {
                    config: SignedTransactionConfig {
                        priority_fee: cfg.priority_fee,
                        compute_unit_limit: cfg.compute_unit_limit,
                        loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                        heap_size: cfg.heap_size,
                    },
                }
            } else if has_lookups {
                SignedMessageVersion::V0 {
                    address_table_lookups: lookup_refs.as_slice(),
                }
            } else {
                SignedMessageVersion::Legacy
            };
            serialize_signed_message(&SignedMessage {
                version,
                header,
                static_account_keys: &scratch.static_keys,
                recent_blockhash: blockhash,
                instructions: signed_ix.as_slice(),
            })?
        }
        TransactionEncoding::Json => Vec::new(),
    };

    let meta = match &row.metadata {
        Some(WincodeArchiveV2Payload::Decoded { value, .. }) => Some(value),
        Some(_) => bail!("undecoded metadata at tx_index {real_idx}"),
        None => None,
    };
    scratch.loaded_writable.clear();
    scratch.loaded_readonly.clear();
    if let Some(m) = meta {
        scratch
            .loaded_writable
            .reserve(m.loaded_writable_addresses.len());
        for k in &m.loaded_writable_addresses {
            scratch.loaded_writable.push(raw_pubkey(k)?);
        }
        scratch
            .loaded_readonly
            .reserve(m.loaded_readonly_addresses.len());
        for k in &m.loaded_readonly_addresses {
            scratch.loaded_readonly.push(raw_pubkey(k)?);
        }
    }

    write_resolved_transaction_json_bytes(
        out,
        block.header.compact.slot,
        block.header.compact.block_time,
        tx_sigs,
        msg_version,
        header,
        &scratch.static_keys,
        blockhash,
        signed_ix.as_slice(),
        &wire_msg,
        if has_lookups {
            Some(lookup_refs.as_slice())
        } else {
            None
        },
        meta,
        &scratch.loaded_writable,
        &scratch.loaded_readonly,
        &InlinePubkeyResolver,
        opts.encoding,
    )?;
    Ok(true)
}

fn resolve_single_block_tx(
    block: &WincodeArchiveV2Block,
    tx_index: u16,
    expected_sig: Option<&Signature64>,
    expected_msg_hash: Option<&MessageHash32>,
    opts: GetTransactionOptions,
) -> Result<Option<ResolvedTransaction>> {
    let start = usize::from(tx_index);
    if start >= block.txs.len() {
        return Ok(None);
    }
    let end = if tx_index == TX_INDEX_OVERFLOW_SENTINEL && block.txs.len() > start + 1 {
        block.txs.len()
    } else {
        start + 1
    };
    for real_idx in start..end {
        if let Some(resolved) =
            resolve_single_block_tx_at(block, real_idx, expected_sig, expected_msg_hash, opts)?
        {
            return Ok(Some(resolved));
        }
    }
    Ok(None)
}

fn raw_pubkey(k: &CompactPubkey) -> Result<[u8; 32]> {
    match k {
        CompactPubkey::Raw(v) => Ok(*v),
        _ => bail!("single-block fixture requires inline pubkeys"),
    }
}

pub fn decode_single_block_zst(path: impl AsRef<Path>) -> Result<WincodeArchiveV2Block> {
    let compressed =
        fs::read(path.as_ref()).with_context(|| format!("read {}", path.as_ref().display()))?;
    let mut decoded = Vec::new();
    zstd::stream::read::Decoder::new(compressed.as_slice())?
        .take((MAX_DECODED_SINGLE_BLOCK_BYTES + 1) as u64)
        .read_to_end(&mut decoded)?;
    ensure!(
        decoded.len() <= MAX_DECODED_SINGLE_BLOCK_BYTES,
        "decoded block exceeds size limit"
    );
    wincode::config::deserialize_exact(&decoded, wincode_leb128_config())
        .context("decode WincodeArchiveV2Block")
}

/// Fast `signatures.bin`-only scanner feeding a signature `SortedTxIndex` (zero message/metadata decode).
pub fn scan_compact_v2_epoch_signatures(
    epoch_dir: impl AsRef<Path>,
    epoch: u64,
    index: &mut SortedTxIndex,
) -> Result<u64> {
    let mut resolver = LocalCompactV2Resolver::new();
    resolver.add_epoch_archive(epoch, epoch_dir)?;
    let archive = &resolver.epochs[0];
    let mut total = 0u64;
    let mut stream = archive.reader.borrowed_blocks();
    while let Some(block) = stream.next_block() {
        let block = block?;
        let slot = u32::try_from(block.index_row.slot)?;
        let len = usize::try_from(u64::from(block.index_row.signature_count) * 64)?;
        let sigs = archive.reader.source().read_range(
            SIGNATURES_FILE,
            block.index_row.first_signature_ordinal * 64,
            len,
        )?;
        let mut batch = Vec::with_capacity(block.tx_rows_len());
        let mut offset = 0usize;
        for row in block.tx_rows() {
            let count = usize::from(row.signature_count);
            ensure!(
                count > 0,
                "tx {} at slot {slot} has 0 signatures",
                row.tx_index
            );
            let sig: Signature64 = sigs[offset..offset + 64].try_into().unwrap();
            batch.push(IndexEntry::from_signature(
                &sig,
                slot,
                encode_tx_index_u16(row.tx_index),
            ));
            offset += count * 64;
        }
        total += batch.len() as u64;
        index.insert_batch(&batch)?;
    }
    Ok(total)
}

/// Index all primary signatures from a standalone `.compact-v2.zst` block into `SortedTxIndex`.
pub fn scan_single_block_zst_signatures(
    zst_path: impl AsRef<Path>,
    index: &mut SortedTxIndex,
) -> Result<(u64, u64)> {
    let block = decode_single_block_zst(zst_path)?;
    let slot_u64 = block.header.compact.slot;
    let slot = u32::try_from(slot_u64)?;
    let mut batch = Vec::with_capacity(block.txs.len());
    for row in &block.txs {
        let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
            bail!("undecoded tx {}", row.tx_index);
        };
        let sig: Signature64 = tx.signatures[0].as_slice().try_into().context("sig len")?;
        batch.push(IndexEntry::from_signature(
            &sig,
            slot,
            u16::try_from(row.tx_index)?,
        ));
    }
    let count = batch.len() as u64;
    index.insert_batch(&batch)?;
    Ok((slot_u64, count))
}
