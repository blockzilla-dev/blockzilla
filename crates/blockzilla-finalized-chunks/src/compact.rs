//! Single-pass streaming Compact V2 epoch compactor from sealed finalized chunks.
//!
//! Eliminates Pass 1 over block payloads by merging tiny `chunk.counts.zst`
//! files first, then streams `chunk.bundles.bin` and `chunk.extras.zst`
//! sequentially (from local disk or HTTP/R2) to produce the exact 13-file
//! Compact V2 epoch archive + optional `GETBLOCK-EPOCH-COVERAGE.json`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE, ARCHIVE_V2_META_FILE,
    ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ArchiveV2BlockAccessBlob,
    ArchiveV2BlockhashIndexV3Row, ArchiveV2HotBlockBlob, ArchiveV2HotBlockIndexRow,
    ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2WireReferenceClass,
    ArchiveV2WireRewriteLimits, ArchiveV2WireRewriteVisitor, BlockzillaGetBlockBlobEncoding,
    BlockzillaGetBlockBundleV1, WINCODE_ARCHIVE_V2_FLAG_LEB128,
    WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION, WincodeArchiveV2Footer, WincodeArchiveV2Header,
    WincodeArchiveV2PohRecord, WincodeArchiveV2ShreddingRecord,
    rewrite_archive_v2_current_metadata_wire, rewrite_archive_v2_hot_message_wire,
    write_archive_v2_blockhash_index_v3, write_archive_v2_hot_block_index,
};
use blockzilla_compact::OwnedCompactRecentBlockhash;
use blockzilla_primitives::{
    CompactPubkey, WincodeLeb128FramedWriter, wincode_leb128_config, write_u32_varint,
};
use blockzilla_registry::{KeyIndex, write_registry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::format::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkExtrasReader, ChunkIndexV1, ChunkManifestV1, ChunkSlotKind,
    DEGRADED_SOURCE_RPC_ONLY, EPOCH_ARCHIVE_FILES, SLOTS_PER_EPOCH, epoch_slot_range,
    merge_pubkey_counts_zstd,
};
use crate::payload::{MAX_BUNDLE_BYTES, MAX_HOT_BYTES, PubkeyCounts, ordered_registry, remap_pubkey};

const INDEX_FLAGS: u32 = 0;
const VOTE_HASH_ROW_LEN: usize = 65;
const RECENT_BLOCKHASH_SLOT_WINDOW: u64 = 150;
const ROLLING_BLOCKHASH_CAPACITY: usize = 300;
pub const LOCAL_COVERAGE_FILE: &str = "GETBLOCK-EPOCH-COVERAGE.json";
pub const READY_FILE: &str = "GETBLOCK-EPOCH-READY.json";
const COVERAGE_KIND: &str = "rooted-ledger-scan-v1";

/// Source abstraction supporting both local finalized-chunk directories and
/// streaming HTTPS/R2 downloads with zero raw-ledger disk staging.
pub trait ChunkSource {
    fn list_chunks(&self, epoch: u64) -> Result<Vec<ChunkManifestV1>>;
    fn load_index(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>>;
    fn load_counts(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>>;
    fn open_bundles(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>>;
    fn open_extras(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>>;
}

/// Local filesystem [`ChunkSource`] rooted at a finalized-ledger directory
/// containing `epoch-N/chunk-<start>-<end>/`.
pub struct LocalChunkSource {
    root: PathBuf,
}

impl LocalChunkSource {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn chunk_dir(&self, manifest: &ChunkManifestV1) -> PathBuf {
        self.root
            .join(format!("epoch-{}", manifest.epoch))
            .join(crate::format::chunk_dir_name(
                manifest.start_slot,
                manifest.end_slot,
            ))
    }
}

impl ChunkSource for LocalChunkSource {
    fn list_chunks(&self, epoch: u64) -> Result<Vec<ChunkManifestV1>> {
        let epoch_dir = self.root.join(format!("epoch-{epoch}"));
        ensure!(
            epoch_dir.is_dir(),
            "chunk epoch directory {} does not exist",
            epoch_dir.display()
        );
        let mut manifests = Vec::new();
        for entry in fs::read_dir(&epoch_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join(CHUNK_MANIFEST_FILE);
            if !manifest_path.is_file() {
                continue;
            }
            let raw = fs::read(&manifest_path)
                .with_context(|| format!("read {}", manifest_path.display()))?;
            let manifest: ChunkManifestV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("parse {}", manifest_path.display()))?;
            manifest.validate()?;
            ensure!(
                manifest.epoch == epoch,
                "chunk manifest in {} belongs to epoch {}, expected {epoch}",
                manifest_path.display(),
                manifest.epoch
            );
            manifests.push(manifest);
        }
        manifests.sort_by_key(|m| m.start_slot);
        Ok(manifests)
    }

    fn load_index(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>> {
        let path = self.chunk_dir(manifest).join(CHUNK_INDEX_FILE);
        fs::read(&path).with_context(|| format!("read {}", path.display()))
    }

    fn load_counts(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>> {
        let path = self.chunk_dir(manifest).join(CHUNK_COUNTS_FILE);
        fs::read(&path).with_context(|| format!("read {}", path.display()))
    }

    fn open_bundles(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>> {
        let path = self.chunk_dir(manifest).join(CHUNK_BUNDLES_FILE);
        let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
        Ok(Box::new(BufReader::new(file)))
    }

    fn open_extras(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>> {
        let path = self.chunk_dir(manifest).join(CHUNK_EXTRAS_FILE);
        let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
        Ok(Box::new(BufReader::new(file)))
    }
}

/// First rooted block after the epoch, required when emitting
/// `GETBLOCK-EPOCH-COVERAGE.json` for automatic GetBlock handoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochHandoffSuccessor {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash: String,
    pub previous_blockhash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactionReport {
    pub epoch: u64,
    pub start_slot: u64,
    pub end_slot: u64,
    pub chunks_processed: usize,
    pub blocks: u64,
    pub skips: u64,
    pub forks: u64,
    pub transactions: u64,
    pub entries: u64,
    pub rewards: u64,
    pub nonce_recent_blockhashes: u64,
    pub first_block_slot: u64,
    pub last_block_slot: u64,
    pub boundary_hash: [u8; 32],
}

/// Compact a full epoch (432,000 slots) from sealed chunks into `output_dir`.
pub fn compact_epoch_from_chunks<S: ChunkSource>(
    source: &S,
    epoch: u64,
    output_dir: &Path,
    zstd_level: i32,
    handoff_successor: Option<EpochHandoffSuccessor>,
) -> Result<CompactionReport> {
    let (start_slot, end_slot) = epoch_slot_range(epoch)?;
    compact_range_from_chunks(
        source,
        epoch,
        start_slot,
        end_slot,
        output_dir,
        zstd_level,
        handoff_successor,
    )
}

/// Compact an inclusive slot range within one epoch from sealed chunks.
pub fn compact_range_from_chunks<S: ChunkSource>(
    source: &S,
    epoch: u64,
    start_slot: u64,
    end_slot: u64,
    output_dir: &Path,
    zstd_level: i32,
    handoff_successor: Option<EpochHandoffSuccessor>,
) -> Result<CompactionReport> {
    ensure!(
        zstd::compression_level_range().contains(&zstd_level),
        "zstd level {zstd_level} out of range"
    );
    ensure!(end_slot >= start_slot, "invalid range");
    if handoff_successor.is_some() {
        ensure!(
            epoch_slot_range(epoch)? == (start_slot, end_slot),
            "GetBlock handoff requires a complete epoch"
        );
    }
    ensure_no_published_archive_file(output_dir)?;

    let all_chunks = source.list_chunks(epoch)?;
    let chunks: Vec<ChunkManifestV1> = all_chunks
        .into_iter()
        .filter(|m| m.start_slot >= start_slot && m.end_slot <= end_slot)
        .collect();
    validate_chunk_coverage(&chunks, start_slot, end_slot)?;

    // Step 1: Download & merge only the small per-chunk pubkey count files.
    let mut totals = PubkeyCounts::new();
    for manifest in &chunks {
        let counts_bytes = source.load_counts(manifest)?;
        verify_bytes(
            &counts_bytes,
            manifest.objects.counts.length,
            &manifest.objects.counts.sha256,
            "chunk.counts.zst",
        )?;
        merge_pubkey_counts_zstd(&counts_bytes, &mut totals)?;
    }

    fs::create_dir_all(output_dir)
        .with_context(|| format!("create {}", output_dir.display()))?;
    let temps = temp_paths(output_dir);
    let result = (|| -> Result<CompactionReport> {
        let key_index = prepare_registry(&temps, totals)?;

        // Seed RollingBlockhashes from the first non-empty chunk's previous_tail
        // (or synthesize single-parent tail if caller omitted full tail on a non-epoch test range).
        let first_block_chunk = chunks
            .iter()
            .find(|m| m.block_count > 0)
            .context("chunk range contains no produced blocks")?;
        let boundary_hash = decode_hash(
            first_block_chunk
                .boundary_previous_blockhash
                .as_deref()
                .context("first chunk missing boundary_previous_blockhash")?,
        )?;
        let first_parent_slot = first_block_chunk
            .first_parent_slot
            .context("first chunk missing first_parent_slot")?;

        let tail = if let Some(tail_items) = &chunks[0].previous_tail {
            let mut parsed = Vec::with_capacity(tail_items.len());
            for item in tail_items {
                parsed.push(PreviousBlockhash {
                    slot: item.slot,
                    hash: decode_hash(&item.blockhash)?,
                });
            }
            let newest = parsed
                .last()
                .context("previous_tail is empty")?;
            ensure!(
                newest.slot == first_parent_slot && newest.hash == boundary_hash,
                "previous_tail newest ({}, {}) does not match first block parent ({first_parent_slot})",
                newest.slot,
                bs58::encode(newest.hash).into_string()
            );
            parsed
        } else {
            vec![PreviousBlockhash {
                slot: first_parent_slot,
                hash: boundary_hash,
            }]
        };

        let mut writer = StreamingArchiveWriter::create(&temps, key_index, tail, zstd_level)?;
        let mut block_slots = Vec::new();
        let mut total_skips = 0u64;
        let mut total_forks = 0u64;
        let mut prev_block: Option<(u64, [u8; 32])> = None;

        // Collect all produced slots first? No — we only need sample slots for
        // GetBlock handoff, and we know exact total block_count from manifests!
        let total_blocks: u64 = chunks.iter().map(|m| m.block_count).sum();
        let sample_ordinals: [u64; 3] = [0, total_blocks / 2, total_blocks.saturating_sub(1)];
        let mut samples = Vec::new();

        // Step 2: Single streaming pass over each chunk's bundles + extras.
        for manifest in &chunks {
            let index_bytes = source.load_index(manifest)?;
            verify_bytes(
                &index_bytes,
                manifest.objects.index.length,
                &manifest.objects.index.sha256,
                "chunk.index.bin",
            )?;
            let index = ChunkIndexV1::decode(&index_bytes)?;
            ensure!(
                index.epoch == manifest.epoch
                    && index.start_slot == manifest.start_slot
                    && index.end_slot == manifest.end_slot
                    && index.bundles_len == manifest.objects.bundles.length
                    && hex::encode(index.bundles_sha256) == manifest.objects.bundles.sha256,
                "chunk index disagrees with manifest for {}..={}",
                manifest.start_slot,
                manifest.end_slot
            );

            let mut bundles_reader = HashingReader::new(source.open_bundles(manifest)?);
            let mut extras_hashing = HashingReader::new(source.open_extras(manifest)?);
            let mut extras_zstd = zstd::stream::read::Decoder::new(&mut extras_hashing)
                .context("open zstd decoder for chunk.extras.zst")?;
            let mut extras_reader = ChunkExtrasReader::new(&mut extras_zstd);

            for (offset_idx, entry) in index.entries.iter().enumerate() {
                let slot = index.start_slot + offset_idx as u64;
                match entry.kind {
                    ChunkSlotKind::ProvenSkip => {
                        total_skips += 1;
                    }
                    ChunkSlotKind::AbandonedFork => {
                        total_forks += 1;
                    }
                    ChunkSlotKind::ProducedBlock => {
                        if let Some((prev_slot, prev_hash)) = prev_block {
                            ensure!(
                                entry.parent_slot == prev_slot
                                    && entry.previous_blockhash == prev_hash,
                                "slot {slot} parent ({}) breaks chain after slot {prev_slot}",
                                entry.parent_slot
                            );
                        }
                        let bundle_len = entry.bundle_len as usize;
                        ensure!(
                            bundle_len > 0 && bundle_len <= MAX_BUNDLE_BYTES,
                            "slot {slot} bundle length {bundle_len} out of bounds"
                        );
                        let mut bundle_bytes = vec![0u8; bundle_len];
                        bundles_reader
                            .read_exact(&mut bundle_bytes)
                            .with_context(|| format!("stream bundle for slot {slot}"))?;
                        let digest: [u8; 32] = Sha256::digest(&bundle_bytes).into();
                        ensure!(
                            digest == entry.bundle_sha256,
                            "slot {slot} bundle SHA-256 mismatch"
                        );

                        let extras = extras_reader
                            .next_record()?
                            .with_context(|| format!("missing extras record for slot {slot}"))?;
                        ensure!(
                            extras.slot == slot,
                            "extras stream slot {} does not match bundle slot {slot}",
                            extras.slot
                        );

                        let ordinal = block_slots.len() as u64;
                        if sample_ordinals.contains(&ordinal)
                            && !samples.iter().any(|s: &EpochHandoffSuccessor| s.slot == slot)
                        {
                            samples.push(EpochHandoffSuccessor {
                                slot,
                                parent_slot: entry.parent_slot,
                                blockhash: bs58::encode(entry.blockhash).into_string(),
                                previous_blockhash: bs58::encode(entry.previous_blockhash)
                                    .into_string(),
                            });
                        }

                        writer.write_from_bundle(slot, &bundle_bytes, &extras)?;
                        block_slots.push(slot);
                        prev_block = Some((slot, entry.blockhash));
                    }
                }
            }

            ensure!(
                extras_reader.next_record()?.is_none(),
                "unexpected trailing record in chunk.extras.zst for {}..={}",
                manifest.start_slot,
                manifest.end_slot
            );
            drop(extras_zstd);
            drain_to_eof(&mut bundles_reader)?;
            drain_to_eof(&mut extras_hashing)?;
            let (bundles_read, bundles_sha) = bundles_reader.finish();
            ensure!(
                bundles_read == manifest.objects.bundles.length
                    && hex::encode(bundles_sha) == manifest.objects.bundles.sha256,
                "chunk.bundles.bin stream digest mismatch for {}..={}",
                manifest.start_slot,
                manifest.end_slot
            );
            let (extras_read, extras_sha) = extras_hashing.finish();
            ensure!(
                extras_read == manifest.objects.extras.length
                    && hex::encode(extras_sha) == manifest.objects.extras.sha256,
                "chunk.extras.zst stream digest mismatch for {}..={}",
                manifest.start_slot,
                manifest.end_slot
            );
        }

        let first_block_slot = *block_slots.first().context("no blocks written")?;
        let last_block_slot = *block_slots.last().context("no blocks written")?;
        let last_blockhash = prev_block.context("no blocks written")?.1;

        if let Some(successor) = &handoff_successor {
            ensure!(
                successor.slot > end_slot
                    && successor.parent_slot == last_block_slot
                    && decode_hash(&successor.previous_blockhash)? == last_blockhash,
                "epoch successor does not chain to last archived block {last_block_slot}"
            );
        }

        let stats = writer.finish(output_dir)?;

        if let Some(successor) = handoff_successor {
            write_local_coverage(
                output_dir,
                epoch,
                &block_slots,
                total_skips,
                total_forks,
                samples,
                successor,
            )?;
        }

        Ok(CompactionReport {
            epoch,
            start_slot,
            end_slot,
            chunks_processed: chunks.len(),
            blocks: stats.blocks,
            skips: total_skips,
            forks: total_forks,
            transactions: stats.transactions,
            entries: stats.entries,
            rewards: stats.rewards,
            nonce_recent_blockhashes: stats.nonce_recent_blockhashes,
            first_block_slot,
            last_block_slot,
            boundary_hash,
        })
    })();

    if result.is_err() {
        remove_temps(&temps);
    }
    result
}

fn validate_chunk_coverage(
    chunks: &[ChunkManifestV1],
    start_slot: u64,
    end_slot: u64,
) -> Result<()> {
    ensure!(!chunks.is_empty(), "no chunks found for {start_slot}..={end_slot}");
    let mut expected = start_slot;
    for chunk in chunks {
        chunk.validate()?;
        if chunk.degraded_source.as_deref() == Some(DEGRADED_SOURCE_RPC_ONLY) {
            bail!(
                "refusing to compact degraded RPC-only chunk {}..={} (source={DEGRADED_SOURCE_RPC_ONLY}): \
                 RPC getBlock lacks PoH, shredding, Alpenglow consensus_block_id, and block_markers; \
                 replace this range from a canonical CAR or local replay before epoch compaction",
                chunk.start_slot,
                chunk.end_slot
            );
        }
        ensure!(
            chunk.start_slot == expected,
            "chunk coverage gap or overlap: expected start_slot {expected}, found {}",
            chunk.start_slot
        );
        expected = chunk
            .end_slot
            .checked_add(1)
            .context("chunk end_slot + 1 overflows")?;
    }
    let want_end = end_slot
        .checked_add(1)
        .context("range end_slot + 1 overflows")?;
    ensure!(
        expected == want_end,
        "chunk coverage ends at {} instead of {end_slot}",
        expected - 1
    );
    Ok(())
}

fn ensure_no_published_archive_file(output: &Path) -> Result<()> {
    for name in EPOCH_ARCHIVE_FILES {
        let path = output.join(name);
        if path.exists() {
            bail!("archive file {} already exists", path.display());
        }
    }
    Ok(())
}

fn verify_bytes(bytes: &[u8], expected_len: u64, expected_sha: &str, label: &str) -> Result<()> {
    ensure!(
        bytes.len() as u64 == expected_len,
        "{label} length {} does not match manifest {expected_len}",
        bytes.len()
    );
    let actual_sha = hex::encode(Sha256::digest(bytes));
    ensure!(
        actual_sha == expected_sha,
        "{label} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
    );
    Ok(())
}

fn drain_to_eof(reader: &mut impl Read) -> Result<()> {
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
    }
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    read: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            read: 0,
        }
    }

    fn finish(self) -> (u64, [u8; 32]) {
        (self.read, self.hasher.finalize().into())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.read += n as u64;
        Ok(n)
    }
}

struct ArchivePaths {
    blocks: PathBuf,
    signatures: PathBuf,
    blockhash: PathBuf,
    vote: PathBuf,
    poh: PathBuf,
    shredding: PathBuf,
    registry: PathBuf,
    registry_counts: PathBuf,
    registry_index: PathBuf,
    tail: PathBuf,
}

fn temp_paths(output: &Path) -> ArchivePaths {
    ArchivePaths {
        blocks: output.join(format!("{ARCHIVE_V2_BLOCKS_FILE}.tmp")),
        signatures: output.join(format!("{ARCHIVE_V2_SIGNATURES_FILE}.tmp")),
        blockhash: output.join(format!("{ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE}.tmp")),
        vote: output.join(format!("{ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE}.tmp")),
        poh: output.join(format!("{ARCHIVE_V2_POH_FILE}.tmp")),
        shredding: output.join(format!("{ARCHIVE_V2_SHREDDING_FILE}.tmp")),
        registry: output.join(format!("{ARCHIVE_V2_PUBKEY_REGISTRY_FILE}.tmp")),
        registry_counts: output.join(format!("{ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE}.tmp")),
        registry_index: output.join(format!("{ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE}.tmp")),
        tail: output.join(format!("{ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE}.tmp")),
    }
}

fn remove_temps(temps: &ArchivePaths) {
    for path in [
        &temps.blocks,
        &temps.signatures,
        &temps.blockhash,
        &temps.vote,
        &temps.poh,
        &temps.shredding,
        &temps.registry,
        &temps.registry_counts,
        &temps.registry_index,
        &temps.tail,
    ] {
        let _ = fs::remove_file(path);
    }
}

fn prepare_registry(temps: &ArchivePaths, counts: PubkeyCounts) -> Result<KeyIndex> {
    let ordered = ordered_registry(counts);
    write_registry(&temps.registry, &ordered.keys)
        .with_context(|| format!("write {}", temps.registry.display()))?;
    {
        let file = File::create(&temps.registry_counts)
            .with_context(|| format!("create {}", temps.registry_counts.display()))?;
        let mut writer = BufWriter::new(file);
        for count in &ordered.counts {
            write_u32_varint(&mut writer, *count)?;
        }
        writer.flush()?;
    }
    let index = KeyIndex::build_from_slice_low_memory(&ordered.keys);
    index
        .write(&temps.registry_index)
        .with_context(|| format!("write {}", temps.registry_index.display()))?;
    Ok(index)
}

#[derive(Clone, Copy)]
struct PreviousBlockhash {
    hash: [u8; 32],
    slot: u64,
}

#[derive(Clone, Copy)]
struct RollingBlockhash {
    hash: [u8; 32],
    block_id: i32,
    slot: u64,
}

#[derive(Default)]
struct RollingBlockhashes {
    map: HashMap<[u8; 32], (i32, u64)>,
    order: VecDeque<RollingBlockhash>,
}

impl RollingBlockhashes {
    fn seed(&mut self, tail: &[PreviousBlockhash]) -> Result<()> {
        for (index, item) in tail.iter().enumerate() {
            let distance =
                i32::try_from(tail.len() - index).context("previous blockhash tail exceeds i32")?;
            self.insert(item.hash, -distance, item.slot)?;
        }
        Ok(())
    }

    fn insert(&mut self, hash: [u8; 32], block_id: i32, slot: u64) -> Result<()> {
        if self.map.contains_key(&hash) {
            bail!(
                "duplicate blockhash {} at block_id {block_id} slot {slot}",
                bs58::encode(hash).into_string()
            );
        }
        self.map.insert(hash, (block_id, slot));
        self.order.push_back(RollingBlockhash {
            hash,
            block_id,
            slot,
        });
        while self.order.len() > ROLLING_BLOCKHASH_CAPACITY {
            self.remove_front();
        }
        Ok(())
    }

    fn prune_for_slot(&mut self, current_slot: u64) -> Result<()> {
        loop {
            let Some(entry) = self.order.front().copied() else {
                return Ok(());
            };
            if entry.slot > current_slot {
                bail!(
                    "rolling blockhash slot {} is ahead of current slot {current_slot}",
                    entry.slot
                );
            }
            if current_slot - entry.slot <= RECENT_BLOCKHASH_SLOT_WINDOW {
                return Ok(());
            }
            self.remove_front();
        }
    }

    fn resolve(&self, hash: &[u8; 32], slot: u64) -> Result<OwnedCompactRecentBlockhash> {
        let Some((block_id, hash_slot)) = self.map.get(hash).copied() else {
            return Ok(OwnedCompactRecentBlockhash::Nonce(*hash));
        };
        if hash_slot > slot {
            bail!(
                "slot {slot} recent_blockhash {} points at future slot {hash_slot}",
                bs58::encode(hash).into_string()
            );
        }
        if slot - hash_slot > RECENT_BLOCKHASH_SLOT_WINDOW {
            return Ok(OwnedCompactRecentBlockhash::Nonce(*hash));
        }
        Ok(OwnedCompactRecentBlockhash::Id(block_id))
    }

    fn remove_front(&mut self) {
        if let Some(old) = self.order.pop_front()
            && self.map.get(&old.hash).copied() == Some((old.block_id, old.slot))
        {
            self.map.remove(&old.hash);
        }
    }
}

struct RekeyVisitor<'a> {
    local_to_global: &'a [CompactPubkey],
    epoch_key_index: &'a KeyIndex,
    rolling: &'a RollingBlockhashes,
    slot: u64,
    nonce_recent_blockhashes: u64,
}

impl ArchiveV2WireRewriteVisitor for RekeyVisitor<'_> {
    type Checkpoint = u64;

    fn checkpoint(&mut self) -> Self::Checkpoint {
        self.nonce_recent_blockhashes
    }

    fn rewrite_pubkey(
        &mut self,
        pubkey: CompactPubkey,
        _class: ArchiveV2WireReferenceClass,
    ) -> Result<CompactPubkey> {
        remap_pubkey(pubkey, self.local_to_global, self.epoch_key_index)
    }

    fn rewrite_recent_blockhash_nonce(
        &mut self,
        nonce: [u8; 32],
    ) -> Result<OwnedCompactRecentBlockhash> {
        let resolved = self.rolling.resolve(&nonce, self.slot)?;
        if matches!(resolved, OwnedCompactRecentBlockhash::Nonce(_)) {
            self.nonce_recent_blockhashes = self
                .nonce_recent_blockhashes
                .checked_add(1)
                .context("nonce_recent_blockhashes overflow")?;
        }
        Ok(resolved)
    }

    fn rollback(&mut self, checkpoint: Self::Checkpoint) {
        self.nonce_recent_blockhashes = checkpoint;
    }
}

struct WriterStats {
    blocks: u64,
    transactions: u64,
    entries: u64,
    rewards: u64,
    nonce_recent_blockhashes: u64,
}

struct StreamingArchiveWriter {
    blocks: BufWriter<File>,
    signatures: BufWriter<File>,
    poh: WincodeLeb128FramedWriter<BufWriter<File>>,
    shredding: WincodeLeb128FramedWriter<BufWriter<File>>,
    blockhashes: Vec<u8>,
    block_times: Vec<i64>,
    vote_hashes: Vec<u8>,
    tail: Vec<PreviousBlockhash>,
    rolling: RollingBlockhashes,
    zstd_level: i32,
    rows: Vec<ArchiveV2HotBlockIndexRow>,
    compressed_offset: u64,
    next_tx_ordinal: u64,
    next_signature_ordinal: u64,
    entries: u64,
    rewards: u64,
    nonce_recent_blockhashes: u64,
    key_index: KeyIndex,
    paths: ArchivePaths,
}

impl StreamingArchiveWriter {
    fn create(
        temps: &ArchivePaths,
        key_index: KeyIndex,
        tail: Vec<PreviousBlockhash>,
        zstd_level: i32,
    ) -> Result<Self> {
        let mut rolling = RollingBlockhashes::default();
        rolling.seed(&tail)?;
        Ok(Self {
            blocks: BufWriter::new(File::create(&temps.blocks)?),
            signatures: BufWriter::new(File::create(&temps.signatures)?),
            poh: WincodeLeb128FramedWriter::new(BufWriter::new(File::create(&temps.poh)?)),
            shredding: WincodeLeb128FramedWriter::new(BufWriter::new(File::create(
                &temps.shredding,
            )?)),
            blockhashes: Vec::new(),
            block_times: Vec::new(),
            vote_hashes: Vec::new(),
            tail,
            rolling,
            zstd_level,
            rows: Vec::new(),
            compressed_offset: 0,
            next_tx_ordinal: 0,
            next_signature_ordinal: 0,
            entries: 0,
            rewards: 0,
            nonce_recent_blockhashes: 0,
            key_index,
            paths: ArchivePaths {
                blocks: temps.blocks.clone(),
                signatures: temps.signatures.clone(),
                blockhash: temps.blockhash.clone(),
                vote: temps.vote.clone(),
                poh: temps.poh.clone(),
                shredding: temps.shredding.clone(),
                registry: temps.registry.clone(),
                registry_counts: temps.registry_counts.clone(),
                registry_index: temps.registry_index.clone(),
                tail: temps.tail.clone(),
            },
        })
    }

    fn write_from_bundle(
        &mut self,
        expected_slot: u64,
        bundle_bytes: &[u8],
        extras: &crate::format::ChunkExtrasRecord,
    ) -> Result<()> {
        let bundle: BlockzillaGetBlockBundleV1 =
            wincode::config::deserialize(bundle_bytes, wincode_leb128_config())
                .with_context(|| format!("decode bundle for slot {expected_slot}"))?;
        ensure!(
            bundle.version == 1
                && bundle.slot == expected_slot
                && bundle.hot_block_encoding == BlockzillaGetBlockBlobEncoding::ZstdWincode
                && bundle.block_access_encoding == BlockzillaGetBlockBlobEncoding::Wincode,
            "invalid bundle envelope for slot {expected_slot}"
        );
        let access_bytes = bundle
            .block_access
            .as_deref()
            .with_context(|| format!("missing block_access for slot {expected_slot}"))?;
        let access: ArchiveV2BlockAccessBlob =
            wincode::config::deserialize(access_bytes, wincode_leb128_config())
                .with_context(|| format!("decode block_access for slot {expected_slot}"))?;
        let hot_raw = zstd::bulk::decompress(&bundle.hot_block, MAX_HOT_BYTES)
            .with_context(|| format!("decompress hot_block for slot {expected_slot}"))?;
        let mut blob: ArchiveV2HotBlockBlob =
            wincode::config::deserialize(&hot_raw, wincode_leb128_config())
                .with_context(|| format!("decode hot_block for slot {expected_slot}"))?;
        ensure!(
            blob.header.slot == expected_slot,
            "hot block slot {} disagrees with bundle slot {expected_slot}",
            blob.header.slot
        );

        let block_id = u32::try_from(self.rows.len()).context("archive block_id exceeds u32")?;
        self.rolling.prune_for_slot(expected_slot)?;

        // Build O(1) block-local pubkey ID -> epoch-global CompactPubkey table.
        let mut local_to_global = Vec::with_capacity(access.pubkeys.len());
        for (index, item) in access.pubkeys.iter().enumerate() {
            ensure!(
                item.id == index as u32 + 1,
                "non-sequential local pubkey ID {} at slot {expected_slot}",
                item.id
            );
            local_to_global.push(self.key_index.compact(&item.pubkey));
        }

        // Rewrite block header.
        blob.header.blockhash_id = block_id;
        blob.header.previous_blockhash_id = block_id.saturating_sub(1);
        if let Some(rewards) = &mut blob.header.rewards {
            self.rewards = self
                .rewards
                .checked_add(rewards.decoded.len() as u64)
                .context("reward count overflow")?;
            for reward in &mut rewards.decoded {
                reward.pubkey = remap_pubkey(reward.pubkey, &local_to_global, &self.key_index)?;
            }
        }

        // Rewrite messages and metadata directly on the wire using blockzilla-archive-v2's
        // bounded streaming wire rewriter (no object-graph allocation, wire-boundary safe).
        let mut new_messages = Vec::with_capacity(blob.message_bytes.len());
        let mut new_metadata = Vec::with_capacity(blob.metadata_bytes.len());
        let mut new_rows = Vec::with_capacity(blob.tx_rows.len());
        let limits = ArchiveV2WireRewriteLimits::default();
        let mut visitor = RekeyVisitor {
            local_to_global: &local_to_global,
            epoch_key_index: &self.key_index,
            rolling: &self.rolling,
            slot: expected_slot,
            nonce_recent_blockhashes: self.nonce_recent_blockhashes,
        };

        for row in &blob.tx_rows {
            let msg_start = row.message_offset as usize;
            let msg_end = msg_start
                .checked_add(row.message_len as usize)
                .context("message slice overflow")?;
            let msg_slice = blob
                .message_bytes
                .get(msg_start..msg_end)
                .context("message slice out of bounds")?;
            let new_msg_offset =
                u32::try_from(new_messages.len()).context("rewritten message offset overflow")?;
            rewrite_archive_v2_hot_message_wire(msg_slice, &mut new_messages, &mut visitor, limits)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "rewrite message tx#{} slot {expected_slot}: {err}",
                        row.tx_index
                    )
                })?;
            let new_msg_len = u32::try_from(new_messages.len() - new_msg_offset as usize)
                .context("rewritten message len overflow")?;

            let (new_meta_offset, new_meta_len) = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA
                != 0
            {
                let meta_start = row.metadata_offset as usize;
                let meta_end = meta_start
                    .checked_add(row.metadata_len as usize)
                    .context("metadata slice overflow")?;
                let meta_slice = blob
                    .metadata_bytes
                    .get(meta_start..meta_end)
                    .context("metadata slice out of bounds")?;
                let offset = u32::try_from(new_metadata.len())
                    .context("rewritten metadata offset overflow")?;
                rewrite_archive_v2_current_metadata_wire(
                    meta_slice,
                    &mut new_metadata,
                    &mut visitor,
                    limits,
                )
                .map_err(|err| {
                    anyhow::anyhow!(
                        "rewrite metadata tx#{} slot {expected_slot}: {err}",
                        row.tx_index
                    )
                })?;
                let len = u32::try_from(new_metadata.len() - offset as usize)
                    .context("rewritten metadata len overflow")?;
                (offset, len)
            } else {
                (0, 0)
            };

            new_rows.push(ArchiveV2HotTxRow {
                tx_index: row.tx_index,
                flags: row.flags,
                message_offset: new_msg_offset,
                message_len: new_msg_len,
                metadata_offset: new_meta_offset,
                metadata_len: new_meta_len,
                signature_count: row.signature_count,
                reserved: row.reserved,
            });
        }

        self.nonce_recent_blockhashes = visitor.nonce_recent_blockhashes;
        blob.tx_rows = new_rows;
        blob.message_bytes = new_messages;
        blob.metadata_bytes = new_metadata;

        let reencoded = wincode::config::serialize(&blob, wincode_leb128_config())
            .with_context(|| format!("serialize rekeyed hot block {expected_slot}"))?;
        let compressed = zstd::bulk::compress(&reencoded, self.zstd_level)
            .with_context(|| format!("compress rekeyed hot block {expected_slot}"))?;
        let compressed_len =
            u32::try_from(compressed.len()).context("compressed block exceeds u32")?;
        let uncompressed_len =
            u32::try_from(reencoded.len()).context("uncompressed block exceeds u32")?;

        self.blocks.write_all(&compressed)?;
        self.signatures.write_all(&access.signatures)?;
        ensure!(
            access.signatures.len() % 64 == 0,
            "slot {expected_slot} signatures not multiple of 64"
        );
        let signature_count =
            u32::try_from(access.signatures.len() / 64).context("signature_count exceeds u32")?;

        self.entries = self
            .entries
            .checked_add(extras.poh.len() as u64)
            .context("entries overflow")?;
        self.blockhashes.extend_from_slice(&access.blockhash);
        self.block_times.push(blob.header.block_time.unwrap_or(0));
        self.rolling.insert(
            access.blockhash,
            i32::try_from(block_id).context("blockhash id exceeds i32")?,
            expected_slot,
        )?;
        self.vote_hashes.extend_from_slice(&[0u8; VOTE_HASH_ROW_LEN]);

        self.poh.write(&WincodeArchiveV2PohRecord {
            block_id,
            slot: expected_slot,
            entries: extras.poh.clone(),
        })?;
        self.shredding.write(&WincodeArchiveV2ShreddingRecord {
            block_id,
            slot: expected_slot,
            shredding: extras.shredding.clone(),
        })?;

        let tx_count = blob.tx_count;
        self.rows.push(ArchiveV2HotBlockIndexRow {
            block_id,
            slot: expected_slot,
            compressed_offset: self.compressed_offset,
            compressed_len,
            uncompressed_len,
            tx_count,
            first_tx_ordinal: self.next_tx_ordinal,
            first_signature_ordinal: self.next_signature_ordinal,
            signature_count,
        });
        self.compressed_offset = self
            .compressed_offset
            .checked_add(u64::from(compressed_len))
            .context("compressed_offset overflow")?;
        self.next_tx_ordinal = self
            .next_tx_ordinal
            .checked_add(u64::from(tx_count))
            .context("tx ordinal overflow")?;
        self.next_signature_ordinal = self
            .next_signature_ordinal
            .checked_add(u64::from(signature_count))
            .context("signature ordinal overflow")?;
        Ok(())
    }

    fn finish(mut self, output: &Path) -> Result<WriterStats> {
        self.blocks.flush()?;
        self.signatures.flush()?;
        self.poh.flush()?;
        self.poh
            .into_inner()
            .into_inner()
            .map_err(|err| anyhow::anyhow!("flush poh: {err}"))?;
        self.shredding.flush()?;
        self.shredding
            .into_inner()
            .into_inner()
            .map_err(|err| anyhow::anyhow!("flush shredding: {err}"))?;

        fs::write(&self.paths.blockhash, &self.blockhashes)?;
        fs::write(&self.paths.vote, &self.vote_hashes)?;
        let mut tail_bytes = Vec::with_capacity(self.tail.len() * 40);
        for item in &self.tail {
            tail_bytes.extend_from_slice(&item.hash);
            tail_bytes.extend_from_slice(&item.slot.to_le_bytes());
        }
        fs::write(&self.paths.tail, &tail_bytes)?;

        fs::rename(&self.paths.blocks, output.join(ARCHIVE_V2_BLOCKS_FILE))?;
        fs::rename(
            &self.paths.signatures,
            output.join(ARCHIVE_V2_SIGNATURES_FILE),
        )?;
        fs::rename(
            &self.paths.blockhash,
            output.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
        )?;
        fs::rename(
            &self.paths.tail,
            output.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE),
        )?;
        fs::rename(
            &self.paths.vote,
            output.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
        )?;
        fs::rename(&self.paths.poh, output.join(ARCHIVE_V2_POH_FILE))?;
        fs::rename(&self.paths.shredding, output.join(ARCHIVE_V2_SHREDDING_FILE))?;
        fs::rename(
            &self.paths.registry,
            output.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE),
        )?;
        fs::rename(
            &self.paths.registry_counts,
            output.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE),
        )?;
        fs::rename(
            &self.paths.registry_index,
            output.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE),
        )?;

        write_archive_v2_hot_block_index(
            &output.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
            self.compressed_offset,
            self.zstd_level,
            INDEX_FLAGS,
            &self.rows,
        )?;
        let bh_rows: Vec<ArchiveV2BlockhashIndexV3Row> = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let mut blockhash = [0u8; 32];
                blockhash.copy_from_slice(&self.blockhashes[index * 32..(index + 1) * 32]);
                ArchiveV2BlockhashIndexV3Row {
                    slot: row.slot,
                    blockhash,
                    block_time: self.block_times[index],
                }
            })
            .collect();
        write_archive_v2_blockhash_index_v3(
            &output.join(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE),
            &bh_rows,
        )?;

        let blocks = self.rows.len() as u64;
        write_metadata_receipt(
            output,
            blocks,
            self.next_tx_ordinal,
            self.entries,
            self.rewards,
            self.nonce_recent_blockhashes,
        )?;
        Ok(WriterStats {
            blocks,
            transactions: self.next_tx_ordinal,
            entries: self.entries,
            rewards: self.rewards,
            nonce_recent_blockhashes: self.nonce_recent_blockhashes,
        })
    }
}

fn write_metadata_receipt(
    output: &Path,
    blocks: u64,
    transactions: u64,
    entries: u64,
    rewards: u64,
    nonce_recent_blockhashes: u64,
) -> Result<()> {
    let path = output.join(ARCHIVE_V2_META_FILE);
    let temporary = output.join(format!("{ARCHIVE_V2_META_FILE}.tmp"));
    let result = (|| {
        let file = File::create(&temporary)?;
        let mut writer = WincodeLeb128FramedWriter::new(BufWriter::new(file));
        writer.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
        }))?;
        writer.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks,
            transactions,
            entries,
            rewards,
            nonce_recent_blockhashes,
            ..WincodeArchiveV2Footer::default()
        }))?;
        writer.flush()?;
        fs::rename(&temporary, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCoverage {
    pub version: u8,
    pub epoch: u64,
    pub coverage: CoverageSummary,
    pub samples: Vec<EpochHandoffSuccessor>,
    pub successor: EpochHandoffSuccessor,
    pub objects: BTreeMap<String, LocalObjectDigest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageSummary {
    pub kind: String,
    pub epoch_first_slot: u64,
    pub epoch_last_slot: u64,
    pub block_count: u64,
    pub first_block_slot: u64,
    pub last_block_slot: u64,
    pub slots_sha256: String,
    pub skipped_slot_count: u64,
    pub abandoned_fork_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalObjectDigest {
    pub length: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteObjectDigest {
    pub length: u64,
    pub etag: String,
    pub sha256: String,
}

#[derive(Serialize)]
struct EpochReadyReceipt<'a> {
    version: u8,
    epoch: u64,
    bucket: &'a str,
    source_prefix: &'a str,
    coverage: &'a CoverageSummary,
    samples: &'a [EpochHandoffSuccessor],
    successor: &'a EpochHandoffSuccessor,
    message_schema: u8,
    metadata_schema: u8,
    tail_schema: &'static str,
    objects: &'a BTreeMap<String, RemoteObjectDigest>,
}

impl LocalCoverage {
    pub fn read(directory: &Path, expected_epoch: u64) -> Result<Self> {
        let path = directory.join(LOCAL_COVERAGE_FILE);
        let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let parsed: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", path.display()))?;
        ensure!(
            parsed.version == 1
                && parsed.epoch == expected_epoch
                && parsed.coverage.kind == COVERAGE_KIND
                && parsed.objects.len() == EPOCH_ARCHIVE_FILES.len()
                && EPOCH_ARCHIVE_FILES
                    .iter()
                    .all(|name| parsed.objects.contains_key(*name)),
            "invalid GETBLOCK-EPOCH-COVERAGE.json for epoch {expected_epoch}"
        );
        Ok(parsed)
    }

    /// Build the exact `GETBLOCK-EPOCH-READY.json` payload matching
    /// `blockzilla/ledger-archive/src/publication.rs` for `archive_index_handoff`.
    pub fn ready_bytes(
        &self,
        bucket: &str,
        source_prefix: &str,
        remote_objects: &BTreeMap<String, RemoteObjectDigest>,
    ) -> Result<Vec<u8>> {
        ensure!(
            remote_objects.len() == self.objects.len()
                && self.objects.iter().all(|(name, local)| {
                    remote_objects.get(name).is_some_and(|remote| {
                        remote.length == local.length
                            && remote.sha256 == local.sha256
                            && valid_quoted_etag(&remote.etag)
                    })
                }),
            "remote Compact V2 objects differ from checked local coverage"
        );
        let ready = EpochReadyReceipt {
            version: self.version,
            epoch: self.epoch,
            bucket,
            source_prefix,
            coverage: &self.coverage,
            samples: &self.samples,
            successor: &self.successor,
            message_schema: 0,
            metadata_schema: 0,
            tail_schema: "hash_and_slot40",
            objects: remote_objects,
        };
        let mut bytes = serde_json::to_vec(&ready)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// Extract the first produced block in `epoch + 1` directly from a sealed
/// chunk index (`ChunkIndexV1`) to serve as `GETBLOCK-EPOCH-COVERAGE.json`'s
/// successor anchor for `epoch`.
pub fn extract_epoch_successor<S: ChunkSource>(
    source: &S,
    epoch: u64,
) -> Result<EpochHandoffSuccessor> {
    let next_epoch = epoch.checked_add(1).context("next epoch overflow")?;
    let (_, epoch_end) = epoch_slot_range(epoch)?;
    let next_chunks = source.list_chunks(next_epoch)?;
    let first_non_empty = next_chunks
        .iter()
        .find(|m| m.block_count > 0)
        .with_context(|| format!("epoch {next_epoch} has no sealed chunk with a produced block"))?;
    let index_bytes = source.load_index(first_non_empty)?;
    verify_bytes(
        &index_bytes,
        first_non_empty.objects.index.length,
        &first_non_empty.objects.index.sha256,
        CHUNK_INDEX_FILE,
    )?;
    let index = ChunkIndexV1::decode(&index_bytes)?;
    for (offset, row) in index.entries.iter().enumerate() {
        if row.kind == ChunkSlotKind::ProducedBlock {
            let slot = index.start_slot + offset as u64;
            ensure!(
                slot > epoch_end && row.parent_slot <= epoch_end,
                "first produced block {slot} in epoch {next_epoch} has parent_slot {} outside epoch {epoch}",
                row.parent_slot
            );
            return Ok(EpochHandoffSuccessor {
                slot,
                parent_slot: row.parent_slot,
                blockhash: bs58::encode(row.blockhash).into_string(),
                previous_blockhash: bs58::encode(row.previous_blockhash).into_string(),
            });
        }
    }
    bail!("chunk {}..={} reported blocks but index had no ProducedBlock", first_non_empty.start_slot, first_non_empty.end_slot)
}

fn valid_quoted_etag(etag: &str) -> bool {
    let Some(opaque) = etag.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    !opaque.is_empty()
        && opaque.len() <= 128
        && opaque.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
}

fn write_local_coverage(
    output: &Path,
    epoch: u64,
    block_slots: &[u64],
    skipped_slot_count: u64,
    abandoned_fork_count: u64,
    samples: Vec<EpochHandoffSuccessor>,
    successor: EpochHandoffSuccessor,
) -> Result<()> {
    let (epoch_first_slot, epoch_last_slot) = epoch_slot_range(epoch)?;
    ensure!(
        block_slots.len() as u64 + skipped_slot_count + abandoned_fork_count == SLOTS_PER_EPOCH,
        "coverage counts do not sum to one epoch"
    );
    let mut slot_hasher = Sha256::new();
    for slot in block_slots {
        slot_hasher.update(slot.to_le_bytes());
    }
    let slots_sha256 = hex::encode(slot_hasher.finalize());
    let mut objects = BTreeMap::new();
    for name in EPOCH_ARCHIVE_FILES {
        let path = output.join(name);
        let mut file = File::open(&path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65_536];
        let mut length = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            length += n as u64;
        }
        objects.insert(
            name.to_owned(),
            LocalObjectDigest {
                length,
                sha256: hex::encode(hasher.finalize()),
            },
        );
    }
    let receipt = LocalCoverage {
        version: 1,
        epoch,
        coverage: CoverageSummary {
            kind: COVERAGE_KIND.to_owned(),
            epoch_first_slot,
            epoch_last_slot,
            block_count: block_slots.len() as u64,
            first_block_slot: *block_slots.first().context("no first block")?,
            last_block_slot: *block_slots.last().context("no last block")?,
            slots_sha256,
            skipped_slot_count,
            abandoned_fork_count,
        },
        samples,
        successor,
        objects,
    };
    let bytes = serde_json::to_vec_pretty(&receipt)?;
    let path = output.join(LOCAL_COVERAGE_FILE);
    let tmp = output.join(format!("{LOCAL_COVERAGE_FILE}.tmp"));
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn decode_hash(value: &str) -> Result<[u8; 32]> {
    let bytes = bs58::decode(value)
        .into_vec()
        .with_context(|| format!("decode base58 hash {value}"))?;
    bytes
        .as_slice()
        .try_into()
        .with_context(|| format!("hash {value} is not 32 bytes"))
}
