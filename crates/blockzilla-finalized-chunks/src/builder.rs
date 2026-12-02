//! Atomic writer for one immutable finalized ledger chunk directory.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::format::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkIndexV1, ChunkManifestV1, ChunkObjectMeta, ChunkObjects,
    ChunkSlotEntry, ChunkSlotKind, TailBlockhash, chunk_dir_name, epoch_for_slot,
    write_extras_header, write_extras_record, write_pubkey_counts_zstd,
};
use crate::payload::{DEFAULT_ZSTD_LEVEL, EncodedChunkBlock, PubkeyCounts};

#[derive(Clone, Debug)]
pub struct SealedChunk {
    pub dir: PathBuf,
    pub manifest: ChunkManifestV1,
    pub index_bytes: Vec<u8>,
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(mut self) -> Result<(W, u64, [u8; 32])> {
        self.inner.flush()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok((self.inner, self.written, digest))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Streams finalized blocks, proven skips, and abandoned forks for one
/// contiguous slot window `[start_slot..=end_slot]` into an atomic temporary
/// directory, then installs `parent/epoch-N/chunk-<start>-<end>/`.
pub struct ChunkBuilder {
    epoch: u64,
    start_slot: u64,
    end_slot: u64,
    next_slot: u64,
    zstd_level: i32,
    epoch_dir: PathBuf,
    temp_dir: tempfile::TempDir,
    bundles: HashingWriter<BufWriter<File>>,
    extras: zstd::stream::write::Encoder<'static, HashingWriter<BufWriter<File>>>,
    entries: Vec<ChunkSlotEntry>,
    counts: PubkeyCounts,
    block_count: u64,
    skip_count: u64,
    fork_count: u64,
    first_block_slot: Option<u64>,
    last_block_slot: Option<u64>,
    first_parent_slot: Option<u64>,
    boundary_previous_blockhash: Option<[u8; 32]>,
    last_blockhash: Option<[u8; 32]>,
    previous_tail: Option<Vec<TailBlockhash>>,
    degraded_source: Option<String>,
}

impl ChunkBuilder {
    pub fn create(
        root_dir: &Path,
        start_slot: u64,
        end_slot: u64,
        zstd_level: i32,
    ) -> Result<Self> {
        ensure!(end_slot >= start_slot, "chunk end_slot < start_slot");
        let epoch = epoch_for_slot(start_slot);
        ensure!(
            epoch_for_slot(end_slot) == epoch,
            "chunk {start_slot}..={end_slot} crosses epoch boundary"
        );
        let epoch_dir = root_dir.join(format!("epoch-{epoch}"));
        fs::create_dir_all(&epoch_dir)
            .with_context(|| format!("create {}", epoch_dir.display()))?;
        let final_dir = epoch_dir.join(chunk_dir_name(start_slot, end_slot));
        ensure!(
            !final_dir.exists(),
            "chunk directory {} already exists",
            final_dir.display()
        );
        let temp_dir = tempfile::Builder::new()
            .prefix(".chunk-tmp-")
            .tempdir_in(&epoch_dir)
            .context("create temp chunk dir")?;

        let bundles_file = File::create(temp_dir.path().join(CHUNK_BUNDLES_FILE))
            .context("create chunk.bundles.bin")?;
        let extras_file = File::create(temp_dir.path().join(CHUNK_EXTRAS_FILE))
            .context("create chunk.extras.zst")?;
        let mut extras = zstd::stream::write::Encoder::new(
            HashingWriter::new(BufWriter::new(extras_file)),
            zstd_level,
        )
        .context("create zstd encoder for chunk.extras.zst")?;
        write_extras_header(&mut extras)?;

        let capacity = usize::try_from(end_slot - start_slot + 1).context("chunk slot count")?;
        Ok(Self {
            epoch,
            start_slot,
            end_slot,
            next_slot: start_slot,
            zstd_level,
            epoch_dir,
            temp_dir,
            bundles: HashingWriter::new(BufWriter::new(bundles_file)),
            extras,
            entries: Vec::with_capacity(capacity),
            counts: HashMap::new(),
            block_count: 0,
            skip_count: 0,
            fork_count: 0,
            first_block_slot: None,
            last_block_slot: None,
            first_parent_slot: None,
            boundary_previous_blockhash: None,
            last_blockhash: None,
            previous_tail: None,
            degraded_source: None,
        })
    }

    pub fn create_default(root_dir: &Path, start_slot: u64, end_slot: u64) -> Result<Self> {
        Self::create(root_dir, start_slot, end_slot, DEFAULT_ZSTD_LEVEL)
    }

    /// Attach the ≤300 ancestor blockhashes preceding this chunk (used on the
    /// first chunk of an epoch to seed `prev_blockhash_tail.bin`).
    pub fn set_previous_tail(&mut self, tail: Vec<TailBlockhash>) {
        self.previous_tail = Some(tail);
    }

    /// Tag this chunk as built from a degraded fallback source (such as
    /// [`crate::DEGRADED_SOURCE_RPC_ONLY`]). RPC-only chunks can serve temporary
    /// `getBlock` traffic while epoch compaction refuses them until CAR
    /// replacement arrives.
    pub fn set_degraded_source(&mut self, source: impl Into<String>) {
        self.degraded_source = Some(source.into());
    }

    pub fn add_block(&mut self, block: &EncodedChunkBlock) -> Result<()> {
        ensure!(
            block.slot == self.next_slot && block.slot <= self.end_slot,
            "expected slot {}, got block at slot {}",
            self.next_slot,
            block.slot
        );
        ensure!(
            block.parent_slot < block.slot,
            "slot {} parent {} is not earlier",
            block.slot,
            block.parent_slot
        );
        if let Some(prev_slot) = self.last_block_slot {
            ensure!(
                block.parent_slot == prev_slot
                    && Some(block.previous_blockhash) == self.last_blockhash,
                "slot {} parent ({}, {}) does not chain to previous block ({prev_slot})",
                block.slot,
                block.parent_slot,
                bs58::encode(block.previous_blockhash).into_string()
            );
        } else {
            ensure!(
                block.parent_slot < self.start_slot,
                "first block slot {} has parent {} inside chunk without an earlier block",
                block.slot,
                block.parent_slot
            );
            self.first_block_slot = Some(block.slot);
            self.first_parent_slot = Some(block.parent_slot);
            self.boundary_previous_blockhash = Some(block.previous_blockhash);
        }

        let offset = self.bundles.written;
        let bundle_len =
            u32::try_from(block.bundle_bytes.len()).context("bundle length exceeds u32")?;
        self.bundles
            .write_all(&block.bundle_bytes)
            .with_context(|| format!("write bundle for slot {}", block.slot))?;
        write_extras_record(&mut self.extras, &block.extras)
            .with_context(|| format!("write extras for slot {}", block.slot))?;

        for (&key, &freq) in &block.pubkey_counts {
            let entry = self.counts.entry(key).or_insert(0);
            *entry = entry.saturating_add(freq);
        }

        self.entries.push(ChunkSlotEntry {
            kind: ChunkSlotKind::ProducedBlock,
            bundle_offset: offset,
            bundle_len,
            bundle_sha256: block.bundle_sha256,
            parent_slot: block.parent_slot,
            blockhash: block.blockhash,
            previous_blockhash: block.previous_blockhash,
            compressed_len: block.hot.compressed_len,
            uncompressed_len: block.hot.uncompressed_len,
            tx_count: block.hot.tx_count,
            signature_count: block.hot.signature_count,
            block_time: block.block_time,
            block_height: block.block_height,
        });
        self.last_block_slot = Some(block.slot);
        self.last_blockhash = Some(block.blockhash);
        self.block_count += 1;
        self.next_slot += 1;
        Ok(())
    }

    pub fn add_skip(&mut self, slot: u64) -> Result<()> {
        ensure!(
            slot == self.next_slot && slot <= self.end_slot,
            "expected slot {}, got skip at slot {slot}",
            self.next_slot
        );
        self.entries.push(ChunkSlotEntry::skipped(ChunkSlotKind::ProvenSkip));
        self.skip_count += 1;
        self.next_slot += 1;
        Ok(())
    }

    pub fn add_abandoned_fork(&mut self, slot: u64) -> Result<()> {
        ensure!(
            slot == self.next_slot && slot <= self.end_slot,
            "expected slot {}, got abandoned fork at slot {slot}",
            self.next_slot
        );
        self.entries
            .push(ChunkSlotEntry::skipped(ChunkSlotKind::AbandonedFork));
        self.fork_count += 1;
        self.next_slot += 1;
        Ok(())
    }

    pub fn finish(self) -> Result<SealedChunk> {
        let expected_next = self
            .end_slot
            .checked_add(1)
            .context("chunk end_slot + 1 overflows")?;
        if self.next_slot != expected_next {
            bail!(
                "chunk {}..={} is incomplete: next expected slot is {}",
                self.start_slot,
                self.end_slot,
                self.next_slot
            );
        }

        let (bundles_buf, bundles_len, bundles_sha256) = self.bundles.finish()?;
        let bundles_file = bundles_buf
            .into_inner()
            .map_err(|err| anyhow::anyhow!("flush chunk.bundles.bin: {err}"))?;
        bundles_file.sync_all()?;

        let extras_hashing = self.extras.finish().context("finish chunk.extras.zst")?;
        let (extras_buf, extras_len, extras_sha256) = extras_hashing.finish()?;
        let extras_file = extras_buf
            .into_inner()
            .map_err(|err| anyhow::anyhow!("flush chunk.extras.zst: {err}"))?;
        extras_file.sync_all()?;

        let counts_bytes = write_pubkey_counts_zstd(&self.counts, self.zstd_level)?;
        let counts_sha256: [u8; 32] = Sha256::digest(&counts_bytes).into();
        write_and_sync(&self.temp_dir.path().join(CHUNK_COUNTS_FILE), &counts_bytes)?;

        let index = ChunkIndexV1 {
            epoch: self.epoch,
            start_slot: self.start_slot,
            end_slot: self.end_slot,
            bundles_len,
            bundles_sha256,
            first_block_slot: self.first_block_slot,
            last_block_slot: self.last_block_slot,
            first_parent_slot: self.first_parent_slot,
            boundary_previous_blockhash: self.boundary_previous_blockhash,
            last_blockhash: self.last_blockhash,
            entries: self.entries,
        };
        let index_bytes = index.encode()?;
        let index_sha256: [u8; 32] = Sha256::digest(&index_bytes).into();
        write_and_sync(&self.temp_dir.path().join(CHUNK_INDEX_FILE), &index_bytes)?;

        let manifest = ChunkManifestV1 {
            version: 1,
            epoch: self.epoch,
            start_slot: self.start_slot,
            end_slot: self.end_slot,
            block_count: self.block_count,
            skip_count: self.skip_count,
            fork_count: self.fork_count,
            first_block_slot: self.first_block_slot,
            last_block_slot: self.last_block_slot,
            first_parent_slot: self.first_parent_slot,
            boundary_previous_blockhash: self
                .boundary_previous_blockhash
                .map(|h| bs58::encode(h).into_string()),
            last_blockhash: self.last_blockhash.map(|h| bs58::encode(h).into_string()),
            previous_tail: self.previous_tail,
            degraded_source: self.degraded_source,
            objects: ChunkObjects {
                bundles: ChunkObjectMeta {
                    path: CHUNK_BUNDLES_FILE.into(),
                    length: bundles_len,
                    sha256: hex::encode(bundles_sha256),
                    etag: None,
                },
                index: ChunkObjectMeta {
                    path: CHUNK_INDEX_FILE.into(),
                    length: index_bytes.len() as u64,
                    sha256: hex::encode(index_sha256),
                    etag: None,
                },
                extras: ChunkObjectMeta {
                    path: CHUNK_EXTRAS_FILE.into(),
                    length: extras_len,
                    sha256: hex::encode(extras_sha256),
                    etag: None,
                },
                counts: ChunkObjectMeta {
                    path: CHUNK_COUNTS_FILE.into(),
                    length: counts_bytes.len() as u64,
                    sha256: hex::encode(counts_sha256),
                    etag: None,
                },
            },
        };
        manifest.validate()?;
        let manifest_bytes =
            serde_json::to_vec_pretty(&manifest).context("serialize chunk.manifest.json")?;
        write_and_sync(
            &self.temp_dir.path().join(CHUNK_MANIFEST_FILE),
            &manifest_bytes,
        )?;

        let final_dir = self
            .epoch_dir
            .join(chunk_dir_name(self.start_slot, self.end_slot));
        let temp_path = self.temp_dir.keep();
        if let Err(err) = fs::rename(&temp_path, &final_dir) {
            let _ = fs::remove_dir_all(&temp_path);
            return Err(err).with_context(|| format!("install chunk {}", final_dir.display()));
        }
        if let Ok(dir_file) = File::open(&self.epoch_dir) {
            let _ = dir_file.sync_all();
        }
        Ok(SealedChunk {
            dir: final_dir,
            manifest,
            index_bytes,
        })
    }
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {}", path.display()))?;
    Ok(())
}
