//! Immutable, local ID tables with source-bound remote block descriptors.
use crate::Resolved;
use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ArchiveV2HotBlockIndexRow, read_archive_v2_hot_block_index_file,
};
use blockzilla_get_block::{
    foundation_protocol::{PendingLocatorV1, ResolveRequestV1},
    slot_references::{self, TailSchema},
    slot_resolution::{LocatorV1, NamedSourceObject, SourceObjectIdentity},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Component, Path, PathBuf},
};

pub(crate) const SLOTS: u64 = 432_000;
const HOT_INDEX_STRIDE: usize = 256;
const MAX_CATALOG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPOCHS: usize = 4096;

thread_local! {
    static RESOLVE_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(64 * 1024));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupVerify {
    /// Hash every local file and validate every hot-index row at startup.
    Sha256,
    /// Pin read-only file stamps/lengths and sparse hot-index anchors without
    /// reading ~450 GB of historical registries into the OS page cache.
    Metadata,
}
const BLOCKS: &str = "archive-v2-blocks.zstd";
const SIGNATURES: &str = "signatures.bin";
const INDEX: &str = "archive-v2-blocks.index";
const KEYS: &str = "registry.bin";
const HASHES: &str = "blockhash_registry.bin";
const VOTES: &str = "vote_hash_registry.bin";
const TAIL: &str = "prev_blockhash_tail.bin";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u16,
    source_prefix: String,
    generation: String,
    epochs: Vec<EpochManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochManifest {
    epoch: u64,
    message_schema: u8,
    metadata_schema: u8,
    tail_schema: TailSchema,
    objects: Vec<ObjectManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectManifest {
    name: String,
    identity: SourceObjectIdentity,
    relative_path: Option<String>,
    sha256: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    bytes: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    mode: u32,
}

impl Stamp {
    fn read(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            bytes: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mode: meta.mode(),
        }
    }
}

struct PinnedFile {
    file: File,
    stamp: Stamp,
}

impl PinnedFile {
    fn open(
        root: &Path,
        relative: &str,
        expected: &SourceObjectIdentity,
        sha: &str,
        verify: StartupVerify,
    ) -> Result<Self> {
        let path = checked_path(root, relative)?;
        ensure!(valid_digest(sha), "invalid local object SHA256");
        let file = File::open(&path).with_context(|| format!("open local index {relative}"))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == expected.length,
            "local index type or length differs"
        );
        ensure!(meta.mode() & 0o222 == 0, "local index must be read-only");
        let stamp = Stamp::read(&meta);
        if verify == StartupVerify::Sha256 {
            let mut digest = Sha256::new();
            let mut buffer = vec![0u8; 1024 * 1024];
            let mut offset = 0u64;
            while offset < expected.length {
                let length =
                    usize::try_from((expected.length - offset).min(buffer.len() as u64))?;
                file.read_exact_at(&mut buffer[..length], offset)?;
                digest.update(&buffer[..length]);
                offset += length as u64;
            }
            ensure!(
                hex::encode(digest.finalize()) == sha,
                "local index SHA256 differs"
            );
            ensure!(
                stamp == Stamp::read(&file.metadata()?),
                "local index changed during startup verification"
            );
        }
        Ok(Self { file, stamp })
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.stamp == Stamp::read(&self.file.metadata()?),
            "admitted local index changed"
        );
        Ok(())
    }

    fn read(
        &self,
        offset: u64,
        length: usize,
        calls: &mut u64,
        bytes: &mut u64,
    ) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(length);
        self.read_into(offset, length, &mut data, calls, bytes)?;
        Ok(data)
    }

    fn read_into(
        &self,
        offset: u64,
        length: usize,
        data: &mut Vec<u8>,
        calls: &mut u64,
        bytes: &mut u64,
    ) -> Result<()> {
        ensure!(
            offset
                .checked_add(length as u64)
                .is_some_and(|end| end <= self.stamp.bytes),
            "local index range exceeds its pinned length"
        );
        data.resize(length, 0);
        let mut at = 0;
        while at < length {
            *calls = calls.checked_add(1).context("pread call count overflows")?;
            match self.file.read_at(&mut data[at..length], offset + at as u64) {
                Ok(0) => return Err(anyhow!("short pinned local index read")),
                Ok(count) => {
                    at += count;
                    *bytes = bytes
                        .checked_add(count as u64)
                        .context("pread byte count overflows")?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn checked_path(root: &Path, relative: &str) -> Result<PathBuf> {
    ensure!(
        !relative.is_empty() && relative.len() <= 1024,
        "invalid local index path"
    );
    let mut out = root.to_owned();
    for part in Path::new(relative).components() {
        let Component::Normal(part) = part else {
            return Err(anyhow!("local index path escapes the mirror"));
        };
        out.push(part);
        ensure!(
            !fs::symlink_metadata(&out)?.file_type().is_symlink(),
            "local index symlink is not allowed"
        );
    }
    ensure!(
        out.starts_with(root) && out.canonicalize()? == out,
        "local index path escapes the mirror"
    );
    Ok(out)
}

/// Sparse stride index (~13.5 KiB/epoch instead of ~22.5 MiB/epoch full rows),
/// allowing 1,100+ epochs to stay under 16 MiB RAM while resolving any slot in
/// a single <=13.3 KiB `pread` on the pinned open `archive-v2-blocks.index` FD.
struct HotIndex {
    row_count: u32,
    first_slot: u64,
    last_slot: u64,
    stride_slots: Box<[u64]>,
}

fn decode_hot_index_row(raw: &[u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN]) -> ArchiveV2HotBlockIndexRow {
    ArchiveV2HotBlockIndexRow {
        block_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        slot: u64::from_le_bytes(raw[4..12].try_into().unwrap()),
        compressed_offset: u64::from_le_bytes(raw[12..20].try_into().unwrap()),
        compressed_len: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        uncompressed_len: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
        tx_count: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
        first_tx_ordinal: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
        first_signature_ordinal: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        signature_count: u32::from_le_bytes(raw[48..52].try_into().unwrap()),
    }
}

impl HotIndex {
    fn row_offset(ordinal: usize) -> Result<u64> {
        (ordinal as u64)
            .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
            .and_then(|off| off.checked_add(ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64))
            .context("hot index byte offset overflows")
    }

    fn read_row(&self, file: &File, ordinal: usize) -> Result<ArchiveV2HotBlockIndexRow> {
        ensure!(
            ordinal < self.row_count as usize,
            "catalog ordinal missing"
        );
        let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
        file.read_exact_at(&mut raw, Self::row_offset(ordinal)?)?;
        let row = decode_hot_index_row(&raw);
        ensure!(row.block_id as usize == ordinal, "hot index ordinal differs");
        Ok(row)
    }

    fn read_with_prev(
        &self,
        file: &File,
        ordinal: usize,
    ) -> Result<(Option<ArchiveV2HotBlockIndexRow>, ArchiveV2HotBlockIndexRow)> {
        ensure!(
            ordinal < self.row_count as usize,
            "catalog ordinal missing"
        );
        if ordinal == 0 {
            return Ok((None, self.read_row(file, 0)?));
        }
        let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN * 2];
        file.read_exact_at(&mut raw, Self::row_offset(ordinal - 1)?)?;
        let prev = decode_hot_index_row(raw[..ARCHIVE_V2_HOT_INDEX_ROW_LEN].try_into().unwrap());
        let curr = decode_hot_index_row(raw[ARCHIVE_V2_HOT_INDEX_ROW_LEN..].try_into().unwrap());
        ensure!(
            prev.block_id as usize == ordinal - 1
                && curr.block_id as usize == ordinal
                && prev.slot < curr.slot,
            "hot index pair order differs"
        );
        Ok((Some(prev), curr))
    }

    fn find_by_slot(&self, file: &File, slot: u64) -> Result<Option<ArchiveV2HotBlockIndexRow>> {
        if slot < self.first_slot || slot > self.last_slot {
            return Ok(None);
        }
        let bucket = match self.stride_slots.binary_search(&slot) {
            Ok(b) => b,
            Err(0) => return Ok(None),
            Err(b) => b - 1,
        };
        let start_ord = bucket * HOT_INDEX_STRIDE;
        let end_ord = ((bucket + 1) * HOT_INDEX_STRIDE).min(self.row_count as usize);
        let count = end_ord - start_ord;
        let byte_len = count * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
        let mut window = [0u8; HOT_INDEX_STRIDE * ARCHIVE_V2_HOT_INDEX_ROW_LEN];
        file.read_exact_at(&mut window[..byte_len], Self::row_offset(start_ord)?)?;
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
            let mid_slot = u64::from_le_bytes(window[off + 4..off + 12].try_into().unwrap());
            match mid_slot.cmp(&slot) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let raw: &[u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN] = window
                        [off..off + ARCHIVE_V2_HOT_INDEX_ROW_LEN]
                        .try_into()
                        .unwrap();
                    let row = decode_hot_index_row(raw);
                    ensure!(
                        row.block_id as usize == start_ord + mid,
                        "hot index ordinal differs"
                    );
                    return Ok(Some(row));
                }
            }
        }
        Ok(None)
    }
}

struct Epoch {
    epoch: u64,
    message_schema: u8,
    metadata_schema: u8,
    tail_schema: TailSchema,
    identities: Vec<NamedSourceObject>,
    files: BTreeMap<String, PinnedFile>,
    index: HotIndex,
    hash_prefix: u32,
    first_parent: Option<(u64, [u8; 32])>,
}

impl Epoch {
    fn identity(&self, name: &str) -> Result<&SourceObjectIdentity> {
        self.identities
            .iter()
            .find(|o| o.name == name)
            .map(|o| &o.identity)
            .with_context(|| format!("missing source identity {name}"))
    }

    fn index_file(&self) -> Result<&File> {
        Ok(&self.files.get(INDEX).context("hot index is not local")?.file)
    }

    #[cfg(test)]
    fn read_row(&self, ordinal: usize) -> Result<ArchiveV2HotBlockIndexRow> {
        self.index.read_row(self.index_file()?, ordinal)
    }

    fn check_files(&self) -> Result<()> {
        for file in self.files.values() {
            file.check()?;
        }
        Ok(())
    }

    fn pending(
        &self,
        prefix: &str,
        generation: &str,
        row: ArchiveV2HotBlockIndexRow,
    ) -> Result<PendingLocatorV1> {
        Ok(PendingLocatorV1 {
            version: 1,
            source_prefix: prefix.into(),
            generation: generation.into(),
            epoch: self.epoch,
            hot: row.into(),
            message_schema: self.message_schema,
            metadata_schema: self.metadata_schema,
            blocks: self.identity(BLOCKS)?.clone(),
            signatures: self.identity(SIGNATURES)?.clone(),
        })
    }
}

pub struct Catalog {
    source_prefix: String,
    generation: String,
    epochs: BTreeMap<u64, Epoch>,
}

impl Catalog {
    pub fn load(mirror_root: &Path, catalog_path: &Path) -> Result<Self> {
        Self::load_with_verification(mirror_root, catalog_path, StartupVerify::Sha256)
    }

    pub fn load_with_verification(
        mirror_root: &Path,
        catalog_path: &Path,
        verify: StartupVerify,
    ) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(mirror_root)?.is_dir(),
            "mirror root must be a real directory"
        );
        let root = mirror_root.canonicalize()?;
        ensure!(
            !fs::symlink_metadata(catalog_path)?.file_type().is_symlink(),
            "catalog symlink is not allowed"
        );
        let mut raw = Vec::new();
        File::open(catalog_path)?
            .take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut raw)?;
        ensure!(
            raw.len() as u64 <= MAX_CATALOG_BYTES,
            "catalog exceeds its byte bound"
        );
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        ensure!(
            manifest.version == 1
                && !manifest.epochs.is_empty()
                && manifest.epochs.len() <= MAX_EPOCHS,
            "catalog version or epoch count is invalid"
        );
        let mut catalog = Self {
            source_prefix: manifest.source_prefix,
            generation: manifest.generation,
            epochs: BTreeMap::new(),
        };
        for spec in manifest.epochs {
            let epoch = load_epoch(&root, spec, &catalog.source_prefix, &catalog.generation, verify)?;
            ensure!(
                catalog.epochs.insert(epoch.epoch, epoch).is_none(),
                "duplicate catalog epoch"
            );
        }
        Ok(catalog)
    }

    pub fn source_prefix(&self) -> &str {
        &self.source_prefix
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn has_epoch(&self, epoch: u64) -> bool {
        self.epochs.contains_key(&epoch)
    }

    /// Sparse stride lookup + single <=13.3 KiB `pread` on the open index FD.
    pub fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
        let Some(epoch) = self.epochs.get(&(slot / SLOTS)) else {
            return Ok(None);
        };
        let Some(row) = epoch.index.find_by_slot(epoch.index_file()?, slot)? else {
            return Ok(None);
        };
        let pending = epoch.pending(&self.source_prefix, &self.generation, row)?;
        pending
            .validate(&self.source_prefix, &self.generation, slot)
            .map_err(|e| anyhow!(e))?;
        Ok(Some(pending))
    }

    /// One pinned 32-byte read. No hot frame or signature data is read.
    pub fn archived_blockhash(&self, slot: u64) -> Result<Option<[u8; 32]>> {
        let Some(pending) = self.pending(slot)? else {
            return Ok(None);
        };
        let epoch = self
            .epochs
            .get(&pending.epoch)
            .context("catalog epoch missing")?;
        let id = u64::from(pending.hot.block_id)
            .checked_add(u64::from(epoch.hash_prefix))
            .context("block hash offset overflows")?;
        let file = epoch
            .files
            .get(HASHES)
            .context("block hash table missing")?;
        file.check()?;
        let (mut calls, mut bytes) = (0, 0);
        let raw = file.read(
            id.checked_mul(32).context("block hash offset overflows")?,
            32,
            &mut calls,
            &mut bytes,
        )?;
        file.check()?;
        Ok(Some(raw.try_into().expect("checked hash width")))
    }

    pub fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved> {
        let slot = request.source.hot.slot;
        request
            .validate(&self.source_prefix, &self.generation, slot)
            .map_err(|e| anyhow!(e))?;
        let pending = self
            .pending(slot)?
            .context("slot is outside the admitted catalog")?;
        ensure!(
            request.source == pending,
            "request source differs from the admitted catalog"
        );
        let epoch = self
            .epochs
            .get(&pending.epoch)
            .context("catalog epoch missing")?;
        let ordinal = usize::try_from(pending.hot.block_id)?;
        let (prev_row, row) = epoch.index.read_with_prev(epoch.index_file()?, ordinal)?;
        let refs = &request.references;
        let current_id = row
            .block_id
            .checked_add(epoch.hash_prefix)
            .context("header hash ID overflows")?;
        let previous_id = current_id.saturating_sub(1);
        ensure!(
            refs.blockhash_id == current_id && refs.previous_blockhash_id == previous_id,
            "header hash IDs differ from the admitted block ordinal"
        );
        if let Some(prev) = prev_row {
            ensure!(
                refs.parent_slot == prev.slot,
                "parent slot differs from the prior archived block"
            );
        } else if let Some((parent_slot, _)) = epoch.first_parent {
            ensure!(
                refs.parent_slot == parent_slot,
                "first parent slot differs from the pinned predecessor tail"
            );
        }
        epoch.check_files()?;
        let mut pread_calls = 0u64;
        let mut pread_bytes = 0u64;
        let tables = RESOLVE_SCRATCH
            .with(|cell| {
                let mut scratch = cell.borrow_mut();
                slot_references::resolve_with_scratch(
                    refs,
                    &row,
                    &epoch.identities,
                    epoch.tail_schema,
                    &mut scratch,
                    |name, offset, length, buf| {
                        epoch
                            .files
                            .get(name)
                            .ok_or_else(|| "requested table is not locally admitted".to_string())?
                            .read_into(offset, length, buf, &mut pread_calls, &mut pread_bytes)
                            .map_err(|e| e.to_string())
                    },
                )
            })
            .map_err(|e| anyhow!(e))?;
        if ordinal == 0
            && let Some((_, expected)) = epoch.first_parent
        {
            ensure!(
                tables.previous_blockhash == expected,
                "first parent hash differs from the pinned predecessor tail"
            );
        }
        let locator = LocatorV1 {
            version: 1,
            source_prefix: self.source_prefix.clone(),
            generation: self.generation.clone(),
            epoch: epoch.epoch,
            hot: pending.hot,
            parent_slot: refs.parent_slot,
            blockhash: tables.blockhash,
            previous_blockhash: tables.previous_blockhash,
            message_schema: epoch.message_schema,
            metadata_schema: epoch.metadata_schema,
            blocks: pending.blocks,
            signatures: pending.signatures,
        };
        let resolution = tables
            .into_resolution(refs, locator, epoch.identities.clone())
            .map_err(|e| anyhow!(e))?;
        epoch.check_files()?;
        Ok(Resolved {
            resolution,
            pread_calls,
            pread_bytes,
        })
    }
}

fn load_hot_index(
    file: &File,
    first_slot: u64,
    last_slot: u64,
    blocks_identity: &SourceObjectIdentity,
    signatures_identity: &SourceObjectIdentity,
    source_prefix: &str,
    generation: &str,
    epoch_num: u64,
    message_schema: u8,
    metadata_schema: u8,
    verify: StartupVerify,
) -> Result<HotIndex> {
    if verify == StartupVerify::Sha256 {
        let index = read_archive_v2_hot_block_index_file(file.try_clone()?, Path::new(INDEX))?;
        ensure!(
            index.flags == 0 && !index.rows.is_empty() && index.rows.len() <= SLOTS as usize,
            "catalog requires bounded independent-zstd blocks"
        );
        ensure!(
            index.blob_file_bytes == blocks_identity.length,
            "hot index payload length differs"
        );
        let (mut offset, mut tx, mut signatures) = (0u64, 0u64, 0u64);
        let mut prior_slot = None;
        let mut stride_slots = Vec::with_capacity(index.rows.len().div_ceil(HOT_INDEX_STRIDE));
        for (at, row) in index.rows.iter().enumerate() {
            if at % HOT_INDEX_STRIDE == 0 {
                stride_slots.push(row.slot);
            }
            ensure!(
                row.block_id as usize == at
                    && (first_slot..=last_slot).contains(&row.slot)
                    && prior_slot.is_none_or(|value| value < row.slot),
                "hot index ordinal/slot order differs"
            );
            ensure!(
                row.compressed_offset == offset
                    && row.first_tx_ordinal == tx
                    && row.first_signature_ordinal == signatures,
                "hot index offsets or ordinals are discontinuous"
            );
            let pending = PendingLocatorV1 {
                version: 1,
                source_prefix: source_prefix.into(),
                generation: generation.into(),
                epoch: epoch_num,
                hot: (*row).into(),
                message_schema,
                metadata_schema,
                blocks: blocks_identity.clone(),
                signatures: signatures_identity.clone(),
            };
            pending
                .validate_source_geometry(source_prefix, generation, row.slot)
                .map_err(|e| anyhow!(e))?;
            offset = offset
                .checked_add(u64::from(row.compressed_len))
                .context("hot range overflows")?;
            tx = tx
                .checked_add(u64::from(row.tx_count))
                .context("transaction ordinal overflows")?;
            signatures = signatures
                .checked_add(u64::from(row.signature_count))
                .context("signature ordinal overflows")?;
            prior_slot = Some(row.slot);
        }
        ensure!(
            offset == blocks_identity.length
                && signatures.checked_mul(64) == Some(signatures_identity.length),
            "hot or signature total differs from source identity"
        );
        return Ok(HotIndex {
            row_count: u32::try_from(index.rows.len())?,
            first_slot: index.rows[0].slot,
            last_slot: index.rows.last().unwrap().slot,
            stride_slots: stride_slots.into_boxed_slice(),
        });
    }

    let actual_len = file.metadata()?.len();
    let mut header = [0u8; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
    file.read_exact_at(&mut header, 0)?;
    ensure!(
        &header[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC
            && u16::from_le_bytes(header[8..10].try_into().unwrap())
                == ARCHIVE_V2_HOT_INDEX_VERSION
            && header[10..12] == [0, 0],
        "invalid Archive V2 hot-block index header"
    );
    let row_count = u64::from_le_bytes(header[12..20].try_into().unwrap());
    let blob_file_bytes = u64::from_le_bytes(header[20..28].try_into().unwrap());
    let flags = u32::from_le_bytes(header[32..36].try_into().unwrap());
    ensure!(
        flags == 0 && row_count > 0 && row_count <= SLOTS,
        "catalog requires bounded independent-zstd blocks"
    );
    ensure!(
        blob_file_bytes == blocks_identity.length,
        "hot index payload length differs"
    );
    let expected_len = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64)
        .checked_add(row_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
        .context("hot index length overflows")?;
    ensure!(actual_len == expected_len, "hot index size differs");

    let row_count_usize = row_count as usize;
    let stride_len = row_count_usize.div_ceil(HOT_INDEX_STRIDE);
    let mut stride_slots = Vec::with_capacity(stride_len);
    let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
    let mut prior_slot = None;
    let mut idx_first_slot = 0u64;
    for b in 0..stride_len {
        let ord = b * HOT_INDEX_STRIDE;
        file.read_exact_at(&mut raw, HotIndex::row_offset(ord)?)?;
        let row = decode_hot_index_row(&raw);
        ensure!(
            row.block_id as usize == ord
                && (first_slot..=last_slot).contains(&row.slot)
                && prior_slot.is_none_or(|v| v < row.slot),
            "hot index stride ordinal/slot order differs"
        );
        if b == 0 {
            ensure!(
                row.compressed_offset == 0
                    && row.first_tx_ordinal == 0
                    && row.first_signature_ordinal == 0,
                "first hot index row offsets must start at zero"
            );
            idx_first_slot = row.slot;
        }
        prior_slot = Some(row.slot);
        stride_slots.push(row.slot);
    }
    file.read_exact_at(&mut raw, HotIndex::row_offset(row_count_usize - 1)?)?;
    let last_row = decode_hot_index_row(&raw);
    ensure!(
        last_row.block_id as usize == row_count_usize - 1
            && (first_slot..=last_slot).contains(&last_row.slot)
            && last_row.slot >= *stride_slots.last().unwrap(),
        "last hot index row order differs"
    );
    let total_compressed = last_row
        .compressed_offset
        .checked_add(u64::from(last_row.compressed_len))
        .context("hot range overflows")?;
    let total_sigs = last_row
        .first_signature_ordinal
        .checked_add(u64::from(last_row.signature_count))
        .and_then(|s| s.checked_mul(64))
        .context("signature range overflows")?;
    ensure!(
        total_compressed == blocks_identity.length && total_sigs == signatures_identity.length,
        "hot or signature total differs from source identity"
    );
    Ok(HotIndex {
        row_count: row_count as u32,
        first_slot: idx_first_slot,
        last_slot: last_row.slot,
        stride_slots: stride_slots.into_boxed_slice(),
    })
}

fn load_epoch(
    root: &Path,
    spec: EpochManifest,
    source_prefix: &str,
    generation: &str,
    verify: StartupVerify,
) -> Result<Epoch> {
    ensure!(
        spec.message_schema <= 1 && spec.metadata_schema <= 1,
        "unsupported catalog schemas"
    );
    ensure!(
        (2..=32).contains(&spec.objects.len()),
        "catalog source object count exceeds its bound"
    );
    let first_slot = spec
        .epoch
        .checked_mul(SLOTS)
        .context("catalog epoch overflows")?;
    let last_slot = first_slot
        .checked_add(SLOTS - 1)
        .context("catalog epoch end overflows")?;
    let mut files = BTreeMap::new();
    let mut identities = BTreeMap::new();
    for object in spec.objects {
        object.identity.validate().map_err(|e| anyhow!(e))?;
        let name = object.name;
        ensure!(
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "source object name must be flat"
        );
        ensure!(
            identities
                .insert(name.clone(), object.identity.clone())
                .is_none(),
            "duplicate source object"
        );
        match name.as_str() {
            BLOCKS | SIGNATURES => ensure!(
                object.relative_path.is_none(),
                "hot and signature payloads must stay remote"
            ),
            INDEX
            | KEYS
            | HASHES
            | VOTES
            | TAIL
            | "archive-v2-meta.wincode"
            | "registry-first-seen.manifest"
            | "genesis.bin"
            | "archive-v2-message-schema-current-v1.marker"
            | "archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker"
            | "archive-v2-metadata-schema-legacy-raw-error-v1.marker" => {
                let relative = object
                    .relative_path
                    .context("local table requires a relative path")?;
                ensure!(
                    relative == format!("epoch-{}/{name}", spec.epoch),
                    "local table path differs from its epoch/name"
                );
                let sha = object.sha256.context("local table requires SHA256")?;
                files.insert(
                    name,
                    PinnedFile::open(root, &relative, &object.identity, &sha, verify)?,
                );
            }
            _ => return Err(anyhow!("unsupported local catalog object")),
        }
    }
    for name in [BLOCKS, SIGNATURES, INDEX, KEYS, HASHES, VOTES] {
        ensure!(
            identities.contains_key(name),
            "catalog misses required source {name}"
        );
    }
    ensure!(
        identities[INDEX].length
            <= ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64 + SLOTS * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64,
        "hot index exceeds one epoch"
    );
    let index_file = files.get(INDEX).context("hot index is not local")?;
    let index = load_hot_index(
        &index_file.file,
        first_slot,
        last_slot,
        &identities[BLOCKS],
        &identities[SIGNATURES],
        source_prefix,
        generation,
        spec.epoch,
        spec.message_schema,
        spec.metadata_schema,
        verify,
    )?;
    ensure!(
        identities[KEYS].length.is_multiple_of(32)
            && identities[HASHES].length.is_multiple_of(32)
            && identities[VOTES].length.is_multiple_of(65),
        "fixed-width table length differs"
    );
    let hashes = identities[HASHES].length / 32;
    let row_count_u64 = u64::from(index.row_count);
    ensure!(
        hashes == row_count_u64 || hashes == row_count_u64 + 1,
        "blockhash registry count differs from block index"
    );
    let hash_prefix = u32::from(hashes == row_count_u64 + 1);
    let mut first_parent = None;
    if let Some(tail) = files.get(TAIL) {
        let width = match spec.tail_schema {
            TailSchema::HashOnly32 => 32,
            TailSchema::HashAndSlot40 => 40,
        };
        ensure!(
            tail.stamp.bytes <= 300 * width && tail.stamp.bytes.is_multiple_of(width),
            "predecessor tail has invalid bounds"
        );
        if width == 40 && tail.stamp.bytes > 0 {
            let (mut calls, mut bytes) = (0, 0);
            let raw = tail.read(0, tail.stamp.bytes as usize, &mut calls, &mut bytes)?;
            let mut previous = None;
            for record in raw.chunks_exact(40) {
                let slot = u64::from_le_bytes(record[32..40].try_into()?);
                ensure!(
                    slot < first_slot
                        && slot >= first_slot.saturating_sub(SLOTS)
                        && previous.is_none_or(|value| value < slot),
                    "predecessor tail slots differ from the previous epoch"
                );
                previous = Some(slot);
                first_parent = Some((slot, record[..32].try_into()?));
            }
        }
    }
    let epoch = Epoch {
        epoch: spec.epoch,
        message_schema: spec.message_schema,
        metadata_schema: spec.metadata_schema,
        tail_schema: spec.tail_schema,
        identities: identities
            .into_iter()
            .map(|(name, identity)| NamedSourceObject { name, identity })
            .collect(),
        files,
        index,
        hash_prefix,
        first_parent,
    };
    epoch.check_files()?;
    Ok(epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::write_archive_v2_hot_block_index;
    use blockzilla_get_block::slot_references::SlotReferences;
    use serde_json::{Value, json};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let rows = [
            ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: SLOTS,
                compressed_offset: 0,
                compressed_len: 4,
                uncompressed_len: 40,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 1,
            },
            ArchiveV2HotBlockIndexRow {
                block_id: 1,
                slot: SLOTS + 2,
                compressed_offset: 4,
                compressed_len: 5,
                uncompressed_len: 50,
                tx_count: 1,
                first_tx_ordinal: 1,
                first_signature_ordinal: 1,
                signature_count: 1,
            },
        ];
        write_archive_v2_hot_block_index(&directory.join(INDEX), 9, 1, 0, &rows).unwrap();
        fs::write(directory.join(KEYS), [[1u8; 32], [2; 32]].concat()).unwrap();
        fs::write(
            directory.join(HASHES),
            [[9u8; 32], [10; 32], [11; 32]].concat(),
        )
        .unwrap();
        fs::write(directory.join(VOTES), [0u8; 130]).unwrap();
        let mut tail = [9u8; 32].to_vec();
        tail.extend_from_slice(&(SLOTS - 1).to_le_bytes());
        fs::write(directory.join(TAIL), tail).unwrap();
        fs::write(directory.join("archive-v2-meta.wincode"), [0u8; 64]).unwrap();
        let mut objects = Vec::new();
        for name in [INDEX, KEYS, HASHES, VOTES, TAIL, "archive-v2-meta.wincode"] {
            let path = directory.join(name);
            let bytes = fs::read(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({"name":name,"identity":{"length":bytes.len(),"etag":format!("\"{name}\"")},
                "relative_path":format!("epoch-1/{name}"),"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        objects.push(json!({"name":BLOCKS,"identity":{"length":9,"etag":"\"blocks\""}}));
        objects.push(json!({"name":SIGNATURES,"identity":{"length":128,"etag":"\"signatures\""}}));
        let value = json!({"version":1,"source_prefix":"compact-v2/test","generation":"test-v1",
            "epochs":[{"epoch":1,"message_schema":0,"metadata_schema":0,"tail_schema":"hash_and_slot40","objects":objects}]});
        let path = temp.path().join("catalog.json");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        (temp, path)
    }

    fn request(catalog: &Catalog, slot: u64) -> ResolveRequestV1 {
        let first = slot == SLOTS;
        ResolveRequestV1 {
            version: 1,
            source: catalog.pending(slot).unwrap().unwrap(),
            hot_sha256: "ab".repeat(32),
            references: SlotReferences {
                slot,
                parent_slot: if first { SLOTS - 1 } else { SLOTS },
                blockhash_id: if first { 1 } else { 2 },
                previous_blockhash_id: if first { 0 } else { 1 },
                signature_counts: vec![1],
                pubkeys: vec![1, 2],
                blockhashes: if first { vec![0, 1] } else { vec![1, 2] },
                votes: vec![],
            },
        }
    }

    #[test]
    fn resolves_only_local_id_windows_and_preserves_real_parent() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        assert!(catalog.pending(SLOTS + 1).unwrap().is_none());
        assert!(catalog.pending(SLOTS * 2).unwrap().is_none());
        for slot in [SLOTS, SLOTS + 2] {
            let resolved = catalog.resolve(&request(&catalog, slot)).unwrap();
            let locator = &resolved.resolution.locator;
            assert_eq!(locator.blockhash, [if slot == SLOTS { 10 } else { 11 }; 32]);
            assert_eq!(
                locator.previous_blockhash,
                [if slot == SLOTS { 9 } else { 10 }; 32]
            );
            assert_eq!(resolved.pread_calls, 2);
            assert_eq!(resolved.pread_bytes, 128);
            assert_eq!(resolved.resolution.signature_counts, [1]);
        }
    }

    #[test]
    fn oversized_unselected_reward_row_does_not_reject_the_epoch() {
        for (compressed, decoded) in [(16 * 1024 * 1024 + 1, 40), (4, 32 * 1024 * 1024 + 1)] {
            let (temp, path) = fixture();
            let index_path = temp.path().join("epoch-1").join(INDEX);
            let mut index = read_archive_v2_hot_block_index_file(
                File::open(&index_path).unwrap(),
                Path::new(INDEX),
            )
            .unwrap();
            index.rows[0].compressed_len = compressed;
            index.rows[0].uncompressed_len = decoded;
            index.rows[1].compressed_offset = u64::from(compressed);
            let blob_bytes = u64::from(compressed) + u64::from(index.rows[1].compressed_len);
            fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644)).unwrap();
            write_archive_v2_hot_block_index(&index_path, blob_bytes, 1, 0, &index.rows).unwrap();
            fs::set_permissions(&index_path, fs::Permissions::from_mode(0o444)).unwrap();
            let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            for object in value["epochs"][0]["objects"].as_array_mut().unwrap() {
                if object["name"] == INDEX {
                    object["sha256"] =
                        json!(hex::encode(Sha256::digest(fs::read(&index_path).unwrap())));
                } else if object["name"] == BLOCKS {
                    object["identity"]["length"] = json!(blob_bytes);
                }
            }
            fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            let catalog = Catalog::load(temp.path(), &path).unwrap();
            let normal = request(&catalog, SLOTS + 2);
            assert!(catalog.resolve(&normal).is_ok());
            assert!(catalog.pending(SLOTS).is_err());
            let epoch = catalog.epochs.get(&1).unwrap();
            let oversized = epoch
                .pending(
                    catalog.source_prefix(),
                    catalog.generation(),
                    epoch.read_row(0).unwrap(),
                )
                .unwrap();
            assert!(
                oversized
                    .validate_source_geometry(catalog.source_prefix(), catalog.generation(), SLOTS)
                    .is_ok()
            );
            assert!(
                oversized
                    .validate(catalog.source_prefix(), catalog.generation(), SLOTS)
                    .is_err()
            );
            let mut selected = normal;
            selected.source = oversized;
            selected.references.slot = SLOTS;
            assert!(catalog.resolve(&selected).is_err());
        }
    }

    #[test]
    fn source_parent_and_hash_ordinal_mismatches_fail_before_resolution() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        let mut bad = request(&catalog, SLOTS);
        bad.source.blocks.etag = "\"other\"".into();
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS);
        bad.references.parent_slot -= 1;
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS);
        bad.references.blockhash_id = 2;
        bad.references.blockhashes = vec![0, 2];
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS + 2);
        bad.references.parent_slot = SLOTS - 1;
        assert!(catalog.resolve(&bad).is_err());
    }

    #[test]
    fn startup_rejects_sha_mutability_and_symlink_mismatches() {
        let (temp, path) = fixture();
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["epochs"][0]["objects"][0]["sha256"] = json!("00".repeat(32));
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
        let (temp, path) = fixture();
        fs::set_permissions(
            temp.path().join("epoch-1").join(KEYS),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
        let (temp, path) = fixture();
        let original = temp.path().join("epoch-1").join(KEYS);
        fs::rename(&original, temp.path().join("keys.bin")).unwrap();
        symlink(temp.path().join("keys.bin"), &original).unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
    }

    #[test]
    fn pending_needs_no_files_but_resolve_rejects_post_startup_mutation() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        let good = request(&catalog, SLOTS);
        let key_path = temp.path().join("epoch-1").join(KEYS);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&key_path, [7u8; 64]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(catalog.resolve(&good).is_err());
        fs::remove_dir_all(temp.path().join("epoch-1")).unwrap();
        assert_eq!(catalog.pending(SLOTS).unwrap(), Some(good.source));
    }

    #[test]
    fn metadata_startup_and_multi_stride_index_match_sha256_mode() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let count = 600usize;
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            rows.push(ArchiveV2HotBlockIndexRow {
                block_id: i as u32,
                slot: SLOTS + (i as u64) * 3,
                compressed_offset: (i as u64) * 4,
                compressed_len: 4,
                uncompressed_len: 40,
                tx_count: 1,
                first_tx_ordinal: i as u64,
                first_signature_ordinal: i as u64,
                signature_count: 1,
            });
        }
        let blob_bytes = (count as u64) * 4;
        write_archive_v2_hot_block_index(&directory.join(INDEX), blob_bytes, 1, 0, &rows).unwrap();
        fs::write(directory.join(KEYS), [[1u8; 32], [2; 32]].concat()).unwrap();
        fs::write(directory.join(HASHES), vec![9u8; (count + 1) * 32]).unwrap();
        fs::write(directory.join(VOTES), [0u8; 130]).unwrap();
        let mut objects = Vec::new();
        for name in [INDEX, KEYS, HASHES, VOTES] {
            let p = directory.join(name);
            let bytes = fs::read(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({"name":name,"identity":{"length":bytes.len(),"etag":format!("\"{name}\"")},
                "relative_path":format!("epoch-1/{name}"),"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        objects.push(json!({"name":BLOCKS,"identity":{"length":blob_bytes,"etag":"\"blocks\""}}));
        objects.push(json!({"name":SIGNATURES,"identity":{"length":(count * 64),"etag":"\"sigs\""}}));
        let manifest_path = temp.path().join("catalog.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "source_prefix": "compact-v2/test",
                "generation": "test-v1",
                "epochs": [{"epoch": 1, "message_schema": 0, "metadata_schema": 0, "tail_schema": "hash_only32", "objects": objects}]
            }))
            .unwrap(),
        )
        .unwrap();

        let full = Catalog::load(temp.path(), &manifest_path).unwrap();
        let meta = Catalog::load_with_verification(temp.path(), &manifest_path, StartupVerify::Metadata).unwrap();
        assert_eq!(meta.epochs[&1].index.stride_slots.len(), 3);
        for probe in [SLOTS, SLOTS + 255 * 3, SLOTS + 256 * 3, SLOTS + 599 * 3, SLOTS + 1] {
            assert_eq!(full.pending(probe).unwrap(), meta.pending(probe).unwrap());
        }
    }
}
