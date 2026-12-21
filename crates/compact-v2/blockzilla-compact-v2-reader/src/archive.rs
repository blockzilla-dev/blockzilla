//! Small facade for one network or operator-trusted local Compact V2 epoch.
//!
//! [`CompactV2Archive`] owns source admission, fixed archive-window geometry,
//! and the canonical query adapter. Network mode owns the Worker route, the
//! format-defined object inventory, and a strict persistent cache. Local mode
//! owns a pinned directory and a separate operator-trusted size descriptor.

use std::{
    collections::BTreeMap,
    fmt,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    ArchiveIdentity, ArchiveReader, CachedHttpRangeSource, CompactV2InstructionSource,
    CompactV2InstructionSourceError, HashVerification, HttpObjectIdentity, HttpObjectPathLayout,
    HttpRangeCacheOptions, HttpRangeSource, HttpRangeSourceOptions, HttpRequestSigner, OpenOptions,
    PinnedLocalRangeSource, RangeSource, SourceError, SourceResult, create_http_cache_directory,
};
pub use crate::{
    COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS,
    COMPACT_V2_PROJECTION_SCRATCH_RETAINED_BYTES, CompactV2ParallelRegistryMode,
    CompactV2ParallelRegistryReceipt, CompactV2ParallelScanConfig, CompactV2ParallelScanReceipt,
    CompactV2PipelineStage, CompactV2RegistryReadPolicy, DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
    MAX_ORDERED_PARALLEL_DECODE_WORKERS as MAX_COMPACT_V2_PARALLEL_WORKERS,
};
use crate::{CompactV2MessageSchema, CompactV2MetadataSchema};
pub use blockzilla_model::{
    ArchiveFormat, ArchiveInstructionSource, ArchiveInstructionSourceExt, ArchiveIoSnapshot,
    BlockSink, BlockView, Error as QueryError, ExecutionStatus, FnBlockSink,
    InstructionDataRequirement, RecordedTokenBalance, Result as QueryResult, ScanIoReceipt,
    ScanRange, ScanReceipt, ScanRequest, SourceIdentity, SourceVerification, TokenBalanceCoverage,
    TokenBalanceRequirement, TokenBalanceSide, TransactionView,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

const MAINNET_ARCHIVE_SLOTS_PER_EPOCH: u64 = 432_000;
const CACHE_NAMESPACE_DOMAIN: &[u8] = b"blockzilla.archive-sdk.cache-namespace.v1\0";
const OBJECT_SET_ID_DOMAIN: &[u8] = b"blockzilla.compact-v2.http-object-set.v1\0";

const REQUIRED_COMPACT_V2_OBJECTS: &[&str] = &[
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_META_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
];

const OPTIONAL_COMPACT_V2_OBJECTS: &[&str] = &[
    blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_POH_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_SHREDDING_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_FIRST_SEEN_REGISTRY_MANIFEST_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_HOT_SEED_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_ACCESS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_ACCESS_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_SKIPPED_SLOTS_FILE,
    blockzilla_archive_v2::BLOCK_TIME_GAP_FILE,
];

/// Every format object the local reader may probe. It must hold each entry of
/// `COMPACT_V2_REQUIRED_OBJECTS` and `COMPACT_V2_OPTIONAL_OBJECTS`: a probe for
/// a name outside this list fails the open instead of reporting it absent.
const LOCAL_COMPACT_V2_OBJECTS: &[&str] = &[
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_META_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    blockzilla_archive_v2::ARCHIVE_V3_BLOCKS_FILE,
    blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_FILE,
    blockzilla_archive_v2::FRAME0_SIDECAR_DATA,
    blockzilla_archive_v2::CAR_SLOT_META_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_POH_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_SHREDDING_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_FIRST_SEEN_REGISTRY_MANIFEST_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_HOT_SEED_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_ACCESS_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_BLOCK_ACCESS_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
    blockzilla_archive_v2::ARCHIVE_V2_SKIPPED_SLOTS_FILE,
    blockzilla_archive_v2::BLOCK_TIME_GAP_FILE,
];

/// If `root` contains a sharded Definitive V3 `slot_offsets.bin` (`BZSLOF3!` with
/// `FLAG_SHARDED_BLOCKS`), return its canonical `blocks-000.zstd .. blocks-{shard_count-1:03}.zstd`
/// filenames so `PinnedLocalRangeSource::new_anchored` pins every shard.
fn discover_local_v3_block_shard_names(root: &Path) -> Vec<String> {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(root.join(blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_FILE)) else {
        return Vec::new();
    };
    let mut hdr_bytes = [0u8; blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN];
    if file.read_exact(&mut hdr_bytes).is_err() {
        return Vec::new();
    }
    let Ok(hdr) = blockzilla_archive_v2::decode_slot_offsets_v3_header(&hdr_bytes) else {
        return Vec::new();
    };
    if !hdr.sharded_blocks() {
        return Vec::new();
    }
    (0..hdr.shard_count)
        .map(blockzilla_archive_v2::archive_v3_blocks_shard_file_name)
        .collect()
}

/// Network options for [`CompactV2Archive::open_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactV2OpenOptions {
    /// Permit cleartext HTTP for a controlled local fixture.
    pub allow_insecure_http: bool,
}

/// Explicit identity for one local reader set.
///
/// This is an operator input, not a content-derived identity.
/// `candidate_id` must change when the operator replaces the reader set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactV2LocalDescriptor {
    pub cluster_id: String,
    pub epoch: u64,
    pub candidate_id: String,
    pub first_slot: u64,
    pub slots_per_epoch: u64,
}

impl CompactV2LocalDescriptor {
    /// Describe a mainnet reader set in the fixed-width epoch range used by
    /// the retained Compact V2 archives.
    pub fn mainnet(epoch: u64, candidate_id: impl Into<String>) -> Result<Self> {
        let first_slot = epoch
            .checked_mul(MAINNET_ARCHIVE_SLOTS_PER_EPOCH)
            .ok_or_else(|| Error::Geometry("mainnet epoch first slot overflows u64".into()))?;
        let descriptor = Self {
            cluster_id: "mainnet-beta".into(),
            epoch,
            candidate_id: candidate_id.into(),
            first_slot,
            slots_per_epoch: MAINNET_ARCHIVE_SLOTS_PER_EPOCH,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("cluster_id", self.cluster_id.as_str()),
            ("candidate_id", self.candidate_id.as_str()),
        ] {
            if value.is_empty()
                || value.len() > 4096
                || value
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_control())
            {
                return Err(Error::InvalidLocalDescriptor(format!(
                    "{name} is empty, too long, or contains a control character"
                )));
            }
        }
        if self
            .candidate_id
            .bytes()
            .any(|byte| byte.is_ascii_whitespace())
        {
            return Err(Error::InvalidLocalDescriptor(
                "candidate_id must be one result-safe token without whitespace".into(),
            ));
        }
        if self.slots_per_epoch == 0 {
            return Err(Error::InvalidLocalDescriptor(
                "slots_per_epoch must be greater than zero".into(),
            ));
        }
        self.first_slot
            .checked_add(self.slots_per_epoch - 1)
            .ok_or_else(|| {
                Error::InvalidLocalDescriptor("epoch slot range overflows u64".into())
            })?;
        Ok(())
    }
}

/// Transport used by the admitted Compact V2 source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CompactV2TransportKind {
    #[default]
    Https,
    LocalDirectory,
}

impl fmt::Display for CompactV2TransportKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Https => formatter.write_str("https"),
            Self::LocalDirectory => formatter.write_str("local-directory"),
        }
    }
}

/// Transport counters with local reads separate from HTTP and cache work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactV2TransportReceipt {
    pub kind: CompactV2TransportKind,
    pub http_and_cache: ArchiveIoSnapshot,
    pub local_read_calls: u64,
    pub local_read_bytes: u64,
}

impl CompactV2TransportReceipt {
    pub const fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            kind: self.kind,
            http_and_cache: self.http_and_cache.saturating_sub(earlier.http_and_cache),
            local_read_calls: self
                .local_read_calls
                .saturating_sub(earlier.local_read_calls),
            local_read_bytes: self
                .local_read_bytes
                .saturating_sub(earlier.local_read_bytes),
        }
    }
}

/// Errors from Compact V2 network setup and range selection.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid archive URL: {0}")]
    InvalidOrigin(String),
    #[error("invalid archive range: {0}")]
    InvalidRange(String),
    #[error("invalid Compact V2 geometry: {0}")]
    Geometry(String),
    #[error("invalid operator-trusted local descriptor: {0}")]
    InvalidLocalDescriptor(String),
    #[error("archive range source failed")]
    RangeSource(#[source] SourceError),
    #[error("Compact V2 reader failed")]
    Reader(#[source] crate::Error),
    #[error("Compact V2 query adapter failed")]
    Query(#[source] CompactV2InstructionSourceError),
    #[error("archive size arithmetic overflow")]
    SizeOverflow,
}

pub type Result<T> = std::result::Result<T, Error>;

/// One admitted Compact V2 epoch from the public Worker or a local directory.
///
/// Network admission probes the fixed Compact V2 object names. Every present
/// object must have an exact length and strong ETag. The SDK never downloads
/// an archive inventory file and never hashes an archive payload. Large block
/// and signature planes remain bounded range reads over authenticated TLS.
pub struct CompactV2Archive {
    source: CompactV2ArchiveSource,
    identity: SourceIdentity,
    bound_source_size_bytes: u64,
    cache_root: PathBuf,
    transport_kind: CompactV2TransportKind,
    candidate_id: Option<String>,
    registry_read_policy: CompactV2RegistryReadPolicy,
}

enum CompactV2ArchiveSource {
    Network(Box<CompactV2InstructionSource<CompactV2HttpObjectSet>>),
    Local(Box<CompactV2InstructionSource<PinnedLocalRangeSource>>),
}

/// One immutable remote Compact V2 object set.
///
/// `inventory` supplies all size calls without another network probe. The
/// underlying HTTP source has already pinned the same strong ETags and checks
/// them again on each payload response.
struct CompactV2HttpObjectSet {
    cache: CachedHttpRangeSource,
    inventory: NetworkObjectInventory,
}

impl RangeSource for CompactV2HttpObjectSet {
    fn recommended_read_concurrency(&self) -> usize {
        self.cache.recommended_read_concurrency()
    }

    fn size(&self, object: &str) -> std::result::Result<Option<u64>, SourceError> {
        Ok(self
            .inventory
            .identity(object)
            .map(|identity| identity.length))
    }

    fn read_range(
        &self,
        object: &str,
        offset: u64,
        length: usize,
    ) -> std::result::Result<Vec<u8>, SourceError> {
        self.require_object(object)?;
        self.cache.read_range(object, offset, length)
    }

    fn read_range_into(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
    ) -> std::result::Result<(), SourceError> {
        self.require_object(object)?;
        self.cache
            .read_range_into(object, offset, length, destination)
    }

    fn read_range_into_slice(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
    ) -> std::result::Result<(), SourceError> {
        self.require_object(object)?;
        self.cache
            .read_range_into_slice(object, offset, destination)
    }

    fn read_range_into_cancellable(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> std::result::Result<(), SourceError> {
        self.require_object(object)?;
        self.cache
            .read_range_into_cancellable(object, offset, length, destination, cancelled)
    }

    fn read_range_into_slice_cancellable(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> std::result::Result<(), SourceError> {
        self.require_object(object)?;
        self.cache
            .read_range_into_slice_cancellable(object, offset, destination, cancelled)
    }
}

impl CompactV2HttpObjectSet {
    fn require_object(&self, object: &str) -> std::result::Result<(), SourceError> {
        if self.inventory.identity(object).is_none() {
            return Err(SourceError::NotFound(object.to_owned()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct NetworkObjectInventory {
    objects: BTreeMap<String, HttpObjectIdentity>,
}

impl NetworkObjectInventory {
    /// Send the identity HEAD requests concurrently, then check the results
    /// in the fixed object order. The admitted set and the first reported
    /// error are the same as with one request at a time; a failure can only
    /// cause some extra HEAD requests for later names.
    fn discover(http: &HttpRangeSource, epoch: u64) -> Result<Self> {
        let names: Vec<(&'static str, bool)> = REQUIRED_COMPACT_V2_OBJECTS
            .iter()
            .map(|&name| (name, true))
            .chain(
                OPTIONAL_COMPACT_V2_OBJECTS
                    .iter()
                    .filter(|&&name| {
                        name != blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE || epoch == 0
                    })
                    .map(|&name| (name, false)),
            )
            .collect();
        let workers = http
            .recommended_read_concurrency()
            .clamp(1, names.len().max(1));
        let mut results: Vec<Option<SourceResult<HttpObjectIdentity>>> =
            (0..names.len()).map(|_| None).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut found = Vec::new();
                        loop {
                            let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(&(name, _)) = names.get(index) else {
                                break found;
                            };
                            found.push((index, http.strong_identity(name)));
                        }
                    })
                })
                .collect();
            for handle in handles {
                for (index, result) in handle.join().expect("identity worker panicked") {
                    results[index] = Some(result);
                }
            }
        });
        let mut objects = BTreeMap::new();
        for (&(name, required), result) in names.iter().zip(results) {
            match result.expect("every object name has an identity result") {
                Ok(identity) => {
                    objects.insert(name.to_owned(), identity);
                }
                Err(SourceError::NotFound(_)) if !required => {}
                Err(error) => return Err(Error::RangeSource(error)),
            }
        }
        Ok(Self { objects })
    }

    fn identity(&self, name: &str) -> Option<&HttpObjectIdentity> {
        self.objects.get(name)
    }

    fn total_bytes(&self) -> Result<u64> {
        self.objects.values().try_fold(0_u64, |total, identity| {
            total
                .checked_add(identity.length)
                .ok_or(Error::SizeOverflow)
        })
    }

    fn object_set_id(&self, epoch: u64) -> String {
        let mut digest = Sha256::new();
        digest.update(OBJECT_SET_ID_DOMAIN);
        digest.update(epoch.to_le_bytes());
        digest.update((self.objects.len() as u64).to_le_bytes());
        for (name, identity) in &self.objects {
            digest.update((name.len() as u64).to_le_bytes());
            digest.update(name.as_bytes());
            digest.update(identity.length.to_le_bytes());
            digest.update((identity.strong_etag.len() as u64).to_le_bytes());
            digest.update(identity.strong_etag.as_bytes());
        }
        format!("etag-set-{}", hex_lower(&digest.finalize()))
    }
}

impl CompactV2Archive {
    /// Read the admitted hot header and bounded hash references for one row.
    /// This does not certify full-epoch coverage. Consumers can use parent
    /// links to reject holes when joining archive rows to a live stream.
    pub fn block_identity(&self, row: usize) -> QueryResult<(u64, [u8; 32], Option<[u8; 32]>)> {
        fn read<S: RangeSource>(
            reader: &ArchiveReader<S>,
            row: usize,
            epoch: u64,
        ) -> QueryResult<(u64, [u8; 32], Option<[u8; 32]>)> {
            let result = (|| -> anyhow::Result<_> {
                use blockzilla_archive_v2::{
                    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE as HASHES,
                    ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE as TAIL,
                };
                let block = reader.read_block(row)?;
                let header = &block.block.header;
                let length = reader
                    .source()
                    .size(HASHES)?
                    .ok_or_else(|| anyhow::anyhow!("Blockhash registry is absent"))?;
                let block_count = reader.index().rows.len() as u64;
                let merged_hdr = if length
                    >= blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64
                {
                    let head = reader.source().read_range(
                        HASHES,
                        0,
                        blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
                    )?;
                    if blockzilla_archive_v2::is_merged_blockhash_registry_v3(&head) {
                        let hdr = blockzilla_archive_v2::decode_merged_blockhash_registry_header_v3(
                            &head,
                            Some(epoch),
                            reader.slots_per_epoch(),
                        )?;
                        anyhow::ensure!(
                            hdr.expected_file_bytes(block_count) == Some(length),
                            "Merged BZBHR001 blockhash registry size mismatch"
                        );
                        Some(hdr)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(hdr) = merged_hdr {
                    let offset = usize::from(hdr.has_boundary_id_zero());
                    anyhow::ensure!(
                        header.blockhash_id as usize == row + offset,
                        "Header blockhash ID differs from the archive row"
                    );
                    let hash = |id: u32| -> anyhow::Result<[u8; 32]> {
                        let id_i32 = i32::try_from(id)?;
                        let byte_off = hdr
                            .byte_offset_for_id(id_i32, block_count)
                            .map_err(anyhow::Error::msg)?;
                        let bytes = reader.source().read_range(HASHES, byte_off, 32)?;
                        Ok(bytes
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("Invalid blockhash record"))?)
                    };
                    let previous = if header.blockhash_id == 0 && header.previous_blockhash_id == 0
                    {
                        if epoch == 0 && row == 0 {
                            None
                        } else if let Some(last_off) = hdr.prev_last_hash_byte_offset() {
                            anyhow::ensure!(
                                hdr.prev_last_slot == header.parent_slot,
                                "Previous hash tail slot differs from the parent"
                            );
                            let bytes = reader.source().read_range(HASHES, last_off, 32)?;
                            Some(
                                bytes
                                    .try_into()
                                    .map_err(|_| anyhow::anyhow!("Invalid blockhash record"))?,
                            )
                        } else {
                            anyhow::bail!("Previous blockhash is absent");
                        }
                    } else {
                        Some(hash(header.previous_blockhash_id)?)
                    };
                    return Ok((header.parent_slot, hash(header.blockhash_id)?, previous));
                }
                let offset = crate::blockhash::blockhash_registry_offset(
                    usize::try_from(length)?,
                    reader.index().rows.len(),
                )?;
                anyhow::ensure!(
                    header.blockhash_id as usize == row + offset,
                    "Header blockhash ID differs from the archive row"
                );
                let hash = |id: u32| -> anyhow::Result<[u8; 32]> {
                    let bytes = reader.source().read_range(HASHES, u64::from(id) * 32, 32)?;
                    Ok(bytes
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Invalid blockhash record"))?)
                };
                let previous = if header.blockhash_id == 0 && header.previous_blockhash_id == 0 {
                    match reader.source().size(TAIL)? {
                        Some(bytes) => {
                            let max_tail =
                                (blockzilla_archive_v2::ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN
                                    + 300 * 40) as u64;
                            anyhow::ensure!(bytes <= max_tail, "Previous hash tail is too large");
                            let bytes = reader.source().read_range(TAIL, 0, bytes as usize)?;
                            let tail = if blockzilla_archive_v2::is_prev_blockhash_tail_v3(&bytes) {
                                let entries = blockzilla_archive_v2::decode_prev_blockhash_tail_v3(
                                    &bytes,
                                    epoch,
                                    reader.slots_per_epoch(),
                                )?;
                                crate::PreviousBlockhashTail {
                                    schema: crate::PreviousBlockhashTailSchema::CurrentHashAndSlot,
                                    entries: entries
                                        .into_iter()
                                        .map(|e| crate::PreviousBlockhash {
                                            hash: e.hash,
                                            slot: Some(e.slot),
                                        })
                                        .collect(),
                                }
                            } else {
                                crate::parse_previous_blockhash_tail(
                                    &bytes,
                                    crate::PreviousBlockhashTailSchema::CurrentHashAndSlot,
                                )?
                            };
                            let last = tail
                                .entries
                                .last()
                                .ok_or_else(|| anyhow::anyhow!("Previous hash tail is empty"))?;
                            anyhow::ensure!(
                                last.slot == Some(header.parent_slot),
                                "Previous hash tail slot differs from the parent"
                            );
                            Some(last.hash)
                        }
                        None if epoch == 0 && row == 0 => None,
                        None => anyhow::bail!("Previous blockhash is absent"),
                    }
                } else {
                    Some(hash(header.previous_blockhash_id)?)
                };
                Ok((header.parent_slot, hash(header.blockhash_id)?, previous))
            })();
            result.map_err(|e| QueryError::sink(std::io::Error::other(e.to_string())))
        }
        match &self.source {
            CompactV2ArchiveSource::Network(source) => {
                read(source.reader(), row, self.identity.epoch)
            }
            CompactV2ArchiveSource::Local(source) => {
                read(source.reader(), row, self.identity.epoch)
            }
        }
    }
    /// Open one mainnet-beta epoch from
    /// `origin/compact-v2/<epoch>/<object-name>`.
    pub fn open(origin: &str, epoch: u64, cache_root: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_options(origin, epoch, cache_root, CompactV2OpenOptions::default())
    }

    /// Open with an explicit local-fixture transport policy.
    pub fn open_with_options(
        origin: &str,
        epoch: u64,
        cache_root: impl AsRef<Path>,
        options: CompactV2OpenOptions,
    ) -> Result<Self> {
        let endpoint = ArchiveEndpoint::parse_origin(origin, options.allow_insecure_http)?;
        Self::open_endpoint(endpoint, epoch, cache_root, options, None)
    }

    /// Open a public HTTPS epoch directory, with each object directly below it.
    /// For example: `https://bucket.example/compact-v2/build/epoch-200`.
    /// The caller supplies the expected mainnet epoch; normal admission checks apply.
    pub fn open_epoch_url(
        epoch_url: &str,
        epoch: u64,
        cache_root: impl AsRef<Path>,
    ) -> Result<Self> {
        let endpoint = ArchiveEndpoint::parse_epoch_url(epoch_url)?;
        Self::open_endpoint(
            endpoint,
            epoch,
            cache_root,
            CompactV2OpenOptions::default(),
            None,
        )
    }

    /// Open a private S3-compatible epoch directory with signed requests.
    ///
    /// For a Cloudflare R2 bucket through its S3 API, the URL is path-style:
    /// `https://<account>.r2.cloudflarestorage.com/<bucket>/<prefix>/epoch-200`,
    /// and the signer is `S3SigV4Signer::for_r2(S3Credentials::from_env()?)`.
    /// The signer signs every request, retries included, so an indexer needs
    /// no signing gateway. Admission, the strong-ETag pins, the retry policy
    /// and the cache are the same as for [`Self::open_epoch_url`].
    pub fn open_signed_epoch_url(
        epoch_url: &str,
        epoch: u64,
        cache_root: impl AsRef<Path>,
        signer: Arc<dyn HttpRequestSigner>,
    ) -> Result<Self> {
        let endpoint = ArchiveEndpoint::parse_epoch_url(epoch_url)?;
        Self::open_endpoint(
            endpoint,
            epoch,
            cache_root,
            CompactV2OpenOptions::default(),
            Some(signer),
        )
    }

    fn open_endpoint(
        endpoint: ArchiveEndpoint,
        epoch: u64,
        cache_root: impl AsRef<Path>,
        options: CompactV2OpenOptions,
        signer: Option<Arc<dyn HttpRequestSigner>>,
    ) -> Result<Self> {
        let cache_root = cache_root.as_ref();
        create_http_cache_directory(cache_root).map_err(Error::RangeSource)?;

        let http_options = HttpRangeSourceOptions {
            allow_insecure_http: options.allow_insecure_http,
            object_path_layout: endpoint.layout,
            ..HttpRangeSourceOptions::default()
        };
        let http = match signer {
            Some(signer) => {
                HttpRangeSource::with_signer(&endpoint.base_url, epoch, signer, http_options)
            }
            None => HttpRangeSource::with_options(&endpoint.base_url, epoch, None, http_options),
        }
        .map_err(Error::RangeSource)?;
        let inventory = NetworkObjectInventory::discover(&http, epoch)?;
        let object_set_id = inventory.object_set_id(epoch);
        let bound_source_size_bytes = inventory.total_bytes()?;
        let first_slot = mainnet_first_slot(epoch)?;

        let generation_cache = cache_root
            .join(cache_namespace(&endpoint.cache_key))
            .join("compact-v2")
            .join(format!("epoch-{epoch}"))
            .join(&object_set_id);
        create_http_cache_directory(&generation_cache).map_err(Error::RangeSource)?;
        let cached_objects = cache_objects(&inventory, epoch)?;
        // A cold open downloads the index, metadata and registry with the
        // source's own request concurrency. Each range is written and checked
        // as before, so the cache files are identical.
        let download_concurrency = http.recommended_read_concurrency();
        let cache = CachedHttpRangeSource::with_pinned_identities_and_parallel_options(
            http,
            &generation_cache,
            &cached_objects,
            HttpRangeCacheOptions {
                download_range_bytes: 16 << 20,
                ..HttpRangeCacheOptions::default()
            },
            download_concurrency,
        )
        .map_err(Error::RangeSource)?;
        let source = CompactV2HttpObjectSet { cache, inventory };
        let reader = ArchiveReader::open_object_set_with_schemas(
            source,
            ArchiveIdentity {
                cluster_id: "mainnet-beta".into(),
                epoch,
                generation_id: object_set_id.clone(),
                first_slot,
                slots_per_epoch: MAINNET_ARCHIVE_SLOTS_PER_EPOCH,
            },
            &object_set_id,
            OpenOptions {
                hash_verification: HashVerification::SizesOnly,
                epoch_first_slot: Some(first_slot),
                ..OpenOptions::default()
            },
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
        .map_err(Error::Reader)?;
        let source = CompactV2InstructionSource::new(reader, first_slot).map_err(Error::Query)?;
        let identity = source.identity().clone();

        Ok(Self {
            source: CompactV2ArchiveSource::Network(Box::new(source)),
            identity,
            bound_source_size_bytes,
            cache_root: generation_cache,
            transport_kind: CompactV2TransportKind::Https,
            candidate_id: None,
            registry_read_policy: CompactV2RegistryReadPolicy::with_full_registry_limit(
                DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
            ),
        })
    }

    /// Open one Compact V2 reader set from a pinned local root.
    ///
    /// The explicit descriptor supplies operator-trusted identity and geometry.
    /// Admission retains all structural index, registry, metadata,
    /// signature-length, and epoch-geometry checks.
    pub fn open_local(
        root: impl AsRef<Path>,
        descriptor: CompactV2LocalDescriptor,
    ) -> Result<Self> {
        Self::open_local_with_read_concurrency(root, descriptor, 1)
    }

    /// [`Self::open_local`] with `readers` concurrent block reads in parallel
    /// scans.
    ///
    /// A NAS or disk array serves several outstanding reads at the same time:
    /// one reader measured about 41 MB/s and six readers about 259 MB/s on the
    /// Blockzilla NAS. With `readers` above 1, `scan_ordered_parallel` reads
    /// frame-aligned ranges concurrently with the `network_input` geometry of
    /// its config, and still publishes blocks in exact order. `readers` is
    /// clamped to `1..=PinnedLocalRangeSource::MAX_READ_CONCURRENCY`; 1 is the
    /// same as `open_local`. Bytes, order and errors do not change.
    pub fn open_local_with_read_concurrency(
        root: impl AsRef<Path>,
        descriptor: CompactV2LocalDescriptor,
        readers: usize,
    ) -> Result<Self> {
        descriptor.validate()?;
        let root = root.as_ref();
        if !root.is_absolute() {
            return Err(Error::InvalidLocalDescriptor(
                "local root must be an absolute path".into(),
            ));
        }
        let shard_names = discover_local_v3_block_shard_names(root);
        let pinned = if shard_names.is_empty() {
            PinnedLocalRangeSource::new_anchored(root, LOCAL_COMPACT_V2_OBJECTS)
        } else {
            let mut all_names: Vec<&str> =
                Vec::with_capacity(LOCAL_COMPACT_V2_OBJECTS.len() + shard_names.len());
            all_names.extend_from_slice(LOCAL_COMPACT_V2_OBJECTS);
            all_names.extend(shard_names.iter().map(String::as_str));
            PinnedLocalRangeSource::new_anchored(root, &all_names)
        }
        .map_err(Error::RangeSource)?
        .with_read_concurrency(readers);
        let reader = ArchiveReader::open_pinned_with_schemas(
            pinned,
            ArchiveIdentity {
                cluster_id: descriptor.cluster_id.clone(),
                epoch: descriptor.epoch,
                generation_id: descriptor.candidate_id.clone(),
                first_slot: descriptor.first_slot,
                slots_per_epoch: descriptor.slots_per_epoch,
            },
            OpenOptions {
                epoch_first_slot: Some(descriptor.first_slot),
                ..OpenOptions::default()
            },
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
        .map_err(Error::Reader)?;
        let bound_source_size_bytes = reader
            .archive_descriptor()
            .expect("pinned local reader has an archive descriptor")
            .objects
            .iter()
            .try_fold(0_u64, |total, object| {
                total.checked_add(object.size).ok_or(Error::SizeOverflow)
            })?;
        let source =
            CompactV2InstructionSource::new(reader, descriptor.first_slot).map_err(Error::Query)?;
        let identity = source.identity().clone();

        Ok(Self {
            source: CompactV2ArchiveSource::Local(Box::new(source)),
            identity,
            bound_source_size_bytes,
            cache_root: PathBuf::new(),
            transport_kind: CompactV2TransportKind::LocalDirectory,
            candidate_id: Some(descriptor.candidate_id),
            registry_read_policy: CompactV2RegistryReadPolicy::with_full_registry_limit(
                DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
            ),
        })
    }

    /// Select a nonempty block-row range, capped by the available rows.
    pub fn bounded_range(&self, first_block: u32, max_blocks: NonZeroU32) -> Result<ScanRange> {
        bounded_range(self.identity().block_count, first_block, max_blocks)
    }

    /// Return the canonical slot plan in Compact block-row order.
    ///
    /// Cross-format demonstrations use this small fixed-width plan to prove
    /// that CAR and Indexer V3 scan the same block universe.
    pub fn canonical_slots(&self) -> Vec<u64> {
        match &self.source {
            CompactV2ArchiveSource::Network(source) => source
                .reader()
                .index()
                .rows
                .iter()
                .map(|row| row.slot)
                .collect(),
            CompactV2ArchiveSource::Local(source) => source
                .reader()
                .index()
                .rows
                .iter()
                .map(|row| row.slot)
                .collect(),
        }
    }

    /// Total bytes in the admitted format-defined object set.
    ///
    /// This does not include unrelated files in the physical epoch folder.
    pub const fn bound_source_size_bytes(&self) -> u64 {
        self.bound_source_size_bytes
    }

    /// Private generation-bound cache directory used by this reader.
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Operator-supplied candidate identity for a local source.
    pub fn candidate_id(&self) -> Option<&str> {
        self.candidate_id.as_deref()
    }

    /// Borrow the underlying pinned local [`ArchiveReader`] when this archive
    /// was opened from a local directory.
    pub fn local_reader(&self) -> Option<&ArchiveReader<PinnedLocalRangeSource>> {
        match &self.source {
            CompactV2ArchiveSource::Local(local) => Some(local.reader()),
            CompactV2ArchiveSource::Network(_) => None,
        }
    }

    pub const fn transport_kind(&self) -> CompactV2TransportKind {
        self.transport_kind
    }

    /// Automatic registry policy used by sequential scans.
    ///
    /// The default permits one complete registry of at most 1 GiB for a full
    /// scan or a partial scan with at least one million requested
    /// transactions. Smaller scans keep the bounded chunk cache. Set a
    /// zero-byte limit to disable complete-registry loading.
    pub const fn registry_read_policy(&self) -> CompactV2RegistryReadPolicy {
        self.registry_read_policy
    }

    /// Set the complete-registry memory limit for later sequential scans.
    ///
    /// This limit also applies to the registry that this archive keeps between
    /// scans, including a registry that a parallel scan loaded. The
    /// requested-transaction threshold does not change.
    pub fn set_full_registry_limit(&mut self, max_full_registry_bytes: u64) {
        self.registry_read_policy =
            CompactV2RegistryReadPolicy::with_full_registry_limit(max_full_registry_bytes)
                .with_min_requested_transactions(
                    self.registry_read_policy.min_requested_transactions(),
                );
        self.release_full_registry_above_policy();
    }

    /// Set the smallest requested-transaction count for which a later partial
    /// sequential scan loads one complete registry. Full scans ignore this
    /// value. The default is one million.
    ///
    /// Parallel scans use
    /// [`CompactV2ParallelScanConfig::with_full_registry_min_transactions`].
    pub fn set_full_registry_min_transactions(&mut self, transactions: u64) {
        self.registry_read_policy = self
            .registry_read_policy
            .with_min_requested_transactions(transactions);
    }

    /// Release a kept complete registry above the sequential policy limit.
    fn release_full_registry_above_policy(&mut self) {
        let max_bytes = self.registry_read_policy.max_full_registry_bytes();
        match &mut self.source {
            CompactV2ArchiveSource::Network(source) => {
                source.release_full_registry_above(max_bytes);
            }
            CompactV2ArchiveSource::Local(source) => {
                source.release_full_registry_above(max_bytes);
            }
        }
    }

    /// Release a complete registry image retained by an earlier dense scan.
    pub fn release_full_registry(&mut self) -> bool {
        match &mut self.source {
            CompactV2ArchiveSource::Network(source) => source.release_full_registry(),
            CompactV2ArchiveSource::Local(source) => source.release_full_registry(),
        }
    }

    /// Run the SDK's bounded borrowed-block pipeline with parallel decode and
    /// projection, then deliver canonical blocks in exact source order.
    ///
    /// The default worker count is the host's available logical CPU count.
    /// Set it explicitly for reproducible benchmarks. The parallel path is for
    /// requests with no instruction payload bytes, including the USDC,
    /// Pump.fun, and user-program-index reference workloads. Use `scan_ordered` when a
    /// request needs exact instruction payload reconstruction.
    ///
    /// A full scan shares one complete registry across workers when it fits the
    /// caller's configured byte limit. A partial scan uses the same path at
    /// `config.full_registry_min_transactions` requested transactions (default
    /// one million). Smaller ranges use bounded worker-local sparse caches.
    /// Network setup has already persisted the complete ETag-bound registry
    /// before this policy reads it into shared memory.
    ///
    /// The archive keeps a loaded registry for later scans when it fits the
    /// [`Self::set_full_registry_limit`] limit. A later scan then reads no
    /// registry bytes for the complete-registry prefetch. Bound filter keys
    /// (mint, program or signer) are also kept, and a later scan whose keys
    /// they cover binds them without registry reads.
    pub fn scan_ordered_parallel(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn BlockSink,
        config: CompactV2ParallelScanConfig,
    ) -> QueryResult<CompactV2ParallelScanReceipt> {
        let config = parallel_config_for_admitted_transport(self.transport_kind, config);
        let receipt = match &mut self.source {
            CompactV2ArchiveSource::Network(source) => {
                source.scan_ordered_parallel(request, sink, config)
            }
            CompactV2ArchiveSource::Local(source) => {
                source.scan_ordered_parallel(request, sink, config)
            }
        };
        self.release_full_registry_above_policy();
        receipt
    }

    /// Run `map` on the parallel workers and `consume` on the ordered thread.
    ///
    /// This is [`CompactV2InstructionSource::scan_ordered_parallel_map`] with
    /// the registry rules of [`Self::scan_ordered_parallel`]. `consume` gets
    /// the `map` results in exact source order, only for blocks that pass all
    /// publication checks. `map` must not have external side effects. The
    /// request must not include primary signatures.
    pub fn scan_ordered_parallel_map<T, M, C>(
        &mut self,
        request: &ScanRequest,
        config: CompactV2ParallelScanConfig,
        map: M,
        consume: C,
    ) -> QueryResult<CompactV2ParallelScanReceipt>
    where
        T: Send,
        M: Fn(BlockView<'_>) -> QueryResult<T> + Sync,
        C: FnMut(T) -> QueryResult<()>,
    {
        let config = parallel_config_for_admitted_transport(self.transport_kind, config);
        let receipt = match &mut self.source {
            CompactV2ArchiveSource::Network(source) => {
                source.scan_ordered_parallel_map(request, config, map, consume)
            }
            CompactV2ArchiveSource::Local(source) => {
                source.scan_ordered_parallel_map(request, config, map, consume)
            }
        };
        self.release_full_registry_above_policy();
        receipt
    }

    /// Token-only projection with source registry IDs and a discovery resolver.
    /// The ordered consumer resolves only references it has not seen before.
    pub fn scan_token_balances_indexed_parallel(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn blockzilla_model::IndexedTokenSink,
        config: CompactV2ParallelScanConfig,
    ) -> QueryResult<CompactV2ParallelScanReceipt> {
        let config = parallel_config_for_admitted_transport(self.transport_kind, config);
        let receipt = match &mut self.source {
            CompactV2ArchiveSource::Network(source) => {
                source.scan_token_balances_indexed_parallel(request, sink, config)
            }
            CompactV2ArchiveSource::Local(source) => {
                source.scan_token_balances_indexed_parallel(request, sink, config)
            }
        };
        self.release_full_registry_above_policy();
        receipt
    }

    /// Describe the admitted registry for a separate indexed output and mapping log.
    ///
    /// This is source and file/HTTP metadata, not an archive or registry content
    /// hash. Local identities bind the retained file's device, inode, length,
    /// and timestamps. Network identities bind the exact URL, length, and strong
    /// ETag admitted at open. This method neither hashes archive bytes nor probes
    /// the network. The caller must still check local files after the scan.
    pub fn indexed_registry_scope(&self) -> QueryResult<serde_json::Value> {
        let (registry_entries, registry_admission) = match &self.source {
            CompactV2ArchiveSource::Local(source) => (
                source.reader().registry_entries(),
                indexed_local_registry_admission(source.reader().source())?,
            ),
            CompactV2ArchiveSource::Network(source) => {
                let object_set = source.reader().source();
                (
                    source.reader().registry_entries(),
                    indexed_network_registry_admission(
                        object_set.cache.http(),
                        &object_set.inventory,
                    )?,
                )
            }
        };
        Ok(indexed_registry_scope_value(
            &self.identity,
            registry_entries,
            registry_admission,
        ))
    }

    /// Current normalized network and persistent-cache counters.
    pub fn io_snapshot(&self) -> ArchiveIoSnapshot {
        self.transport_snapshot().http_and_cache
    }

    /// Current transport counters, including direct local reads.
    pub fn transport_snapshot(&self) -> CompactV2TransportReceipt {
        match &self.source {
            CompactV2ArchiveSource::Network(source) => CompactV2TransportReceipt {
                kind: self.transport_kind,
                http_and_cache: io_snapshot(&source.reader().source().cache),
                local_read_calls: 0,
                local_read_bytes: 0,
            },
            CompactV2ArchiveSource::Local(source) => {
                let local = source.reader().source().stats();
                CompactV2TransportReceipt {
                    kind: self.transport_kind,
                    http_and_cache: ArchiveIoSnapshot::default(),
                    local_read_calls: local.read_calls,
                    local_read_bytes: local.read_bytes,
                }
            }
        }
    }

    /// Check that all opened local files still have their pinned identities.
    pub fn verify_local_unchanged(&self) -> Result<()> {
        if let CompactV2ArchiveSource::Local(source) = &self.source {
            source
                .reader()
                .source()
                .verify_unchanged()
                .map_err(Error::RangeSource)?;
        }
        Ok(())
    }

    /// Consume the reader and return its final normalized I/O counters.
    pub fn finish_io(self) -> ArchiveIoSnapshot {
        self.finish_transport_io().http_and_cache
    }

    /// Consume the reader and return final HTTP, cache, and local counters.
    pub fn finish_transport_io(self) -> CompactV2TransportReceipt {
        let snapshot = self.transport_snapshot();
        drop(self.source);
        snapshot
    }
}

fn indexed_registry_scope_value(
    identity: &SourceIdentity,
    registry_entries: u32,
    registry_admission: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "schema": "blockzilla-indexed-registry-scope/v1",
        "source_identity": identity,
        "registry_entries": registry_entries,
        "registry_admission": registry_admission,
    })
}

fn indexed_local_registry_admission(
    source: &PinnedLocalRangeSource,
) -> QueryResult<serde_json::Value> {
    source
        .verify_unchanged()
        .map_err(|error| QueryError::source(ArchiveFormat::CompactV2, error))?;
    let registry = source
        .pinned_object_identities()
        .map_err(|error| QueryError::source(ArchiveFormat::CompactV2, error))?
        .into_iter()
        .find(|identity| identity.object == blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE)
        .ok_or_else(|| {
            QueryError::source(
                ArchiveFormat::CompactV2,
                SourceError::Protocol(
                    "indexed registry was not admitted by the pinned source".into(),
                ),
            )
        })?;
    Ok(serde_json::json!({
        "kind": "pinned-local-file-metadata",
        "identity": registry,
    }))
}

fn indexed_network_registry_admission(
    http: &HttpRangeSource,
    inventory: &NetworkObjectInventory,
) -> QueryResult<serde_json::Value> {
    let registry = blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE;
    let identity = inventory.identity(registry).ok_or_else(|| {
        QueryError::source(
            ArchiveFormat::CompactV2,
            SourceError::Protocol("indexed registry was not admitted by the HTTP inventory".into()),
        )
    })?;
    let url = http
        .object_url(registry)
        .map_err(|error| QueryError::source(ArchiveFormat::CompactV2, error))?;
    Ok(serde_json::json!({
        "kind": "strong-etag-object-metadata",
        "object": registry,
        "url": url.as_str(),
        "length": identity.length,
        "strong_etag": identity.strong_etag,
    }))
}

fn parallel_config_for_admitted_transport(
    _transport: CompactV2TransportKind,
    config: CompactV2ParallelScanConfig,
) -> CompactV2ParallelScanConfig {
    // Network setup persists the strong-ETag-bound registry before the scan.
    // The caller's dense-memory limit is valid for both admitted modes.
    config
}

impl ArchiveInstructionSource for CompactV2Archive {
    fn identity(&self) -> &SourceIdentity {
        &self.identity
    }

    fn scan_ordered(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn BlockSink,
    ) -> QueryResult<ScanReceipt> {
        match &mut self.source {
            CompactV2ArchiveSource::Network(source) => {
                source.scan_ordered_with_registry_policy(request, self.registry_read_policy, sink)
            }
            CompactV2ArchiveSource::Local(source) => {
                source.scan_ordered_with_registry_policy(request, self.registry_read_policy, sink)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchiveEndpoint {
    base_url: String,
    cache_key: String,
    layout: HttpObjectPathLayout,
}

impl ArchiveEndpoint {
    fn parse_epoch_url(epoch_url: &str) -> Result<Self> {
        let parsed = Self::validated_url(epoch_url, false)?;
        let base_url = parsed.as_str().trim_end_matches('/').to_owned();
        Ok(Self {
            cache_key: format!("epoch-url:{base_url}"),
            base_url,
            layout: HttpObjectPathLayout::FlatObjects,
        })
    }

    fn parse_origin(origin: &str, allow_insecure_http: bool) -> Result<Self> {
        let parsed = Self::validated_url(origin, allow_insecure_http)?;
        if !matches!(parsed.path(), "" | "/") {
            return Err(Error::InvalidOrigin("URL contains a path".into()));
        }
        let normalized_origin = parsed.as_str().trim_end_matches('/').to_owned();
        Ok(Self {
            base_url: format!("{normalized_origin}/compact-v2"),
            cache_key: normalized_origin,
            layout: HttpObjectPathLayout::FlatEpoch,
        })
    }

    fn validated_url(origin: &str, allow_insecure_http: bool) -> Result<Url> {
        let parsed = Url::parse(origin)
            .map_err(|error| Error::InvalidOrigin(format!("URL parse failed: {error}")))?;
        match parsed.scheme() {
            "https" => {}
            "http" if allow_insecure_http => {}
            "http" => return Err(Error::InvalidOrigin("cleartext HTTP is disabled".into())),
            scheme => {
                return Err(Error::InvalidOrigin(format!(
                    "unsupported URL scheme {scheme}"
                )));
            }
        }
        if parsed.host_str().is_none() {
            return Err(Error::InvalidOrigin("URL has no host".into()));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Error::InvalidOrigin("URL contains credentials".into()));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(Error::InvalidOrigin(
                "URL contains a query or fragment".into(),
            ));
        }
        Ok(parsed)
    }
}

fn bounded_range(block_count: u32, first_block: u32, max_blocks: NonZeroU32) -> Result<ScanRange> {
    if first_block >= block_count {
        return Err(Error::InvalidRange(format!(
            "first block {first_block} is outside block rows 0..{block_count}"
        )));
    }
    let available = block_count - first_block;
    let block_count = NonZeroU32::new(available.min(max_blocks.get()))
        .ok_or_else(|| Error::InvalidRange("selected range is empty".into()))?;
    Ok(ScanRange {
        first_block,
        block_count,
    })
}

fn cache_objects(inventory: &NetworkObjectInventory, epoch: u64) -> Result<Vec<&'static str>> {
    let mut names = vec![
        blockzilla_archive_v2::ARCHIVE_V2_BLOCK_INDEX_FILE,
        blockzilla_archive_v2::ARCHIVE_V2_META_FILE,
        blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ];
    if epoch == 0
        && inventory
            .identity(blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE)
            .is_some()
    {
        names.push(blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE);
    }
    for &name in &names {
        if inventory.identity(name).is_none() {
            return Err(Error::Geometry(format!(
                "required Compact V2 object {name} is absent"
            )));
        }
    }
    Ok(names)
}

fn mainnet_first_slot(epoch: u64) -> Result<u64> {
    epoch
        .checked_mul(MAINNET_ARCHIVE_SLOTS_PER_EPOCH)
        .ok_or_else(|| Error::Geometry("mainnet epoch first slot overflows u64".into()))
}

fn cache_namespace(origin: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(CACHE_NAMESPACE_DOMAIN);
    digest.update((origin.len() as u64).to_le_bytes());
    digest.update(origin.as_bytes());
    let value = digest.finalize();
    format!("origin-{}", hex_lower(&value[..16]))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn io_snapshot(cache: &CachedHttpRangeSource) -> ArchiveIoSnapshot {
    let http = cache.http().stats();
    let cache = cache.stats();
    ArchiveIoSnapshot {
        head_requests: http.head_requests,
        get_requests: http.get_requests,
        incomplete_body_retries: http.incomplete_body_retries,
        server_error_retries: http.server_error_retries,
        network_body_bytes: http.returned_body_bytes,
        cache_hits: cache.cache_hits,
        cache_downloads: cache.cache_downloads,
        cache_read_calls: cache.local_read_calls,
        cache_read_bytes: cache.local_read_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_allowlist_holds_every_object_the_reader_probes() {
        for name in crate::COMPACT_V2_REQUIRED_OBJECTS
            .into_iter()
            .chain(crate::COMPACT_V2_OPTIONAL_OBJECTS)
        {
            assert!(
                LOCAL_COMPACT_V2_OBJECTS.contains(&name),
                "{name} is missing from the local object allowlist"
            );
        }
    }

    fn identity(length: u64, etag: &str) -> HttpObjectIdentity {
        HttpObjectIdentity {
            length,
            strong_etag: etag.into(),
        }
    }

    fn inventory(entries: &[(&str, HttpObjectIdentity)]) -> NetworkObjectInventory {
        NetworkObjectInventory {
            objects: entries
                .iter()
                .map(|(name, identity)| ((*name).to_owned(), identity.clone()))
                .collect(),
        }
    }

    #[test]
    fn indexed_scope_changes_when_the_same_candidate_pins_a_replacement_registry() {
        let temporary = tempfile::tempdir().unwrap();
        let registry = blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE;
        let path = temporary.path().join(registry);
        std::fs::write(&path, [1; 32]).unwrap();
        let first = PinnedLocalRangeSource::new_anchored(temporary.path(), &[registry]).unwrap();
        assert_eq!(first.size(registry).unwrap(), Some(32));
        let identity = SourceIdentity {
            format: ArchiveFormat::CompactV2,
            label: "same-candidate".into(),
            cluster_id: Some("mainnet-beta".into()),
            epoch: 900,
            first_slot: 388_800_000,
            slots_per_epoch: MAINNET_ARCHIVE_SLOTS_PER_EPOCH,
            block_count: 0,
            verification: SourceVerification::OperatorTrusted,
            binding: Some("operator-trusted-candidate-id=same-candidate".into()),
        };
        let first_scope = indexed_registry_scope_value(
            &identity,
            1,
            indexed_local_registry_admission(&first).unwrap(),
        );
        std::fs::rename(&path, temporary.path().join("retained-registry.bin")).unwrap();
        std::fs::write(&path, [2; 32]).unwrap();
        let replacement =
            PinnedLocalRangeSource::new_anchored(temporary.path(), &[registry]).unwrap();
        assert_eq!(replacement.size(registry).unwrap(), Some(32));
        let replacement_scope = indexed_registry_scope_value(
            &identity,
            1,
            indexed_local_registry_admission(&replacement).unwrap(),
        );
        assert_eq!(
            first_scope["source_identity"],
            replacement_scope["source_identity"]
        );
        assert_ne!(first_scope, replacement_scope);
        assert_ne!(
            first_scope["registry_admission"]["identity"]["inode"],
            replacement_scope["registry_admission"]["identity"]["inode"],
        );
        assert!(indexed_local_registry_admission(&first).is_err());
        assert_eq!(first.stats().read_calls, 0);
        assert_eq!(replacement.stats().read_calls, 0);
    }

    #[test]
    fn indexed_network_registry_scope_binds_origin_length_and_etag_without_io() {
        let registry = blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE;
        let first_inventory = inventory(&[(registry, identity(32, "\"first\""))]);
        let first_http = HttpRangeSource::with_options(
            "https://one.example/compact-v2/",
            900,
            None,
            HttpRangeSourceOptions {
                object_path_layout: HttpObjectPathLayout::FlatEpoch,
                ..Default::default()
            },
        )
        .unwrap();
        let second_http = HttpRangeSource::with_options(
            "https://one.example/compact-v2/build/epoch-900",
            900,
            None,
            HttpRangeSourceOptions {
                object_path_layout: HttpObjectPathLayout::FlatObjects,
                ..Default::default()
            },
        )
        .unwrap();
        let first = indexed_network_registry_admission(&first_http, &first_inventory).unwrap();
        assert_eq!(
            first["url"],
            "https://one.example/compact-v2/900/registry.bin"
        );
        assert_eq!(
            indexed_network_registry_admission(&second_http, &first_inventory).unwrap()["url"],
            "https://one.example/compact-v2/build/epoch-900/registry.bin"
        );
        for changed in [identity(64, "\"first\""), identity(32, "\"second\"")] {
            assert_ne!(
                first,
                indexed_network_registry_admission(&first_http, &inventory(&[(registry, changed)]))
                    .unwrap()
            );
        }
        assert!(indexed_network_registry_admission(&first_http, &inventory(&[])).is_err());
    }

    #[test]
    fn derives_only_the_public_compact_route() {
        let endpoint = ArchiveEndpoint::parse_origin("https://example.test/", false).unwrap();
        assert_eq!(endpoint.cache_key, "https://example.test");
        assert_eq!(endpoint.base_url, "https://example.test/compact-v2");

        for invalid in [
            "http://example.test",
            "https://user@example.test",
            "https://example.test/path",
            "https://example.test?query=1",
            "file:///tmp/archive",
        ] {
            assert!(
                ArchiveEndpoint::parse_origin(invalid, false).is_err(),
                "{invalid}"
            );
        }
        assert!(ArchiveEndpoint::parse_origin("http://127.0.0.1:1234", true).is_ok());
    }

    #[test]
    fn network_options_do_not_select_a_wire_grammar() {
        let current = CompactV2OpenOptions::default();
        assert!(!current.allow_insecure_http);
    }

    #[test]
    fn range_is_bounded_by_available_rows() {
        let range = bounded_range(10, 8, NonZeroU32::new(1024).unwrap()).unwrap();
        assert_eq!(range.first_block, 8);
        assert_eq!(range.block_count.get(), 2);
        assert!(bounded_range(10, 10, NonZeroU32::new(1).unwrap()).is_err());
    }

    #[test]
    fn first_slot_uses_fixed_mainnet_archive_windows() {
        assert_eq!(mainnet_first_slot(0).unwrap(), 0);
        assert_eq!(mainnet_first_slot(185).unwrap(), 79_920_000);
        assert!(mainnet_first_slot(u64::MAX).is_err());
    }

    #[test]
    fn object_set_id_uses_names_lengths_and_strong_etags() {
        let first = inventory(&[
            ("a.bin", identity(10, "\"a\"")),
            ("b.bin", identity(20, "\"b\"")),
        ]);
        let reordered = inventory(&[
            ("b.bin", identity(20, "\"b\"")),
            ("a.bin", identity(10, "\"a\"")),
        ]);
        let replaced = inventory(&[
            ("a.bin", identity(10, "\"different\"")),
            ("b.bin", identity(20, "\"b\"")),
        ]);
        assert_eq!(first.object_set_id(900), reordered.object_set_id(900));
        assert_ne!(first.object_set_id(900), replaced.object_set_id(900));
        assert_ne!(first.object_set_id(900), first.object_set_id(901));
        assert!(first.object_set_id(900).starts_with("etag-set-"));
    }

    #[test]
    fn network_inventory_contains_only_format_defined_objects() {
        let mut names = REQUIRED_COMPACT_V2_OBJECTS
            .iter()
            .chain(OPTIONAL_COMPACT_V2_OBJECTS)
            .copied()
            .collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            REQUIRED_COMPACT_V2_OBJECTS.len() + OPTIONAL_COMPACT_V2_OBJECTS.len()
        );
        assert!(!names.contains(&"archive-v2-generation.json"));
    }

    #[test]
    fn cache_namespace_binds_the_origin() {
        let first = cache_namespace("https://one.example");
        assert_eq!(first, cache_namespace("https://one.example"));
        assert_ne!(first, cache_namespace("https://two.example"));
        assert!(first.starts_with("origin-"));
    }

    #[test]
    fn cached_network_scan_preserves_the_callers_shared_registry_limit() {
        let config = CompactV2ParallelScanConfig::new(12).with_full_registry_limit(900_000_000);
        assert_eq!(
            parallel_config_for_admitted_transport(CompactV2TransportKind::Https, config),
            config
        );
        assert_eq!(
            parallel_config_for_admitted_transport(CompactV2TransportKind::LocalDirectory, config),
            config
        );
    }

    #[test]
    fn strict_cache_root_is_private_and_absolute() {
        let temporary = tempfile::tempdir().unwrap();
        let cache = temporary
            .path()
            .canonicalize()
            .unwrap()
            .join("compact/cache");
        create_http_cache_directory(&cache).unwrap();
        assert!(cache.is_dir());
    }

    #[test]
    fn local_descriptor_is_explicit_and_current_schema() {
        let descriptor = CompactV2LocalDescriptor::mainnet(900, "epoch-900-corrected-v2").unwrap();
        assert_eq!(descriptor.first_slot, 388_800_000);
        assert_eq!(descriptor.slots_per_epoch, 432_000);
        assert!(CompactV2LocalDescriptor::mainnet(900, "bad candidate").is_err());
    }

    #[test]
    fn local_open_uses_the_format_defined_object_set() {
        let temporary = tempfile::tempdir().unwrap();
        let descriptor = CompactV2LocalDescriptor::mainnet(900, "epoch-900-corrected-v2").unwrap();
        let error = match CompactV2Archive::open_local(temporary.path(), descriptor) {
            Ok(_) => panic!("empty local root was admitted"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            Error::Reader(crate::Error::MissingLocalFile(name))
                if name == blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE
        ));
    }

    /// A local facade over one query fixture with the default policy.
    fn fixture_archive(root: &Path) -> CompactV2Archive {
        use crate::compact_query::tests::{EPOCH, FIRST_SLOT, SLOTS_PER_EPOCH};

        // The local allowlist holds every object the reader probes.
        let pinned = PinnedLocalRangeSource::new_anchored(root, LOCAL_COMPACT_V2_OBJECTS).unwrap();
        let reader = ArchiveReader::open_pinned_with_schemas(
            pinned,
            ArchiveIdentity {
                cluster_id: "testnet".into(),
                epoch: EPOCH,
                generation_id: "facade-registry-fixture".into(),
                first_slot: FIRST_SLOT,
                slots_per_epoch: SLOTS_PER_EPOCH,
            },
            OpenOptions {
                epoch_first_slot: Some(FIRST_SLOT),
                ..OpenOptions::default()
            },
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
        .unwrap();
        let source = CompactV2InstructionSource::new(reader, FIRST_SLOT).unwrap();
        CompactV2Archive {
            identity: source.identity().clone(),
            source: CompactV2ArchiveSource::Local(Box::new(source)),
            bound_source_size_bytes: 0,
            cache_root: PathBuf::new(),
            transport_kind: CompactV2TransportKind::LocalDirectory,
            candidate_id: None,
            registry_read_policy: CompactV2RegistryReadPolicy::with_full_registry_limit(
                DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
            ),
        }
    }

    #[test]
    fn parallel_scans_keep_a_registry_within_the_facade_retention_limit() {
        use crate::compact_query::tests::{block_bytes, indexer_fixture};

        let fixture = indexer_fixture(12);
        let mut archive = fixture_archive(fixture.directory.path());
        let request = ScanRequest::all()
            .allow_unverified_source()
            .without_instruction_data()
            .without_primary_signatures();
        let config = CompactV2ParallelScanConfig::new(2);
        let parallel = |archive: &mut CompactV2Archive| {
            let mut bytes = Vec::new();
            let mut sink = FnBlockSink::new(|block: BlockView<'_>| {
                bytes.extend_from_slice(&block_bytes(block));
                Ok(())
            });
            let receipt = archive
                .scan_ordered_parallel(&request, &mut sink, config)
                .unwrap();
            (bytes, receipt.registry.prefetch_read_calls)
        };

        // The default 1 GiB limit keeps the registry for the next scans.
        let (expected, calls) = parallel(&mut archive);
        assert!(!expected.is_empty());
        assert_eq!(calls, 1);
        assert_eq!(parallel(&mut archive), (expected.clone(), 0));
        let mut mapped = Vec::new();
        let receipt = archive
            .scan_ordered_parallel_map(
                &request,
                config,
                |block| Ok(block_bytes(block)),
                |bytes: Vec<u8>| {
                    mapped.extend_from_slice(&bytes);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(mapped, expected);
        assert_eq!(receipt.registry.prefetch_read_calls, 0);
        // The facade re-exports the stage type of the receipt.
        let stage: CompactV2PipelineStage = receipt.limiting_stage();
        assert!(!stage.to_string().is_empty());
        let mut sequential = Vec::new();
        let receipt = archive
            .for_each_block(&request, |block| {
                sequential.extend_from_slice(&block_bytes(block));
                Ok(())
            })
            .unwrap();
        assert_eq!(sequential, expected);
        let block_read_bytes = receipt.io.source_read_bytes;

        // A zero retention limit releases the registry after each scan. The
        // threshold stays when the limit changes.
        archive.set_full_registry_min_transactions(7);
        archive.set_full_registry_limit(0);
        assert_eq!(archive.registry_read_policy().max_full_registry_bytes(), 0);
        assert_eq!(
            archive.registry_read_policy().min_requested_transactions(),
            7
        );
        assert_eq!(parallel(&mut archive), (expected.clone(), 1));
        assert_eq!(parallel(&mut archive), (expected.clone(), 1));
        assert!(!archive.release_full_registry());

        archive.set_full_registry_limit(DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES);
        assert_eq!(
            archive.registry_read_policy().min_requested_transactions(),
            7
        );
        assert_eq!(parallel(&mut archive), (expected.clone(), 1));
        assert_eq!(parallel(&mut archive), (expected, 0));
        // The kept registry also serves the sequential scan: the same reads.
        let receipt = archive.for_each_block(&request, |_| Ok(())).unwrap();
        assert_eq!(receipt.io.source_read_bytes, block_read_bytes);
        assert!(archive.release_full_registry());
    }

    #[test]
    fn facade_sequential_threshold_permits_a_small_dense_scan() {
        use crate::compact_query::tests::{block_bytes, indexer_fixture};

        let fixture = indexer_fixture(12);
        let request = ScanRequest::bounded(ScanRange {
            first_block: 2,
            block_count: NonZeroU32::new(8).unwrap(),
        })
        .allow_unverified_source()
        .without_instruction_data()
        .without_primary_signatures();
        let scan = |archive: &mut CompactV2Archive| {
            let mut bytes = Vec::new();
            let receipt = archive
                .for_each_block(&request, |block| {
                    bytes.extend_from_slice(&block_bytes(block));
                    Ok(())
                })
                .unwrap();
            (bytes, receipt.io.source_read_calls.unwrap())
        };

        let mut sparse = fixture_archive(fixture.directory.path());
        let (expected, sparse_calls) = scan(&mut sparse);
        assert!(!sparse.release_full_registry());

        let mut dense = fixture_archive(fixture.directory.path());
        dense.set_full_registry_min_transactions(1);
        let (actual, dense_calls) = scan(&mut dense);
        assert_eq!(actual, expected);
        // This registry is one chunk, so both modes read it with one call.
        assert_eq!(dense_calls, sparse_calls);
        // Only the dense scan kept a complete registry.
        assert!(dense.release_full_registry());
    }
}
