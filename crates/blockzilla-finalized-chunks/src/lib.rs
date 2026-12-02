//! Immutable finalized ledger chunks for current-epoch `getBlock` and
//! single-pass streaming Compact V2 epoch compaction.

pub mod builder;
#[cfg(feature = "catalog")]
pub mod catalog;
pub mod check;
pub mod compact;
pub mod format;
pub mod payload;

#[cfg(test)]
mod tests;

pub use builder::{ChunkBuilder, SealedChunk};
#[cfg(feature = "catalog")]
pub use catalog::{
    CatalogChunkRecord, ChunkCatalogBinding, ChunkCatalogLookup, ChunkCatalogReader,
    ChunkCatalogWriter, ChunkStorageMode,
};
pub use check::{
    REWARD_SLOT_DISTANCE, RewardNames, classify_abandoned_fork, classify_hole,
    hole_uses_parent_chain, reward_names,
};
pub use compact::{
    ChunkSource, CompactionReport, CoverageSummary, EpochHandoffSuccessor, LOCAL_COVERAGE_FILE,
    LocalChunkSource, LocalCoverage, LocalObjectDigest, READY_FILE, RemoteObjectDigest,
    compact_epoch_from_chunks, compact_range_from_chunks, extract_epoch_successor,
};
pub use format::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE, CHUNK_INDEX_MAGIC,
    CHUNK_INDEX_VERSION, CHUNK_MANIFEST_FILE, ChunkExtrasRecord, ChunkIndexV1, ChunkManifestV1,
    ChunkObjectMeta, ChunkObjects, ChunkSlotEntry, ChunkSlotKind, DEFAULT_CHUNK_SLOTS,
    DEGRADED_SOURCE_RPC_ONLY, DEGRADED_SOURCE_SHREDS_PLUS_RPC, EPOCH_ARCHIVE_FILES,
    SLOTS_PER_EPOCH, TailBlockhash, chunk_dir_name, chunk_window_end, epoch_for_slot,
    epoch_slot_range,
};
pub use payload::{EncodedChunkBlock, MAX_BUNDLE_BYTES, MAX_HOT_BYTES, MAX_TRANSACTIONS, encode_archive_payload};
