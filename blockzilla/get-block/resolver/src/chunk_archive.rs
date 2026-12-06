//! Read-only finalized chunk lookup for current-epoch `getBlock`.
//!
//! Queries the sealed SQLite chunk catalog written by `finalized-ledger`.
//! - In `R2` mode, returns a small verified byte-range locator (`ChunkBundleLocatorV1`)
//!   so the Cloudflare Worker performs a single R2 Range GET of `chunk.bundles.bin`.
//! - In `Local` mode, reads the exact verified byte range via `pread` and returns
//!   the `BlockzillaGetBlockBundleV1` directly without spawning a subprocess.
//! - For proven skipped slots and abandoned forks, returns `ChunkOutcome::Skipped`
//!   immediately with zero storage or RocksDB reads.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use blockzilla_bank_stream_v2 as v2;
use blockzilla_finalized_chunks::{
    ChunkCatalogBinding, ChunkCatalogLookup, ChunkCatalogReader, ChunkStorageMode,
};
use blockzilla_get_block::slot_resolution::ResolutionHotRow;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ledger_compact::{Block, MAX_BUNDLE, Metadata};
use crate::recent::encode_hash;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub catalog: PathBuf,
    pub generation: String,
    pub prefix: String,
    #[serde(default)]
    pub minimum_slot: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkBundleObjectV1 {
    pub key: String,
    pub etag: String,
    pub object_length: u64,
    pub object_sha256: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkBundleLocatorV1 {
    pub version: u16,
    pub generation: String,
    pub object: ChunkBundleObjectV1,
    pub metadata: Metadata,
}

pub enum ChunkOutcome {
    R2Bundle(ChunkBundleLocatorV1),
    LocalBundle(Block),
    Skipped,
}

pub struct Client {
    config: Config,
}

impl Client {
    pub fn new(config: Config) -> Result<Self> {
        ensure!(
            config.catalog.is_absolute() && config.minimum_slot <= v2::SAFE,
            "invalid_chunk_archive_config"
        );
        ChunkCatalogBinding {
            version: 1,
            generation: config.generation.clone(),
            prefix: config.prefix.clone(),
        }
        .validate()
        .context("invalid_chunk_archive_binding")?;
        Ok(Self { config })
    }

    pub fn generation(&self) -> &str {
        &self.config.generation
    }

    pub fn read(&self, slot: u64) -> Result<Option<ChunkOutcome>> {
        ensure!(slot <= v2::SAFE, "invalid_request");
        if slot < self.config.minimum_slot {
            return Ok(None);
        }
        let Some(lookup) = ChunkCatalogReader::lookup(
            &self.config.catalog,
            &self.config.generation,
            &self.config.prefix,
            slot,
        )?
        else {
            return Ok(None);
        };
        match lookup {
            ChunkCatalogLookup::Skipped { .. } => Ok(Some(ChunkOutcome::Skipped)),
            ChunkCatalogLookup::ProducedBlock {
                storage_mode,
                bundles_location,
                bundles_etag,
                bundles_length,
                bundles_sha256,
                entry,
                ..
            } => {
                let bundle_len = entry.bundle_len as usize;
                ensure!(
                    (1..=MAX_BUNDLE).contains(&bundle_len),
                    "chunk_bundle_exceeds_bound"
                );
                let sha256 = hex::encode(entry.bundle_sha256);
                let metadata = Metadata {
                    version: 1,
                    slot,
                    parent_slot: entry.parent_slot,
                    blockhash: encode_hash(&entry.blockhash),
                    previous_blockhash: encode_hash(&entry.previous_blockhash),
                    tx_count: entry.tx_count,
                    hot: ResolutionHotRow {
                        block_id: 1,
                        slot,
                        compressed_offset: 0,
                        compressed_len: entry.compressed_len,
                        uncompressed_len: entry.uncompressed_len,
                        tx_count: entry.tx_count,
                        first_tx_ordinal: 0,
                        first_signature_ordinal: 0,
                        signature_count: entry.signature_count,
                    },
                    sha256,
                    length: u64::from(entry.bundle_len),
                    message_schema: 0,
                    metadata_schema: 0,
                    rooted: true,
                    metadata_complete: true,
                };
                match storage_mode {
                    ChunkStorageMode::R2 => {
                        let etag = bundles_etag.context("chunk_r2_etag_missing")?;
                        Ok(Some(ChunkOutcome::R2Bundle(ChunkBundleLocatorV1 {
                            version: 1,
                            generation: self.config.generation.clone(),
                            object: ChunkBundleObjectV1 {
                                key: bundles_location,
                                etag,
                                object_length: bundles_length,
                                object_sha256: bundles_sha256,
                                offset: entry.bundle_offset,
                                length: u64::from(entry.bundle_len),
                            },
                            metadata,
                        })))
                    }
                    ChunkStorageMode::Local => {
                        let path = Path::new(&bundles_location);
                        ensure!(
                            path.is_absolute()
                                && std::fs::symlink_metadata(path)?.is_file()
                                && path.canonicalize()? == path,
                            "chunk_local_bundles_unavailable"
                        );
                        let file = File::open(path)?;
                        let file_len = file.metadata()?.len();
                        let end = entry
                            .bundle_offset
                            .checked_add(u64::from(entry.bundle_len))
                            .context("chunk_bundle_range_overflow")?;
                        ensure!(
                            file_len == bundles_length && end <= file_len,
                            "chunk_local_bundles_size_changed"
                        );
                        let mut body = vec![0u8; bundle_len];
                        file.read_exact_at(&mut body, entry.bundle_offset)?;
                        let digest: [u8; 32] = Sha256::digest(&body).into();
                        ensure!(
                            digest == entry.bundle_sha256,
                            "chunk_local_bundle_digest_mismatch"
                        );
                        let metadata_bytes = Bytes::from(serde_json::to_vec(&metadata)?);
                        ensure!(metadata_bytes.len() <= 4096, "chunk_metadata_too_large");
                        Ok(Some(ChunkOutcome::LocalBundle(Block {
                            body: Bytes::from(body),
                            metadata,
                            metadata_bytes,
                            generation: self.config.generation.clone(),
                        })))
                    }
                }
            }
        }
    }
}
