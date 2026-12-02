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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use blockzilla_account_bridge_protocol::{
        ArchiveBlockPayloadV1, ArchiveEntry, ArchiveShredGroup,
    };
    use blockzilla_finalized_chunks::{
        CHUNK_BUNDLES_FILE, ChunkBuilder, ChunkCatalogWriter, SLOTS_PER_EPOCH, chunk_dir_name,
        encode_archive_payload,
    };

    pub(crate) fn fixture_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap()
    }

    pub(crate) fn seed_catalog(
        root: &Path,
        mode: ChunkStorageMode,
        generation: &str,
        prefix: &str,
    ) -> (PathBuf, u64, Vec<u8>) {
        let chunks_root = root.join("chunks");
        let catalog_path = root.join("chunk_catalog.sqlite");
        // Use epoch 2 so tests that share `MockCatalog` (which admits epoch 1)
        // exercise `chunk_archive` on an unadmitted/active epoch just like production.
        let slot = 2 * SLOTS_PER_EPOCH;
        let payload = ArchiveBlockPayloadV1 {
            slot,
            parent_slot: slot - 1,
            blockhash: [0x22; 32],
            previous_blockhash: [0x11; 32],
            block_time: Some(1_700_000_000),
            block_height: Some(100),
            consensus_block_id: [0x33; 32],
            markers: vec![],
            rewards_proto: vec![],
            entries: vec![ArchiveEntry {
                num_hashes: 1,
                hash: [0x22; 32],
                tx_count: 0,
                signature_count: 0,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 1,
            }],
            transactions: vec![],
        };
        let encoded = encode_archive_payload(&payload, 1).unwrap();
        let mut builder = ChunkBuilder::create_default(&chunks_root, slot, slot + 2).unwrap();
        builder.add_block(&encoded).unwrap();
        builder.add_skip(slot + 1).unwrap();
        builder.add_abandoned_fork(slot + 2).unwrap();
        let sealed = builder.finish().unwrap();

        let binding = ChunkCatalogBinding {
            version: 1,
            generation: generation.to_owned(),
            prefix: prefix.to_owned(),
        };
        let mut writer = ChunkCatalogWriter::open_or_create(&catalog_path, binding).unwrap();
        match mode {
            ChunkStorageMode::R2 => {
                let key = format!(
                    "{prefix}/epoch-2/{}/{CHUNK_BUNDLES_FILE}",
                    chunk_dir_name(slot, slot + 2)
                );
                writer
                    .register_chunk(
                        &sealed.manifest,
                        &sealed.index_bytes,
                        ChunkStorageMode::R2,
                        &key,
                        Some("\"chunk-etag-v1\""),
                    )
                    .unwrap();
            }
            ChunkStorageMode::Local => {
                let local_path = sealed.dir.join(CHUNK_BUNDLES_FILE).canonicalize().unwrap();
                writer
                    .register_chunk(
                        &sealed.manifest,
                        &sealed.index_bytes,
                        ChunkStorageMode::Local,
                        local_path.to_str().unwrap(),
                        None,
                    )
                    .unwrap();
            }
        }
        (catalog_path.canonicalize().unwrap(), slot, encoded.bundle_bytes)
    }

    #[test]
    fn r2_chunk_catalog_returns_verified_range_locator_and_skips() {
        let dir = fixture_dir();
        let (catalog, slot, bundle_bytes) = seed_catalog(
            dir.path(),
            ChunkStorageMode::R2,
            "chunk-gen-1",
            "finalized-chunks/mainnet",
        );
        let client = Client::new(Config {
            catalog,
            generation: "chunk-gen-1".into(),
            prefix: "finalized-chunks/mainnet".into(),
            minimum_slot: 0,
        })
        .unwrap();

        match client.read(slot).unwrap().unwrap() {
            ChunkOutcome::R2Bundle(locator) => {
                assert_eq!(locator.version, 1);
                assert_eq!(locator.generation, "chunk-gen-1");
                assert_eq!(locator.object.offset, 0);
                assert_eq!(locator.object.length, bundle_bytes.len() as u64);
                assert_eq!(locator.object.etag, "\"chunk-etag-v1\"");
                assert_eq!(locator.metadata.slot, slot);
                assert_eq!(locator.metadata.sha256, hex::encode(Sha256::digest(&bundle_bytes)));
            }
            _ => panic!("expected R2Bundle"),
        }
        assert!(matches!(
            client.read(slot + 1).unwrap(),
            Some(ChunkOutcome::Skipped)
        ));
        assert!(matches!(
            client.read(slot + 2).unwrap(),
            Some(ChunkOutcome::Skipped)
        ));
        assert!(client.read(slot + 3).unwrap().is_none());
    }

    #[test]
    fn local_chunk_catalog_preads_and_verifies_bundle_sha256() {
        let dir = fixture_dir();
        let (catalog, slot, bundle_bytes) = seed_catalog(
            dir.path(),
            ChunkStorageMode::Local,
            "chunk-gen-local",
            "finalized-chunks/mainnet",
        );
        let client = Client::new(Config {
            catalog,
            generation: "chunk-gen-local".into(),
            prefix: "finalized-chunks/mainnet".into(),
            minimum_slot: 0,
        })
        .unwrap();

        match client.read(slot).unwrap().unwrap() {
            ChunkOutcome::LocalBundle(block) => {
                assert_eq!(block.body.as_ref(), bundle_bytes.as_slice());
                assert_eq!(block.generation, "chunk-gen-local");
                assert_eq!(block.metadata.slot, slot);
            }
            _ => panic!("expected LocalBundle"),
        }

        // Tampering with local bundle bytes must fail closed!
        let bundles_file = dir
            .path()
            .join("chunks/epoch-2")
            .join(chunk_dir_name(slot, slot + 2))
            .join(CHUNK_BUNDLES_FILE);
        let mut tampered = std::fs::read(&bundles_file).unwrap();
        tampered[0] ^= 0xff;
        std::fs::write(&bundles_file, tampered).unwrap();
        assert!(client.read(slot).is_err());
    }
}
