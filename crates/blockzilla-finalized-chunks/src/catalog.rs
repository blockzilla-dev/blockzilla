//! Shared SQLite chunk catalog written by the finalized-ledger daemon and
//! queried read-only by `get-block/resolver`.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::format::{ChunkIndexV1, ChunkManifestV1, ChunkSlotEntry, ChunkSlotKind, epoch_for_slot};

const MAX_BINDING_BYTES: usize = 16 * 1024;
const MAX_INDEX_BLOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkStorageMode {
    R2,
    Local,
}

impl ChunkStorageMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::R2 => "r2",
            Self::Local => "local",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "r2" => Ok(Self::R2),
            "local" => Ok(Self::Local),
            other => bail!("invalid chunk storage mode '{other}'"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkCatalogBinding {
    pub version: u16,
    pub generation: String,
    pub prefix: String,
}

impl ChunkCatalogBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported chunk catalog version");
        ensure!(
            !self.generation.is_empty()
                && self.generation.len() <= 128
                && self
                    .generation
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "invalid chunk catalog generation"
        );
        ensure!(
            !self.prefix.is_empty()
                && self.prefix.len() <= 512
                && !self
                    .prefix
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == ".."),
            "invalid chunk catalog prefix"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkCatalogLookup {
    ProducedBlock {
        epoch: u64,
        start_slot: u64,
        end_slot: u64,
        storage_mode: ChunkStorageMode,
        bundles_location: String,
        bundles_etag: Option<String>,
        bundles_length: u64,
        bundles_sha256: String,
        entry: ChunkSlotEntry,
    },
    Skipped {
        epoch: u64,
        kind: ChunkSlotKind,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogChunkRecord {
    pub epoch: u64,
    pub start_slot: u64,
    pub end_slot: u64,
    pub storage_mode: ChunkStorageMode,
    pub bundles_location: String,
    pub bundles_etag: Option<String>,
    pub bundles_length: u64,
    pub bundles_sha256: String,
}

pub struct ChunkCatalogWriter {
    db: Connection,
    binding: ChunkCatalogBinding,
}

impl ChunkCatalogWriter {
    pub fn open_or_create(path: &Path, binding: ChunkCatalogBinding) -> Result<Self> {
        binding.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create catalog dir {}", parent.display()))?;
        }
        let db = Connection::open(path)
            .with_context(|| format!("open chunk catalog {}", path.display()))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA busy_timeout=5000;
             PRAGMA wal_autocheckpoint=1000;
             PRAGMA trusted_schema=OFF;
             CREATE TABLE IF NOT EXISTS meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 record TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS chunks (
                 start_slot INTEGER PRIMARY KEY,
                 end_slot INTEGER NOT NULL UNIQUE,
                 epoch INTEGER NOT NULL,
                 storage_mode TEXT NOT NULL,
                 bundles_location TEXT NOT NULL,
                 bundles_etag TEXT,
                 bundles_length INTEGER NOT NULL,
                 bundles_sha256 TEXT NOT NULL,
                 index_blob BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_chunks_epoch ON chunks(epoch, start_slot);
             CREATE INDEX IF NOT EXISTS idx_chunks_end_slot ON chunks(end_slot);",
        )?;
        // Persist `-wal` and `-shm` across clean writer closes so read-only
        // resolvers (e.g. under `ProtectSystem=strict`) never hit
        // SQLITE_CANTOPEN when the writer restarts.
        enable_persist_wal(&db)?;

        let existing: Option<String> = {
            let mut stmt = db.prepare("SELECT record FROM meta WHERE id = 1")?;
            let mut rows = stmt.query([])?;
            rows.next()?.map(|row| row.get(0)).transpose()?
        };
        if let Some(raw) = existing {
            let stored: ChunkCatalogBinding =
                serde_json::from_str(&raw).context("parse stored chunk catalog binding")?;
            ensure!(
                stored == binding,
                "chunk catalog binding differs from existing database"
            );
        } else {
            let encoded = serde_json::to_string(&binding)?;
            db.execute("INSERT INTO meta(id, record) VALUES(1, ?1)", [encoded])?;
        }
        Ok(Self { db, binding })
    }

    pub fn binding(&self) -> &ChunkCatalogBinding {
        &self.binding
    }

    /// Atomically register one verified sealed chunk into the catalog.
    /// Rejects overlapping slot ranges with different content.
    pub fn register_chunk(
        &mut self,
        manifest: &ChunkManifestV1,
        index_bytes: &[u8],
        storage_mode: ChunkStorageMode,
        bundles_location: &str,
        bundles_etag: Option<&str>,
    ) -> Result<()> {
        manifest.validate()?;
        let parsed = ChunkIndexV1::decode(index_bytes)?;
        ensure!(
            parsed.epoch == manifest.epoch
                && parsed.start_slot == manifest.start_slot
                && parsed.end_slot == manifest.end_slot
                && parsed.bundles_len == manifest.objects.bundles.length
                && hex::encode(parsed.bundles_sha256) == manifest.objects.bundles.sha256,
            "chunk index bytes disagree with chunk manifest"
        );
        ensure!(
            index_bytes.len() <= MAX_INDEX_BLOB_BYTES,
            "chunk index exceeds catalog blob limit"
        );
        validate_location(storage_mode, &self.binding.prefix, bundles_location, bundles_etag)?;

        let tx = self.db.transaction()?;
        let overlap: Option<(u64, u64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT start_slot, end_slot, bundles_sha256
                 FROM chunks
                 WHERE start_slot <= ?2 AND end_slot >= ?1
                 LIMIT 1",
            )?;
            let mut rows = stmt.query(params![manifest.start_slot, manifest.end_slot])?;
            rows.next()?
                .map(|row| Ok::<_, rusqlite::Error>((row.get(0)?, row.get(1)?, row.get(2)?)))
                .transpose()?
        };
        if let Some((start, end, sha)) = overlap {
            if start == manifest.start_slot
                && end == manifest.end_slot
                && sha == manifest.objects.bundles.sha256
            {
                // Idempotent re-registration of the exact same verified chunk.
                tx.execute(
                    "UPDATE chunks
                     SET storage_mode = ?2, bundles_location = ?3, bundles_etag = ?4
                     WHERE start_slot = ?1",
                    params![
                        manifest.start_slot,
                        storage_mode.as_str(),
                        bundles_location,
                        bundles_etag
                    ],
                )?;
                tx.commit()?;
                return Ok(());
            }
            bail!(
                "chunk {}..={} overlaps existing catalog chunk {start}..={end}",
                manifest.start_slot,
                manifest.end_slot
            );
        }
        tx.execute(
            "INSERT INTO chunks(
                 start_slot, end_slot, epoch, storage_mode, bundles_location,
                 bundles_etag, bundles_length, bundles_sha256, index_blob
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                manifest.start_slot,
                manifest.end_slot,
                manifest.epoch,
                storage_mode.as_str(),
                bundles_location,
                bundles_etag,
                manifest.objects.bundles.length,
                manifest.objects.bundles.sha256,
                index_bytes,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn highest_sealed_slot(&self) -> Result<Option<u64>> {
        let mut stmt = self.db.prepare("SELECT MAX(end_slot) FROM chunks")?;
        let mut rows = stmt.query([])?;
        Ok(rows.next()?.and_then(|row| row.get::<_, Option<u64>>(0).ok()).flatten())
    }

    pub fn contains_chunk(&self, start_slot: u64, end_slot: u64) -> Result<bool> {
        let mut stmt = self.db.prepare(
            "SELECT 1 FROM chunks WHERE start_slot = ?1 AND end_slot = ?2 LIMIT 1",
        )?;
        let mut rows = stmt.query(params![start_slot, end_slot])?;
        Ok(rows.next()?.is_some())
    }

    pub fn epoch_chunks(&self, epoch: u64) -> Result<Vec<CatalogChunkRecord>> {
        let mut stmt = self.db.prepare(
            "SELECT epoch, start_slot, end_slot, storage_mode, bundles_location,
                    bundles_etag, bundles_length, bundles_sha256
             FROM chunks
             WHERE epoch = ?1
             ORDER BY start_slot ASC",
        )?;
        let mut rows = stmt.query([epoch])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(CatalogChunkRecord {
                epoch: row.get(0)?,
                start_slot: row.get(1)?,
                end_slot: row.get(2)?,
                storage_mode: ChunkStorageMode::parse(&row.get::<_, String>(3)?)?,
                bundles_location: row.get(4)?,
                bundles_etag: row.get(5)?,
                bundles_length: row.get(6)?,
                bundles_sha256: row.get(7)?,
            });
        }
        Ok(out)
    }

    pub fn remove_epoch(&mut self, epoch: u64) -> Result<usize> {
        let deleted = self
            .db
            .execute("DELETE FROM chunks WHERE epoch = ?1", [epoch])?;
        Ok(deleted)
    }

    /// Truncate WAL file contents without unlinking `-wal`/`-shm` (safe with
    /// `SQLITE_FCNTL_PERSIST_WAL`).
    pub fn checkpoint_truncate(&self) -> Result<()> {
        let _ = self.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }
}

fn enable_persist_wal(db: &Connection) -> Result<()> {
    let mut persist: std::ffi::c_int = 1;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&mut persist as *mut std::ffi::c_int).cast(),
        )
    };
    ensure!(
        rc == rusqlite::ffi::SQLITE_OK,
        "failed to set SQLITE_FCNTL_PERSIST_WAL (sqlite rc={rc})"
    );
    Ok(())
}

pub struct ChunkCatalogReader;

impl ChunkCatalogReader {
    /// Read one slot from a pinned read-only SQLite snapshot. Never mutates the
    /// database and fails closed if the catalog binding changed.
    pub fn lookup(
        path: &Path,
        expected_generation: &str,
        expected_prefix: &str,
        slot: u64,
    ) -> Result<Option<ChunkCatalogLookup>> {
        ensure!(
            path.is_absolute()
                && fs::symlink_metadata(path)?.is_file()
                && path.canonicalize()? == path,
            "chunk_catalog_unavailable"
        );
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.execute_batch(
            "PRAGMA query_only=ON;
             PRAGMA busy_timeout=2000;
             PRAGMA trusted_schema=OFF;
             BEGIN;",
        )?;
        let binding_raw: String = {
            let mut stmt = db.prepare("SELECT length(CAST(record AS BLOB)), record FROM meta WHERE id = 1")?;
            let mut rows = stmt.query([])?;
            let Some(row) = rows.next()? else {
                bail!("chunk_catalog_binding_unavailable");
            };
            let len: u64 = row.get(0)?;
            ensure!(len <= MAX_BINDING_BYTES as u64, "chunk_catalog_binding_too_large");
            let raw: String = row.get(1)?;
            ensure!(rows.next()?.is_none(), "chunk_catalog_binding_ambiguous");
            raw
        };
        let binding: ChunkCatalogBinding = serde_json::from_str(&binding_raw)?;
        binding.validate()?;
        ensure!(
            binding.generation == expected_generation && binding.prefix == expected_prefix,
            "chunk_catalog_binding_changed"
        );

        let mut stmt = db.prepare(
            "SELECT start_slot, end_slot, epoch, storage_mode, bundles_location,
                    bundles_etag, bundles_length, bundles_sha256,
                    length(index_blob), index_blob
             FROM chunks
             WHERE start_slot <= ?1 AND end_slot >= ?1",
        )?;
        let mut rows = stmt.query([slot])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let start_slot: u64 = row.get(0)?;
        let end_slot: u64 = row.get(1)?;
        let epoch: u64 = row.get(2)?;
        let storage_mode = ChunkStorageMode::parse(&row.get::<_, String>(3)?)?;
        let bundles_location: String = row.get(4)?;
        let bundles_etag: Option<String> = row.get(5)?;
        let bundles_length: u64 = row.get(6)?;
        let bundles_sha256: String = row.get(7)?;
        let blob_len: u64 = row.get(8)?;
        ensure!(
            blob_len <= MAX_INDEX_BLOB_BYTES as u64,
            "chunk_index_blob_too_large"
        );
        let index_blob: Vec<u8> = row.get(9)?;
        ensure!(rows.next()?.is_none(), "chunk_catalog_slot_ambiguous");

        ensure!(
            epoch == epoch_for_slot(slot)
                && slot >= start_slot
                && slot <= end_slot
                && is_sha256_hex(&bundles_sha256),
            "chunk_catalog_row_invalid"
        );
        validate_location(
            storage_mode,
            expected_prefix,
            &bundles_location,
            bundles_etag.as_deref(),
        )?;

        let Some((index_epoch, entry)) = ChunkIndexV1::lookup_in_bytes(&index_blob, slot)? else {
            bail!("chunk_index_slot_missing");
        };
        ensure!(index_epoch == epoch, "chunk_index_epoch_mismatch");

        match entry.kind {
            ChunkSlotKind::ProducedBlock => {
                let end = entry
                    .bundle_offset
                    .checked_add(u64::from(entry.bundle_len))
                    .context("chunk_bundle_range_overflow")?;
                ensure!(
                    entry.bundle_len > 0 && end <= bundles_length,
                    "chunk_bundle_range_out_of_bounds"
                );
                Ok(Some(ChunkCatalogLookup::ProducedBlock {
                    epoch,
                    start_slot,
                    end_slot,
                    storage_mode,
                    bundles_location,
                    bundles_etag,
                    bundles_length,
                    bundles_sha256,
                    entry,
                }))
            }
            ChunkSlotKind::ProvenSkip | ChunkSlotKind::AbandonedFork => {
                Ok(Some(ChunkCatalogLookup::Skipped {
                    epoch,
                    kind: entry.kind,
                }))
            }
        }
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_location(
    mode: ChunkStorageMode,
    expected_prefix: &str,
    location: &str,
    etag: Option<&str>,
) -> Result<()> {
    match mode {
        ChunkStorageMode::R2 => {
            let prefix_slash = format!("{expected_prefix}/");
            ensure!(
                location.starts_with(&prefix_slash)
                    && !location.contains("..")
                    && location.bytes().all(|b| b.is_ascii_graphic()),
                "chunk_r2_key_invalid"
            );
            let etag = etag.context("chunk_r2_etag_missing")?;
            let bytes = etag.as_bytes();
            ensure!(
                (3..=258).contains(&bytes.len())
                    && bytes[0] == b'"'
                    && bytes[bytes.len() - 1] == b'"'
                    && bytes[1..bytes.len() - 1]
                        .iter()
                        .all(|b| b.is_ascii_graphic() && *b != b'"' && *b != b'\\'),
                "chunk_r2_etag_invalid"
            );
        }
        ChunkStorageMode::Local => {
            let path = Path::new(location);
            ensure!(path.is_absolute(), "chunk_local_path_not_absolute");
        }
    }
    Ok(())
}
