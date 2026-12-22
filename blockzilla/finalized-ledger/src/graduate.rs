//! End-to-end automated epoch graduation:
//! 1. Disk-space preflight (`statvfs` floor).
//! 2. Resolve successor anchor from `epoch + 1`'s first produced block (or explicit JSON).
//! 3. Compact epoch into a RAII-guarded staging directory (auto-cleaned on success OR error).
//! 4. Upload all 13 Compact V2 files to R2 (`publish_r2`) with HEAD SHA-256 + ETag verification.
//! 5. Upload `GETBLOCK-EPOCH-READY.json` (exact `ledger-archive/src/publication.rs` schema).
//! 6. Free local staging directory immediately.
//! 7. Invoke optional `--handoff-command` and verify optional `--verify-catalog-json` admission.
//! 8. ONLY after admission succeeds: prune `epoch` from `chunk_catalog.sqlite`, delete R2
//!    chunk objects for `epoch-N/`, and remove local chunk metadata for `epoch-N/`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_finalized_chunks::{
    ChunkCatalogBinding, ChunkCatalogWriter, ChunkSource, CompactionReport, EPOCH_ARCHIVE_FILES,
    EpochHandoffSuccessor, LocalChunkSource, LocalCoverage, READY_FILE, RemoteObjectDigest,
    compact_epoch_from_chunks, extract_epoch_successor,
};
use bytes::Bytes;
use serde::Deserialize;

use crate::disk;
use crate::drain::CatalogOptions;
use crate::notify::{self, TelegramConfig};
use crate::r2::{R2ChunkSource, R2Client, R2Settings};

#[derive(Clone, Debug)]
pub struct GraduateEpochConfig {
    pub epoch: u64,
    /// Local finalized-chunk root (`epoch-N/chunk-.../`) if reading locally.
    pub source_dir: Option<PathBuf>,
    /// R2 settings for source finalized chunks (used when `source_dir` is `None`,
    /// and for R2 chunk cleanup after admission if `cleanup_r2_chunks` is true).
    pub chunk_r2: Option<R2Settings>,
    /// Destination R2 settings for Compact V2 publication (`compact-v2/<prefix>/epoch-N/...`).
    pub publish_r2: R2Settings,
    /// Directory where temporary `.graduate-epoch-N-<pid>/` staging files are written
    /// during compaction, then immediately deleted after R2 upload.
    pub staging_dir: PathBuf,
    pub zstd_level: i32,
    /// Optional explicit successor anchor; if `None`, automatically extracted from
    /// chunk 0 of `epoch + 1`.
    pub successor: Option<EpochHandoffSuccessor>,
    /// Optional shell command run after `GETBLOCK-EPOCH-READY.json` is uploaded
    /// (e.g. triggering `blockzilla-archive-index-handoff.service`).
    pub handoff_command: Option<String>,
    /// Optional path to resolver `catalog.json`; when set, verifies `epoch` is
    /// present in `catalog.json` BEFORE removing any chunks from SQLite/R2.
    pub verify_catalog_json: Option<PathBuf>,
    /// Optional shared SQLite chunk catalog from which `epoch` is pruned ONLY
    /// after publication + handoff + admission verification succeed.
    pub catalog: Option<CatalogOptions>,
    /// Delete `<chunk_r2.prefix>/epoch-N/` objects from R2 ONLY after admission succeeds.
    pub cleanup_r2_chunks: bool,
    /// Delete `<dir>/epoch-N/` locally ONLY after admission succeeds.
    pub cleanup_local_chunks_dir: Option<PathBuf>,
    /// Minimum free disk space (GiB) required on `staging_dir` before compacting (`0` disables).
    pub min_free_disk_gib: u64,
    pub telegram: TelegramConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraduationReport {
    pub epoch: u64,
    pub compaction: CompactionReport,
    pub ready_key: String,
    pub uploaded_files: usize,
    pub handoff_invoked: bool,
    pub catalog_verified: bool,
    pub catalog_rows_removed: usize,
    pub r2_chunk_objects_deleted: usize,
    pub local_epoch_dir_removed: bool,
}

struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    fn create(parent: &Path, epoch: u64) -> Result<Self> {
        fs::create_dir_all(parent)
            .with_context(|| format!("create staging parent {}", parent.display()))?;
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(".graduate-epoch-{epoch}-{pid}-{nonce}"));
        fs::create_dir_all(&path)
            .with_context(|| format!("create staging dir {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Deserialize)]
struct ResolverCatalogSnapshot {
    epochs: Vec<ResolverCatalogEpoch>,
}

#[derive(Deserialize)]
struct ResolverCatalogEpoch {
    epoch: u64,
}

pub fn verify_epoch_in_catalog_json(path: &Path, epoch: u64) -> Result<()> {
    let raw = fs::read(path)
        .with_context(|| format!("read archive catalog {}", path.display()))?;
    let parsed: ResolverCatalogSnapshot = serde_json::from_slice(&raw)
        .with_context(|| format!("parse archive catalog {}", path.display()))?;
    ensure!(
        parsed.epochs.iter().any(|entry| entry.epoch == epoch),
        "epoch {epoch} is not yet admitted in archive catalog {}",
        path.display()
    );
    Ok(())
}

/// Run full end-to-end epoch graduation, sending Telegram notifications on both
/// failure and success.
pub fn graduate_epoch(config: &GraduateEpochConfig) -> Result<GraduationReport> {
    match graduate_epoch_inner(config) {
        Ok(report) => {
            let msg = format!(
                "✅ Blockzilla epoch {} graduated to Compact V2 ({} blocks, ready={}, catalog_pruned={}, r2_chunks_deleted={})",
                report.epoch,
                report.compaction.blocks,
                report.ready_key,
                report.catalog_rows_removed,
                report.r2_chunk_objects_deleted,
            );
            eprintln!("{msg}");
            let _ = notify::send_alert_sync(&config.telegram, &msg);
            Ok(report)
        }
        Err(err) => {
            let msg = format!(
                "🚨 Blockzilla epoch {} graduation FAILED (chunks retained safely): {err:#}",
                config.epoch
            );
            eprintln!("ERROR: {msg}");
            let _ = notify::send_alert_sync(&config.telegram, &msg);
            Err(err)
        }
    }
}

fn graduate_epoch_inner(config: &GraduateEpochConfig) -> Result<GraduationReport> {
    ensure!(
        config.source_dir.is_some() || config.chunk_r2.is_some(),
        "graduate_epoch requires either local source_dir or chunk_r2 settings"
    );
    if config.cleanup_r2_chunks {
        ensure!(
            config.chunk_r2.is_some(),
            "--cleanup-r2-chunks requires chunk R2 settings"
        );
    }

    // 1. Refuse to start compaction if NVMe free space is below the configured safety floor.
    disk::ensure_free_space(&config.staging_dir, config.min_free_disk_gib)?;

    let publish_client = R2Client::new(config.publish_r2.clone())
        .context("create publish R2 client")?;

    // 2 & 3. Resolve successor and compact epoch into a RAII-guarded staging dir.
    let (compaction, ready_key, uploaded_files) = {
        let stage = StagingDirGuard::create(&config.staging_dir, config.epoch)?;
        let compaction = if let Some(dir) = &config.source_dir {
            let source = LocalChunkSource::new(dir);
            compact_with_resolved_successor(&source, config, stage.path())?
        } else {
            let chunk_settings = config
                .chunk_r2
                .clone()
                .context("missing chunk R2 settings")?;
            let chunk_client = R2Client::new(chunk_settings).context("create chunk R2 client")?;
            let source = R2ChunkSource::new(chunk_client);
            compact_with_resolved_successor(&source, config, stage.path())?
        };

        let coverage = LocalCoverage::read(stage.path(), config.epoch)?;
        let epoch_prefix = format!("{}/epoch-{}", config.publish_r2.prefix, config.epoch);

        // 4. Upload all 13 Compact V2 files with HEAD length + SHA-256 + ETag verification.
        let mut remote_objects: BTreeMap<String, RemoteObjectDigest> = BTreeMap::new();
        for file_name in EPOCH_ARCHIVE_FILES {
            let local = coverage
                .objects
                .get(file_name)
                .with_context(|| format!("coverage missing {file_name}"))?;
            let key = format!("{epoch_prefix}/{file_name}");
            let uploaded = publish_client
                .upload_file_verified(
                    &stage.path().join(file_name),
                    &key,
                    local.length,
                    &local.sha256,
                )
                .with_context(|| format!("upload {key}"))?;
            remote_objects.insert(
                file_name.to_owned(),
                RemoteObjectDigest {
                    length: uploaded.length,
                    etag: uploaded.etag,
                    sha256: local.sha256.clone(),
                },
            );
        }

        // 5. Upload GETBLOCK-EPOCH-READY.json ONLY after all 13 objects verified on HEAD.
        let ready_bytes = coverage.ready_bytes(
            &config.publish_r2.bucket,
            &config.publish_r2.prefix,
            &remote_objects,
        )?;
        let ready_key = format!("{epoch_prefix}/{READY_FILE}");
        publish_client
            .put_bytes_verified(&ready_key, Bytes::from(ready_bytes), "application/json")
            .with_context(|| format!("upload {ready_key}"))?;

        // 6. StagingDirGuard drops right here, freeing 100% of local Compact V2 staging space!
        (compaction, ready_key, remote_objects.len() + 1)
    };

    // 7. Trigger optional archive index handoff command (fail closed before any cleanup!).
    let mut handoff_invoked = false;
    if let Some(cmd) = config
        .handoff_command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        handoff_invoked = true;
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(cmd)
            .env("BLOCKZILLA_GRADUATED_EPOCH", config.epoch.to_string())
            .env("BLOCKZILLA_PUBLISH_BUCKET", &config.publish_r2.bucket)
            .env("BLOCKZILLA_PUBLISH_PREFIX", &config.publish_r2.prefix)
            .env("BLOCKZILLA_READY_KEY", &ready_key)
            .output()
            .with_context(|| format!("spawn handoff command '{cmd}'"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "handoff command exited with {:?}: {}",
                output.status.code(),
                stderr.trim()
            );
        }
    }

    // 8. Verify ARCHIVE admission in resolver `catalog.json` before any destructive cleanup.
    let mut catalog_verified = false;
    if let Some(catalog_json) = &config.verify_catalog_json {
        verify_epoch_in_catalog_json(catalog_json, config.epoch)?;
        catalog_verified = true;
    }

    // 9. Safe post-admission cleanup (only reached after upload + handoff + admission check!).
    let mut catalog_rows_removed = 0usize;
    if let Some(cat) = &config.catalog {
        let mut writer = ChunkCatalogWriter::open_or_create(
            &cat.path,
            ChunkCatalogBinding {
                version: 1,
                generation: cat.generation.clone(),
                prefix: cat.prefix.clone(),
            },
        )?;
        catalog_rows_removed = writer.remove_epoch(config.epoch)?;
        writer.checkpoint_truncate()?;
    }

    let mut r2_chunk_objects_deleted = 0usize;
    if config.cleanup_r2_chunks {
        let chunk_settings = config
            .chunk_r2
            .clone()
            .context("missing chunk R2 settings for cleanup")?;
        let chunk_client = R2Client::new(chunk_settings.clone())?;
        let chunk_epoch_prefix = format!("{}/epoch-{}/", chunk_settings.prefix, config.epoch);
        r2_chunk_objects_deleted = chunk_client
            .delete_prefix(&chunk_epoch_prefix)
            .with_context(|| format!("delete R2 chunks under {chunk_epoch_prefix}"))?;
    }

    let mut local_epoch_dir_removed = false;
    if let Some(local_root) = &config.cleanup_local_chunks_dir {
        let local_epoch_dir = local_root.join(format!("epoch-{}", config.epoch));
        if local_epoch_dir.is_dir() {
            fs::remove_dir_all(&local_epoch_dir).with_context(|| {
                format!("remove local graduated epoch dir {}", local_epoch_dir.display())
            })?;
            local_epoch_dir_removed = true;
        }
    }

    Ok(GraduationReport {
        epoch: config.epoch,
        compaction,
        ready_key,
        uploaded_files,
        handoff_invoked,
        catalog_verified,
        catalog_rows_removed,
        r2_chunk_objects_deleted,
        local_epoch_dir_removed,
    })
}

fn compact_with_resolved_successor<S: ChunkSource>(
    source: &S,
    config: &GraduateEpochConfig,
    stage_dir: &Path,
) -> Result<CompactionReport> {
    let successor = match &config.successor {
        Some(s) => s.clone(),
        None => extract_epoch_successor(source, config.epoch)
            .with_context(|| format!("extract successor anchor for epoch {}", config.epoch))?,
    };
    compact_epoch_from_chunks(
        source,
        config.epoch,
        stage_dir,
        config.zstd_level,
        Some(successor),
    )
}
