//! Finalized chunk drainer: reads finalized blocks from Agave's live native
//! bridge Unix socket, seals immutable chunks, optionally uploads to R2,
//! registers them in `chunk_catalog.sqlite`, optionally evicts local bulk
//! payloads, and optionally triggers Agave's `admin.rpc` `blockstorePurge`
//! strictly behind a safety tail.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use blockzilla_account_bridge_protocol::{
    ArchiveBlockEnvelope, ArchiveBlockPayloadV1, MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES,
    MAX_SLOT_STATES_RANGE, SlotStateCode,
};
use blockzilla_account_client::{AccountClient, ClientOptions, SourceIdentity};
use blockzilla_finalized_chunks::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkBuilder, ChunkCatalogBinding, ChunkCatalogWriter, ChunkManifestV1,
    ChunkStorageMode, REWARD_SLOT_DISTANCE, SealedChunk, TailBlockhash, check, chunk_window_end,
    encode_archive_payload, epoch_for_slot, epoch_slot_range,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::admin_rpc;
use crate::r2::{R2Client, R2Settings};
use crate::recovery::{GapRecoveryConfig, GapRecoveryOutcome, recover_restart_gap};

pub const MIN_PURGE_SAFETY_TAIL: u64 = 300;
pub const DEFAULT_PURGE_SAFETY_TAIL: u64 = 512;

#[derive(Clone, Debug)]
pub struct CatalogOptions {
    pub path: PathBuf,
    pub generation: String,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct PurgeOptions {
    pub ledger_dir: PathBuf,
    pub safety_tail: u64,
    pub rpc_timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct DrainConfig {
    pub native_socket: PathBuf,
    pub source: SourceIdentity,
    pub client_timeout: Duration,
    pub output_dir: PathBuf,
    pub chunk_slots: u64,
    pub zstd_level: i32,
    pub start_slot: Option<u64>,
    pub once: bool,
    pub poll_interval: Duration,
    pub r2: Option<R2Settings>,
    pub catalog: Option<CatalogOptions>,
    pub evict_local_payloads: bool,
    pub purge: Option<PurgeOptions>,
    pub gap_recovery: GapRecoveryConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainSummary {
    pub chunks_sealed: u64,
    pub blocks_sealed: u64,
    pub skips_sealed: u64,
    pub forks_sealed: u64,
    pub highest_sealed_slot: Option<u64>,
    pub highest_purged_slot: Option<u64>,
    pub gap_recovery_triggered: bool,
    pub gap_failure_receipts: Vec<PathBuf>,
}

impl DrainConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SLOT_STATES_RANGE).contains(&self.chunk_slots),
            "chunk_slots {} must be in 1..={MAX_SLOT_STATES_RANGE}",
            self.chunk_slots
        );
        ensure!(
            zstd::compression_level_range().contains(&self.zstd_level),
            "zstd_level {} out of range",
            self.zstd_level
        );
        if self.evict_local_payloads {
            ensure!(
                self.r2.is_some() && self.catalog.is_some(),
                "--evict-local-payloads requires both R2 upload and --catalog-db so getBlock can serve from R2"
            );
        }
        if let Some(purge) = &self.purge {
            ensure!(
                purge.safety_tail >= MIN_PURGE_SAFETY_TAIL,
                "purge safety_tail {} must be >= {MIN_PURGE_SAFETY_TAIL} slots (rolling blockhash tail)",
                purge.safety_tail
            );
            ensure!(
                self.r2.is_some() || !self.evict_local_payloads,
                "cannot purge ledger if chunks are neither uploaded to R2 nor retained locally"
            );
        }
        if let Some(catalog) = &self.catalog {
            ChunkCatalogBinding {
                version: 1,
                generation: catalog.generation.clone(),
                prefix: catalog.prefix.clone(),
            }
            .validate()?;
            if let Some(r2) = &self.r2 {
                ensure!(
                    r2.prefix == catalog.prefix,
                    "R2 prefix '{}' must match catalog prefix '{}'",
                    r2.prefix,
                    catalog.prefix
                );
            }
        }
        self.gap_recovery.validate()?;
        Ok(())
    }
}

pub async fn run_drain(config: DrainConfig) -> Result<DrainSummary> {
    config.validate()?;
    fs::create_dir_all(&config.output_dir)
        .with_context(|| format!("create finalized output dir {}", config.output_dir.display()))?;

    let client = AccountClient::new(
        &config.native_socket,
        config.source.clone(),
        ClientOptions {
            timeout: config.client_timeout,
            ..ClientOptions::default()
        },
    )
    .context("create native bridge client")?;

    let r2_settings = config.r2.clone();
    if let Some(settings) = &r2_settings {
        // Validate endpoint/config eagerly before starting the drain loop.
        let s = settings.clone();
        tokio::task::spawn_blocking(move || R2Client::new(s).map(|_| ()))
            .await
            .context("join R2 client validation task")??;
    }

    let catalog_writer = config
        .catalog
        .as_ref()
        .map(|cat| {
            ChunkCatalogWriter::open_or_create(
                &cat.path,
                ChunkCatalogBinding {
                    version: 1,
                    generation: cat.generation.clone(),
                    prefix: cat.prefix.clone(),
                },
            )
            .map(|writer| Arc::new(Mutex::new(writer)))
        })
        .transpose()
        .context("open chunk catalog")?;

    let initial_status = client
        .get_ledger_status()
        .await
        .context("query initial Agave ledger status")?;
    let expected_slot =
        determine_next_slot(&config, catalog_writer.as_ref(), initial_status.lowest_slot).await?;

    let mut summary = DrainSummary::default();
    let (mut next_slot, recovery_task) = if expected_slot < initial_status.lowest_slot {
        let gap_start = expected_slot;
        let gap_end = initial_status.lowest_slot - 1;
        let mut recovery_cfg = config.gap_recovery.clone();
        if recovery_cfg.admin_ledger_dir.is_none() {
            recovery_cfg.admin_ledger_dir = config.purge.as_ref().map(|p| p.ledger_dir.clone());
        }
        let handle = tokio::spawn(recover_restart_gap(
            gap_start,
            gap_end,
            config.output_dir.clone(),
            config.chunk_slots,
            config.zstd_level,
            r2_settings.clone(),
            catalog_writer.clone(),
            config.evict_local_payloads,
            recovery_cfg,
        ));
        summary.gap_recovery_triggered = true;
        // Start live draining immediately at the fresh snapshot tip!
        (initial_status.lowest_slot, Some(handle))
    } else {
        (expected_slot, None)
    };

    let mut last_purged: Option<u64> = None;

    loop {
        let status = client
            .get_ledger_status()
            .await
            .context("query Agave ledger status")?;
        let end_slot = chunk_window_end(next_slot, config.chunk_slots)?;
        let required_root = end_slot
            .checked_add(REWARD_SLOT_DISTANCE)
            .context("required root overflows u64")?;

        if status.max_root < required_root {
            if config.once {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(config.poll_interval) => continue,
                _ = tokio::signal::ctrl_c() => break,
            }
        }

        let sealed = seal_chunk_from_bridge(
            &client,
            &config.output_dir,
            next_slot,
            end_slot,
            config.zstd_level,
        )
        .await
        .with_context(|| format!("seal finalized chunk {next_slot}..={end_slot}"))?;

        let (storage_mode, bundles_location, bundles_etag) = if let Some(settings) = &r2_settings {
            let settings_clone = settings.clone();
            let sealed_dir = sealed.dir.clone();
            let manifest = sealed.manifest.clone();
            let uploaded = tokio::task::spawn_blocking(move || {
                let r2 = R2Client::new(settings_clone)?;
                upload_sealed_chunk(&r2, &sealed_dir, &manifest)
            })
            .await
            .context("join R2 chunk upload task")??;
            (ChunkStorageMode::R2, uploaded.key, Some(uploaded.etag))
        } else {
            let local_bundles = sealed
                .dir
                .join(CHUNK_BUNDLES_FILE)
                .canonicalize()
                .context("canonicalize local chunk.bundles.bin")?;
            (
                ChunkStorageMode::Local,
                local_bundles
                    .to_str()
                    .context("local bundles path is not UTF-8")?
                    .to_owned(),
                None,
            )
        };

        // Commit catalog BEFORE any local eviction or validator purge!
        if let Some(writer_arc) = &catalog_writer {
            let mut writer = writer_arc.lock().await;
            writer
                .register_chunk(
                    &sealed.manifest,
                    &sealed.index_bytes,
                    storage_mode,
                    &bundles_location,
                    bundles_etag.as_deref(),
                )
                .with_context(|| format!("register chunk {next_slot}..={end_slot} in catalog"))?;
        }

        if config.evict_local_payloads {
            evict_bulk_payloads(&sealed.dir)?;
        }

        if let Some(purge) = &config.purge {
            let safe_by_sealed = end_slot.saturating_sub(purge.safety_tail);
            let safe_by_root = status.max_root.saturating_sub(purge.safety_tail);
            let target = safe_by_sealed.min(safe_by_root);
            if target > 0 && last_purged.is_none_or(|prev| target > prev) {
                admin_rpc::blockstore_purge(&purge.ledger_dir, target, purge.rpc_timeout)
                    .await
                    .with_context(|| format!("trigger Agave blockstorePurge({target})"))?;
                last_purged = Some(target);
                summary.highest_purged_slot = Some(target);
            }
        }

        summary.chunks_sealed += 1;
        summary.blocks_sealed += sealed.manifest.block_count;
        summary.skips_sealed += sealed.manifest.skip_count;
        summary.forks_sealed += sealed.manifest.fork_count;
        summary.highest_sealed_slot = Some(end_slot);

        eprintln!(
            "sealed epoch-{} chunk {}..={} (blocks={}, skips={}, forks={}, mode={:?}, purged={:?})",
            sealed.manifest.epoch,
            next_slot,
            end_slot,
            sealed.manifest.block_count,
            sealed.manifest.skip_count,
            sealed.manifest.fork_count,
            storage_mode,
            last_purged
        );

        next_slot = end_slot.checked_add(1).context("next_slot overflow")?;
    }

    if let Some(handle) = recovery_task {
        match handle.await {
            Ok(GapRecoveryOutcome::FailedWithFallback { receipt_path, .. }) => {
                summary.gap_failure_receipts.push(receipt_path);
            }
            Ok(GapRecoveryOutcome::LocallyRebuilt { .. }) => {}
            Err(join_err) => {
                eprintln!("ERROR: parallel gap recovery task panicked: {join_err}");
            }
        }
    }

    Ok(summary)
}

async fn determine_next_slot(
    config: &DrainConfig,
    catalog: Option<&Arc<Mutex<ChunkCatalogWriter>>>,
    fallback_lowest_slot: u64,
) -> Result<u64> {
    let mut highest: Option<u64> = None;
    if let Some(cat_arc) = catalog {
        let cat = cat_arc.lock().await;
        if let Some(slot) = cat.highest_sealed_slot()? {
            highest = Some(highest.map_or(slot, |h| h.max(slot)));
        }
    }
    if let Some(disk_slot) = highest_local_chunk_end(&config.output_dir)? {
        highest = Some(highest.map_or(disk_slot, |h| h.max(disk_slot)));
    }
    if let Some(h) = highest {
        return h.checked_add(1).context("resume slot overflow");
    }
    if let Some(explicit) = config.start_slot {
        return Ok(explicit);
    }
    Ok(fallback_lowest_slot)
}

fn highest_local_chunk_end(root: &Path) -> Result<Option<u64>> {
    if !root.is_dir() {
        return Ok(None);
    }
    let mut highest: Option<u64> = None;
    for epoch_entry in fs::read_dir(root)? {
        let epoch_path = epoch_entry?.path();
        if !epoch_path.is_dir() {
            continue;
        }
        for chunk_entry in fs::read_dir(&epoch_path)? {
            let chunk_path = chunk_entry?.path();
            let manifest_path = chunk_path.join(CHUNK_MANIFEST_FILE);
            if !manifest_path.is_file() {
                continue;
            }
            let raw = fs::read(&manifest_path)?;
            let manifest: ChunkManifestV1 = serde_json::from_slice(&raw)?;
            manifest.validate()?;
            highest = Some(highest.map_or(manifest.end_slot, |h| h.max(manifest.end_slot)));
        }
    }
    Ok(highest)
}

async fn seal_chunk_from_bridge(
    client: &AccountClient,
    output_dir: &Path,
    start_slot: u64,
    end_slot: u64,
    zstd_level: i32,
) -> Result<SealedChunk> {
    let slot_states = client
        .get_slot_states(start_slot, end_slot)
        .await
        .with_context(|| format!("get_slot_states({start_slot}..={end_slot})"))?;
    let expected_len = usize::try_from(end_slot - start_slot + 1)?;
    ensure!(
        slot_states.states.len() == expected_len,
        "bridge returned {} slot states, expected {expected_len}",
        slot_states.states.len()
    );

    let mut builder = ChunkBuilder::create(output_dir, start_slot, end_slot, zstd_level)?;

    let epoch = epoch_for_slot(start_slot);
    let (epoch_start, _) = epoch_slot_range(epoch)?;
    if start_slot == epoch_start && epoch > 0 {
        if let Some(first_offset) = slot_states
            .states
            .iter()
            .position(|state| *state == SlotStateCode::RootedFull)
        {
            let first_rooted = start_slot + first_offset as u64;
            let ancestors = client
                .get_ancestor_blockhashes(first_rooted, 300)
                .await
                .with_context(|| format!("get_ancestor_blockhashes({first_rooted})"))?;
            let tail = ancestors
                .into_iter()
                .map(|a| TailBlockhash {
                    slot: a.slot,
                    blockhash: a.blockhash,
                })
                .collect();
            builder.set_previous_tail(tail);
        }
    }

    for (offset, state) in slot_states.states.iter().copied().enumerate() {
        let slot = start_slot + offset as u64;
        match state {
            SlotStateCode::RootedFull => {
                let envelope = client
                    .get_archive_block(slot, None)
                    .await
                    .with_context(|| format!("get_archive_block({slot})"))?;
                let payload = decode_archive_envelope(slot, &envelope)?;
                let encoded = encode_archive_payload(&payload, zstd_level)?;
                builder.add_block(&encoded)?;
            }
            SlotStateCode::Absent => {
                let carrier = slot
                    .checked_add(REWARD_SLOT_DISTANCE)
                    .context("carrier slot overflow")?;
                let carrier_info = client
                    .inspect_slot(carrier, true)
                    .await
                    .with_context(|| format!("inspect carrier slot {carrier}"))?;
                let carrier_markers = decode_optional_markers(&carrier_info.markers_base64)?;
                let chain = if check::hole_uses_parent_chain(slot, carrier_markers.as_deref())? {
                    client
                        .inspect_slot(slot, false)
                        .await
                        .with_context(|| format!("inspect hole slot {slot}"))?
                        .chain_relation
                } else {
                    None
                };
                check::classify_hole(slot, carrier_markers.as_deref(), chain)?;
                builder.add_skip(slot)?;
            }
            SlotStateCode::NonRoot => {
                let slot_info = client
                    .inspect_slot(slot, false)
                    .await
                    .with_context(|| format!("inspect non-root slot {slot}"))?;
                let chain = slot_info
                    .chain_relation
                    .with_context(|| format!("non-root slot {slot} missing chain_relation"))?;
                let carrier = slot
                    .checked_add(REWARD_SLOT_DISTANCE)
                    .context("carrier slot overflow")?;
                let carrier_info = client
                    .inspect_slot(carrier, true)
                    .await
                    .with_context(|| format!("inspect carrier slot {carrier}"))?;
                let carrier_markers = decode_optional_markers(&carrier_info.markers_base64)?;
                check::classify_abandoned_fork(slot, chain, carrier_markers.as_deref())?;
                builder.add_abandoned_fork(slot)?;
            }
            SlotStateCode::RootedIncomplete => {
                bail!("slot {slot} is rooted but incomplete in validator Blockstore");
            }
            SlotStateCode::Pruned => {
                bail!("slot {slot} was already pruned from validator Blockstore before sealing");
            }
        }
    }

    builder.finish()
}

fn decode_archive_envelope(
    expected_slot: u64,
    envelope: &ArchiveBlockEnvelope,
) -> Result<ArchiveBlockPayloadV1> {
    ensure!(
        envelope.slot == expected_slot,
        "archive envelope slot {} != expected {expected_slot}",
        envelope.slot
    );
    let uncompressed_len = usize::try_from(envelope.payload_uncompressed_len)
        .context("payload_uncompressed_len overflows usize")?;
    ensure!(
        uncompressed_len <= MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES,
        "slot {expected_slot} payload uncompressed len {uncompressed_len} exceeds limit"
    );
    let zstd_bytes = STANDARD
        .decode(&envelope.payload_zstd_base64)
        .with_context(|| format!("decode base64 archive payload for slot {expected_slot}"))?;
    let uncompressed = zstd::bulk::decompress(&zstd_bytes, uncompressed_len)
        .with_context(|| format!("decompress zstd archive payload for slot {expected_slot}"))?;
    ensure!(
        uncompressed.len() == uncompressed_len,
        "slot {expected_slot} uncompressed payload len {} != declared {uncompressed_len}",
        uncompressed.len()
    );
    let actual_sha = hex::encode(Sha256::digest(&uncompressed));
    ensure!(
        actual_sha == envelope.payload_sha256,
        "slot {expected_slot} payload SHA-256 mismatch"
    );
    let payload = ArchiveBlockPayloadV1::decode(&uncompressed)
        .with_context(|| format!("decode ArchiveBlockPayloadV1 for slot {expected_slot}"))?;
    ensure!(
        payload.slot == expected_slot && payload.parent_slot == envelope.parent_slot,
        "decoded payload slot/parent disagrees with envelope for slot {expected_slot}"
    );
    Ok(payload)
}

fn decode_optional_markers(encoded: &Option<Vec<String>>) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(items) = encoded else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(STANDARD.decode(item).context("decode block marker base64")?);
    }
    Ok(Some(out))
}

pub(crate) fn upload_sealed_chunk(
    r2: &R2Client,
    chunk_dir: &Path,
    manifest: &ChunkManifestV1,
) -> Result<crate::r2::UploadedObject> {
    let settings = r2.settings();
    let bundles_key = settings.chunk_object_key(
        manifest.epoch,
        manifest.start_slot,
        manifest.end_slot,
        CHUNK_BUNDLES_FILE,
    );
    let bundles = r2.upload_file_verified(
        &chunk_dir.join(CHUNK_BUNDLES_FILE),
        &bundles_key,
        manifest.objects.bundles.length,
        &manifest.objects.bundles.sha256,
    )?;

    for (file_name, meta) in [
        (CHUNK_INDEX_FILE, &manifest.objects.index),
        (CHUNK_EXTRAS_FILE, &manifest.objects.extras),
        (CHUNK_COUNTS_FILE, &manifest.objects.counts),
    ] {
        let key = settings.chunk_object_key(
            manifest.epoch,
            manifest.start_slot,
            manifest.end_slot,
            file_name,
        );
        r2.upload_file_verified(&chunk_dir.join(file_name), &key, meta.length, &meta.sha256)?;
    }

    // Upload chunk.manifest.json LAST so remote listing never observes a half-uploaded chunk.
    let manifest_path = chunk_dir.join(CHUNK_MANIFEST_FILE);
    let manifest_bytes = fs::read(&manifest_path)?;
    let manifest_sha = hex::encode(Sha256::digest(&manifest_bytes));
    let manifest_key = settings.chunk_object_key(
        manifest.epoch,
        manifest.start_slot,
        manifest.end_slot,
        CHUNK_MANIFEST_FILE,
    );
    r2.upload_file_verified(
        &manifest_path,
        &manifest_key,
        manifest_bytes.len() as u64,
        &manifest_sha,
    )?;
    Ok(bundles)
}

pub(crate) fn evict_bulk_payloads(chunk_dir: &Path) -> Result<()> {
    for file_name in [CHUNK_BUNDLES_FILE, CHUNK_EXTRAS_FILE, CHUNK_COUNTS_FILE] {
        let path = chunk_dir.join(file_name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("evict local chunk payload {}", path.display()))?;
        }
    }
    Ok(())
}
