//! An admitted per-slot object replaces sparse-index and registry reads.
//! Binary bodies remain native streams; JSON alone reads and decodes them.
use super::*;
use crate::foundation_protocol::{PendingLocatorV1, ResolveRequestV1};
use crate::slot_resolution::{self, CheckedResolution, LocatorV1, SourceObjectIdentity};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::collections::BTreeSet;
use worker::ResponseBody;

#[derive(Clone)]
pub(super) struct Config {
    bucket: Bucket,
    prefix: String,
    pub(super) generation: String,
    slots: BTreeSet<u64>,
    locator_secret: String,
}

impl Config {
    pub(super) fn from_env(env: &worker::Env) -> std::result::Result<Option<Self>, String> {
        let Some(prefix) = optional_var(env, "BZ_RESOLUTION_PREFIX") else {
            return Ok(None);
        };
        let generation = required_var(env, "BZ_RESOLUTION_GENERATION")?;
        let raw_slots = required_var(env, "BZ_RESOLUTION_SLOTS")?;
        let slots: BTreeSet<u64> = raw_slots
            .split(',')
            .map(|s| {
                s.trim()
                    .parse::<u64>()
                    .map_err(|_| "BZ_RESOLUTION_SLOTS must contain decimal slots".to_string())
            })
            .collect::<std::result::Result<_, _>>()?;
        if slots.is_empty()
            || slots.len() > 10_000
            || prefix.len() > 512
            || prefix
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err("resolution admission or prefix is invalid".into());
        }
        let binding = optional_var(env, "BZ_RESOLUTION_BUCKET_BINDING")
            .unwrap_or_else(|| "BZ_RESOLUTION".into());
        let bucket = env
            .bucket(&binding)
            .map_err(|_| format!("missing R2 binding {binding}"))?;
        let locator_secret = required_var(env, "BZ_LOCATOR_SECRET")?;
        if locator_secret.len() < 32 {
            return Err("BZ_LOCATOR_SECRET must contain at least 32 bytes".into());
        }
        Ok(Some(Self {
            bucket,
            prefix,
            generation,
            slots,
            locator_secret,
        }))
    }

    pub(super) fn covers(&self, slot: u64) -> bool {
        self.slots.contains(&slot)
    }
    fn key(&self, slot: u64) -> String {
        format!(
            "{}/epoch-{}/slot-{slot}.resolution.v1",
            self.prefix,
            epoch_for_slot(slot)
        )
    }

    fn token(&self, locator: &LocatorV1) -> std::result::Result<String, String> {
        let bytes = wincode::config::serialize(locator, wincode_leb128_config())
            .map_err(|e| e.to_string())?;
        let mac = hmac_sha256(self.locator_secret.as_bytes(), &bytes);
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&bytes),
            URL_SAFE_NO_PAD.encode(mac)
        ))
    }

    fn verify_token(
        &self,
        token: &str,
        prefix: &str,
        slot: u64,
    ) -> std::result::Result<LocatorV1, String> {
        if token.len() > 4096 {
            return Err("locator token is too large".into());
        }
        let (payload, mac) = token.split_once('.').ok_or("invalid locator token")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| "invalid locator payload")?;
        let received = URL_SAFE_NO_PAD
            .decode(mac)
            .map_err(|_| "invalid locator MAC")?;
        let expected = hmac_sha256(self.locator_secret.as_bytes(), &bytes);
        if received.len() != 32
            || received
                .iter()
                .zip(expected)
                .fold(0u8, |d, (a, b)| d | (a ^ b))
                != 0
        {
            return Err("invalid locator MAC".into());
        }
        let locator: LocatorV1 = wincode::config::deserialize_exact(
            &bytes,
            blockzilla_primitives::bounded_wincode_leb128_config::<4096>(),
        )
        .map_err(|_| "invalid locator payload")?;
        locator.validate(prefix, &self.generation, slot)?;
        if !self.covers(slot) {
            return Err("slot is outside the admitted resolution coverage".into());
        }
        Ok(locator)
    }
}

pub(super) fn covered(source: &WorkerSource, slot: u64) -> bool {
    source
        .resolution
        .as_ref()
        .is_some_and(|config| config.covers(slot))
}

async fn load(
    source: &WorkerSource,
    slot: u64,
) -> std::result::Result<(CheckedResolution, std::rc::Rc<[u8]>), String> {
    let load_started = now_ms();
    let config = source
        .resolution
        .as_ref()
        .ok_or("resolution is not configured")?;
    if !config.covers(slot) {
        return Err("slot is outside the admitted resolution coverage".into());
    }
    let key = config.key(slot);
    let cache_key = source.cache.as_ref().map(|c| {
        format!(
            "{}/__blockzilla-resolution/{}/{}",
            c.origin,
            c.generation,
            api_key_digest(&key)
        )
    });
    let mut cached = cache_key.as_ref().and_then(|key| {
        ARCHIVE_BYTES
            .with(|cache| cache.borrow_mut().get_shared(key))
            .filter(|bytes| {
                (slot_resolution::HEADER_LEN..=slot_resolution::MAX_RESOLUTION_BYTES)
                    .contains(&bytes.len())
            })
    });
    if cached.is_some() {
        source.storage_metrics.memory_hit();
    }
    if cached.is_none()
        && let Some(key) = &cache_key
    {
        if let Ok(Some(mut response)) = Cache::default().get(key.clone(), false).await {
            let length = response
                .headers()
                .get("Content-Length")
                .ok()
                .flatten()
                .and_then(|s| s.parse::<usize>().ok());
            if response.status_code() == 200
                && length.is_some_and(|n| n <= slot_resolution::MAX_RESOLUTION_BYTES)
            {
                if let Ok(bytes) = response.bytes().await {
                    if Some(bytes.len()) == length {
                        source.storage_metrics.edge_hit();
                        cached = Some(std::rc::Rc::from(bytes));
                    }
                }
            }
        }
    }
    let from_cache = cached.is_some();
    let bytes: std::rc::Rc<[u8]> = if let Some(bytes) = cached {
        bytes
    } else {
        source.backend_read.mark();
        source.storage_metrics.attempt_get(StorageBackend::R2);
        let object = config
            .bucket
            .get(&key)
            .execute()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("admitted resolution object is missing for slot {slot}"))?;
        source.record_elapsed(
            "resolution_headers",
            load_started,
            object.size(),
            "owner_r2",
            Some(200),
        );
        let size = usize::try_from(object.size()).map_err(|_| "resolution object is too large")?;
        if !(slot_resolution::HEADER_LEN..=slot_resolution::MAX_RESOLUTION_BYTES).contains(&size) {
            return Err("resolution object length is out of bounds".into());
        }
        let body_started = now_ms();
        let bytes = object
            .body()
            .ok_or("resolution object has no body")?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;
        source.record_elapsed(
            "resolution_body",
            body_started,
            bytes.len() as u64,
            "owner_r2",
            Some(200),
        );
        source
            .storage_metrics
            .complete_get(StorageBackend::R2, bytes.len(), bytes.len() == size);
        if bytes.len() != size {
            return Err("resolution body length differs from its object".into());
        }
        std::rc::Rc::from(bytes)
    };
    let decode_started = now_ms();
    let payload = slot_resolution::payload_for_digest(&bytes)?;
    let digest = native_hash::sha256(payload).await?;
    let resolution = slot_resolution::decode_checked_with_payload_digest(&bytes, digest)?;
    resolution.validate(&source.archive_prefix, &config.generation, slot)?;
    // Admit only complete, checked immutable objects. Larger resolution
    // entries still share the existing four-MiB LRU budget.
    if let Some(key) = cache_key {
        if !from_cache {
            source.cache_bytes(key.clone(), &bytes);
        }
        if bytes.len() <= 256 * 1024 {
            ARCHIVE_BYTES.with(|cache| cache.borrow_mut().insert_shared(key, bytes.clone()));
        }
    }
    source.record_elapsed(
        "resolution_decode",
        decode_started,
        bytes.len() as u64,
        "wincode",
        None,
    );
    source.record_elapsed(
        "resolution_total",
        load_started,
        bytes.len() as u64,
        "owner_r2",
        None,
    );
    Ok((resolution, bytes))
}

pub(super) async fn fetch_block(
    source: &WorkerSource,
    slot: u64,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    let started = now_ms();
    let (resolution, _) = load(source, slot).await?;
    fetch_resolved_block(source, slot, resolution, started, "three_gets")
        .await
        .map(Some)
}

/// Use a resolution already admitted by the caller, without an owner-index GET.
/// The caller owns trusted generation/publication admission; this helper checks
/// the source prefix, slot and range bounds again before starting either read.
pub(super) async fn fetch_checked_block_mode(
    source: &WorkerSource,
    slot: u64,
    resolution: CheckedResolution,
    mode: RouteBlockMode,
    include_rewards: bool,
) -> std::result::Result<FetchedHotBlock, String> {
    fetch_resolved_block_mode(
        source,
        slot,
        resolution,
        now_ms(),
        "broker_two_ranges",
        mode,
        include_rewards,
    )
    .await
}

/// Zero-copy V3-native `BZV3RES1` / `BZV3RES2` resolution path:
/// - On `BZV3RES2` (`BZSLOF3! v4` + `BZV3 v6`): 1-GET full span or 1-GET `[0..main_end)` for `votes=false`!
/// - Cryptographically verifies `refs_sha256` against R2 Frame 0.
/// - Feeds flat packed `[u8; 32]` pubkeys directly into `Resolver::new_v3_local` / `new_v6_for_frame0`.
pub(super) async fn fetch_v3_checked_block_mode(
    source: &WorkerSource,
    slot: u64,
    resolution: crate::v3_resolution::AnyV3SlotResolutionRaw,
    mode: RouteBlockMode,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
    tx_details: TransactionDetails,
) -> std::result::Result<FetchedHotBlock, String> {
    let resolution = match resolution {
        crate::v3_resolution::AnyV3SlotResolutionRaw::V1(r) => r,
        crate::v3_resolution::AnyV3SlotResolutionRaw::V2(r) => {
            return fetch_v6_checked_block_mode(
                source,
                slot,
                r,
                mode,
                include_rewards,
                include_votes,
                include_consensus,
                tx_details,
            )
            .await;
        }
    };
    let started = now_ms();
    let locator = &resolution.locator;
    locator.validate_with_options(
        &source.archive_prefix,
        &locator.generation,
        slot,
        resolution.inline_signatures,
    )?;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let frames_only_len = resolution.frames_only_len()?;
    let block_path = epoch_file(
        &source.archive_prefix,
        locator.epoch,
        &resolution.blocks_file_name(),
    );
    let sig_path = epoch_file(
        &source.signatures_prefix,
        locator.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let ranges_started = now_ms();
    let lite_exact_end = if mode == RouteBlockMode::Lite {
        Some(resolution.lite_needed_bytes(include_rewards)?)
    } else {
        None
    };

    let (mut compressed, signatures, range_detail) = if let Some((pref_hot, _is_full, pref_sigs)) =
        take_matching_prefetch(
            source,
            slot,
            locator.epoch,
            &row,
            &locator.blocks,
            &locator.signatures,
            mode == RouteBlockMode::Lite,
            resolution.inline_signatures,
            frames_only_len,
        ) {
        (
            pref_hot,
            pref_sigs,
            if mode == RouteBlockMode::Lite {
                "prefetched_r2_v3_packed_lite"
            } else {
                "prefetched_r2_v3_packed"
            },
        )
    } else if resolution.inline_signatures {
        let sig_len = locator.signature_bytes()?;
        if let Some(lite_end) = lite_exact_end {
            let skipped_tail = frames_only_len.saturating_sub(lite_end);
            if sig_len == 0 {
                let hot_bytes = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset,
                    lite_end,
                    &locator.blocks,
                )
                .await?;
                (hot_bytes, Vec::new(), "v3_packed_inline_lite_one_range")
            } else if skipped_tail <= 128 * 1024 {
                let mut full = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset,
                    row.compressed_len as usize,
                    &locator.blocks,
                )
                .await?;
                let sig_bytes = full.split_off(frames_only_len);
                full.truncate(lite_end);
                (full, sig_bytes, "v3_packed_inline_lite_one_range")
            } else {
                let (hot_bytes, sig_bytes) = future::try_join(
                    pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset,
                        lite_end,
                        &locator.blocks,
                    ),
                    pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset + frames_only_len as u64,
                        sig_len,
                        &locator.blocks,
                    ),
                )
                .await?;
                (hot_bytes, sig_bytes, "v3_packed_inline_lite_two_ranges")
            }
        } else {
            let mut full = pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                row.compressed_len as usize,
                &locator.blocks,
            )
            .await?;
            let sig_bytes = full.split_off(frames_only_len);
            (full, sig_bytes, "v3_packed_inline_one_range")
        }
    } else {
        let fetch_len = lite_exact_end.unwrap_or(row.compressed_len as usize);
        let sig_offset = locator.signature_offset()?;
        let sig_len = locator.signature_bytes()?;
        let (hot_bytes, sig_bytes) = future::try_join(
            pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                fetch_len,
                &locator.blocks,
            ),
            async {
                if sig_len == 0 {
                    Ok(Vec::new())
                } else {
                    pinned_bytes(source, &sig_path, sig_offset, sig_len, &locator.signatures).await
                }
            },
        )
        .await?;
        (
            hot_bytes,
            sig_bytes,
            if mode == RouteBlockMode::Lite {
                "v3_packed_exact_lite_range"
            } else {
                "v3_packed_two_ranges"
            },
        )
    };

    if let Some(needed_end) = lite_exact_end
        && compressed.len() < needed_end
    {
        let tail = pinned_bytes(
            source,
            &block_path,
            row.compressed_offset + compressed.len() as u64,
            needed_end - compressed.len(),
            &locator.blocks,
        )
        .await?;
        compressed.extend_from_slice(&tail);
    }

    let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
        &compressed,
        MAX_DECODED_BLOCK_BYTES,
        MAX_DECODED_BLOCK_BYTES,
    )
    .map_err(|e| format!("decode resolved V3 zstd slot {slot}: {e}"))?;
    if !blockzilla_archive_v2::is_v3_frame0(&first_raw) {
        return Err(format!("slot {slot} R2 block is not V3 Frame 0"));
    }
    let f0_ctx = resolution.frame0_context();
    let f0 = blockzilla_archive_v2::decode_v3_frame0_with_context(&first_raw, Some(f0_ctx))
        .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
    stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, frames_only_len)?;
    if f0_zlen != resolution.frame0_compressed_len as usize {
        return Err("BZV3RES1 frame0_compressed_len differs from R2 Frame 0".into());
    }

    let (decoded_len, f1_raw, f2_raw, f3_raw) = if mode == RouteBlockMode::Lite {
        let need_frame2 = include_rewards && f0.has_rewards_envelope;
        super::decode_v3_frames_raw(
            &compressed,
            &f0,
            first_raw.len(),
            f0_zlen,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
            None,
            if need_frame2 {
                super::V3FrameSelection::Frame1And2
            } else {
                super::V3FrameSelection::Frame1Only
            },
        )?
    } else {
        super::decode_v3_frames_123_raw(
            &compressed,
            &f0,
            first_raw.len(),
            f0_zlen,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
            (row.uncompressed_len > 0).then_some(row.uncompressed_len as usize),
            true,
        )?
    };

    // Cryptographically verify BZV3RES1 against R2 Frame 0 (+ Frame 1 sig_counts only on legacy v2).
    if f0.has_signature_counts() {
        resolution.verify_against_frame0(&f0, &f0.signature_counts)?;
    } else {
        let sig_counts = blockzilla_archive_v2::extract_v3_frame1_sig_counts(&f0, &f1_raw)?;
        resolution.verify_against_frame0(&f0, &sig_counts)?;
    }

    source.record_elapsed(
        "source_ranges_parallel",
        ranges_started,
        compressed.len() as u64 + signatures.len() as u64,
        range_detail,
        None,
    );

    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: locator.blockhash,
        previous_blockhash: locator.previous_blockhash,
        signature_counts: resolution.signature_counts,
        signatures: bytes::Bytes::from(signatures),
        signatures_base_ordinal: 0,
        pubkeys: Vec::new(),
        v3_packed_pubkeys: resolution.pubkeys,
        blockhashes: resolution.blockhashes,
        vote_hashes: resolution.vote_hashes,
    };
    validate_access_blob(&access, &row)?;
    source.record_elapsed(
        "resolution_fetch_total",
        started,
        row.uncompressed_len as u64,
        "v3_packed_zero_copy",
        None,
    );
    let stub_block = v3_stub_block(&f0);
    Ok(FetchedHotBlock {
        epoch: locator.epoch,
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: row.compressed_offset,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row,
        decoded_len,
        block: stub_block,
        v3_frames: Some(V3DecodedFrames {
            frame0: f0,
            frame1_raw: f1_raw,
            frame2_raw: f2_raw,
            frame3_raw: f3_raw,
        }),
        v6_frames: None,
        access: Some(FetchedAccess::Full(access)),
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

#[allow(clippy::too_many_arguments)]
async fn fetch_v6_checked_block_mode(
    source: &WorkerSource,
    slot: u64,
    resolution: crate::v3_resolution::V3SlotResolutionV2Raw,
    mode: RouteBlockMode,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
    tx_details: TransactionDetails,
) -> std::result::Result<FetchedHotBlock, String> {
    let started = now_ms();
    let locator = &resolution.locator;
    locator.validate_with_options(&source.archive_prefix, &locator.generation, slot, true)?;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let block_path = epoch_file(
        &source.archive_prefix,
        locator.epoch,
        &resolution.blocks_file_name(),
    );
    let eff_votes = include_votes && resolution.has_vote_lane();
    if tx_details == TransactionDetails::Full && eff_votes && !resolution.include_votes {
        return Err("BZV3RES2 resolution omitted vote data required for votes=true".into());
    }
    if include_rewards
        && resolution.rewards_kind == crate::slot_index::SLOT_INDEX_V3_REWARDS_NONEMPTY
        && !resolution.include_rewards
    {
        return Err("BZV3RES2 resolution omitted reward pubkeys required for rewards=true".into());
    }
    if include_rewards
        && resolution.rewards_kind != crate::slot_index::SLOT_INDEX_V3_REWARDS_NONE
        && resolution.has_vote_lane()
        && !resolution.has_vote_pubkeys()
    {
        return Err(
            "BZV3RES2 resolution omitted [7b] pubkeys required for TowerBFT rewards=true".into(),
        );
    }
    let frames_only_len = resolution.frames_only_len()?;
    let main_end = resolution.main_end()?;
    let f0_f1a_f2 = resolution.f0_f1a_f2_len()?;
    let total_span = resolution.total_span_len()?;
    let need_c = match tx_details {
        TransactionDetails::Full => {
            eff_votes
                || (include_consensus
                    && resolution.has_consensus_meta()
                    && mode == RouteBlockMode::Full)
        }
        TransactionDetails::Signatures | TransactionDetails::None => false,
    };
    let fetch_len = match tx_details {
        TransactionDetails::None => f0_f1a_f2,
        TransactionDetails::Signatures => {
            if eff_votes {
                total_span
            } else {
                main_end
            }
        }
        TransactionDetails::Full => {
            if need_c {
                total_span
            } else {
                main_end
            }
        }
    };

    let f0_end = resolution.f0_len as usize;
    let f0_to_f1b = f0_end
        .checked_add(resolution.f1a_len as usize)
        .and_then(|n| n.checked_add(resolution.f2_len as usize))
        .and_then(|n| n.checked_add(resolution.f1b_len as usize))
        .ok_or_else(|| "BZV3RES2 f0..f1b length overflow".to_string())?;
    let skip_f3_range = tx_details == TransactionDetails::Full
        && mode == RouteBlockMode::Lite
        && (resolution.f3_len as usize) > 64 * 1024;
    let skip_f1b_f3_for_sigs = tx_details == TransactionDetails::Signatures
        && (resolution.f1b_len as usize).saturating_add(resolution.f3_len as usize) > 64 * 1024;
    let split_head_len = if skip_f1b_f3_for_sigs {
        f0_f1a_f2
    } else if skip_f3_range {
        f0_to_f1b
    } else {
        fetch_len
    };
    let split_two_ranges = skip_f3_range || skip_f1b_f3_for_sigs;
    let expected_head_len = split_head_len;
    let expected_tail_len = if split_two_ranges {
        fetch_len.saturating_sub(frames_only_len)
    } else {
        0
    };

    let ranges_started = now_ms();
    let (frames_prefix, tail_sigs_and_c, range_detail) = if !skip_f1b_f3_for_sigs
        && let Some((pref_head, pref_tail)) = take_matching_v6_prefetch(
            source,
            slot,
            locator.epoch,
            &row,
            &locator.blocks,
            skip_f3_range,
            fetch_len,
            expected_head_len,
            expected_tail_len,
        ) {
        (
            pref_head,
            pref_tail,
            if skip_f3_range {
                "prefetched_r2_v6_lite_skip_f3"
            } else if need_c {
                "prefetched_r2_v6_one_range"
            } else {
                "prefetched_r2_v6_no_votes"
            },
        )
    } else if split_two_ranges {
        let tail_len = expected_tail_len;
        let (head, tail) = future::try_join(
            pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                split_head_len,
                &locator.blocks,
            ),
            async {
                if tail_len == 0 {
                    Ok(Vec::new())
                } else {
                    pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset + frames_only_len as u64,
                        tail_len,
                        &locator.blocks,
                    )
                    .await
                }
            },
        )
        .await?;
        (
            head,
            Some(tail),
            if skip_f1b_f3_for_sigs {
                "v6_packed_sigs_skip_f1b_f3"
            } else if eff_votes {
                "v6_packed_lite_skip_f3_two_ranges"
            } else {
                "v6_packed_lite_no_votes_skip_f3"
            },
        )
    } else {
        let span = pinned_bytes(
            source,
            &block_path,
            row.compressed_offset,
            fetch_len,
            &locator.blocks,
        )
        .await?;
        (
            span,
            None,
            if tx_details == TransactionDetails::None {
                "v6_packed_none_rewards_only"
            } else if need_c {
                "v6_packed_one_range"
            } else {
                "v6_packed_no_votes_one_range"
            },
        )
    };
    let fetched_bytes = frames_prefix.len() + tail_sigs_and_c.as_ref().map_or(0, Vec::len);

    let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
        &frames_prefix[..f0_end],
        MAX_DECODED_BLOCK_BYTES,
        MAX_DECODED_BLOCK_BYTES,
    )
    .map_err(|e| format!("decode resolved V6 zstd slot {slot}: {e}"))?;
    if f0_zlen != f0_end || !blockzilla_archive_v2::is_v3_frame0_v6(&first_raw) {
        return Err(format!("slot {slot} R2 block is not valid BZV3 v6 Frame 0"));
    }
    let f0 = blockzilla_archive_v2::decode_v6_frame0(&first_raw, Some(slot))
        .map_err(|e| format!("decode V6 Frame 0 slot {slot}: {e}"))?;
    resolution.verify_against_frame0_v6(&f0)?;

    let main_sigs_len = main_end - frames_only_len;
    let (main_sigs_slice, c_span_slice) = if tx_details == TransactionDetails::None {
        (&[][..], &[][..])
    } else {
        match tail_sigs_and_c.as_deref() {
            Some(tail) => (
                &tail[..main_sigs_len],
                if fetch_len > main_end && resolution.c_len > 0 {
                    &tail[main_sigs_len..]
                } else {
                    &[][..]
                },
            ),
            None => (
                &frames_prefix[frames_only_len..main_end],
                if fetch_len > main_end && resolution.c_len > 0 {
                    &frames_prefix[main_end..total_span]
                } else {
                    &[][..]
                },
            ),
        }
    };
    let (c_zstd_slice, vote_sigs_slice) = if !c_span_slice.is_empty() {
        blockzilla_archive_v2::split_v6_frame_c_compressed(c_span_slice, f0.vote_sig_total())?
    } else {
        (&[][..], &[][..])
    };
    let need_f1a = tx_details == TransactionDetails::Full;
    let need_f2 = (tx_details == TransactionDetails::Full && mode == RouteBlockMode::Full)
        || (include_rewards
            && resolution.rewards_kind != crate::slot_index::SLOT_INDEX_V3_REWARDS_NONE);
    let need_f1b = tx_details == TransactionDetails::Full;
    let need_f3 = tx_details == TransactionDetails::Full && mode == RouteBlockMode::Full;

    // Zero-copy separate Frame C slice passed directly to `decode_v6_frames_raw_ex`
    // (eliminates allocating and copying all of `[F0..F3]` just to append `c_zstd`).
    let base_frames_len = if tx_details == TransactionDetails::None || skip_f1b_f3_for_sigs {
        f0_f1a_f2
    } else if skip_f3_range {
        f0_to_f1b
    } else {
        frames_only_len
    };
    let eff_f1b_len = if tx_details == TransactionDetails::None || skip_f1b_f3_for_sigs {
        0
    } else {
        resolution.f1b_len
    };
    let eff_f3_len =
        if tx_details == TransactionDetails::None || skip_f1b_f3_for_sigs || skip_f3_range {
            0
        } else {
            resolution.f3_len
        };
    let (decoded_len, f1a_raw, f2_raw, f1b_raw, f3_raw, frame_c_raw) =
        super::decode_v6_frames_raw_ex(
            &frames_prefix[..base_frames_len],
            first_raw.len(),
            f0_end,
            resolution.f1a_len,
            resolution.f2_len,
            eff_f1b_len,
            eff_f3_len,
            if need_c { c_zstd_slice } else { &[] },
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
            need_f1a,
            need_f2,
            need_f1b,
            need_f3,
            need_c,
        )?;

    let (sig_counts, sigs) = if tx_details == TransactionDetails::None {
        (Vec::new(), Vec::new())
    } else if eff_votes && f0.has_vote_lane() {
        let mut interleaved = Vec::with_capacity(main_sigs_slice.len() + vote_sigs_slice.len());
        blockzilla_archive_v2::interleave_sigs_by_vote_bitmap(
            main_sigs_slice,
            vote_sigs_slice,
            &f0,
            &mut interleaved,
        )?;
        (f0.all_sig_counts_interleaved(), interleaved)
    } else {
        (f0.main_sig_counts.clone(), main_sigs_slice.to_vec())
    };

    let bhs_slice = resolution.blockhashes_slice();
    let mut blockhashes = Vec::with_capacity(f0.block_blockhash_ids.len());
    for (&id, &bh) in f0.block_blockhash_ids.iter().zip(bhs_slice.iter()) {
        blockhashes
            .push(blockzilla_archive_v2::ArchiveV2BlockAccessBlockhash { id, blockhash: bh });
    }
    let vhs_slice = resolution.vote_hashes_slice();
    let mut vote_hashes = Vec::new();
    if eff_votes && !f0.block_vote_refs.is_empty() {
        vote_hashes.reserve(f0.block_vote_refs.len());
        let mut vi = 0usize;
        for vref in &f0.block_vote_refs {
            let bank_hash = if (vref.presence_mask & 1) != 0 {
                let h = vhs_slice[vi];
                vi += 1;
                Some(h)
            } else {
                None
            };
            let block_id_hash = if (vref.presence_mask & 2) != 0 {
                let h = vhs_slice[vi];
                vi += 1;
                Some(h)
            } else {
                None
            };
            vote_hashes.push(blockzilla_archive_v2::ArchiveV2BlockAccessVoteHash {
                block_id: vref.block_id,
                bank_hash,
                block_id_hash,
            });
        }
    }

    source.record_elapsed(
        "source_ranges_parallel",
        ranges_started,
        fetched_bytes as u64,
        range_detail,
        None,
    );

    let ctx = resolution.block_context();
    let has_vote_pubkeys = resolution.has_vote_pubkeys();
    let v3_packed_pubkeys = if resolution.prefix_limit > 0 && !resolution.consensus_only {
        let prefix = stored::load_epoch_registry_prefix(source, locator.epoch)
            .await?
            .ok_or_else(|| {
                format!(
                    "missing epoch {} 65k prefix dictionary for elided BZV3RES2",
                    locator.epoch
                )
            })?;
        blockzilla_archive_v2::expand_v6_elided_pubkeys(
            &f0,
            has_vote_pubkeys,
            resolution.include_rewards,
            resolution.prefix_limit,
            &prefix,
            resolution.pubkeys_raw(),
        )?
    } else {
        resolution.pubkeys_slice().to_vec()
    };
    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: locator.blockhash,
        previous_blockhash: locator.previous_blockhash,
        signature_counts: sig_counts,
        signatures: bytes::Bytes::from(sigs),
        signatures_base_ordinal: 0,
        pubkeys: Vec::new(),
        v3_packed_pubkeys,
        blockhashes,
        vote_hashes,
    };
    let mut out_row = row;
    if tx_details == TransactionDetails::None {
        out_row.tx_count = 0;
        out_row.signature_count = 0;
    } else {
        out_row.tx_count = if eff_votes {
            f0.total_tx_count()
        } else {
            f0.main_tx_count
        };
        out_row.signature_count = if eff_votes {
            f0.total_sig_count()
        } else {
            f0.main_sig_total()
        };
    }
    validate_access_blob(&access, &out_row)?;
    source.record_elapsed(
        "resolution_fetch_total",
        started,
        decoded_len as u64,
        "v6_packed_zero_copy",
        None,
    );
    let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
        header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
            slot: ctx.slot,
            parent_slot: ctx.parent_slot,
            blockhash_id: ctx.blockhash_id,
            previous_blockhash_id: ctx.previous_blockhash_id,
            block_time: ctx.block_time,
            block_height: ctx.block_height,
            rewards: None,
        },
        tx_count: out_row.tx_count,
        tx_rows: Vec::new(),
        message_bytes: Vec::new(),
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        block_markers: Vec::new(),
    });
    Ok(FetchedHotBlock {
        epoch: locator.epoch,
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: row.compressed_offset,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row: out_row,
        decoded_len,
        block: stub_block,
        v3_frames: None,
        v6_frames: Some(V6DecodedFrames {
            frame0: f0,
            ctx,
            f1a_raw,
            f2_raw,
            f1b_raw,
            f3_raw,
            frame_c_raw,
            include_votes: eff_votes,
            has_vote_pubkeys,
        }),
        access: Some(FetchedAccess::Full(access)),
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

async fn fetch_resolved_block(
    source: &WorkerSource,
    slot: u64,
    resolution: CheckedResolution,
    started: f64,
    detail: &str,
) -> std::result::Result<FetchedHotBlock, String> {
    fetch_resolved_block_mode(
        source,
        slot,
        resolution,
        started,
        detail,
        RouteBlockMode::Full,
        true,
    )
    .await
}

async fn fetch_resolved_block_mode(
    source: &WorkerSource,
    slot: u64,
    resolution: CheckedResolution,
    started: f64,
    detail: &str,
    mode: RouteBlockMode,
    include_rewards: bool,
) -> std::result::Result<FetchedHotBlock, String> {
    let locator = resolution.locator();
    resolution.validate(&source.archive_prefix, &locator.generation, slot)?;
    let (decoded, signatures) =
        read_block_sources_mode(source, slot, &locator, mode, include_rewards).await?;
    match decoded {
        DecodedHotOrV3::V3 {
            v3_frames,
            decoded_len,
        } => assemble_fetched_block_v3(
            source,
            started,
            &locator,
            resolution,
            v3_frames,
            decoded_len,
            signatures,
            detail,
        ),
        DecodedHotOrV3::V2(hot) => assemble_fetched_block(
            source, started, &locator, resolution, hot, signatures, detail,
        ),
    }
}

/// A client hint removes the serial resolution wait, not a storage read.
/// The trusted resolution still supplies every dictionary and signature count.
pub(super) async fn fetch_block_with_hint(
    source: &WorkerSource,
    slot: u64,
    token: &str,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    let started = now_ms();
    let config = source
        .resolution
        .as_ref()
        .ok_or("resolution is not configured")?;
    // No future that can read storage is polled until MAC, bounds, generation,
    // source prefix and slot admission have all passed.
    let locator = config.verify_token(token, &source.archive_prefix, slot)?;
    let ((resolution, _), (hot, signatures)) = future::try_join(
        load(source, slot),
        read_block_sources(source, slot, &locator),
    )
    .await?;
    assemble_fetched_block(
        source,
        started,
        &locator,
        resolution,
        hot,
        signatures,
        "hinted_three_parallel_gets",
    )
    .map(Some)
}

enum DecodedHotOrV3 {
    V2(DecodedHotBlock),
    V3 {
        v3_frames: V3DecodedFrames,
        decoded_len: usize,
    },
}

struct DecodedHotBlock {
    block: HotBlockData,
    decoded_len: usize,
}

struct FoundationHot {
    checked: CheckedResolution,
    hot: DecodedHotBlock,
    compressed: Vec<u8>,
}

enum FoundationFetchedHot {
    V2(FoundationHot),
    V3 {
        checked: CheckedResolution,
        v3_frames: V3DecodedFrames,
        decoded_len: usize,
        detail: &'static str,
    },
}

pub(super) fn v3_stub_block(f0: &blockzilla_archive_v2::ArchiveV3Frame0Header) -> HotBlockData {
    HotBlockData::from(ArchiveV2HotBlockBlob {
        header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
            slot: f0.slot,
            parent_slot: f0.parent_slot,
            blockhash_id: f0.blockhash_id,
            previous_blockhash_id: f0.previous_blockhash_id,
            block_time: f0.block_time,
            block_height: f0.block_height,
            rewards: None,
        },
        tx_count: f0.tx_count,
        tx_rows: Vec::new(),
        message_bytes: Vec::new(),
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        block_markers: Vec::new(),
    })
}

async fn resolve_ids_checked(
    config: &foundation_first::Config,
    source: &WorkerSource,
    request: &ResolveRequestV1,
) -> std::result::Result<CheckedResolution, String> {
    source.backend_read.mark();
    source.storage_metrics.attempt_foundation_resolve_http();
    match config.resolve_ids(source, request).await? {
        foundation_first::ResolveOutcome::Resolved { checked, .. } => Ok(checked),
        foundation_first::ResolveOutcome::Unavailable(reason) => {
            Err(format!("Foundation resolution unavailable: {reason:?}"))
        }
        foundation_first::ResolveOutcome::TransportFailure(reason) => Err(format!(
            "Foundation resolution transport failed: {reason:?}"
        )),
    }
}

/// Consume a parallel `BZV3 v6` R2 prefetch if slot, epoch, row geometry, object size,
/// non-wildcard ETag, and byte span match the broker-admitted `BZV3RES2` locator.
#[allow(clippy::too_many_arguments)]
fn take_matching_v6_prefetch(
    source: &WorkerSource,
    slot: u64,
    epoch: u64,
    hot: &ArchiveV2HotBlockIndexRow,
    blocks: &SourceObjectIdentity,
    skip_f3_range: bool,
    fetch_len: usize,
    expected_head_len: usize,
    expected_tail_len: usize,
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let prefetched = source.prefetched_r2_block.borrow_mut().take()?;
    let (pref_skip_f3, pref_tail, pref_fetch_len) = prefetched.v6_span_meta?;
    let row_ok = prefetched.slot == slot
        && prefetched.epoch == epoch
        && prefetched.row.block_id == hot.block_id
        && prefetched.row.slot == hot.slot
        && prefetched.row.compressed_offset == hot.compressed_offset
        && prefetched.row.compressed_len == hot.compressed_len
        && prefetched.row.signature_count == hot.signature_count;
    let blocks_ok = prefetched.blocks_size == blocks.length
        && (blocks.is_any_etag() || prefetched.blocks_etag == blocks.etag);
    let span_ok = pref_skip_f3 == skip_f3_range
        && pref_fetch_len == fetch_len
        && prefetched.compressed_hot.len() == expected_head_len
        && pref_tail.as_ref().map_or(0, Vec::len) == expected_tail_len;
    if row_ok && blocks_ok && span_ok {
        Some((prefetched.compressed_hot, pref_tail))
    } else {
        None
    }
}

/// Consume a parallel native JS R2 stream prefetched concurrently with `bz-2` for `.bin`
/// if its slot, epoch, block path, byte range, object size, and non-wildcard ETag match.
/// Cancels the stream cleanly if anything mismatches so no R2 body leaks.
fn take_matching_native_prefetch(
    source: &WorkerSource,
    slot: u64,
    epoch: u64,
    block_path: &str,
    range_offset: u64,
    range_len: usize,
    blocks: &SourceObjectIdentity,
) -> Option<Response> {
    let prefetched = source.prefetched_r2_native.borrow_mut().take()?;
    let ok = prefetched.slot == slot
        && prefetched.epoch == epoch
        && prefetched.block_path == block_path
        && prefetched.range_offset == range_offset
        && prefetched.range_len == range_len
        && prefetched.blocks_size == blocks.length
        && (blocks.is_any_etag() || prefetched.blocks_etag == blocks.etag);
    if ok {
        Some(prefetched.response)
    } else {
        native_hash::cancel_response(prefetched.response);
        None
    }
}

/// Consume a parallel R2 prefetch if its slot, epoch, row geometry, object sizes,
/// and non-wildcard ETags match the broker-admitted locator/route.
#[allow(clippy::too_many_arguments)]
fn take_matching_prefetch(
    source: &WorkerSource,
    slot: u64,
    epoch: u64,
    hot: &ArchiveV2HotBlockIndexRow,
    blocks: &SourceObjectIdentity,
    signatures: &SourceObjectIdentity,
    allow_partial_hot: bool,
    inline_signatures: bool,
    expected_full_hot_len: usize,
) -> Option<(Vec<u8>, bool, Vec<u8>)> {
    let prefetched = source.prefetched_r2_block.borrow_mut().take()?;
    let hot_len_ok = if prefetched.is_full_hot {
        prefetched.compressed_hot.len() == expected_full_hot_len
    } else {
        allow_partial_hot
            && !prefetched.compressed_hot.is_empty()
            && prefetched.compressed_hot.len() <= expected_full_hot_len
    };
    let blocks_ok = prefetched.blocks_size == blocks.length
        && (blocks.is_any_etag() || prefetched.blocks_etag == blocks.etag)
        && hot_len_ok;
    let sig_len = (hot.signature_count as usize).checked_mul(64)?;
    let sigs_ok = if sig_len == 0 {
        prefetched.signatures.is_empty()
    } else if inline_signatures {
        prefetched.signatures.len() == sig_len
    } else {
        prefetched.signatures_size == signatures.length
            && (signatures.is_any_etag() || prefetched.signatures_etag == signatures.etag)
            && prefetched.signatures.len() == sig_len
    };
    let row_ok = prefetched.row.block_id == hot.block_id
        && prefetched.row.slot == hot.slot
        && prefetched.row.compressed_offset == hot.compressed_offset
        && prefetched.row.compressed_len == hot.compressed_len
        && prefetched.row.uncompressed_len == hot.uncompressed_len
        && (inline_signatures || prefetched.row.tx_count == hot.tx_count)
        && (inline_signatures || prefetched.row.first_tx_ordinal == hot.first_tx_ordinal)
        && (inline_signatures
            || prefetched.row.first_signature_ordinal == hot.first_signature_ordinal)
        && prefetched.row.signature_count == hot.signature_count;
    if prefetched.slot == slot && prefetched.epoch == epoch && row_ok && blocks_ok && sigs_ok {
        Some((
            prefetched.compressed_hot,
            prefetched.is_full_hot,
            prefetched.signatures,
        ))
    } else {
        None
    }
}

/// Resolve IDs while the concurrent signature request remains in flight.
/// On Canonical Compact V3 blocks, decodes Frame 0 + Frame 1 only to construct the ID request
/// with zero V2 decode, then overlaps the `POST /v1/resolve` RTT with native `node:zlib`
/// decompression of Frames 2 & 3 (or skips Frame 3 completely in `RouteBlockMode::Lite`).
async fn read_foundation_hot_mode(
    source: &WorkerSource,
    slot: u64,
    route: &PendingLocatorV1,
    mode: RouteBlockMode,
    include_rewards: bool,
    prefetched_hot: Option<(Vec<u8>, bool)>,
) -> std::result::Result<FoundationFetchedHot, String> {
    let config = source
        .foundation_lookup
        .as_ref()
        .ok_or("Foundation is not configured")?;
    route.validate(&source.archive_prefix, config.generation(), slot)?;
    let row: ArchiveV2HotBlockIndexRow = route.hot.into();
    let block_path = epoch_file(&source.archive_prefix, route.epoch, ARCHIVE_V2_BLOCKS_FILE);
    let current_schemas = route.message_schema == 0 && route.metadata_schema == 0;

    // 1. V3 Lite fast path: fetch ONLY a 96/128 KiB prefix (extended strictly to Frame 1 or
    //    Frame 2 if needed), NEVER download or decompress Frame 3, and resolve ONLY lite pubkeys!
    if mode == RouteBlockMode::Lite && current_schemas {
        let cap = if include_rewards {
            stored::V3_LITE_REWARDS_PREFIX_BYTES
        } else {
            stored::V3_LEDGER_PREFIX_BYTES
        };
        let (mut compressed, mut is_full) = if let Some((bytes, full)) = prefetched_hot {
            (bytes, full)
        } else {
            let initial_len = (row.compressed_len as usize).min(cap);
            let full = initial_len == row.compressed_len as usize;
            let bytes = pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                initial_len,
                &route.blocks,
            )
            .await?;
            (bytes, full)
        };
        if !is_full && super::zstd_single_frame_compressed_len(&compressed).is_none() {
            let tail = pinned_bytes(
                source,
                &block_path,
                row.compressed_offset + compressed.len() as u64,
                (row.compressed_len as usize) - compressed.len(),
                &route.blocks,
            )
            .await?;
            compressed.extend_from_slice(&tail);
            is_full = true;
        }
        let f0_started = now_ms();
        let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
            &compressed,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
        )
        .map_err(|e| format!("decode foundation zstd slot {slot}: {e}"))?;
        if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
            let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
            stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, row.compressed_len as usize)?;
            source.record_elapsed(
                "v3_frame0_decode",
                f0_started,
                first_raw.len() as u64,
                "foundation_v3_lite_f0",
                None,
            );
            let need_frame2 = include_rewards && f0.has_rewards_envelope;
            let needed_end = f0_zlen
                .checked_add(f0.slot_stored_lens[0] as usize)
                .and_then(|n| {
                    if need_frame2 {
                        n.checked_add(f0.slot_stored_lens[1] as usize)
                    } else {
                        Some(n)
                    }
                })
                .ok_or_else(|| "V3 lite frame end overflow".to_string())?;
            if compressed.len() < needed_end {
                let tail = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset + compressed.len() as u64,
                    needed_end - compressed.len(),
                    &route.blocks,
                )
                .await?;
                compressed.extend_from_slice(&tail);
            }
            let decode_started = now_ms();
            let (decoded_len, f1_raw, f2_raw, _) = super::decode_v3_frames_raw(
                &compressed,
                &f0,
                first_raw.len(),
                f0_zlen,
                MAX_DECODED_BLOCK_BYTES,
                MAX_DECODED_BLOCK_BYTES,
                None,
                if need_frame2 {
                    super::V3FrameSelection::Frame1And2
                } else {
                    super::V3FrameSelection::Frame1Only
                },
            )?;
            let rewards_for_refs = match f2_raw.as_deref() {
                Some(f2) => blockzilla_archive_v2::decode_v3_frame2_rewards_only(&f0, f2)?,
                None => None,
            };
            let lite_pubkey_ids = blockzilla_archive_v2::extract_v3_frame1_lite_pubkey_ids(
                &f0,
                &f1_raw,
                rewards_for_refs.as_ref(),
            )?;
            source.record_elapsed(
                "stored_block_decode",
                decode_started,
                decoded_len as u64,
                if need_frame2 {
                    "foundation_v3_lite_f12"
                } else {
                    "foundation_v3_lite_f1"
                },
                None,
            );
            let collect_started = now_ms();
            let references = crate::slot_references::collect_v3_frame0_and_frame1(
                &f0,
                &f1_raw,
                &row,
                Some(lite_pubkey_ids),
            )?;
            source.record_elapsed(
                "foundation_collect_ids",
                collect_started,
                0,
                "v3_lite_frame0_frame1",
                None,
            );
            let hot_sha256 = hex_lower(&native_hash::sha256(&compressed[..needed_end]).await?);
            drop(compressed);
            let request = ResolveRequestV1 {
                version: 1,
                source: route.clone(),
                hot_sha256,
                references,
            };
            let checked = resolve_ids_checked(config, source, &request).await?;
            return Ok(FoundationFetchedHot::V3 {
                checked,
                v3_frames: V3DecodedFrames {
                    frame0: f0,
                    frame1_raw: f1_raw,
                    frame2_raw: f2_raw,
                    frame3_raw: None,
                },
                decoded_len,
                detail: "r2_v3_lite_then_foundation_ids",
            });
        }
        // Legacy V2 block requested in Lite mode: ensure full compressed payload is present.
        if !is_full {
            let tail = pinned_bytes(
                source,
                &block_path,
                row.compressed_offset + compressed.len() as u64,
                (row.compressed_len as usize) - compressed.len(),
                &route.blocks,
            )
            .await?;
            compressed.extend_from_slice(&tail);
        }
        let hot_sha256 = hex_lower(&native_hash::sha256(&compressed).await?);
        let (decoded_len, block) = stored::decode_block(source, slot, &row, &compressed, false)?;
        let started = now_ms();
        let references =
            block.collect_references(&row, route.message_schema, route.metadata_schema)?;
        source.record_elapsed(
            "foundation_collect_ids",
            started,
            0,
            "complete_typed_references",
            None,
        );
        let request = ResolveRequestV1 {
            version: 1,
            source: route.clone(),
            hot_sha256,
            references,
        };
        let checked = resolve_ids_checked(config, source, &request).await?;
        return Ok(FoundationFetchedHot::V2(FoundationHot {
            checked,
            hot: DecodedHotBlock { block, decoded_len },
            compressed: Vec::new(),
        }));
    }

    // 2. Full block path (V3 direct with Frame-2/3 overlap, or legacy V2).
    let compressed = if let Some((bytes, true)) = prefetched_hot {
        bytes
    } else {
        pinned_bytes(
            source,
            &block_path,
            route.hot.compressed_offset,
            route.hot.compressed_len as usize,
            &route.blocks,
        )
        .await?
    };
    if current_schemas {
        let f0_started = now_ms();
        let (hot_digest, f0_probe) = future::try_join(native_hash::sha256(&compressed), async {
            let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                &compressed,
                MAX_DECODED_BLOCK_BYTES,
                MAX_DECODED_BLOCK_BYTES,
            )
            .map_err(|e| format!("decode foundation zstd slot {slot}: {e}"))?;
            if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                    .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
                stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, compressed.len())?;
                source.record_elapsed(
                    "v3_frame0_decode",
                    f0_started,
                    first_raw.len() as u64,
                    "foundation_v3_f0",
                    None,
                );
                let f1_started = now_ms();
                let (_, f1_raw, _, _) = super::decode_v3_frames_raw(
                    &compressed,
                    &f0,
                    first_raw.len(),
                    f0_zlen,
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                    None,
                    super::V3FrameSelection::Frame1Only,
                )?;
                source.record_elapsed(
                    "v3_frame1_decode",
                    f1_started,
                    f1_raw.len() as u64,
                    "foundation_v3_f1",
                    None,
                );
                let collect_started = now_ms();
                let references =
                    crate::slot_references::collect_v3_frame0_and_frame1(&f0, &f1_raw, &row, None)?;
                source.record_elapsed(
                    "foundation_collect_ids",
                    collect_started,
                    0,
                    "v3_frame0_frame1",
                    None,
                );
                Ok(Some((f0, first_raw.len(), f0_zlen, f1_raw, references)))
            } else {
                Ok(None)
            }
        })
        .await?;
        let hot_sha256 = hex_lower(&hot_digest);
        if let Some((f0, f0_raw_len, f0_zlen, f1_raw, references)) = f0_probe {
            let request = ResolveRequestV1 {
                version: 1,
                source: route.clone(),
                hot_sha256,
                references,
            };
            // Future 1 (polled first) fires POST /v1/resolve immediately; Future 2 runs
            // native `node:zlib` decompression of Frames 2 & 3 concurrently inside the RTT!
            let resolve_fut = resolve_ids_checked(config, source, &request);
            let frames23_fut = async {
                let d_started = now_ms();
                let res = super::decode_v3_frames_23_raw(
                    &compressed,
                    &f0,
                    f0_raw_len,
                    f0_zlen,
                    f1_raw.len(),
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                    Some(row.uncompressed_len as usize),
                )?;
                source.record_elapsed(
                    "stored_block_decode",
                    d_started,
                    res.0 as u64,
                    "foundation_v3_f23_overlap",
                    None,
                );
                Ok::<_, String>(res)
            };
            let (checked, (decoded_len, f2_raw, f3_raw)) =
                future::try_join(resolve_fut, frames23_fut).await?;
            drop(compressed);
            return Ok(FoundationFetchedHot::V3 {
                checked,
                v3_frames: V3DecodedFrames {
                    frame0: f0,
                    frame1_raw: f1_raw,
                    frame2_raw: Some(f2_raw),
                    frame3_raw: Some(f3_raw),
                },
                decoded_len,
                detail: "r2_v3_then_foundation_ids_overlap",
            });
        }
        let (decoded_len, block) = stored::decode_block(source, slot, &row, &compressed, false)?;
        let started = now_ms();
        let references =
            block.collect_references(&row, route.message_schema, route.metadata_schema)?;
        source.record_elapsed(
            "foundation_collect_ids",
            started,
            0,
            "complete_typed_references",
            None,
        );
        let request = ResolveRequestV1 {
            version: 1,
            source: route.clone(),
            hot_sha256,
            references,
        };
        let checked = resolve_ids_checked(config, source, &request).await?;
        return Ok(FoundationFetchedHot::V2(FoundationHot {
            checked,
            hot: DecodedHotBlock { block, decoded_len },
            compressed: Vec::new(),
        }));
    }

    let hot_sha256 = hex_lower(&native_hash::sha256(&compressed).await?);
    let (decoded_len, block) = stored::decode_block(source, slot, &row, &compressed, false)?;
    let started = now_ms();
    let references = block.collect_references(&row, route.message_schema, route.metadata_schema)?;
    source.record_elapsed(
        "foundation_collect_ids",
        started,
        0,
        "complete_typed_references",
        None,
    );
    let request = ResolveRequestV1 {
        version: 1,
        source: route.clone(),
        hot_sha256,
        references,
    };
    let checked = resolve_ids_checked(config, source, &request).await?;
    Ok(FoundationFetchedHot::V2(FoundationHot {
        checked,
        hot: DecodedHotBlock { block, decoded_len },
        compressed: Vec::new(),
    }))
}

async fn read_foundation_hot(
    source: &WorkerSource,
    slot: u64,
    route: &PendingLocatorV1,
    retain_compressed: bool,
) -> std::result::Result<FoundationHot, String> {
    let config = source
        .foundation_lookup
        .as_ref()
        .ok_or("Foundation is not configured")?;
    route.validate(&source.archive_prefix, config.generation(), slot)?;
    let row = route.hot.into();
    let block_path = epoch_file(&source.archive_prefix, route.epoch, ARCHIVE_V2_BLOCKS_FILE);
    let mut compressed = pinned_bytes(
        source,
        &block_path,
        route.hot.compressed_offset,
        route.hot.compressed_len as usize,
        &route.blocks,
    )
    .await?;
    let hot_sha256 = hex_lower(&native_hash::sha256(&compressed).await?);
    let (decoded_len, block) = stored::decode_block(source, slot, &row, &compressed, false)?;
    if !retain_compressed {
        compressed = Vec::new();
    }
    let started = now_ms();
    let references = block.collect_references(&row, route.message_schema, route.metadata_schema)?;
    source.record_elapsed(
        "foundation_collect_ids",
        started,
        0,
        "complete_typed_references",
        None,
    );
    let request = ResolveRequestV1 {
        version: 1,
        source: route.clone(),
        hot_sha256,
        references,
    };
    let checked = resolve_ids_checked(config, source, &request).await?;
    Ok(FoundationHot {
        checked,
        hot: DecodedHotBlock { block, decoded_len },
        compressed,
    })
}

pub(super) async fn fetch_foundation_block_mode(
    source: &WorkerSource,
    slot: u64,
    route: PendingLocatorV1,
    mode: RouteBlockMode,
    include_rewards: bool,
) -> std::result::Result<FetchedHotBlock, String> {
    let config = source
        .foundation_lookup
        .as_ref()
        .ok_or("Foundation is not configured")?;
    route.validate(&source.archive_prefix, config.generation(), slot)?;
    let started = now_ms();
    let row: ArchiveV2HotBlockIndexRow = route.hot.into();
    let allow_partial =
        mode == RouteBlockMode::Lite && route.message_schema == 0 && route.metadata_schema == 0;
    let (resolved, signatures) = if let Some((compressed_hot, is_full_hot, signatures)) =
        take_matching_prefetch(
            source,
            slot,
            route.epoch,
            &row,
            &route.blocks,
            &route.signatures,
            allow_partial,
            false,
            row.compressed_len as usize,
        ) {
        let resolved = read_foundation_hot_mode(
            source,
            slot,
            &route,
            mode,
            include_rewards,
            Some((compressed_hot, is_full_hot)),
        )
        .await?;
        (resolved, signatures)
    } else {
        let sig_path = epoch_file(
            &source.signatures_prefix,
            route.epoch,
            blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
        );
        future::try_join(
            read_foundation_hot_mode(source, slot, &route, mode, include_rewards, None),
            pinned_bytes(
                source,
                &sig_path,
                route
                    .hot
                    .first_signature_ordinal
                    .checked_mul(64)
                    .ok_or("signature offset overflows")?,
                route.hot.signature_count as usize * 64,
                &route.signatures,
            ),
        )
        .await?
    };
    match resolved {
        FoundationFetchedHot::V3 {
            checked,
            v3_frames,
            decoded_len,
            detail,
        } => {
            let locator = checked.locator();
            assemble_fetched_block_v3(
                source,
                started,
                &locator,
                checked,
                v3_frames,
                decoded_len,
                signatures,
                detail,
            )
        }
        FoundationFetchedHot::V2(resolved) => {
            let locator = resolved.checked.locator();
            assemble_fetched_block(
                source,
                started,
                &locator,
                resolved.checked,
                resolved.hot,
                signatures,
                "r2_then_foundation_ids",
            )
        }
    }
}

pub(super) async fn foundation_archive_binary_response(
    source: &WorkerSource,
    slot: u64,
    route: PendingLocatorV1,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) -> std::result::Result<Response, String> {
    foundation_archive_binary_response_for_hash(source, slot, route, ctx, metrics, key, None).await
}

pub(super) async fn foundation_archive_binary_response_for_hash(
    source: &WorkerSource,
    slot: u64,
    route: PendingLocatorV1,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
    expected_hash: Option<[u8; 32]>,
) -> std::result::Result<Response, String> {
    let config = source
        .foundation_lookup
        .as_ref()
        .ok_or("Foundation is not configured")?;
    route.validate(&source.archive_prefix, config.generation(), slot)?;
    if route.message_schema == 0 && route.metadata_schema == 0 && config.binary_uses_raw_block() {
        return foundation_native_binary_response(
            source,
            slot,
            route,
            ctx,
            metrics,
            key,
            expected_hash,
        )
        .await;
    }
    let sig_path = epoch_file(
        &source.signatures_prefix,
        route.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let sig_len = route.hot.signature_count as usize * 64;
    let (resolved, sig) =
        future::try_join(read_foundation_hot(source, slot, &route, true), async {
            if sig_len == 0 {
                Ok(NativeRange {
                    response: Response::from_body(ResponseBody::Empty)
                        .map_err(|e| e.to_string())?,
                    origin: false,
                })
            } else {
                pinned_native_response(
                    source,
                    &sig_path,
                    route
                        .hot
                        .first_signature_ordinal
                        .checked_mul(64)
                        .ok_or("signature offset overflows")?,
                    sig_len,
                    &route.signatures,
                    ctx,
                    metrics,
                    key,
                )
                .await
            }
        })
        .await?;
    let FoundationHot {
        checked,
        hot,
        compressed,
    } = resolved;
    if expected_hash.is_some_and(|expected| expected != checked.locator_ref().blockhash) {
        native_hash::cancel_response(sig.response);
        return Err("archive blockhash differs from requested blockhash".into());
    }
    let (encoding, hot_bytes) = if route.message_schema == 0 && route.metadata_schema == 0 {
        drop(hot);
        (1u8, compressed)
    } else {
        drop(compressed);
        (
            0u8,
            stored::normalize_historical_hot_block(
                hot.block.into_owned(),
                (
                    if route.message_schema == 0 {
                        MessageSchema::Current
                    } else {
                        MessageSchema::May24
                    },
                    if route.metadata_schema == 0 {
                        MetadataSchema::Current
                    } else {
                        MetadataSchema::Legacy
                    },
                ),
            )?,
        )
    };
    let hot_len = hot_bytes.len();
    let mut prefix = Vec::new();
    leb(&mut prefix, 1);
    leb(&mut prefix, slot);
    prefix.push(encoding);
    leb(&mut prefix, hot_len as u64);
    let mut middle = vec![0, 1];
    leb(&mut middle, checked.access_len()? as u64);
    middle.extend_from_slice(checked.access_prefix());
    let trailer = checked.access_suffix().to_vec();
    // Convert the owned hot buffer once to a native Response stream. The
    // signatures never cross the WASM boundary, and the join retains native
    // backpressure. A Rust buffered ResponseBody is not a native stream.
    let native_hot: worker::web_sys::Response = Response::from_bytes(hot_bytes)
        .map_err(|e| e.to_string())?
        .into();
    let hot_body =
        ResponseBody::Stream(native_hot.body().ok_or("hot buffer has no native stream")?);
    let (_, sig_body) = sig.response.into_parts();
    let parts = super::stream_parts::response_and_completion_from_parts(
        prefix,
        hot_body,
        hot_len as u64,
        middle,
        sig_body,
        sig_len as u64,
        trailer,
    )
    .map_err(|e| e.to_string())?;
    let mut response = parts.response;
    add_profile_headers(response.headers(), source.profile.as_ref()).map_err(|e| e.to_string())?;
    for (name, value) in [
        (
            "Content-Type",
            "application/vnd.blockzilla.get-block-bundle.wincode",
        ),
        ("Cache-Control", BLOCK_CACHE_CONTROL),
        ("X-Blockzilla-Body", "hot-buffered-signatures-native-stream"),
        ("X-Blockzilla-Storage-Bytes-Mode", "streamed-completion"),
        ("X-Blockzilla-Resolution-Generation", config.generation()),
    ] {
        response
            .headers_mut()
            .set(name, value)
            .map_err(|e| e.to_string())?;
    }
    response
        .headers_mut()
        .set(
            "X-Blockzilla-Origin-Expected-Bytes",
            &(u64::from(sig.origin) * sig_len as u64).to_string(),
        )
        .map_err(|e| e.to_string())?;
    Ok(response)
}

/// The current-schema binary path never decodes or copies hot bytes through
/// WASM. A native clone is hashed, another goes to Foundation for resolution,
/// and the original joins the original signature stream for the client.
async fn foundation_native_binary_response(
    source: &WorkerSource,
    slot: u64,
    route: PendingLocatorV1,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
    expected_hash: Option<[u8; 32]>,
) -> std::result::Result<Response, String> {
    let config = source
        .foundation_lookup
        .as_ref()
        .ok_or("Foundation is not configured")?;
    let hot_path = epoch_file(&source.archive_prefix, route.epoch, ARCHIVE_V2_BLOCKS_FILE);
    let sig_path = epoch_file(
        &source.signatures_prefix,
        route.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let hot_len = route.hot.compressed_len as usize;
    let sig_len = route.hot.signature_count as usize * 64;
    let (mut hot, sig) = future::try_join(
        pinned_native_response(
            source,
            &hot_path,
            route.hot.compressed_offset,
            hot_len,
            &route.blocks,
            ctx,
            metrics,
            key,
        ),
        async {
            if sig_len == 0 {
                Ok(NativeRange {
                    response: Response::from_body(ResponseBody::Empty)
                        .map_err(|e| e.to_string())?,
                    origin: false,
                })
            } else {
                pinned_native_response(
                    source,
                    &sig_path,
                    route
                        .hot
                        .first_signature_ordinal
                        .checked_mul(64)
                        .ok_or("signature offset overflows")?,
                    sig_len,
                    &route.signatures,
                    ctx,
                    metrics,
                    key,
                )
                .await
            }
        },
    )
    .await?;
    let hash_started = now_ms();
    let digest =
        match native_hash::sha256_response(&mut hot.response, hot_len, config.body_timeout_ms())
            .await
        {
            Ok(digest) => digest,
            Err(error) => {
                native_hash::cancel_response(hot.response);
                native_hash::cancel_response(sig.response);
                return Err(error);
            }
        };
    source.record_elapsed(
        "foundation_native_hot_hash",
        hash_started,
        hot_len as u64,
        "native_js_bytes_only",
        None,
    );
    let (_, request_body) = hot
        .response
        .cloned()
        .map_err(|e| e.to_string())?
        .into_parts();
    source.backend_read.mark();
    source.storage_metrics.attempt_foundation_resolve_http();
    let resolved = config
        .resolve_block(source, &route, &hex_lower(&digest), request_body)
        .await;
    let checked = if let Ok(foundation_first::ResolveOutcome::Resolved { checked, .. }) = resolved {
        checked
    } else {
        native_hash::cancel_response(hot.response);
        native_hash::cancel_response(sig.response);
        return Err(match resolved {
            Err(error) => error,
            Ok(foundation_first::ResolveOutcome::Unavailable(reason)) => {
                format!("Foundation block resolution unavailable: {reason:?}")
            }
            Ok(foundation_first::ResolveOutcome::TransportFailure(reason)) => {
                format!("Foundation block resolution transport failed: {reason:?}")
            }
            _ => unreachable!(),
        });
    };
    if expected_hash.is_some_and(|expected| expected != checked.locator_ref().blockhash) {
        native_hash::cancel_response(hot.response);
        native_hash::cancel_response(sig.response);
        return Err("archive blockhash differs from requested blockhash".into());
    }
    if checked.signature_bytes()? != sig_len {
        return Err("Foundation signature size differs from source row".into());
    }
    let mut prefix = Vec::new();
    leb(&mut prefix, 1);
    leb(&mut prefix, slot);
    prefix.push(1);
    leb(&mut prefix, hot_len as u64);
    let mut middle = vec![0, 1];
    leb(&mut middle, checked.access_len()? as u64);
    middle.extend_from_slice(checked.access_prefix());
    let trailer = checked.access_suffix().to_vec();
    let (_, hot_body) = hot.response.into_parts();
    let (_, sig_body) = sig.response.into_parts();
    let parts = super::stream_parts::response_and_completion_from_parts(
        prefix,
        hot_body,
        hot_len as u64,
        middle,
        sig_body,
        sig_len as u64,
        trailer,
    )
    .map_err(|e| e.to_string())?;
    let mut response = parts.response;
    for (name, value) in [
        (
            "Content-Type",
            "application/vnd.blockzilla.get-block-bundle.wincode",
        ),
        ("Cache-Control", BLOCK_CACHE_CONTROL),
        ("X-Blockzilla-Body", "native-stream"),
        ("X-Blockzilla-Storage-Bytes-Mode", "streamed-completion"),
        ("X-Blockzilla-Foundation-Resolve-Mode", "block"),
        ("X-Blockzilla-Resolution-Generation", config.generation()),
    ] {
        response
            .headers_mut()
            .set(name, value)
            .map_err(|e| e.to_string())?;
    }
    response
        .headers_mut()
        .set(
            "X-Blockzilla-Origin-Expected-Bytes",
            &(u64::from(hot.origin) * hot_len as u64 + u64::from(sig.origin) * sig_len as u64)
                .to_string(),
        )
        .map_err(|e| e.to_string())?;
    add_profile_headers(response.headers(), source.profile.as_ref()).map_err(|e| e.to_string())?;
    Ok(response)
}

async fn read_block_sources_mode(
    source: &WorkerSource,
    slot: u64,
    locator: &LocatorV1,
    mode: RouteBlockMode,
    include_rewards: bool,
) -> std::result::Result<(DecodedHotOrV3, Vec<u8>), String> {
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let block_path = epoch_file(
        &source.archive_prefix,
        locator.epoch,
        ARCHIVE_V2_BLOCKS_FILE,
    );
    let sig_path = epoch_file(
        &source.signatures_prefix,
        locator.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let current_schemas = locator.message_schema == 0 && locator.metadata_schema == 0;
    let ranges_started = now_ms();
    if let Some((mut compressed, mut is_full, signatures)) = take_matching_prefetch(
        source,
        slot,
        locator.epoch,
        &row,
        &locator.blocks,
        &locator.signatures,
        mode == RouteBlockMode::Lite && current_schemas,
        false,
        row.compressed_len as usize,
    ) {
        if mode == RouteBlockMode::Lite && current_schemas {
            if !is_full && super::zstd_single_frame_compressed_len(&compressed).is_none() {
                let tail = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset + compressed.len() as u64,
                    (row.compressed_len as usize) - compressed.len(),
                    &locator.blocks,
                )
                .await?;
                compressed.extend_from_slice(&tail);
                is_full = true;
            }
            let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                &compressed,
                MAX_DECODED_BLOCK_BYTES,
                MAX_DECODED_BLOCK_BYTES,
            )
            .map_err(|e| format!("decode resolved zstd slot {slot}: {e}"))?;
            if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                    .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
                stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, row.compressed_len as usize)?;
                if f0.parent_slot != locator.parent_slot {
                    return Err("hot block parent differs from resolution".into());
                }
                let need_frame2 = include_rewards && f0.has_rewards_envelope;
                let needed_end = f0_zlen
                    .checked_add(f0.slot_stored_lens[0] as usize)
                    .and_then(|n| {
                        if need_frame2 {
                            n.checked_add(f0.slot_stored_lens[1] as usize)
                        } else {
                            Some(n)
                        }
                    })
                    .ok_or_else(|| "V3 lite frame end overflow".to_string())?;
                if compressed.len() < needed_end {
                    let tail = pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset + compressed.len() as u64,
                        needed_end - compressed.len(),
                        &locator.blocks,
                    )
                    .await?;
                    compressed.extend_from_slice(&tail);
                }
                let (decoded_len, f1_raw, f2_raw, _) = super::decode_v3_frames_raw(
                    &compressed,
                    &f0,
                    first_raw.len(),
                    f0_zlen,
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                    None,
                    if need_frame2 {
                        super::V3FrameSelection::Frame1And2
                    } else {
                        super::V3FrameSelection::Frame1Only
                    },
                )?;
                source.record_elapsed(
                    "source_ranges_parallel",
                    ranges_started,
                    compressed.len() as u64 + signatures.len() as u64,
                    "prefetched_r2_v3_lite",
                    None,
                );
                return Ok((
                    DecodedHotOrV3::V3 {
                        v3_frames: V3DecodedFrames {
                            frame0: f0,
                            frame1_raw: f1_raw,
                            frame2_raw: f2_raw,
                            frame3_raw: None,
                        },
                        decoded_len,
                    },
                    signatures,
                ));
            }
            if !is_full {
                let tail = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset + compressed.len() as u64,
                    (row.compressed_len as usize) - compressed.len(),
                    &locator.blocks,
                )
                .await?;
                compressed.extend_from_slice(&tail);
            }
            let (decoded_len, block) =
                stored::decode_block(source, slot, &row, &compressed, false)?;
            if block.header.parent_slot != locator.parent_slot {
                return Err("hot block parent differs from resolution".into());
            }
            source.record_elapsed(
                "source_ranges_parallel",
                ranges_started,
                u64::from(row.compressed_len) + signatures.len() as u64,
                "prefetched_r2_v2",
                None,
            );
            return Ok((
                DecodedHotOrV3::V2(DecodedHotBlock { block, decoded_len }),
                signatures,
            ));
        }
        if current_schemas {
            let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                &compressed,
                MAX_DECODED_BLOCK_BYTES,
                MAX_DECODED_BLOCK_BYTES,
            )
            .map_err(|e| format!("decode resolved zstd slot {slot}: {e}"))?;
            if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                    .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
                stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, compressed.len())?;
                if f0.parent_slot != locator.parent_slot {
                    return Err("hot block parent differs from resolution".into());
                }
                let (decoded_len, f1_raw, f2_raw, f3_raw) = super::decode_v3_frames_123_raw(
                    &compressed,
                    &f0,
                    first_raw.len(),
                    f0_zlen,
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                    Some(row.uncompressed_len as usize),
                    true,
                )?;
                source.record_elapsed(
                    "source_ranges_parallel",
                    ranges_started,
                    u64::from(row.compressed_len) + signatures.len() as u64,
                    "prefetched_r2_v3_direct",
                    None,
                );
                return Ok((
                    DecodedHotOrV3::V3 {
                        v3_frames: V3DecodedFrames {
                            frame0: f0,
                            frame1_raw: f1_raw,
                            frame2_raw: f2_raw,
                            frame3_raw: f3_raw,
                        },
                        decoded_len,
                    },
                    signatures,
                ));
            }
        }
        let (decoded_len, block) = stored::decode_block(source, slot, &row, &compressed, false)?;
        if block.header.parent_slot != locator.parent_slot {
            return Err("hot block parent differs from resolution".into());
        }
        source.record_elapsed(
            "source_ranges_parallel",
            ranges_started,
            u64::from(row.compressed_len) + signatures.len() as u64,
            "prefetched_r2_v2",
            None,
        );
        return Ok((
            DecodedHotOrV3::V2(DecodedHotBlock { block, decoded_len }),
            signatures,
        ));
    }
    let (decoded, signatures) = future::try_join(
        async {
            if mode == RouteBlockMode::Lite && current_schemas {
                let cap = if include_rewards {
                    stored::V3_LITE_REWARDS_PREFIX_BYTES
                } else {
                    stored::V3_LEDGER_PREFIX_BYTES
                };
                let initial_len = (row.compressed_len as usize).min(cap);
                let mut is_full = initial_len == row.compressed_len as usize;
                let mut compressed = pinned_bytes(
                    source,
                    &block_path,
                    row.compressed_offset,
                    initial_len,
                    &locator.blocks,
                )
                .await?;
                if !is_full && super::zstd_single_frame_compressed_len(&compressed).is_none() {
                    let tail = pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset + compressed.len() as u64,
                        (row.compressed_len as usize) - compressed.len(),
                        &locator.blocks,
                    )
                    .await?;
                    compressed.extend_from_slice(&tail);
                    is_full = true;
                }
                let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                    &compressed,
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                )
                .map_err(|e| format!("decode resolved zstd slot {slot}: {e}"))?;
                if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                    let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                        .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
                    stored::validate_v3_frame0_vs_row(
                        &f0,
                        &row,
                        f0_zlen,
                        row.compressed_len as usize,
                    )?;
                    if f0.parent_slot != locator.parent_slot {
                        return Err("hot block parent differs from resolution".into());
                    }
                    let need_frame2 = include_rewards && f0.has_rewards_envelope;
                    let needed_end = f0_zlen
                        .checked_add(f0.slot_stored_lens[0] as usize)
                        .and_then(|n| {
                            if need_frame2 {
                                n.checked_add(f0.slot_stored_lens[1] as usize)
                            } else {
                                Some(n)
                            }
                        })
                        .ok_or_else(|| "V3 lite frame end overflow".to_string())?;
                    if compressed.len() < needed_end {
                        let tail = pinned_bytes(
                            source,
                            &block_path,
                            row.compressed_offset + compressed.len() as u64,
                            needed_end - compressed.len(),
                            &locator.blocks,
                        )
                        .await?;
                        compressed.extend_from_slice(&tail);
                    }
                    let (decoded_len, f1_raw, f2_raw, _) = super::decode_v3_frames_raw(
                        &compressed,
                        &f0,
                        first_raw.len(),
                        f0_zlen,
                        MAX_DECODED_BLOCK_BYTES,
                        MAX_DECODED_BLOCK_BYTES,
                        None,
                        if need_frame2 {
                            super::V3FrameSelection::Frame1And2
                        } else {
                            super::V3FrameSelection::Frame1Only
                        },
                    )?;
                    return Ok(DecodedHotOrV3::V3 {
                        v3_frames: V3DecodedFrames {
                            frame0: f0,
                            frame1_raw: f1_raw,
                            frame2_raw: f2_raw,
                            frame3_raw: None,
                        },
                        decoded_len,
                    });
                }
                if !is_full {
                    let tail = pinned_bytes(
                        source,
                        &block_path,
                        row.compressed_offset + compressed.len() as u64,
                        (row.compressed_len as usize) - compressed.len(),
                        &locator.blocks,
                    )
                    .await?;
                    compressed.extend_from_slice(&tail);
                }
                let (decoded_len, block) =
                    stored::decode_block(source, slot, &row, &compressed, false)?;
                if block.header.parent_slot != locator.parent_slot {
                    return Err("hot block parent differs from resolution".into());
                }
                return Ok(DecodedHotOrV3::V2(DecodedHotBlock { block, decoded_len }));
            }
            let compressed = pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                row.compressed_len as usize,
                &locator.blocks,
            )
            .await?;
            if current_schemas {
                let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                    &compressed,
                    MAX_DECODED_BLOCK_BYTES,
                    MAX_DECODED_BLOCK_BYTES,
                )
                .map_err(|e| format!("decode resolved zstd slot {slot}: {e}"))?;
                if blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                    let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)
                        .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
                    stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, compressed.len())?;
                    if f0.parent_slot != locator.parent_slot {
                        return Err("hot block parent differs from resolution".into());
                    }
                    let (decoded_len, f1_raw, f2_raw, f3_raw) = super::decode_v3_frames_123_raw(
                        &compressed,
                        &f0,
                        first_raw.len(),
                        f0_zlen,
                        MAX_DECODED_BLOCK_BYTES,
                        MAX_DECODED_BLOCK_BYTES,
                        Some(row.uncompressed_len as usize),
                        true,
                    )?;
                    return Ok(DecodedHotOrV3::V3 {
                        v3_frames: V3DecodedFrames {
                            frame0: f0,
                            frame1_raw: f1_raw,
                            frame2_raw: f2_raw,
                            frame3_raw: f3_raw,
                        },
                        decoded_len,
                    });
                }
            }
            // Decode as soon as the hot range is ready. The signature and
            // hinted resolution I/O can remain in flight during this work.
            let (decoded_len, block) =
                stored::decode_block(source, slot, &row, &compressed, false)?;
            if block.header.parent_slot != locator.parent_slot {
                return Err("hot block parent differs from resolution".into());
            }
            // The zero-copy hot view is sufficient. Drop compressed bytes
            // immediately while another branch is still pending.
            Ok(DecodedHotOrV3::V2(DecodedHotBlock { block, decoded_len }))
        },
        pinned_bytes(
            source,
            &sig_path,
            locator.signature_offset()?,
            locator.signature_bytes()?,
            &locator.signatures,
        ),
    )
    .await?;
    source.record_elapsed(
        "source_ranges_parallel",
        ranges_started,
        u64::from(row.compressed_len) + signatures.len() as u64,
        "max_parallel_branches_including_hot_decode",
        None,
    );
    Ok((decoded, signatures))
}

async fn read_block_sources(
    source: &WorkerSource,
    slot: u64,
    locator: &LocatorV1,
) -> std::result::Result<(DecodedHotBlock, Vec<u8>), String> {
    let (decoded, signatures) =
        read_block_sources_mode(source, slot, locator, RouteBlockMode::Full, true).await?;
    match decoded {
        DecodedHotOrV3::V2(hot) => Ok((hot, signatures)),
        DecodedHotOrV3::V3 {
            v3_frames,
            decoded_len,
        } => {
            let blob = super::with_v3_scratch(|scratch| {
                blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_scratch(
                    &v3_frames.frame0,
                    &v3_frames.frame1_raw,
                    v3_frames.frame2_raw.as_deref(),
                    v3_frames.frame3_raw.as_deref(),
                    scratch,
                )
            })?;
            Ok((
                DecodedHotBlock {
                    block: HotBlockData::from(blob),
                    decoded_len,
                },
                signatures,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_fetched_block_v3(
    source: &WorkerSource,
    started: f64,
    locator: &LocatorV1,
    resolution: CheckedResolution,
    v3_frames: V3DecodedFrames,
    decoded_len: usize,
    signatures: Vec<u8>,
    detail: &str,
) -> std::result::Result<FetchedHotBlock, String> {
    require_matching_locator(resolution.locator_ref(), locator)?;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    if v3_frames.frame0.parent_slot != locator.parent_slot {
        return Err("hot block parent differs from resolution".into());
    }
    let access_started = now_ms();
    let access: FullAccessData = resolution.into_access(signatures)?.into();
    validate_access_blob(&access, &row)?;
    source.record_elapsed(
        "resolution_access_decode",
        access_started,
        0,
        "wincode",
        None,
    );
    source.record_elapsed(
        "resolution_fetch_total",
        started,
        row.uncompressed_len as u64,
        detail,
        None,
    );
    let stub_block = v3_stub_block(&v3_frames.frame0);
    Ok(FetchedHotBlock {
        epoch: locator.epoch,
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: row.compressed_offset,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row,
        decoded_len,
        block: stub_block,
        v3_frames: Some(v3_frames),
        v6_frames: None,
        access: Some(FetchedAccess::Full(access)),
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

fn require_matching_locator(
    trusted: &LocatorV1,
    signed: &LocatorV1,
) -> std::result::Result<(), String> {
    if trusted != signed {
        return Err("stored resolution differs from signed locator hint".into());
    }
    Ok(())
}

fn assemble_fetched_block(
    source: &WorkerSource,
    started: f64,
    locator: &LocatorV1,
    resolution: CheckedResolution,
    hot: DecodedHotBlock,
    signatures: Vec<u8>,
    detail: &str,
) -> std::result::Result<FetchedHotBlock, String> {
    // Compare the complete descriptor, including schema, parent hashes,
    // offsets and both object identities, before any result can be rendered.
    require_matching_locator(resolution.locator_ref(), locator)?;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let access_started = now_ms();
    let access: FullAccessData = resolution.into_access(signatures)?.into();
    validate_access_blob(&access, &row)?;
    if hot
        .block
        .tx_rows
        .iter()
        .map(|tx| tx.signature_count)
        .ne(access.signature_counts.iter().copied())
    {
        return Err("hot transaction signature counts differ from resolution".into());
    }
    source.record_elapsed(
        "resolution_access_decode",
        access_started,
        0,
        "wincode",
        None,
    );
    source.record_elapsed(
        "resolution_fetch_total",
        started,
        row.uncompressed_len as u64,
        detail,
        None,
    );
    Ok(FetchedHotBlock {
        epoch: locator.epoch,
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: row.compressed_offset,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row,
        decoded_len: hot.decoded_len,
        block: hot.block,
        v3_frames: None,
        v6_frames: None,
        access: Some(FetchedAccess::Full(access)),
        message_schema: if locator.message_schema == 0 {
            MessageSchema::Current
        } else {
            MessageSchema::May24
        },
        metadata_schema: if locator.metadata_schema == 0 {
            MetadataSchema::Current
        } else {
            MetadataSchema::Legacy
        },
    })
}

#[cfg(test)]
mod hinted_fetch_tests {
    use super::*;

    fn locator() -> LocatorV1 {
        LocatorV1 {
            version: slot_resolution::VERSION,
            source_prefix: "compact-v2/hint-test".into(),
            generation: "hint-test-v1".into(),
            epoch: 0,
            hot: slot_resolution::ResolutionHotRow {
                block_id: 1,
                slot: 10,
                compressed_offset: 100,
                compressed_len: 1000,
                uncompressed_len: 2000,
                tx_count: 2,
                first_tx_ordinal: 5,
                first_signature_ordinal: 1,
                signature_count: 2,
            },
            parent_slot: 9,
            blockhash: [3; 32],
            previous_blockhash: [4; 32],
            message_schema: 0,
            metadata_schema: 0,
            blocks: SourceObjectIdentity {
                length: 8192,
                etag: "\"12345678901234567890123456789012\"".into(),
            },
            signatures: SourceObjectIdentity {
                length: 256,
                etag: "\"abcdefabcdefabcdefabcdefabcdefab\"".into(),
            },
        }
    }

    #[test]
    fn accepts_only_the_complete_stored_locator_for_a_json_hint() {
        let trusted = locator();
        trusted
            .validate("compact-v2/hint-test", "hint-test-v1", 10)
            .unwrap();
        assert!(require_matching_locator(&trusted, &trusted.clone()).is_ok());
        let changes: [(&str, fn(&mut LocatorV1)); 12] = [
            ("block offset", |l| l.hot.compressed_offset += 1),
            ("signature offset", |l| l.hot.first_signature_ordinal += 1),
            ("signature count", |l| l.hot.signature_count += 1),
            ("transaction count", |l| l.hot.tx_count += 1),
            ("block object ETag", |l| {
                l.blocks.etag = l.signatures.etag.clone()
            }),
            ("signature object length", |l| l.signatures.length += 64),
            ("previous blockhash", |l| l.previous_blockhash[0] ^= 1),
            ("blockhash", |l| l.blockhash[0] ^= 1),
            ("parent", |l| l.parent_slot -= 1),
            ("message schema", |l| l.message_schema = 1),
            ("metadata schema", |l| l.metadata_schema = 1),
            ("generation", |l| l.generation.push_str("-changed")),
        ];
        for (name, change) in changes {
            let mut signed = trusted.clone();
            change(&mut signed);
            assert!(
                require_matching_locator(&trusted, &signed).is_err(),
                "{name}"
            );
        }
    }
}

async fn pinned_bytes(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    identity: &SourceObjectIdentity,
) -> std::result::Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let key = pinned_cache_key(source, path, offset, len, identity);
    if let Some(key) = &key {
        if let Some(bytes) = source.cached_bytes(key, len).await {
            return Ok(bytes);
        }
    }
    if let Some(bytes) = stored::try_get_r2_slab_bytes(
        source,
        path,
        offset,
        len,
        Some(identity.etag.as_str()),
        identity.length,
    )
    .await
    {
        return Ok(bytes);
    }
    let mut response = pinned_origin_response(source, path, offset, len, identity).await?;
    let body_started = now_ms();
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    source.record_elapsed(
        if path.ends_with("signatures.bin") {
            "signature_body"
        } else {
            "block_body"
        },
        body_started,
        bytes.len() as u64,
        "source_range",
        Some(206),
    );
    source
        .storage_metrics
        .complete_get(backend_kind(source), bytes.len(), bytes.len() == len);
    if bytes.len() != len {
        return Err("pinned source returned an incorrect body length".into());
    }
    if let Some(key) = key {
        source.cache_bytes(key, &bytes);
    }
    Ok(bytes)
}

fn backend_kind(source: &WorkerSource) -> StorageBackend {
    if source.native_reader.is_some() {
        return StorageBackend::FoundationR2;
    }
    match source.backend {
        ArchiveBackend::R2 { .. } => StorageBackend::R2,
        ArchiveBackend::S3(_) => StorageBackend::S3,
    }
}

fn pinned_cache_key(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    identity: &SourceObjectIdentity,
) -> Option<String> {
    if source
        .profile
        .as_ref()
        .is_some_and(ProfileHandle::source_ranges_only)
    {
        return None;
    }
    source.range_cache_key(
        &format!("{path}\0{}\0{}", identity.etag, identity.length),
        offset,
        len,
    )
}

struct NativeRange {
    response: Response,
    origin: bool,
}

async fn pinned_native_response(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    identity: &SourceObjectIdentity,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key_record: &RpcApiKeyRecord,
) -> std::result::Result<NativeRange, String> {
    ensure_js_safe_range(offset, len)?;
    identity.validate()?;
    if len == 0
        || len > MAX_ARCHIVE_RANGE_BYTES
        || offset
            .checked_add(len as u64)
            .is_none_or(|end| end > identity.length)
    {
        return Err("pinned source range is invalid".into());
    }
    let key = pinned_cache_key(source, path, offset, len, identity);
    if let Some(key) = &key {
        if let Ok(Some(response)) = Cache::default().get(key.clone(), false).await {
            let length = response
                .headers()
                .get("Content-Length")
                .ok()
                .flatten()
                .and_then(|s| s.parse::<usize>().ok());
            if response.status_code() == 200 && length == Some(len) {
                source.storage_metrics.edge_hit();
                return Ok(NativeRange {
                    response,
                    origin: false,
                });
            }
        }
    }
    let response = pinned_origin_response(source, path, offset, len, identity).await?;
    let (_, body) = response.into_parts();
    // Validate EOF and length before either branch can commit a cache entry.
    // All source chunks remain native JS streams, including cache writes.
    let parts = super::stream_parts::response_and_completion_from_parts(
        Vec::new(),
        body,
        len as u64,
        Vec::new(),
        ResponseBody::Empty,
        0,
        Vec::new(),
    )
    .map_err(|e| e.to_string())?;
    record_origin_completion(source, parts.completion, ctx, metrics, key_record);
    let mut response = parts.response;
    response
        .headers_mut()
        .set("Cache-Control", BLOCK_CACHE_CONTROL)
        .map_err(|e| e.to_string())?;
    // Cache.put cannot store 206 responses. This synthetic 200 contains one
    // exact immutable window under a private generation/ETag/range key.
    if len <= MAX_CACHED_RANGE_BYTES
        && let (Some(key), Some(cache)) = (key, source.cache.as_ref())
    {
        let queued = source.cache_write_bytes.get().saturating_add(len);
        if queued <= 8 * 1024 * 1024 {
            if let Ok(cached) = response.cloned() {
                source.cache_write_bytes.set(queued);
                cache.context.wait_until(async move {
                    if let Err(error) = Cache::default().put(key, cached).await {
                        console_error!("native range cache write failed: {error}");
                    }
                });
            }
        }
    }
    Ok(NativeRange {
        response,
        origin: true,
    })
}

fn record_origin_completion(
    source: &WorkerSource,
    completion: js_sys::Promise,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) {
    let backend = backend_kind(source);
    let dataset = metrics.clone();
    let key_id = key.key_id.clone();
    let customer_id = key.customer_id.clone();
    // Register before another range can fail its headers. A cache fill may
    // finish even if the final client response fails or is cancelled.
    ctx.wait_until(async move {
        let Ok(value) = wasm_bindgen_futures::JsFuture::from(completion).await else {
            console_error!("native source stream failed or was cancelled");
            return;
        };
        let Some(dataset) = dataset else {
            return;
        };
        let bytes = js_sys::Reflect::get(&value, &JsValue::from_str("hotBytes"))
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        // The main receipt owns request, billing and attempt counters.
        let mut doubles = [0.0; 20];
        match backend {
            StorageBackend::R2 => {
                doubles[7] = bytes;
                doubles[13] = 1.0;
            }
            StorageBackend::S3 => {
                doubles[10] = bytes;
                doubles[15] = 1.0;
            }
            StorageBackend::FoundationR2 => {
                doubles[18] = bytes;
                doubles[19] = 1.0;
            }
        }
        let _ = AnalyticsEngineDataPointBuilder::new()
            .indexes([key_id.as_str()])
            .blobs([
                customer_id.as_str(),
                "getBlock",
                "source_range_complete",
                "continuation",
                "http_binary",
            ])
            .doubles(doubles)
            .write_to(&dataset);
    });
}

async fn pinned_origin_response(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    identity: &SourceObjectIdentity,
) -> std::result::Result<Response, String> {
    let started = now_ms();
    ensure_js_safe_range(offset, len)?;
    if len == 0
        || len > MAX_ARCHIVE_RANGE_BYTES
        || offset
            .checked_add(len as u64)
            .is_none_or(|end| end > identity.length)
    {
        return Err("pinned source range is invalid".into());
    }
    identity.validate()?;
    if let Some(reader) = &source.native_reader {
        return reader
            .fetch_range(source, path, offset, len, identity)
            .await;
    }
    source.backend_read.mark();
    source.storage_metrics.attempt_get(backend_kind(source));
    match &source.backend {
        ArchiveBackend::S3(s3) => {
            let range = s3_range_header(offset, len)?;
            let (url, headers) = s3.signed_get(path, Some(&range))?;
            if !identity.is_any_etag() {
                headers
                    .set("If-Match", &identity.etag)
                    .map_err(|e| e.to_string())?;
            }
            let request = request_with_headers(&url, headers).map_err(|e| e.to_string())?;
            let response = Fetch::Request(request)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let upstream_colo = response
                .headers()
                .get("cf-ray")
                .ok()
                .flatten()
                .and_then(|ray| ray.rsplit_once('-').map(|(_, colo)| colo.to_owned()))
                .unwrap_or_default();
            source.record_elapsed(
                if path.ends_with("signatures.bin") {
                    "signature_headers"
                } else {
                    "block_headers"
                },
                started,
                len as u64,
                format!("s3_collector={upstream_colo}"),
                Some(response.status_code()),
            );
            if response.status_code() != 206 {
                return Err(format!(
                    "pinned S3 range returned HTTP {}",
                    response.status_code()
                ));
            }
            let headers = response.headers();
            let etag_mismatch = !identity.is_any_etag()
                && headers.get("ETag").map_err(|e| e.to_string())?.as_deref()
                    != Some(identity.etag.as_str());
            if etag_mismatch
                || headers
                    .get("Content-Length")
                    .map_err(|e| e.to_string())?
                    .and_then(|s| s.parse::<usize>().ok())
                    != Some(len)
            {
                return Err("pinned S3 ETag or range length differs".into());
            }
            let content_range = headers
                .get("Content-Range")
                .map_err(|e| e.to_string())?
                .ok_or("missing pinned Content-Range")?;
            validate_content_range(&content_range, offset, len)?;
            if content_range
                .rsplit_once('/')
                .and_then(|(_, s)| s.parse::<u64>().ok())
                != Some(identity.length)
            {
                return Err("pinned S3 object length differs".into());
            }
            source.remember_object_size(path, identity.length);
            Ok(response)
        }
        ArchiveBackend::R2 { bucket, .. } => {
            let get = bucket.get(path).range(R2Range::OffsetWithLength {
                offset,
                length: len as u64,
            });
            let get = if identity.is_any_etag() {
                get
            } else {
                get.only_if(worker::Conditional {
                    etag_matches: Some(identity.etag.trim_matches('"').to_string()),
                    ..Default::default()
                })
            };
            let object = get
                .execute()
                .await
                .map_err(|e| e.to_string())?
                .ok_or("pinned R2 object is missing")?;
            source.record_elapsed(
                if path.ends_with("signatures.bin") {
                    "signature_headers"
                } else {
                    "block_headers"
                },
                started,
                len as u64,
                "r2_binding",
                Some(206),
            );
            if (!identity.is_any_etag() && object.http_etag() != identity.etag)
                || object.size() != identity.length
            {
                return Err("pinned R2 ETag or object length differs".into());
            }
            source.remember_object_size(path, identity.length);
            Response::from_body(
                object
                    .body()
                    .ok_or("pinned R2 object has no body")?
                    .response_body()
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())
        }
    }
}

fn leb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 127) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 128
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

pub(super) async fn binary_response(
    source: &WorkerSource,
    slot: u64,
    include_access: bool,
    token: Option<&str>,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) -> std::result::Result<Response, String> {
    let config = source
        .resolution
        .as_ref()
        .ok_or("resolution is not configured")?;
    let (locator, resolution) = if let Some(token) = token {
        (
            config.verify_token(token, &source.archive_prefix, slot)?,
            None,
        )
    } else {
        let (resolution, _) = load(source, slot).await?;
        (resolution.locator(), Some(resolution))
    };
    binary_response_from_descriptor(
        source,
        slot,
        include_access,
        token.is_some(),
        locator,
        resolution,
        &config.generation,
        ctx,
        metrics,
        key,
    )
    .await
}

/// Full V1 output from an already checked resolution. Both source windows are
/// native streams and start together; no resolution object is read here.
pub(super) async fn binary_response_checked(
    source: &WorkerSource,
    slot: u64,
    resolution: CheckedResolution,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) -> std::result::Result<Response, String> {
    let locator = resolution.locator();
    let generation = locator.generation.clone();
    resolution.validate(&source.archive_prefix, &generation, slot)?;
    binary_response_from_descriptor(
        source,
        slot,
        true,
        false,
        locator,
        Some(resolution),
        &generation,
        ctx,
        metrics,
        key,
    )
    .await
}

/// Full self-contained `.bin` bundle from a V3 packed `BZV3RES1` resolution (`BZSLOF2!` or
/// Definitive V3 `BZSLOF3!` single-GET inline signatures).
///
/// `O4` + `I8`: Emits `BlockzillaGetBlockBlobEncoding::V3StoredFrames` (72-byte `BZV3FRM1` header
/// + verbatim stored compressed `[F0..F3]`) decoding ONLY Frame 0 (~3 KB) on the Worker —
/// 2.3–2.5× smaller on wire and well under Cloudflare's 128 MB RAM limit even on 1.3M-reward blocks.
pub(super) async fn binary_response_v3_checked(
    source: &WorkerSource,
    slot: u64,
    resolution: crate::v3_resolution::AnyV3SlotResolutionRaw,
    bin_mode: BlockBinMode,
    dict_prefix_ids: u32,
) -> std::result::Result<Response, String> {
    let resolution = match resolution {
        crate::v3_resolution::AnyV3SlotResolutionRaw::V1(r) => r,
        crate::v3_resolution::AnyV3SlotResolutionRaw::V2(r) => {
            return binary_response_v6_checked(source, slot, r, bin_mode, dict_prefix_ids).await;
        }
    };
    let started = now_ms();
    let generation = resolution.locator.generation.clone();
    let locator = &resolution.locator;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let blocks_file = resolution.blocks_file_name();
    let block_path = epoch_file(&source.archive_prefix, locator.epoch, &blocks_file);
    let sig_path = epoch_file(
        &source.signatures_prefix,
        locator.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let frames_only_len = resolution.frames_only_len()?;

    let (compressed, signatures) = if resolution.inline_signatures {
        let mut full = pinned_bytes(
            source,
            &block_path,
            row.compressed_offset,
            row.compressed_len as usize,
            &locator.blocks,
        )
        .await?;
        let sig_bytes = full.split_off(frames_only_len);
        (full, sig_bytes)
    } else {
        let sig_offset = locator.signature_offset()?;
        let sig_len = locator.signature_bytes()?;
        let (hot_bytes, sig_bytes) = future::try_join(
            pinned_bytes(
                source,
                &block_path,
                row.compressed_offset,
                row.compressed_len as usize,
                &locator.blocks,
            ),
            async {
                if sig_len == 0 {
                    Ok(Vec::new())
                } else {
                    pinned_bytes(source, &sig_path, sig_offset, sig_len, &locator.signatures).await
                }
            },
        )
        .await?;
        (hot_bytes, sig_bytes)
    };

    let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
        &compressed,
        MAX_DECODED_BLOCK_BYTES,
        MAX_DECODED_BLOCK_BYTES,
    )
    .map_err(|e| format!("decode resolved V3 zstd slot {slot}: {e}"))?;
    if !blockzilla_archive_v2::is_v3_frame0(&first_raw) {
        return Err(format!("slot {slot} R2 block is not V3 Frame 0"));
    }
    let f0_ctx = resolution.frame0_context();
    let f0 = blockzilla_archive_v2::decode_v3_frame0_with_context(&first_raw, Some(f0_ctx))
        .map_err(|e| format!("decode V3 Frame 0 slot {slot}: {e}"))?;
    stored::validate_v3_frame0_vs_row(&f0, &row, f0_zlen, frames_only_len)?;
    if f0_zlen != resolution.frame0_compressed_len as usize {
        return Err("BZV3RES1 frame0_compressed_len differs from R2 Frame 0".into());
    }
    if f0.has_signature_counts() {
        resolution.verify_against_frame0(&f0, &f0.signature_counts)?;
    } else {
        let (_, f1_raw, _, _) = super::decode_v3_frames_raw(
            &compressed,
            &f0,
            first_raw.len(),
            f0_zlen,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
            None,
            super::V3FrameSelection::Frame1Only,
        )?;
        let sig_counts = blockzilla_archive_v2::extract_v3_frame1_sig_counts(&f0, &f1_raw)?;
        resolution.verify_against_frame0(&f0, &sig_counts)?;
    }

    let expected_sig_bytes = usize::try_from(row.signature_count)
        .ok()
        .and_then(|c| c.checked_mul(SIGNATURE_BYTES as usize))
        .ok_or_else(|| "V3 binary resolution signature byte length overflow".to_string())?;
    if signatures.len() != expected_sig_bytes {
        return Err(format!(
            "V3 binary resolution signature bytes {} differ from expected {expected_sig_bytes}",
            signatures.len()
        ));
    }
    let flat_bhs =
        blockzilla_archive_v2::flatten_blockhashes_for_frame0(&f0, &resolution.blockhashes)?;
    let flat_vhs =
        blockzilla_archive_v2::flatten_vote_hashes_for_frame0(&f0, &resolution.vote_hashes)?;
    let mut resolve_flags = blockzilla_archive_v2::V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS;
    let sig_counts_opt = if f0.has_signature_counts() {
        None
    } else {
        resolve_flags |= blockzilla_archive_v2::V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS;
        Some(resolution.signature_counts.as_slice())
    };
    let resolve_bytes = blockzilla_archive_v2::encode_v3_block_resolve_info_from_slices(
        resolve_flags,
        locator.blockhash,
        locator.previous_blockhash,
        &resolution.pubkeys,
        &flat_bhs,
        &flat_vhs,
        &signatures,
        sig_counts_opt,
    )?;

    let f0_zlen_u32 =
        u32::try_from(f0_zlen).map_err(|_| "Frame 0 length exceeds u32".to_string())?;
    let hdr = blockzilla_archive_v2::encode_v3_stored_frames_header_ex(
        &f0_ctx,
        f0_zlen_u32,
        resolution.incomplete_metadata,
    );
    let mut stored_frames =
        Vec::with_capacity(blockzilla_archive_v2::V3_STORED_FRAMES_HEADER_LEN + compressed.len());
    stored_frames.extend_from_slice(&hdr);
    stored_frames.extend_from_slice(&compressed);

    let bundle = stored::encode_bundle_with_resolve_info(
        slot,
        BlockzillaGetBlockBlobEncoding::V3StoredFrames,
        &stored_frames,
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo,
        Some(&resolve_bytes),
    )?;
    source.record_elapsed(
        "v3_binary_stored_frames",
        started,
        bundle.len() as u64,
        "v3_stored_frames_zero_decode",
        None,
    );
    let mut response = block_bundle_response_profiled(bundle, source.profile.as_ref())
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Resolution-Generation", &generation)
        .map_err(|e| e.to_string())?;
    Ok(response)
}

/// Zero-copy, zero-reindex, always-streamed `.bin` bundle for `BZV3 v6` (`BZV3FRM2 + BZV3RSV2`):
/// - Consumes parallel native R2 stream prefetched concurrently with `bz-2` when isolate RAM hit,
/// - Peeks ONLY `f0_len` (~3 KiB) into WASM to cryptographically verify `refs_sha256` fail-closed
///   before HTTP 200 headers are sent,
/// - Splices R2 frames (`F0..F3`, `C_zstd`) + verbatim `bz-2` resolve arrays (`pubkeys`, `blockhashes`,
///   `vote_hashes` — zero reindexing, zero `Vec<[u8; 32]>` copies!) + R2 signatures directly through
///   a native JS `FixedLengthStream` so Worker WASM memory stays O(3 KiB) even on 15+ MiB reward blocks!
async fn binary_response_v6_checked(
    source: &WorkerSource,
    slot: u64,
    resolution: crate::v3_resolution::V3SlotResolutionV2Raw,
    bin_mode: BlockBinMode,
    dict_prefix_ids: u32,
) -> std::result::Result<Response, String> {
    let started = now_ms();
    let generation = resolution.locator.generation.clone();
    let locator = &resolution.locator;
    locator.validate_with_options(&source.archive_prefix, &generation, slot, true)?;
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let block_path = epoch_file(
        &source.archive_prefix,
        locator.epoch,
        &resolution.blocks_file_name(),
    );
    let frames_only_len = resolution.frames_only_len()?;
    let main_sigs_len = resolution.main_sigs_bytes()?;
    let main_end = resolution.main_end()?;
    let f0_f1a_f2 = resolution.f0_f1a_f2_len()?;
    let total_span = resolution.total_span_len()?;
    let vote_sigs_len = (resolution.vote_sig_count as usize)
        .checked_mul(64)
        .ok_or_else(|| "BZV3RES2 vote_sigs_len overflow".to_string())?;
    let c_len = resolution.c_len as usize;
    let c_zstd_len = if c_len > 0 {
        c_len
            .checked_sub(vote_sigs_len)
            .ok_or_else(|| "BZV3RES2 vote_sig_count exceeds c_len".to_string())?
    } else {
        if vote_sigs_len != 0 {
            return Err("BZV3RES2 non-zero vote_sig_count with c_len == 0".into());
        }
        0
    };

    // Guard against emitting TowerBFT vote-lane Frame C when caller requested `consensus=true&votes=false`
    // (TowerBFT blocks have no non-vote Alpenglow consensus meta; vote Frame C requires vote pubkeys).
    let bin_mode = if bin_mode == BlockBinMode::Full
        && !resolution.include_votes
        && resolution.has_vote_lane()
    {
        BlockBinMode::NoVotes
    } else {
        bin_mode
    };
    let mut base_flags = 0u8;
    if resolution.has_vote_lane() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE;
    }
    if resolution.has_consensus_meta() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META;
    }
    if resolution.incomplete_metadata() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_INCOMPLETE_METADATA;
    }

    let emit_elided_65k = bin_mode != BlockBinMode::ConsensusOnly
        && dict_prefix_ids == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
        && resolution.prefix_limit == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT;
    let needs_worker_expand =
        bin_mode != BlockBinMode::ConsensusOnly && !emit_elided_65k && resolution.prefix_limit > 0;
    let rsv_flags_non_consensus = if resolution.has_vote_pubkeys() {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS
    } else {
        0
    } | if resolution.include_rewards {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS
    } else {
        0
    } | if emit_elided_65k {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K
    } else {
        0
    };

    let (
        range_offset,
        range_len,
        hdr,
        rsv_flags,
        pk_raw,
        bh_raw,
        vh_raw,
        out_main_sigs_len,
        out_vote_sigs_len,
        r2_frames_rem,
        r2_hold_len,
        r2_c_zstd_len,
        r2_tail_sigs_len,
        peek_f0_len,
    ) = match bin_mode {
        BlockBinMode::ConsensusOnly => {
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: locator.parent_slot,
                block_time: resolution.block_time,
                block_height: resolution.block_height,
                f0_len: 0,
                f1a_len: 0,
                f2_len: 0,
                f1b_len: 0,
                f3_len: 0,
                c_zstd_len: c_zstd_len as u32,
                rewards_kind: resolution.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY,
            };
            (
                row.compressed_offset + main_end as u64,
                c_len,
                hdr,
                0u32,
                &[][..],
                &[][..],
                resolution.vote_hashes_raw(),
                0usize,
                vote_sigs_len,
                0usize,
                0usize,
                c_zstd_len,
                vote_sigs_len,
                0usize,
            )
        }
        BlockBinMode::StateOnly => {
            let f0_end = resolution.f0_len as usize;
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: locator.parent_slot,
                block_time: resolution.block_time,
                block_height: resolution.block_height,
                f0_len: resolution.f0_len,
                f1a_len: resolution.f1a_len,
                f2_len: resolution.f2_len,
                f1b_len: 0,
                f3_len: 0,
                c_zstd_len: 0,
                rewards_kind: resolution.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY,
            };
            (
                row.compressed_offset,
                f0_f1a_f2,
                hdr,
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                &[][..],
                0usize,
                0usize,
                f0_f1a_f2.checked_sub(f0_end).ok_or("v6 f0 > f0_f1a_f2")?,
                0usize,
                0usize,
                0usize,
                f0_end,
            )
        }
        BlockBinMode::NoVotes => {
            let f0_end = resolution.f0_len as usize;
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: locator.parent_slot,
                block_time: resolution.block_time,
                block_height: resolution.block_height,
                f0_len: resolution.f0_len,
                f1a_len: resolution.f1a_len,
                f2_len: resolution.f2_len,
                f1b_len: resolution.f1b_len,
                f3_len: resolution.f3_len,
                c_zstd_len: 0,
                rewards_kind: resolution.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES,
            };
            (
                row.compressed_offset,
                main_end,
                hdr,
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                &[][..],
                main_sigs_len,
                0usize,
                frames_only_len
                    .checked_sub(f0_end)
                    .ok_or("v6 f0 > frames_only_len")?,
                0usize,
                0usize,
                main_sigs_len,
                f0_end,
            )
        }
        BlockBinMode::Full => {
            let f0_end = resolution.f0_len as usize;
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: locator.parent_slot,
                block_time: resolution.block_time,
                block_height: resolution.block_height,
                f0_len: resolution.f0_len,
                f1a_len: resolution.f1a_len,
                f2_len: resolution.f2_len,
                f1b_len: resolution.f1b_len,
                f3_len: resolution.f3_len,
                c_zstd_len: c_zstd_len as u32,
                rewards_kind: resolution.rewards_kind,
                flags: base_flags,
            };
            // On vote-lane blocks (`c_zstd_len > 0`), hold ONLY `main_sigs` (~40 KiB) in JS while
            // streaming `C_zstd` into `BZV3FRM2`, then emit `BZV3RSV2 + main_sigs + vote_sigs`.
            // On Alpenglow / vote-less blocks (`c_zstd_len == 0`), hold 0 bytes!
            let (hold_len, tail_len) = if c_zstd_len > 0 {
                (main_sigs_len, vote_sigs_len)
            } else {
                (0usize, main_sigs_len + vote_sigs_len)
            };
            (
                row.compressed_offset,
                total_span,
                hdr,
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                resolution.vote_hashes_raw(),
                main_sigs_len,
                vote_sigs_len,
                frames_only_len
                    .checked_sub(f0_end)
                    .ok_or("v6 f0 > frames_only_len")?,
                hold_len,
                c_zstd_len,
                tail_len,
                f0_end,
            )
        }
    };

    let hdr_bytes = blockzilla_archive_v2::encode_v3_stored_frames_v2_header(&hdr)?;
    let stored_frames_total_len = blockzilla_archive_v2::V3_STORED_FRAMES_V2_HEADER_LEN
        .checked_add(peek_f0_len)
        .and_then(|n| n.checked_add(r2_frames_rem))
        .and_then(|n| n.checked_add(r2_c_zstd_len))
        .ok_or("v6 stored_frames_total_len overflow")?;

    // Acquire native R2 stream (reusing parallel prefetch when isolate RAM hit!).
    let prefetched_hit;
    let r2_response = if range_len == 0 {
        prefetched_hit = false;
        None
    } else if let Some(pref) = take_matching_native_prefetch(
        source,
        slot,
        locator.epoch,
        &block_path,
        range_offset,
        range_len,
        &locator.blocks,
    ) {
        prefetched_hit = true;
        Some(pref)
    } else if let Some(slab_resp) = stored::try_get_r2_slab_native_stream(
        source,
        &block_path,
        range_offset,
        range_len,
        Some(locator.blocks.etag.as_str()),
        locator.blocks.length,
    )
    .await
    {
        prefetched_hit = true;
        Some(slab_resp)
    } else {
        prefetched_hit = false;
        Some(
            pinned_origin_response(
                source,
                &block_path,
                range_offset,
                range_len,
                &locator.blocks,
            )
            .await?,
        )
    };

    #[cfg(target_arch = "wasm32")]
    {
        let (f0_peeked, decoded_f0, leftover_opt, r2_source_js, is_reader) = if peek_f0_len > 0 {
            let resp = r2_response.ok_or("missing R2 stream for Frame 0 verification")?;
            let (_, body) = resp.into_parts();
            let peeked = super::stream_parts::peek_r2_stream_prefix(body, peek_f0_len).await?;
            let verify_res =
                (|| -> std::result::Result<blockzilla_archive_v2::ArchiveV3Frame0V6, String> {
                    let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                        &peeked.prefix,
                        MAX_DECODED_BLOCK_BYTES,
                        MAX_DECODED_BLOCK_BYTES,
                    )?;
                    if f0_zlen != peek_f0_len {
                        return Err("BZV3RES2 f0_len differs from R2 Frame 0".into());
                    }
                    let f0 = blockzilla_archive_v2::decode_v6_frame0(&first_raw, Some(slot))?;
                    resolution.verify_against_frame0_v6(&f0)?;
                    Ok(f0)
                })();
            let f0 = match verify_res {
                Ok(f0) => f0,
                Err(err) => {
                    peeked.cancel();
                    return Err(err);
                }
            };
            (
                peeked.prefix,
                Some(f0),
                Some(peeked.leftover),
                peeked.reader,
                true,
            )
        } else if let Some(resp) = r2_response {
            let (_, body) = resp.into_parts();
            let stream_js = match body {
                ResponseBody::Stream(s) => wasm_bindgen::JsValue::from(s),
                _ => return Err("R2 stream body must be a native ReadableStream".into()),
            };
            (Vec::new(), None, None, stream_js, false)
        } else {
            (Vec::new(), None, None, wasm_bindgen::JsValue::NULL, false)
        };

        let expanded_pk_owned;
        let out_pk_raw: &[u8] = if needs_worker_expand {
            let f0 = decoded_f0
                .as_ref()
                .ok_or("missing decoded Frame 0 for prefix expansion")?;
            let prefix = match stored::load_epoch_registry_prefix(source, locator.epoch).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    if is_reader {
                        super::stream_parts::cancel_peeked_reader(&r2_source_js);
                    }
                    return Err(format!(
                        "missing epoch {} 65k prefix dictionary for elided BZV3RES2",
                        locator.epoch
                    ));
                }
                Err(err) => {
                    if is_reader {
                        super::stream_parts::cancel_peeked_reader(&r2_source_js);
                    }
                    return Err(err);
                }
            };
            expanded_pk_owned = match blockzilla_archive_v2::expand_v6_elided_pubkeys_raw(
                f0,
                resolution.has_vote_pubkeys(),
                resolution.include_rewards,
                resolution.prefix_limit,
                &prefix,
                pk_raw,
            ) {
                Ok(buf) => buf,
                Err(err) => {
                    if is_reader {
                        super::stream_parts::cancel_peeked_reader(&r2_source_js);
                    }
                    return Err(err);
                }
            };
            &expanded_pk_owned
        } else {
            pk_raw
        };

        let (rsv_hdr, resolve_total_len) =
            match blockzilla_archive_v2::encode_v3_block_resolve_info_v2_header(
                rsv_flags,
                locator.blockhash,
                locator.previous_blockhash,
                out_pk_raw.len() / 32,
                bh_raw.len() / 32,
                vh_raw.len() / 32,
                out_main_sigs_len,
                out_vote_sigs_len,
            ) {
                Ok(v) => v,
                Err(err) => {
                    if is_reader {
                        super::stream_parts::cancel_peeked_reader(&r2_source_js);
                    }
                    return Err(err);
                }
            };

        // Build tiny bundle prefix (~80 B + ~3 KiB f0_peeked) and resolve prefix (~105 B).
        let mut bundle_prefix = Vec::with_capacity(
            32 + blockzilla_archive_v2::V3_STORED_FRAMES_V2_HEADER_LEN + f0_peeked.len(),
        );
        leb(
            &mut bundle_prefix,
            u64::from(WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION),
        );
        leb(&mut bundle_prefix, slot);
        bundle_prefix.push(2u8); // BlockzillaGetBlockBlobEncoding::V3StoredFrames
        leb(&mut bundle_prefix, stored_frames_total_len as u64);
        bundle_prefix.extend_from_slice(&hdr_bytes);
        bundle_prefix.extend_from_slice(&f0_peeked);

        let mut resolve_prefix =
            Vec::with_capacity(16 + blockzilla_archive_v2::V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN);
        resolve_prefix.push(3u8); // BlockzillaGetBlockBlobEncoding::V3ResolveInfo
        resolve_prefix.push(1u8); // Some(resolve_info)
        leb(&mut resolve_prefix, resolve_total_len as u64);
        resolve_prefix.extend_from_slice(&rsv_hdr);

        let (mut response, total_bytes) = super::stream_parts::stream_v6_bundle_response(
            &bundle_prefix,
            leftover_opt.as_ref(),
            r2_source_js,
            is_reader,
            r2_frames_rem,
            r2_hold_len,
            r2_c_zstd_len,
            &resolve_prefix,
            out_pk_raw,
            bh_raw,
            vh_raw,
            r2_tail_sigs_len,
        )?;
        source.record_elapsed(
            "v6_binary_stored_frames",
            started,
            total_bytes as u64,
            if prefetched_hit {
                "prefetched_r2_v6_native_stream"
            } else {
                "v6_native_stream_zero_copy"
            },
            None,
        );
        add_profile_headers(response.headers(), source.profile.as_ref())
            .map_err(|e| e.to_string())?;
        let cache_control = if source.profile.is_some() {
            ERROR_CACHE_CONTROL
        } else {
            BLOCK_CACHE_CONTROL
        };
        for (name, value) in [
            ("Content-Type", foundation_first::BUNDLE_TYPE),
            ("Cache-Control", cache_control),
            ("X-Blockzilla-Body", "v6-native-stream"),
        ] {
            response
                .headers_mut()
                .set(name, value)
                .map_err(|e| e.to_string())?;
        }
        if source.profile.is_some() {
            response
                .headers_mut()
                .set("X-Blockzilla-Resolution-Generation", generation.as_str())
                .map_err(|e| e.to_string())?;
        }
        return Ok(response);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            prefetched_hit,
            r2_frames_rem,
            r2_hold_len,
            r2_c_zstd_len,
            r2_tail_sigs_len,
        );
        let span = if let Some(mut resp) = r2_response {
            resp.bytes().await.map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        let decoded_f0 = if peek_f0_len > 0 {
            let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
                &span[..peek_f0_len],
                MAX_DECODED_BLOCK_BYTES,
                MAX_DECODED_BLOCK_BYTES,
            )?;
            if f0_zlen != peek_f0_len {
                return Err("BZV3RES2 f0_len differs from R2 Frame 0".into());
            }
            let f0 = blockzilla_archive_v2::decode_v6_frame0(&first_raw, Some(slot))?;
            resolution.verify_against_frame0_v6(&f0)?;
            Some(f0)
        } else {
            None
        };
        let expanded_pk_owned;
        let out_pk_raw: &[u8] = if needs_worker_expand {
            let f0 = decoded_f0
                .as_ref()
                .ok_or("missing decoded Frame 0 for prefix expansion")?;
            let prefix = stored::load_epoch_registry_prefix(source, locator.epoch)
                .await?
                .ok_or_else(|| {
                    format!(
                        "missing epoch {} 65k prefix dictionary for elided BZV3RES2",
                        locator.epoch
                    )
                })?;
            expanded_pk_owned = blockzilla_archive_v2::expand_v6_elided_pubkeys_raw(
                f0,
                resolution.has_vote_pubkeys(),
                resolution.include_rewards,
                resolution.prefix_limit,
                &prefix,
                pk_raw,
            )?;
            &expanded_pk_owned
        } else {
            pk_raw
        };
        let (rsv_hdr, resolve_total_len) =
            blockzilla_archive_v2::encode_v3_block_resolve_info_v2_header(
                rsv_flags,
                locator.blockhash,
                locator.previous_blockhash,
                out_pk_raw.len() / 32,
                bh_raw.len() / 32,
                vh_raw.len() / 32,
                out_main_sigs_len,
                out_vote_sigs_len,
            )?;
        let mut stored_frames = Vec::with_capacity(stored_frames_total_len);
        stored_frames.extend_from_slice(&hdr_bytes);
        let mut main_sigs_buf = Vec::new();
        let mut vote_sigs_buf = Vec::new();
        match bin_mode {
            BlockBinMode::ConsensusOnly => {
                stored_frames.extend_from_slice(&span[..c_zstd_len]);
                vote_sigs_buf.extend_from_slice(&span[c_zstd_len..]);
            }
            BlockBinMode::StateOnly => {
                stored_frames.extend_from_slice(&span);
            }
            BlockBinMode::NoVotes => {
                stored_frames.extend_from_slice(&span[..frames_only_len]);
                main_sigs_buf.extend_from_slice(&span[frames_only_len..main_end]);
            }
            BlockBinMode::Full => {
                stored_frames.extend_from_slice(&span[..frames_only_len]);
                main_sigs_buf.extend_from_slice(&span[frames_only_len..main_end]);
                if c_len > 0 {
                    stored_frames.extend_from_slice(&span[main_end..main_end + c_zstd_len]);
                    vote_sigs_buf.extend_from_slice(&span[main_end + c_zstd_len..]);
                }
            }
        }
        let mut resolve_bytes = Vec::with_capacity(resolve_total_len);
        resolve_bytes.extend_from_slice(&rsv_hdr);
        resolve_bytes.extend_from_slice(out_pk_raw);
        resolve_bytes.extend_from_slice(bh_raw);
        resolve_bytes.extend_from_slice(vh_raw);
        resolve_bytes.extend_from_slice(&main_sigs_buf);
        resolve_bytes.extend_from_slice(&vote_sigs_buf);
        let bundle = stored::encode_bundle_with_resolve_info(
            slot,
            BlockzillaGetBlockBlobEncoding::V3StoredFrames,
            &stored_frames,
            BlockzillaGetBlockBlobEncoding::V3ResolveInfo,
            Some(&resolve_bytes),
        )?;
        source.record_elapsed(
            "v6_binary_stored_frames",
            started,
            bundle.len() as u64,
            "v6_stored_frames_zero_decode",
            None,
        );
        let mut response = block_bundle_response_profiled(bundle, source.profile.as_ref())
            .map_err(|e| e.to_string())?;
        response
            .headers_mut()
            .set("X-Blockzilla-Resolution-Generation", &generation)
            .map_err(|e| e.to_string())?;
        Ok(response)
    }
}

/// Encode one verified `BZV3 v6` slot span into a framed `BZRNG1` entry:
/// `[slot: u64 LE][bundle_len: u32 LE][BlockzillaGetBlockBundleV1]`.
fn encode_v6_range_entry_from_span(
    slot: u64,
    resolution: &crate::v3_resolution::V3SlotResolutionV2Raw,
    bin_mode: BlockBinMode,
    dict_prefix_ids: u32,
    epoch_prefix: Option<&[u8]>,
    span: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    let locator = &resolution.locator;
    let frames_only_len = resolution.frames_only_len()?;
    let main_sigs_len = resolution.main_sigs_bytes()?;
    let main_end = resolution.main_end()?;
    let f0_f1a_f2 = resolution.f0_f1a_f2_len()?;
    let vote_sigs_len = (resolution.vote_sig_count as usize)
        .checked_mul(64)
        .ok_or_else(|| "BZV3RES2 vote_sigs_len overflow".to_string())?;
    let c_len = resolution.c_len as usize;
    let c_zstd_len = if c_len > 0 {
        c_len
            .checked_sub(vote_sigs_len)
            .ok_or_else(|| "BZV3RES2 vote_sig_count exceeds c_len".to_string())?
    } else {
        if vote_sigs_len != 0 {
            return Err("BZV3RES2 non-zero vote_sig_count with c_len == 0".into());
        }
        0
    };

    // Guard against emitting TowerBFT vote-lane Frame C when caller requested `consensus=true&votes=false`
    // (TowerBFT blocks have no non-vote Alpenglow consensus meta; vote Frame C requires vote pubkeys).
    let bin_mode = if bin_mode == BlockBinMode::Full
        && !resolution.include_votes
        && resolution.has_vote_lane()
    {
        BlockBinMode::NoVotes
    } else {
        bin_mode
    };
    let mut base_flags = 0u8;
    if resolution.has_vote_lane() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE;
    }
    if resolution.has_consensus_meta() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META;
    }
    if resolution.incomplete_metadata() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_INCOMPLETE_METADATA;
    }

    let emit_elided_65k = bin_mode != BlockBinMode::ConsensusOnly
        && dict_prefix_ids == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
        && resolution.prefix_limit == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT;
    let needs_worker_expand =
        bin_mode != BlockBinMode::ConsensusOnly && !emit_elided_65k && resolution.prefix_limit > 0;
    let rsv_flags_non_consensus = if resolution.has_vote_pubkeys() {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS
    } else {
        0
    } | if resolution.include_rewards {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS
    } else {
        0
    } | if emit_elided_65k {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K
    } else {
        0
    };

    let (hdr, rsv_flags, pk_raw, bh_raw, vh_raw, out_main_sigs, out_vote_sigs, peek_f0_len) =
        match bin_mode {
            BlockBinMode::ConsensusOnly => (
                blockzilla_archive_v2::V3StoredFramesV2Header {
                    slot,
                    parent_slot: locator.parent_slot,
                    block_time: resolution.block_time,
                    block_height: resolution.block_height,
                    f0_len: 0,
                    f1a_len: 0,
                    f2_len: 0,
                    f1b_len: 0,
                    f3_len: 0,
                    c_zstd_len: c_zstd_len as u32,
                    rewards_kind: resolution.rewards_kind,
                    flags: base_flags
                        | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY,
                },
                0u32,
                &[][..],
                &[][..],
                resolution.vote_hashes_raw(),
                &[][..],
                &span[c_zstd_len..],
                0usize,
            ),
            BlockBinMode::StateOnly => (
                blockzilla_archive_v2::V3StoredFramesV2Header {
                    slot,
                    parent_slot: locator.parent_slot,
                    block_time: resolution.block_time,
                    block_height: resolution.block_height,
                    f0_len: resolution.f0_len,
                    f1a_len: resolution.f1a_len,
                    f2_len: resolution.f2_len,
                    f1b_len: 0,
                    f3_len: 0,
                    c_zstd_len: 0,
                    rewards_kind: resolution.rewards_kind,
                    flags: base_flags
                        | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY,
                },
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                &[][..],
                &[][..],
                &[][..],
                resolution.f0_len as usize,
            ),
            BlockBinMode::NoVotes => (
                blockzilla_archive_v2::V3StoredFramesV2Header {
                    slot,
                    parent_slot: locator.parent_slot,
                    block_time: resolution.block_time,
                    block_height: resolution.block_height,
                    f0_len: resolution.f0_len,
                    f1a_len: resolution.f1a_len,
                    f2_len: resolution.f2_len,
                    f1b_len: resolution.f1b_len,
                    f3_len: resolution.f3_len,
                    c_zstd_len: 0,
                    rewards_kind: resolution.rewards_kind,
                    flags: base_flags
                        | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES,
                },
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                &[][..],
                &span[frames_only_len..main_end],
                &[][..],
                resolution.f0_len as usize,
            ),
            BlockBinMode::Full => (
                blockzilla_archive_v2::V3StoredFramesV2Header {
                    slot,
                    parent_slot: locator.parent_slot,
                    block_time: resolution.block_time,
                    block_height: resolution.block_height,
                    f0_len: resolution.f0_len,
                    f1a_len: resolution.f1a_len,
                    f2_len: resolution.f2_len,
                    f1b_len: resolution.f1b_len,
                    f3_len: resolution.f3_len,
                    c_zstd_len: c_zstd_len as u32,
                    rewards_kind: resolution.rewards_kind,
                    flags: base_flags,
                },
                rsv_flags_non_consensus,
                resolution.pubkeys_raw(),
                resolution.blockhashes_raw(),
                resolution.vote_hashes_raw(),
                &span[frames_only_len..main_end],
                if c_len > 0 {
                    &span[main_end + c_zstd_len..]
                } else {
                    &[][..]
                },
                resolution.f0_len as usize,
            ),
        };

    let decoded_f0 = if peek_f0_len > 0 {
        let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
            &span[..peek_f0_len],
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
        )?;
        if f0_zlen != peek_f0_len {
            return Err(format!(
                "BZV3RES2 slot {slot} f0_len differs from R2 Frame 0"
            ));
        }
        let f0 = blockzilla_archive_v2::decode_v6_frame0(&first_raw, Some(slot))?;
        resolution.verify_against_frame0_v6(&f0)?;
        Some(f0)
    } else {
        None
    };

    let expanded_pk_owned;
    let out_pk_raw: &[u8] = if needs_worker_expand {
        let f0 = decoded_f0
            .as_ref()
            .ok_or("missing decoded Frame 0 for prefix expansion")?;
        let prefix = epoch_prefix.ok_or("missing epoch 65k prefix dictionary")?;
        expanded_pk_owned = blockzilla_archive_v2::expand_v6_elided_pubkeys_raw(
            f0,
            resolution.has_vote_pubkeys(),
            resolution.include_rewards,
            resolution.prefix_limit,
            prefix,
            pk_raw,
        )?;
        &expanded_pk_owned
    } else {
        pk_raw
    };

    let (rsv_hdr, resolve_total_len) =
        blockzilla_archive_v2::encode_v3_block_resolve_info_v2_header(
            rsv_flags,
            locator.blockhash,
            locator.previous_blockhash,
            out_pk_raw.len() / 32,
            bh_raw.len() / 32,
            vh_raw.len() / 32,
            out_main_sigs.len(),
            out_vote_sigs.len(),
        )?;
    let hdr_bytes = blockzilla_archive_v2::encode_v3_stored_frames_v2_header(&hdr)?;
    let frames_payload_len = match bin_mode {
        BlockBinMode::ConsensusOnly => c_zstd_len,
        BlockBinMode::StateOnly => f0_f1a_f2,
        BlockBinMode::NoVotes => frames_only_len,
        BlockBinMode::Full => frames_only_len + c_zstd_len,
    };
    let stored_frames_total_len =
        blockzilla_archive_v2::V3_STORED_FRAMES_V2_HEADER_LEN + frames_payload_len;

    let mut bundle_prefix = Vec::with_capacity(32);
    leb(
        &mut bundle_prefix,
        u64::from(WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION),
    );
    leb(&mut bundle_prefix, slot);
    bundle_prefix.push(2u8); // V3StoredFrames
    leb(&mut bundle_prefix, stored_frames_total_len as u64);

    let mut resolve_prefix = Vec::with_capacity(16);
    resolve_prefix.push(3u8); // V3ResolveInfo
    resolve_prefix.push(1u8); // Some(resolve_info)
    leb(&mut resolve_prefix, resolve_total_len as u64);

    let bundle_len =
        bundle_prefix.len() + stored_frames_total_len + resolve_prefix.len() + resolve_total_len;
    let bundle_len_u32 =
        u32::try_from(bundle_len).map_err(|_| "range entry bundle exceeds u32".to_string())?;
    let mut out = Vec::with_capacity(12 + bundle_len);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&bundle_len_u32.to_le_bytes());
    out.extend_from_slice(&bundle_prefix);
    out.extend_from_slice(&hdr_bytes);
    match bin_mode {
        BlockBinMode::ConsensusOnly => {
            out.extend_from_slice(&span[..c_zstd_len]);
        }
        BlockBinMode::StateOnly => {
            out.extend_from_slice(&span[..f0_f1a_f2]);
        }
        BlockBinMode::NoVotes => {
            out.extend_from_slice(&span[..frames_only_len]);
        }
        BlockBinMode::Full => {
            out.extend_from_slice(&span[..frames_only_len]);
            if c_zstd_len > 0 {
                out.extend_from_slice(&span[main_end..main_end + c_zstd_len]);
            }
        }
    }
    out.extend_from_slice(&resolve_prefix);
    out.extend_from_slice(&rsv_hdr);
    out.extend_from_slice(out_pk_raw);
    out.extend_from_slice(bh_raw);
    out.extend_from_slice(vh_raw);
    out.extend_from_slice(out_main_sigs);
    out.extend_from_slice(out_vote_sigs);
    debug_assert_eq!(out.len(), 12 + bundle_len);
    let _ = main_sigs_len;
    Ok(out)
}

/// Streaming multi-slot range response (`GET /v3/range/:start/:count.bin`):
/// - Issues **1 single contiguous R2 range GET** covering all produced slots in the shard,
/// - Streams `BZRNG1\x01\x00` + per-slot verified `[slot][bundle_len][BlockzillaGetBlockBundleV1]`
///   + terminal `[u64::MAX][0u32]` with O(1 single block) peak Worker RAM!
pub(super) async fn stream_v3_range_response(
    source: &WorkerSource,
    range: crate::v3_resolution::V3SlotRangeResolutionRaw,
    bin_mode: BlockBinMode,
    dict_prefix_ids: u32,
) -> std::result::Result<Response, String> {
    use crate::v3_resolution::{
        V3_RANGE_MAX_R2_BYTES, V3_RANGE_STREAM_CONTENT_TYPE, V3_RANGE_STREAM_MAGIC,
    };
    let next_slot = range.next_slot;
    let block_count = range.entries.len();
    let cache_control = if source.profile.is_some() {
        ERROR_CACHE_CONTROL
    } else {
        BLOCK_CACHE_CONTROL
    };

    if range.entries.is_empty() {
        let mut empty = Vec::with_capacity(20);
        empty.extend_from_slice(V3_RANGE_STREAM_MAGIC);
        empty.extend_from_slice(&u64::MAX.to_le_bytes());
        empty.extend_from_slice(&0u32.to_le_bytes());
        let mut resp = Response::from_bytes(empty).map_err(|e| e.to_string())?;
        let h = resp.headers_mut();
        h.set("Content-Type", V3_RANGE_STREAM_CONTENT_TYPE)
            .map_err(|e| e.to_string())?;
        h.set("Cache-Control", cache_control)
            .map_err(|e| e.to_string())?;
        h.set("Access-Control-Allow-Origin", "*")
            .map_err(|e| e.to_string())?;
        h.set("Access-Control-Expose-Headers", "*")
            .map_err(|e| e.to_string())?;
        h.set("X-Blockzilla-Range-Next-Slot", &next_slot.to_string())
            .map_err(|e| e.to_string())?;
        h.set("X-Blockzilla-Range-Blocks", "0")
            .map_err(|e| e.to_string())?;
        h.set("X-Blockzilla-Body", "v6-range-stream")
            .map_err(|e| e.to_string())?;
        return Ok(resp);
    }

    struct PlannedSlot {
        slot: u64,
        range_offset: u64,
        range_len: usize,
        resolution: crate::v3_resolution::V3SlotResolutionV2Raw,
    }

    let first_epoch = range.entries[0].1.locator.epoch;
    let first_file = range.entries[0].1.blocks_file_name().into_owned();
    let first_blocks_id = range.entries[0].1.locator.blocks.clone();
    let mut needs_prefix_dict = false;
    let mut plans = std::collections::VecDeque::with_capacity(block_count);
    let mut min_off = u64::MAX;
    let mut max_end = 0u64;
    let mut prev_end = 0u64;

    for (slot, res) in range.entries {
        if res.locator.epoch != first_epoch
            || res.blocks_file_name().as_ref() != first_file.as_str()
            || res.locator.blocks != first_blocks_id
        {
            return Err("BZR2 range entries span multiple epochs or shards".into());
        }
        let main_end = res.main_end()?;
        let f0_f1a_f2 = res.f0_f1a_f2_len()?;
        let total_span = res.total_span_len()?;
        let base_off = res.locator.hot.compressed_offset;
        let (r_off, r_len) = match bin_mode {
            BlockBinMode::Full => (base_off, total_span),
            BlockBinMode::NoVotes => (base_off, main_end),
            BlockBinMode::StateOnly => (base_off, f0_f1a_f2),
            BlockBinMode::ConsensusOnly => (base_off + main_end as u64, res.c_len as usize),
        };
        let r_end = r_off
            .checked_add(r_len as u64)
            .ok_or("BZR2 slot R2 range overflow")?;
        if r_len > 0 {
            if prev_end > 0 && r_off < prev_end {
                return Err("BZR2 range R2 offsets are not strictly ascending".into());
            }
            min_off = min_off.min(r_off);
            max_end = max_end.max(r_end);
            prev_end = r_end;
        }
        if bin_mode != BlockBinMode::ConsensusOnly
            && dict_prefix_ids != blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
            && res.prefix_limit > 0
        {
            needs_prefix_dict = true;
        }
        plans.push_back(PlannedSlot {
            slot,
            range_offset: r_off,
            range_len: r_len,
            resolution: res,
        });
    }

    let epoch_prefix = if needs_prefix_dict {
        Some(
            stored::load_epoch_registry_prefix(source, first_epoch)
                .await?
                .ok_or_else(|| format!("missing epoch {first_epoch} 65k prefix dictionary"))?,
        )
    } else {
        None
    };

    let span_len_u64 = if max_end > min_off {
        max_end - min_off
    } else {
        0
    };
    if span_len_u64 > V3_RANGE_MAX_R2_BYTES {
        return Err("BZR2 contiguous R2 span exceeds V3_RANGE_MAX_R2_BYTES".into());
    }
    let span_len = usize::try_from(span_len_u64).map_err(|_| "R2 span length overflow")?;
    let block_path = epoch_file(&source.archive_prefix, first_epoch, &first_file);

    // On `ArchiveBackend::S3` (HTTP Range across the WAN), a single >2 MiB TCP stream suffers
    // from single-connection slow-start & BDP caps. Split >2 MiB S3 spans into up to 4 parallel
    // range GETs whose streams are drained strictly in order (still O(1 block) peak RAM!).
    let r2_streams: std::collections::VecDeque<worker::ByteStream> = if span_len == 0 {
        std::collections::VecDeque::new()
    } else if matches!(source.backend, ArchiveBackend::S3(_)) && span_len > 2 * 1024 * 1024 {
        let chunks = (span_len / (2 * 1024 * 1024)).clamp(2, 4);
        let chunk_len = span_len.div_ceil(chunks);
        let mut ranges = Vec::with_capacity(chunks);
        let mut off = min_off;
        let mut rem = span_len;
        while rem > 0 {
            let take = rem.min(chunk_len);
            ranges.push((off, take));
            off += take as u64;
            rem -= take;
        }
        let responses = future::try_join_all(
            ranges
                .into_iter()
                .map(|(o, l)| pinned_origin_response(source, &block_path, o, l, &first_blocks_id)),
        )
        .await?;
        let mut q = std::collections::VecDeque::with_capacity(responses.len());
        for mut r in responses {
            q.push_back(r.stream().map_err(|e| e.to_string())?);
        }
        q
    } else {
        let mut r2_resp =
            pinned_origin_response(source, &block_path, min_off, span_len, &first_blocks_id)
                .await?;
        let mut q = std::collections::VecDeque::with_capacity(1);
        q.push_back(r2_resp.stream().map_err(|e| e.to_string())?);
        q
    };

    struct RangeStreamState {
        r2_streams: std::collections::VecDeque<worker::ByteStream>,
        buf: Vec<u8>,
        buf_pos: usize,
        r2_cursor: u64,
        plans: std::collections::VecDeque<PlannedSlot>,
        bin_mode: BlockBinMode,
        dict_prefix_ids: u32,
        epoch_prefix: Option<Rc<[u8]>>,
        eof_sent: bool,
    }

    async fn next_r2_chunk(
        streams: &mut std::collections::VecDeque<worker::ByteStream>,
    ) -> std::result::Result<Option<Vec<u8>>, worker::Error> {
        while let Some(front) = streams.front_mut() {
            match front.next().await {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        return Ok(Some(chunk));
                    }
                }
                Some(Err(err)) => return Err(err),
                None => {
                    streams.pop_front();
                }
            }
        }
        Ok(None)
    }

    async fn read_next_slot_frame(
        st: &mut RangeStreamState,
    ) -> std::result::Result<Option<Vec<u8>>, worker::Error> {
        let Some(plan) = st.plans.pop_front() else {
            if st.eof_sent {
                return Ok(None);
            }
            st.eof_sent = true;
            let mut eof = Vec::with_capacity(12);
            eof.extend_from_slice(&u64::MAX.to_le_bytes());
            eof.extend_from_slice(&0u32.to_le_bytes());
            return Ok(Some(eof));
        };
        let span_owned: Vec<u8>;
        let span_slice: &[u8] = if plan.range_len == 0 {
            &[]
        } else {
            // 1. Skip any gap between `st.r2_cursor` and `plan.range_offset`.
            if plan.range_offset < st.r2_cursor {
                return Err(worker::Error::RustError(
                    "BZR2 R2 cursor moved past slot offset".into(),
                ));
            }
            let mut to_skip = (plan.range_offset - st.r2_cursor) as usize;
            while to_skip > 0 {
                let avail = st.buf.len() - st.buf_pos;
                if avail > 0 {
                    let take = avail.min(to_skip);
                    st.buf_pos += take;
                    st.r2_cursor += take as u64;
                    to_skip -= take;
                    if st.buf_pos == st.buf.len() {
                        st.buf.clear();
                        st.buf_pos = 0;
                    }
                    continue;
                }
                match next_r2_chunk(&mut st.r2_streams).await? {
                    Some(chunk) => {
                        if chunk.len() <= to_skip {
                            st.r2_cursor += chunk.len() as u64;
                            to_skip -= chunk.len();
                        } else {
                            st.r2_cursor += to_skip as u64;
                            st.buf.extend_from_slice(&chunk[to_skip..]);
                            to_skip = 0;
                        }
                    }
                    None => {
                        return Err(worker::Error::RustError(
                            "R2 range stream ended prematurely during gap skip".into(),
                        ));
                    }
                }
            }
            // 2. Read exact `plan.range_len` bytes for this single block.
            if st.buf_pos > 0 && (st.buf_pos >= 65_536 || st.buf_pos * 2 >= st.buf.len()) {
                st.buf.drain(..st.buf_pos);
                st.buf_pos = 0;
            }
            while st.buf.len() - st.buf_pos < plan.range_len {
                match next_r2_chunk(&mut st.r2_streams).await? {
                    Some(chunk) => st.buf.extend_from_slice(&chunk),
                    None => {
                        return Err(worker::Error::RustError(
                            "R2 range stream ended before slot end".into(),
                        ));
                    }
                }
            }
            let start = st.buf_pos;
            let end = start + plan.range_len;
            span_owned = st.buf[start..end].to_vec();
            st.buf_pos = end;
            st.r2_cursor += plan.range_len as u64;
            if st.buf_pos == st.buf.len() {
                st.buf.clear();
                st.buf_pos = 0;
            }
            &span_owned
        };
        let entry = encode_v6_range_entry_from_span(
            plan.slot,
            &plan.resolution,
            st.bin_mode,
            st.dict_prefix_ids,
            st.epoch_prefix.as_deref(),
            span_slice,
        )
        .map_err(worker::Error::RustError)?;
        Ok(Some(entry))
    }

    let mut state = RangeStreamState {
        r2_streams,
        buf: Vec::new(),
        buf_pos: 0,
        r2_cursor: if span_len > 0 { min_off } else { 0 },
        plans,
        bin_mode,
        dict_prefix_ids,
        epoch_prefix,
        eof_sent: false,
    };

    // Fail-fast on slot 0 BEFORE returning HTTP 200 headers so any R2 or F0 verification
    // error surfaces cleanly as HTTP 502 instead of a truncated HTTP 200 stream!
    let first_entry = read_next_slot_frame(&mut state)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("empty range stream")?;
    let mut head_chunk = Vec::with_capacity(V3_RANGE_STREAM_MAGIC.len() + first_entry.len());
    head_chunk.extend_from_slice(V3_RANGE_STREAM_MAGIC);
    head_chunk.extend_from_slice(&first_entry);

    let tail_stream = futures_util::stream::try_unfold(state, |mut st| async move {
        match read_next_slot_frame(&mut st).await? {
            Some(chunk) => Ok::<_, worker::Error>(Some((chunk, st))),
            None => Ok(None),
        }
    });
    let full_stream =
        futures_util::stream::once(future::ready(Ok::<Vec<u8>, worker::Error>(head_chunk)))
            .chain(tail_stream);
    let mut resp = Response::from_stream(full_stream).map_err(|e| e.to_string())?;
    let h = resp.headers_mut();
    h.set("Content-Type", V3_RANGE_STREAM_CONTENT_TYPE)
        .map_err(|e| e.to_string())?;
    h.set("Cache-Control", cache_control)
        .map_err(|e| e.to_string())?;
    h.set("Access-Control-Allow-Origin", "*")
        .map_err(|e| e.to_string())?;
    h.set("Access-Control-Expose-Headers", "*")
        .map_err(|e| e.to_string())?;
    h.set("X-Blockzilla-Range-Next-Slot", &next_slot.to_string())
        .map_err(|e| e.to_string())?;
    h.set("X-Blockzilla-Range-Blocks", &block_count.to_string())
        .map_err(|e| e.to_string())?;
    h.set("X-Blockzilla-Body", "v6-range-stream")
        .map_err(|e| e.to_string())?;
    Ok(resp)
}

async fn binary_response_from_descriptor(
    source: &WorkerSource,
    slot: u64,
    include_access: bool,
    client_parts: bool,
    locator: LocatorV1,
    resolution: Option<CheckedResolution>,
    generation: &str,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) -> std::result::Result<Response, String> {
    locator.validate(&source.archive_prefix, generation, slot)?;
    if let Some(resolution) = &resolution {
        require_matching_locator(resolution.locator_ref(), &locator)?;
    }
    if !client_parts
        && include_access
        && (locator.message_schema != 0 || locator.metadata_schema != 0)
    {
        return Err("historical streamed binary requires a client resolution index".into());
    }
    let block_path = epoch_file(
        &source.archive_prefix,
        locator.epoch,
        ARCHIVE_V2_BLOCKS_FILE,
    );
    let sig_path = epoch_file(
        &source.signatures_prefix,
        locator.epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let need_signatures = include_access || client_parts;
    let signature_len = if need_signatures {
        locator.signature_bytes()?
    } else {
        0
    };
    let sig_offset = locator.signature_offset()?;
    let (hot, sig) = future::try_join(
        pinned_native_response(
            source,
            &block_path,
            locator.hot.compressed_offset,
            locator.hot.compressed_len as usize,
            &locator.blocks,
            ctx,
            metrics,
            key,
        ),
        async {
            if signature_len == 0 {
                Ok(NativeRange {
                    response: Response::from_body(ResponseBody::Empty)
                        .map_err(|e| e.to_string())?,
                    origin: false,
                })
            } else {
                pinned_native_response(
                    source,
                    &sig_path,
                    sig_offset,
                    signature_len,
                    &locator.signatures,
                    ctx,
                    metrics,
                    key,
                )
                .await
            }
        },
    )
    .await?;
    let hot_origin = hot.origin;
    let sig_origin = sig.origin;
    let (_, hot_body) = hot.response.into_parts();
    let (_, sig_body) = sig.response.into_parts();
    let mut prefix = Vec::new();
    let mut middle = Vec::new();
    let mut trailer = Vec::new();
    let content_type;
    if client_parts {
        // V2 client-parts frame: magic, slot, hot length, signature length,
        // and resolution descriptor digest, followed by the two native bodies.
        prefix.extend_from_slice(b"BZPART2!");
        prefix.extend_from_slice(&slot.to_le_bytes());
        prefix.extend_from_slice(&(locator.hot.compressed_len as u64).to_le_bytes());
        prefix.extend_from_slice(&(signature_len as u64).to_le_bytes());
        let descriptor = wincode::config::serialize(&locator, wincode_leb128_config())
            .map_err(|e| e.to_string())?;
        prefix.extend_from_slice(&Sha256::digest(&descriptor));
        content_type = "application/vnd.blockzilla.get-block-parts.v2";
    } else {
        leb(&mut prefix, 1);
        leb(&mut prefix, slot);
        prefix.push(1);
        leb(&mut prefix, locator.hot.compressed_len as u64);
        middle.push(0);
        middle.push(u8::from(include_access));
        if include_access {
            let resolution = resolution.as_ref().ok_or("missing resolution")?;
            leb(&mut middle, resolution.access_len()? as u64);
            middle.extend_from_slice(resolution.access_prefix());
            trailer.extend_from_slice(resolution.access_suffix());
        }
        content_type = "application/vnd.blockzilla.get-block-bundle.wincode";
    }
    let parts = super::stream_parts::response_and_completion_from_parts(
        prefix,
        hot_body,
        locator.hot.compressed_len as u64,
        middle,
        sig_body,
        signature_len as u64,
        trailer,
    )
    .map_err(|e| e.to_string())?;
    let mut response = parts.response;
    add_profile_headers(response.headers(), source.profile.as_ref()).map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("Content-Type", content_type)
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("Cache-Control", BLOCK_CACHE_CONTROL)
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Body", "native-stream")
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Storage-Bytes-Mode", "streamed-completion")
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set(
            "X-Blockzilla-Origin-Expected-Bytes",
            &(u64::from(hot_origin) * u64::from(locator.hot.compressed_len)
                + u64::from(sig_origin) * signature_len as u64)
                .to_string(),
        )
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Resolution-Generation", generation)
        .map_err(|e| e.to_string())?;
    Ok(response)
}

/// A client obtains this once per block and generation, then uses its signed
/// locator to request hot+signature bytes without another resolution GET.
pub(super) async fn index_response(
    source: &WorkerSource,
    slot: u64,
) -> std::result::Result<Response, String> {
    let (resolution, bytes) = load(source, slot).await?;
    let config = source
        .resolution
        .as_ref()
        .ok_or("resolution is not configured")?;
    let token = config.token(&resolution.locator())?;
    let mut response = Response::from_bytes(bytes.to_vec()).map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set(
            "Content-Type",
            "application/vnd.blockzilla.slot-resolution.v1",
        )
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("Cache-Control", BLOCK_CACHE_CONTROL)
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Locator", &token)
        .map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("X-Blockzilla-Resolution-Generation", &config.generation)
        .map_err(|e| e.to_string())?;
    Ok(response)
}

pub(super) fn query_locator(req: &Request) -> Option<String> {
    req.url()
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == "locator")
        .map(|(_, v)| v.into_owned())
}

pub(super) async fn handle_index(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
) -> Result<Response> {
    let started = now_ms();
    let profile = request_profile(&req);
    let auth = match authenticate_api_key_with_cache_policy(
        &req,
        &env,
        allow_index_and_auth_cache(profile.as_ref()),
    )
    .await
    {
        Ok(key) => key,
        Err(RpcAuthError::Unauthorized) => return api_unauthorized_response(),
        Err(RpcAuthError::Unavailable) => {
            return json_error(
                503,
                "api_unavailable",
                "Authentication is temporarily unavailable",
            );
        }
    };
    let auth_cache_status = auth.cache_status;
    let auth_cache_tier = auth.cache_tier;
    let archive_backend = archive_backend_label(&env);
    let mut response =
        handle_authenticated_index(req, env, ctx, profile, auth.record, started).await?;
    add_auth_cache_headers(&mut response, auth_cache_status, auth_cache_tier)?;
    response
        .headers_mut()
        .set("X-Blockzilla-Archive-Backend", archive_backend)?;
    Ok(response)
}

async fn handle_authenticated_index(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
    profile: Option<ProfileHandle>,
    key: RpcApiKeyRecord,
    started: f64,
) -> Result<Response> {
    let metrics = match rpc_metrics(&env, profile.as_ref()) {
        Ok(metrics) => metrics,
        Err(response) => return Ok(response),
    };
    let slot = full_block_route_path(&req.path())
        .and_then(|p| p.strip_suffix(".resolution"))
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u64>().ok());
    let Some(slot) = slot else {
        return finish_metered_response(
            json_error(400, "invalid_slot", "Invalid resolution slot")?,
            &key,
            &metrics,
            MeteredRequest::new(
                "getBlockResolution",
                "invalid_request",
                "bypass",
                "http_binary",
                0,
                0,
            ),
            started,
            profile.as_ref(),
        );
    };
    let ctx = Rc::new(ctx);
    let generation = archive_cache_generation(&env);
    let cache_key = if profile.is_none() {
        Some(format!(
            "{}/__blockzilla-resolution-response/{generation}/{slot}",
            req.url()?.origin().ascii_serialization()
        ))
    } else {
        None
    };
    if let Some(cache_key) = &cache_key {
        if let Ok(Some(response)) = Cache::default().get(cache_key.clone(), false).await {
            let mut response = response_with_mutable_headers(response);
            response
                .headers_mut()
                .set("Cache-Control", "private, no-store")?;
            return finish_metered_response(
                response,
                &key,
                &metrics,
                MeteredRequest::new("getBlockResolution", "ok", "hit", "http_binary", 0, 0),
                started,
                profile.as_ref(),
            );
        }
    }
    let mut source = match WorkerSource::from_env(&env, profile.clone()) {
        Ok(source) => source,
        Err(err) => {
            return finish_metered_response(
                json_error(500, "config_error", &err)?,
                &key,
                &metrics,
                MeteredRequest::new(
                    "getBlockResolution",
                    "config_error",
                    "bypass",
                    "http_binary",
                    0,
                    0,
                ),
                started,
                profile.as_ref(),
            );
        }
    };
    if allow_index_and_auth_cache(profile.as_ref()) {
        source.cache = Some(ArchiveCache::new(
            req.url()?.origin().ascii_serialization(),
            generation,
            ctx.clone(),
        ));
    }
    let (mut response, outcome) = if !covered(&source, slot) {
        (
            json_error(
                404,
                "resolution_unavailable",
                "This slot has no admitted resolution object",
            )?,
            "not_found",
        )
    } else {
        match index_response(&source, slot).await {
            Ok(response) => (response, "ok"),
            Err(err) => (json_error(502, "resolution_error", &err)?, "backend_error"),
        }
    };
    let cached = if outcome == "ok" {
        cache_key.and_then(|k| response.cloned().ok().map(|r| (k, r)))
    } else {
        None
    };
    response
        .headers_mut()
        .set("Cache-Control", "private, no-store")?;
    let response = finish_metered_response(
        response,
        &key,
        &metrics,
        MeteredRequest::new(
            "getBlockResolution",
            outcome,
            if profile.is_none() { "miss" } else { "bypass" },
            "http_binary",
            0,
            source.billable_backend_reads(),
        )
        .with_storage(source.storage_metrics.snapshot()),
        started,
        profile.as_ref(),
    )?;
    if let Some((cache_key, cached)) = cached {
        ctx.wait_until(async move {
            if let Err(err) = Cache::default().put(cache_key, cached).await {
                console_error!("resolution cache write failed: {err}");
            }
        });
    }
    Ok(response)
}
