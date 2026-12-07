use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_finalized_chunks::{
    CHUNK_INDEX_FILE, CHUNK_MANIFEST_FILE, ChunkBuilder, ChunkExtrasRecord, ChunkIndexV1,
    ChunkManifestV1, EncodedChunkBlock, SealedChunk, TailBlockhash, chunk_dir_name,
    chunk_window_end, epoch_for_slot, epoch_slot_range,
};
use sha2::{Digest, Sha256};

use crate::convert;
use crate::ledger::{self, ScannedSlot};
use crate::source::SlotData;

pub(crate) fn encode_slot_data_to_chunk_block(
    block: &SlotData,
    zstd_level: i32,
) -> Result<EncodedChunkBlock> {
    let bundle = convert::encode_slot_bundle_with_level(block, zstd_level)?;
    let bundle_sha256: [u8; 32] = Sha256::digest(&bundle.bytes).into();
    let mut pubkey_counts = HashMap::new();
    convert::count_slot_pubkeys(block, &mut pubkey_counts);
    let poh = convert::poh_record(block, 1).entries;
    let shredding = convert::shredding_record(block, 1).shredding;
    let parent_slot = block
        .parent_slot
        .with_context(|| format!("slot {} is missing parent_slot", block.slot))?;
    let previous_blockhash = block
        .previous_blockhash
        .with_context(|| format!("slot {} is missing previous_blockhash", block.slot))?;

    Ok(EncodedChunkBlock {
        slot: block.slot,
        parent_slot,
        blockhash: block.blockhash,
        previous_blockhash,
        block_time: block.block_time,
        block_height: block.block_height,
        hot: bundle.hot,
        bundle_bytes: bundle.bytes,
        bundle_sha256,
        extras: ChunkExtrasRecord {
            slot: block.slot,
            poh,
            shredding,
        },
        pubkey_counts,
    })
}

pub(crate) const CONSENSUS_BLOCK_IDS_MAGIC: &[u8; 8] = b"BZCB0001";
const CONSENSUS_BLOCK_IDS_RECORD_LEN: usize = 8 + 32;

pub(crate) fn load_consensus_block_ids(path: &Path) -> Result<HashMap<u64, [u8; 32]>> {
    let bytes =
        fs::read(path).with_context(|| format!("read consensus block ids {}", path.display()))?;
    ensure!(
        bytes.len() >= CONSENSUS_BLOCK_IDS_MAGIC.len(),
        "consensus block ids {} truncated header ({} bytes)",
        path.display(),
        bytes.len()
    );
    ensure!(
        &bytes[..8] == CONSENSUS_BLOCK_IDS_MAGIC,
        "consensus block ids {} bad magic (expected BZCB0001)",
        path.display()
    );
    let payload = &bytes[8..];
    ensure!(
        payload.len() % CONSENSUS_BLOCK_IDS_RECORD_LEN == 0,
        "consensus block ids {} trailing bytes ({} payload bytes not divisible by 40)",
        path.display(),
        payload.len()
    );
    let mut ids = HashMap::with_capacity(payload.len() / CONSENSUS_BLOCK_IDS_RECORD_LEN);
    for rec in payload.chunks_exact(CONSENSUS_BLOCK_IDS_RECORD_LEN) {
        let slot = u64::from_le_bytes(rec[0..8].try_into().expect("8B slot"));
        let mut id = [0u8; 32];
        id.copy_from_slice(&rec[8..40]);
        ensure!(
            id != [0u8; 32],
            "consensus block ids {} has zero consensus_block_id for slot {slot}",
            path.display()
        );
        if let Some(prev) = ids.insert(slot, id) {
            ensure!(
                prev == id,
                "consensus block ids {} has conflicting entries for slot {slot}",
                path.display()
            );
        }
    }
    Ok(ids)
}

pub(crate) fn seal_chunks_from_ledger(
    ledger: &Path,
    output_dir: &Path,
    start_slot: u64,
    end_slot: u64,
    chunk_slots: u64,
    zstd_level: i32,
    consensus_block_ids: Option<&HashMap<u64, [u8; 32]>>,
) -> Result<Vec<SealedChunk>> {
    ensure!(
        start_slot <= end_slot,
        "start_slot {start_slot} is after end_slot {end_slot}"
    );
    convert::check_zstd_level(zstd_level)?;
    let _ = chunk_window_end(start_slot, chunk_slots)?;

    let blockstore = ledger::open_read_only(ledger)?;
    let mut sealed_chunks = Vec::new();
    let mut cursor = start_slot;

    while cursor <= end_slot {
        let epoch = epoch_for_slot(cursor);
        let (epoch_start, _) = epoch_slot_range(epoch)?;
        let win_end = chunk_window_end(cursor, chunk_slots)?.min(end_slot);
        let chunk_dir = output_dir
            .join(format!("epoch-{epoch}"))
            .join(chunk_dir_name(cursor, win_end));

        if chunk_dir.exists() {
            let existing = validate_existing_canonical_chunk(&chunk_dir, cursor, win_end)?;
            println!(
                "Skipped existing chunk epoch-{epoch} {cursor}..={win_end} (blocks={}, skips={}, forks={})",
                existing.manifest.block_count,
                existing.manifest.skip_count,
                existing.manifest.fork_count
            );
            sealed_chunks.push(existing);
        } else {
            let mut builder = ChunkBuilder::create(output_dir, cursor, win_end, zstd_level)?;
            let mut first_block: Option<(u64, Option<u64>, Option<[u8; 32]>)> = None;

            ledger::scan_range_events(&blockstore, cursor, win_end, 1, |event| match event {
                ScannedSlot::Block(block) => {
                    if first_block.is_none() {
                        first_block =
                            Some((block.slot, block.parent_slot, block.previous_blockhash));
                    }
                    let encoded = if let Some(ids) = consensus_block_ids {
                        if let Some(&authentic) = ids.get(&block.slot) {
                            let mut patched = block.clone();
                            patched.consensus_block_id = Some(authentic);
                            encode_slot_data_to_chunk_block(&patched, zstd_level)?
                        } else if !block.markers.is_empty() {
                            bail!(
                                "slot {} missing authentic consensus_block_id in --consensus-block-ids overlay",
                                block.slot
                            );
                        } else {
                            encode_slot_data_to_chunk_block(block, zstd_level)?
                        }
                    } else {
                        encode_slot_data_to_chunk_block(block, zstd_level)?
                    };
                    builder.add_block(&encoded)
                }
                ScannedSlot::Skip(slot) => builder.add_skip(slot),
                ScannedSlot::AbandonedFork(slot) => builder.add_abandoned_fork(slot),
            })?;

            if cursor == epoch_start
                && let Some((first_slot, parent_slot, prev_hash)) = first_block
            {
                let tail = match convert::read_previous_tail(&blockstore, first_slot) {
                    Ok(items) => items
                        .into_iter()
                        .map(|item| TailBlockhash {
                            slot: item.slot,
                            blockhash: bs58::encode(item.hash).into_string(),
                        })
                        .collect(),
                    Err(err) => {
                        let parent_slot = parent_slot.with_context(|| {
                            format!(
                                "read_previous_tail failed ({err:#}) and slot {first_slot} has no parent_slot"
                            )
                        })?;
                        let prev_hash = prev_hash.with_context(|| {
                            format!(
                                "read_previous_tail failed ({err:#}) and slot {first_slot} has no previous_blockhash"
                            )
                        })?;
                        vec![TailBlockhash {
                            slot: parent_slot,
                            blockhash: bs58::encode(prev_hash).into_string(),
                        }]
                    }
                };
                builder.set_previous_tail(tail);
            }

            let sealed = builder.finish()?;
            println!(
                "Sealed epoch-{epoch} chunk {cursor}..={win_end} (blocks={}, skips={}, forks={}, dir={})",
                sealed.manifest.block_count,
                sealed.manifest.skip_count,
                sealed.manifest.fork_count,
                sealed.dir.display()
            );
            sealed_chunks.push(sealed);
        }

        if win_end == u64::MAX {
            break;
        }
        cursor = win_end + 1;
    }

    Ok(sealed_chunks)
}

fn validate_existing_canonical_chunk(
    chunk_dir: &Path,
    expected_start: u64,
    expected_end: u64,
) -> Result<SealedChunk> {
    let manifest_path = chunk_dir.join(CHUNK_MANIFEST_FILE);
    let raw_manifest = fs::read(&manifest_path).with_context(|| {
        format!(
            "existing chunk {} is missing {}",
            chunk_dir.display(),
            manifest_path.display()
        )
    })?;
    let manifest: ChunkManifestV1 = serde_json::from_slice(&raw_manifest)
        .with_context(|| format!("parse {}", manifest_path.display()))?;
    manifest.validate()?;
    if manifest.start_slot != expected_start || manifest.end_slot != expected_end {
        bail!(
            "existing chunk {} manifest covers {}..={}, expected {expected_start}..={expected_end}",
            chunk_dir.display(),
            manifest.start_slot,
            manifest.end_slot
        );
    }
    if let Some(degraded) = &manifest.degraded_source {
        bail!(
            "existing chunk {} is marked degraded ({degraded}); refusing to skip",
            chunk_dir.display()
        );
    }
    let index_path = chunk_dir.join(CHUNK_INDEX_FILE);
    let index_bytes = fs::read(&index_path)
        .with_context(|| format!("read existing index {}", index_path.display()))?;
    ChunkIndexV1::decode(&index_bytes)
        .with_context(|| format!("validate existing index {}", index_path.display()))?;
    Ok(SealedChunk {
        dir: chunk_dir.to_path_buf(),
        manifest,
        index_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::test_block;
    use blockzilla_finalized_chunks::{
        CHUNK_BUNDLES_FILE, ChunkSlotKind, ChunkSource, LocalChunkSource,
    };

    #[test]
    fn encodes_slot_data_and_seals_chunk_with_skips_and_forks() {
        let dir = tempfile::tempdir().unwrap();
        let start = 432_000u64;
        let end = 432_003u64;

        let b0 = test_block(432_000, 431_999, [2; 32], [1; 32]);
        let b3 = test_block(432_003, 432_000, [3; 32], [2; 32]);

        let mut builder = ChunkBuilder::create(dir.path(), start, end, 1).unwrap();
        builder.set_previous_tail(vec![TailBlockhash {
            slot: 431_999,
            blockhash: bs58::encode([1; 32]).into_string(),
        }]);
        builder
            .add_block(&encode_slot_data_to_chunk_block(&b0, 1).unwrap())
            .unwrap();
        builder.add_skip(432_001).unwrap();
        builder.add_abandoned_fork(432_002).unwrap();
        builder
            .add_block(&encode_slot_data_to_chunk_block(&b3, 1).unwrap())
            .unwrap();
        let sealed = builder.finish().unwrap();

        assert_eq!(sealed.manifest.epoch, 1);
        assert_eq!(sealed.manifest.block_count, 2);
        assert_eq!(sealed.manifest.skip_count, 1);
        assert_eq!(sealed.manifest.fork_count, 1);
        assert!(sealed.manifest.previous_tail.is_some());
        assert!(sealed.dir.join(CHUNK_BUNDLES_FILE).is_file());

        let source = LocalChunkSource::new(dir.path());
        let listed = source.list_chunks(1).unwrap();
        assert_eq!(listed.len(), 1);
        let index = ChunkIndexV1::decode(&source.load_index(&listed[0]).unwrap()).unwrap();
        assert_eq!(
            index.lookup_slot(432_000).unwrap().kind,
            ChunkSlotKind::ProducedBlock
        );
        assert_eq!(
            index.lookup_slot(432_001).unwrap().kind,
            ChunkSlotKind::ProvenSkip
        );
        assert_eq!(
            index.lookup_slot(432_002).unwrap().kind,
            ChunkSlotKind::AbandonedFork
        );
        assert_eq!(
            index.lookup_slot(432_003).unwrap().kind,
            ChunkSlotKind::ProducedBlock
        );

        let validated =
            validate_existing_canonical_chunk(&sealed.dir, start, end).unwrap();
        assert_eq!(validated.manifest, sealed.manifest);
    }

    #[test]
    fn loads_and_validates_consensus_block_ids_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let valid_path = dir.path().join("ids.bin");
        let mut bytes = Vec::from(CONSENSUS_BLOCK_IDS_MAGIC.as_slice());
        bytes.extend_from_slice(&478_184_320u64.to_le_bytes());
        bytes.extend_from_slice(&[0x77; 32]);
        fs::write(&valid_path, &bytes).unwrap();

        let loaded = load_consensus_block_ids(&valid_path).unwrap();
        assert_eq!(loaded.get(&478_184_320), Some(&[0x77; 32]));

        let mut b = test_block(478_184_320, 478_184_319, [2; 32], [1; 32]);
        b.consensus_block_id = Some([0x11; 32]);
        let mut patched = b.clone();
        patched.consensus_block_id = loaded.get(&478_184_320).copied();
        let encoded = encode_slot_data_to_chunk_block(&patched, 1).unwrap();
        let bundle: blockzilla_archive_v2::BlockzillaGetBlockBundleV1 =
            wincode::config::deserialize(
                &encoded.bundle_bytes,
                blockzilla_primitives::wincode_leb128_config(),
            )
            .unwrap();
        let raw_hot = zstd::bulk::decompress(
            &bundle.hot_block,
            encoded.hot.uncompressed_len as usize,
        )
        .unwrap();
        let hot = blockzilla_archive_v2::deserialize_archive_v2_hot_block_blob(&raw_hot).unwrap();
        assert_eq!(hot.consensus_block_id, Some([0x77; 32]));

        let bad_magic = dir.path().join("bad-magic.bin");
        fs::write(&bad_magic, b"NOPE0001").unwrap();
        assert!(load_consensus_block_ids(&bad_magic).is_err());

        let truncated = dir.path().join("trunc.bin");
        fs::write(&truncated, &bytes[..bytes.len() - 1]).unwrap();
        assert!(load_consensus_block_ids(&truncated).is_err());

        let zero_id = dir.path().join("zero.bin");
        let mut zbytes = Vec::from(CONSENSUS_BLOCK_IDS_MAGIC.as_slice());
        zbytes.extend_from_slice(&100u64.to_le_bytes());
        zbytes.extend_from_slice(&[0u8; 32]);
        fs::write(&zero_id, zbytes).unwrap();
        assert!(load_consensus_block_ids(&zero_id).is_err());
    }
}
