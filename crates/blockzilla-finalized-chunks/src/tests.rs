use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};

use blockzilla_account_bridge_protocol::{
    ArchiveBlockPayloadV1, ArchiveEntry, ArchiveShredGroup, ArchiveTransaction, SlotChainRelation,
};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_SHREDDING_FILE, ArchiveV2HotMessagePayload, ArchiveV2HotTxRow,
    BlockzillaGetBlockBundleV1, WincodeArchiveV2PohRecord, WincodeArchiveV2ShreddingRecord,
};
use blockzilla_compact::OwnedCompactRecentBlockhash;
use blockzilla_compact_v2_reader::{
    ArchiveReader, BlockhashResolver, HashVerification, LocalRangeSource, OpenOptions,
    PreviousBlockhashTailSchema, RangeSource, TrustedGenerationIdentity,
    parse_previous_blockhash_tail,
};
use blockzilla_primitives::{CompactPubkey, WincodeLeb128FramedReader, wincode_leb128_config};
use blockzilla_solana_wire::confirmed_block::{
    InnerInstruction, InnerInstructions, ReturnData, Reward, Rewards, TokenBalance,
    TransactionError, TransactionStatusMeta, UiTokenAmount,
};
use prost::Message as ProstMessage;
use sha2::{Digest, Sha256};

use crate::{
    ChunkBuilder, ChunkCatalogBinding, ChunkCatalogLookup, ChunkCatalogReader, ChunkCatalogWriter,
    ChunkIndexV1, ChunkSlotEntry, ChunkSlotKind, ChunkStorageMode, EPOCH_ARCHIVE_FILES,
    LocalChunkSource, SLOTS_PER_EPOCH, TailBlockhash, check, compact, encode_archive_payload,
};

fn encode_short_u16(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut elem = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(elem);
            break;
        }
        elem |= 0x80;
        out.push(elem);
    }
}

fn build_legacy_tx_wire(
    sig: [u8; 64],
    keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    program_id_index: u8,
    accounts: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_short_u16(1, &mut out);
    out.extend_from_slice(&sig);
    // MessageHeader
    out.extend_from_slice(&[1, 0, 1]);
    // account_keys
    encode_short_u16(keys.len(), &mut out);
    for k in keys {
        out.extend_from_slice(k);
    }
    // recent_blockhash
    out.extend_from_slice(&recent_blockhash);
    // 1 instruction
    encode_short_u16(1, &mut out);
    out.push(program_id_index);
    encode_short_u16(accounts.len(), &mut out);
    out.extend_from_slice(accounts);
    encode_short_u16(data.len(), &mut out);
    out.extend_from_slice(data);
    out
}

fn build_v0_tx_wire(
    sig: [u8; 64],
    keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    alt_key: [u8; 32],
    writable_indexes: &[u8],
    readonly_indexes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_short_u16(1, &mut out);
    out.extend_from_slice(&sig);
    // Versioned message prefix: 0x80 | 0
    out.push(0x80);
    out.extend_from_slice(&[1, 0, 1]);
    encode_short_u16(keys.len(), &mut out);
    for k in keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(&recent_blockhash);
    // 1 instruction
    encode_short_u16(1, &mut out);
    out.push(1);
    encode_short_u16(1, &mut out);
    out.push(0);
    encode_short_u16(3, &mut out);
    out.extend_from_slice(&[7, 8, 9]);
    // 1 ALT lookup
    encode_short_u16(1, &mut out);
    out.extend_from_slice(&alt_key);
    encode_short_u16(writable_indexes.len(), &mut out);
    out.extend_from_slice(writable_indexes);
    encode_short_u16(readonly_indexes.len(), &mut out);
    out.extend_from_slice(readonly_indexes);
    out
}

fn build_v1_tx_wire(
    sig: [u8; 64],
    keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    priority_fee: u64,
    compute_unit_limit: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_short_u16(1, &mut out);
    out.extend_from_slice(&sig);
    // Versioned message prefix: 0x80 | 1
    out.push(0x81);
    // MessageHeader
    out.extend_from_slice(&[1, 0, 1]);
    // config_mask: priority_fee (0b11) | compute_unit_limit (0b100)
    let config_mask: u32 = 0b11 | 0b100;
    out.extend_from_slice(&config_mask.to_le_bytes());
    out.extend_from_slice(&recent_blockhash);
    // num_instructions = 1, num_addresses = keys.len()
    out.push(1);
    out.push(keys.len() as u8);
    for k in keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(&priority_fee.to_le_bytes());
    out.extend_from_slice(&compute_unit_limit.to_le_bytes());
    // Instruction header: program_id_index=1, num_accounts=1, data_len=4
    out.push(1);
    out.push(1);
    out.extend_from_slice(&4u16.to_le_bytes());
    // Instruction payload: accounts=[0], data=[0xde, 0xad, 0xbe, 0xef]
    out.push(0);
    out.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    out
}

fn ok_status_proto(
    fee: u64,
    mint: [u8; 32],
    owner: [u8; 32],
    program_id: [u8; 32],
    loaded_writable: Vec<Vec<u8>>,
    logs: Vec<String>,
) -> Vec<u8> {
    let meta = TransactionStatusMeta {
        err: None,
        fee,
        pre_balances: vec![10_000, 0],
        post_balances: vec![10_000 - fee, 0],
        inner_instructions: vec![InnerInstructions {
            index: 0,
            instructions: vec![InnerInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: vec![1, 2],
                stack_height: Some(2),
            }],
        }],
        inner_instructions_none: false,
        log_messages: logs,
        log_messages_none: false,
        pre_token_balances: vec![TokenBalance {
            account_index: 0,
            mint: bs58::encode(mint).into_string(),
            ui_token_amount: Some(UiTokenAmount {
                ui_amount: 1.5,
                decimals: 6,
                amount: "1500000".into(),
                ui_amount_string: "1.5".into(),
            }),
            owner: bs58::encode(owner).into_string(),
            program_id: bs58::encode(program_id).into_string(),
        }],
        post_token_balances: vec![],
        rewards: vec![],
        loaded_writable_addresses: loaded_writable,
        loaded_readonly_addresses: vec![],
        return_data: Some(ReturnData {
            program_id: program_id.to_vec(),
            data: vec![42, 43],
        }),
        return_data_none: false,
        compute_units_consumed: Some(12_345),
        cost_units: Some(20_000),
    };
    meta.encode_to_vec()
}

fn failed_status_proto(fee: u64) -> Vec<u8> {
    // Bincode-encoded Solana TransactionError::AccountNotFound (discriminant 0u32 LE)
    let err_bytes = 0u32.to_le_bytes().to_vec();
    let meta = TransactionStatusMeta {
        err: Some(TransactionError { err: err_bytes }),
        fee,
        pre_balances: vec![5_000, 0],
        post_balances: vec![5_000 - fee, 0],
        inner_instructions: vec![],
        inner_instructions_none: true,
        log_messages: vec!["Program failed".into()],
        log_messages_none: false,
        pre_token_balances: vec![],
        post_token_balances: vec![],
        rewards: vec![],
        loaded_writable_addresses: vec![],
        loaded_readonly_addresses: vec![],
        return_data: None,
        return_data_none: true,
        compute_units_consumed: Some(900),
        cost_units: None,
    };
    meta.encode_to_vec()
}

fn rewards_proto(pubkey: [u8; 32], lamports: i64) -> Vec<u8> {
    Rewards {
        rewards: vec![Reward {
            pubkey: bs58::encode(pubkey).into_string(),
            lamports,
            post_balance: 500_000,
            reward_type: 1, // Fee
            commission: String::new(),
            commission_bps: String::new(),
        }],
        num_partitions: None,
    }
    .encode_to_vec()
}

#[test]
fn chunk_index_v1_round_trip_and_o1_lookup_and_rejects_corruption() {
    let index = ChunkIndexV1 {
        epoch: 1,
        start_slot: SLOTS_PER_EPOCH,
        end_slot: SLOTS_PER_EPOCH + 3,
        bundles_len: 300,
        bundles_sha256: [0xaa; 32],
        first_block_slot: Some(SLOTS_PER_EPOCH),
        last_block_slot: Some(SLOTS_PER_EPOCH + 3),
        first_parent_slot: Some(SLOTS_PER_EPOCH - 1),
        boundary_previous_blockhash: Some([0x10; 32]),
        last_blockhash: Some([0x13; 32]),
        entries: vec![
            ChunkSlotEntry {
                kind: ChunkSlotKind::ProducedBlock,
                bundle_offset: 0,
                bundle_len: 120,
                bundle_sha256: [0x21; 32],
                parent_slot: SLOTS_PER_EPOCH - 1,
                blockhash: [0x11; 32],
                previous_blockhash: [0x10; 32],
                compressed_len: 60,
                uncompressed_len: 100,
                tx_count: 2,
                signature_count: 2,
                block_time: Some(1_700_000_001),
                block_height: Some(100),
            },
            ChunkSlotEntry::skipped(ChunkSlotKind::ProvenSkip),
            ChunkSlotEntry::skipped(ChunkSlotKind::AbandonedFork),
            ChunkSlotEntry {
                kind: ChunkSlotKind::ProducedBlock,
                bundle_offset: 120,
                bundle_len: 180,
                bundle_sha256: [0x22; 32],
                parent_slot: SLOTS_PER_EPOCH,
                blockhash: [0x13; 32],
                previous_blockhash: [0x11; 32],
                compressed_len: 90,
                uncompressed_len: 150,
                tx_count: 1,
                signature_count: 1,
                block_time: None,
                block_height: Some(101),
            },
        ],
    };

    let bytes = index.encode().expect("encode index");
    let decoded = ChunkIndexV1::decode(&bytes).expect("decode index");
    assert_eq!(decoded, index);

    // O(1) lookup checks
    assert_eq!(
        ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH - 1).unwrap(),
        None
    );
    assert_eq!(
        ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH + 4).unwrap(),
        None
    );
    let (epoch0, row0) = ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH)
        .unwrap()
        .unwrap();
    assert_eq!(epoch0, 1);
    assert_eq!(row0, index.entries[0]);

    let (_, row1) = ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH + 1)
        .unwrap()
        .unwrap();
    assert_eq!(row1.kind, ChunkSlotKind::ProvenSkip);

    let (_, row2) = ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH + 2)
        .unwrap()
        .unwrap();
    assert_eq!(row2.kind, ChunkSlotKind::AbandonedFork);

    let (_, row3) = ChunkIndexV1::lookup_in_bytes(&bytes, SLOTS_PER_EPOCH + 3)
        .unwrap()
        .unwrap();
    assert_eq!(row3.bundle_offset, 120);
    assert_eq!(row3.block_time, None);
    assert_eq!(row3.block_height, Some(101));

    // Reject bad magic and truncation.
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xff;
    assert!(ChunkIndexV1::decode(&bad_magic).is_err());
    assert!(ChunkIndexV1::lookup_in_bytes(&bad_magic, SLOTS_PER_EPOCH).is_err());
    assert!(ChunkIndexV1::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn encode_archive_payload_handles_legacy_v0_v1_failed_tx_and_metadata() {
    let fee_payer = [0x01; 32];
    let prog_a = [0x02; 32];
    let alt_key = [0x03; 32];
    let loaded_w = [0x04; 32];
    let mint = [0x05; 32];
    let owner = [0x06; 32];
    let token_prog = [0x07; 32];
    let reward_key = [0x08; 32];

    let prev_bh = [0x30; 32];
    let bh = [0x31; 32];

    let tx0 = build_legacy_tx_wire(
        [0xa0; 64],
        &[fee_payer, prog_a],
        prev_bh,
        1,
        &[0],
        &[1, 2, 3],
    );
    let tx1 = build_v0_tx_wire(
        [0xa1; 64],
        &[fee_payer, prog_a],
        prev_bh,
        alt_key,
        &[0],
        &[],
    );
    let tx2 = build_v1_tx_wire([0xa2; 64], &[fee_payer, prog_a], prev_bh, 77_000, 150_000);

    let payload = ArchiveBlockPayloadV1 {
        slot: SLOTS_PER_EPOCH,
        parent_slot: SLOTS_PER_EPOCH - 1,
        blockhash: bh,
        previous_blockhash: prev_bh,
        block_time: Some(1_700_000_000),
        block_height: Some(500),
        consensus_block_id: [0x99; 32],
        markers: vec![vec![1, 2, 3, 4]],
        rewards_proto: rewards_proto(reward_key, 5_000),
        entries: vec![
            ArchiveEntry {
                num_hashes: 10,
                hash: [0x41; 32],
                tx_count: 2,
                signature_count: 2,
            },
            ArchiveEntry {
                num_hashes: 12,
                hash: bh,
                tx_count: 1,
                signature_count: 1,
            },
        ],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 2,
            shred_end_idx: 5,
        }],
        transactions: vec![
            ArchiveTransaction {
                wire_bytes: tx0,
                status_proto: ok_status_proto(
                    5_000,
                    mint,
                    owner,
                    token_prog,
                    vec![],
                    vec![format!(
                        "Program {} invoke [1]",
                        bs58::encode(prog_a).into_string()
                    )],
                ),
            },
            ArchiveTransaction {
                wire_bytes: tx1,
                status_proto: ok_status_proto(
                    5_000,
                    mint,
                    owner,
                    token_prog,
                    vec![loaded_w.to_vec()],
                    vec!["Program log: ok".into()],
                ),
            },
            ArchiveTransaction {
                wire_bytes: tx2,
                status_proto: failed_status_proto(5_000),
            },
        ],
    };

    let encoded = encode_archive_payload(&payload, 1).expect("encode archive payload");
    assert_eq!(encoded.slot, SLOTS_PER_EPOCH);
    assert_eq!(encoded.hot.tx_count, 3);
    assert_eq!(encoded.hot.signature_count, 3);
    let actual_sha: [u8; 32] = Sha256::digest(&encoded.bundle_bytes).into();
    assert_eq!(actual_sha, encoded.bundle_sha256);

    // Pubkey frequency counts match message + ALT + loaded + token balances + return_data.
    assert_eq!(encoded.pubkey_counts.get(&fee_payer), Some(&3));
    assert_eq!(encoded.pubkey_counts.get(&prog_a), Some(&3));
    assert_eq!(encoded.pubkey_counts.get(&alt_key), Some(&1));
    assert_eq!(encoded.pubkey_counts.get(&loaded_w), Some(&1));
    assert_eq!(encoded.pubkey_counts.get(&mint), Some(&2));
    assert_eq!(encoded.pubkey_counts.get(&owner), Some(&2));
    // token_prog counted twice in pre_token_balances + twice in return_data = 4.
    assert_eq!(encoded.pubkey_counts.get(&token_prog), Some(&4));
    // Block-level rewards are NOT counted in registry-eligible counts (matches ledger-archive).
    assert_eq!(encoded.pubkey_counts.get(&reward_key), None);

    // Bundle deserializes cleanly as BlockzillaGetBlockBundleV1.
    let bundle: BlockzillaGetBlockBundleV1 =
        wincode::config::deserialize(&encoded.bundle_bytes, wincode_leb128_config())
            .expect("decode bundle");
    assert_eq!(bundle.version, 1);
    assert_eq!(bundle.slot, SLOTS_PER_EPOCH);
    assert!(bundle.block_access.is_some());
    assert_eq!(encoded.extras.poh.len(), 2);
    assert_eq!(encoded.extras.shredding.len(), 1);
}

#[test]
fn chunk_catalog_round_trip_r2_and_local_and_security_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let chunks_root = dir.path().join("chunks");
    let catalog_path = dir.path().join("catalog.sqlite");

    let key_a = [0x11; 32];
    let key_b = [0x12; 32];
    let bh_prev = [0x50; 32];
    let bh0 = [0x51; 32];
    let bh2 = [0x52; 32];

    let b0 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: SLOTS_PER_EPOCH,
            parent_slot: SLOTS_PER_EPOCH - 1,
            blockhash: bh0,
            previous_blockhash: bh_prev,
            block_time: Some(1_700_000_010),
            block_height: Some(10),
            consensus_block_id: [0x61; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 5,
                hash: bh0,
                tx_count: 1,
                signature_count: 1,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 1,
            }],
            transactions: vec![ArchiveTransaction {
                wire_bytes: build_legacy_tx_wire(
                    [0xb0; 64],
                    &[key_a, key_b],
                    bh_prev,
                    1,
                    &[0],
                    &[1],
                ),
                status_proto: failed_status_proto(5_000),
            }],
        },
        1,
    )
    .unwrap();

    let b2 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: SLOTS_PER_EPOCH + 2,
            parent_slot: SLOTS_PER_EPOCH,
            blockhash: bh2,
            previous_blockhash: bh0,
            block_time: Some(1_700_000_012),
            block_height: Some(11),
            consensus_block_id: [0x62; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 5,
                hash: bh2,
                tx_count: 0,
                signature_count: 0,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 1,
            }],
            transactions: vec![],
        },
        1,
    )
    .unwrap();

    let mut builder =
        ChunkBuilder::create_default(&chunks_root, SLOTS_PER_EPOCH, SLOTS_PER_EPOCH + 3).unwrap();
    builder.add_block(&b0).unwrap();
    builder.add_skip(SLOTS_PER_EPOCH + 1).unwrap();
    builder.add_block(&b2).unwrap();
    builder.add_abandoned_fork(SLOTS_PER_EPOCH + 3).unwrap();
    let sealed = builder.finish().unwrap();

    let binding = ChunkCatalogBinding {
        version: 1,
        generation: "mainnet-gen-1".into(),
        prefix: "finalized-chunks/mainnet".into(),
    };
    let mut writer = ChunkCatalogWriter::open_or_create(&catalog_path, binding.clone()).unwrap();
    let local_bundles_path = sealed
        .dir
        .join(crate::CHUNK_BUNDLES_FILE)
        .canonicalize()
        .unwrap();
    writer
        .register_chunk(
            &sealed.manifest,
            &sealed.index_bytes,
            ChunkStorageMode::Local,
            local_bundles_path.to_str().unwrap(),
            None,
        )
        .unwrap();
    assert_eq!(
        writer.highest_sealed_slot().unwrap(),
        Some(SLOTS_PER_EPOCH + 3)
    );

    let canonical_catalog = catalog_path.canonicalize().unwrap();

    // Lookup produced block in Local mode and verify pread range + SHA-256.
    let lookup0 = ChunkCatalogReader::lookup(
        &canonical_catalog,
        &binding.generation,
        &binding.prefix,
        SLOTS_PER_EPOCH,
    )
    .unwrap()
    .unwrap();
    match lookup0 {
        ChunkCatalogLookup::ProducedBlock {
            storage_mode,
            bundles_location,
            entry,
            ..
        } => {
            assert_eq!(storage_mode, ChunkStorageMode::Local);
            let mut file = File::open(&bundles_location).unwrap();
            file.seek(SeekFrom::Start(entry.bundle_offset)).unwrap();
            let mut slice = vec![0u8; entry.bundle_len as usize];
            file.read_exact(&mut slice).unwrap();
            assert_eq!(slice, b0.bundle_bytes);
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(&slice)),
                entry.bundle_sha256
            );
        }
        other => panic!("expected ProducedBlock, got {other:?}"),
    }

    // Lookup ProvenSkip & AbandonedFork.
    assert_eq!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            &binding.generation,
            &binding.prefix,
            SLOTS_PER_EPOCH + 1,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::Skipped {
            epoch: 1,
            kind: ChunkSlotKind::ProvenSkip,
        })
    );
    assert_eq!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            &binding.generation,
            &binding.prefix,
            SLOTS_PER_EPOCH + 3,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::Skipped {
            epoch: 1,
            kind: ChunkSlotKind::AbandonedFork,
        })
    );

    // Idempotent promotion to R2 storage mode.
    let r2_key = format!(
        "{}/epoch-1/{}/{}",
        binding.prefix,
        crate::chunk_dir_name(SLOTS_PER_EPOCH, SLOTS_PER_EPOCH + 3),
        crate::CHUNK_BUNDLES_FILE
    );
    writer
        .register_chunk(
            &sealed.manifest,
            &sealed.index_bytes,
            ChunkStorageMode::R2,
            &r2_key,
            Some("\"etag-abc123\""),
        )
        .unwrap();

    let lookup2 = ChunkCatalogReader::lookup(
        &canonical_catalog,
        &binding.generation,
        &binding.prefix,
        SLOTS_PER_EPOCH + 2,
    )
    .unwrap()
    .unwrap();
    match lookup2 {
        ChunkCatalogLookup::ProducedBlock {
            storage_mode,
            bundles_location,
            bundles_etag,
            entry,
            ..
        } => {
            assert_eq!(storage_mode, ChunkStorageMode::R2);
            assert_eq!(bundles_location, r2_key);
            assert_eq!(bundles_etag.as_deref(), Some("\"etag-abc123\""));
            assert_eq!(entry.bundle_len as usize, b2.bundle_bytes.len());
        }
        other => panic!("expected ProducedBlock, got {other:?}"),
    }

    // Wrong generation fails closed.
    assert!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            "wrong-gen",
            &binding.prefix,
            SLOTS_PER_EPOCH,
        )
        .is_err()
    );

    // Overlapping chunk with different bounds is rejected.
    let mut overlap_builder =
        ChunkBuilder::create_default(&chunks_root, SLOTS_PER_EPOCH + 2, SLOTS_PER_EPOCH + 4)
            .unwrap();
    overlap_builder.add_skip(SLOTS_PER_EPOCH + 2).unwrap();
    overlap_builder.add_skip(SLOTS_PER_EPOCH + 3).unwrap();
    overlap_builder.add_skip(SLOTS_PER_EPOCH + 4).unwrap();
    let overlap_sealed = overlap_builder.finish().unwrap();
    assert!(
        writer
            .register_chunk(
                &overlap_sealed.manifest,
                &overlap_sealed.index_bytes,
                ChunkStorageMode::Local,
                overlap_sealed
                    .dir
                    .join(crate::CHUNK_BUNDLES_FILE)
                    .canonicalize()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                None,
            )
            .is_err()
    );

    // remove_epoch removes all rows for epoch 1.
    assert_eq!(writer.remove_epoch(1).unwrap(), 1);
    assert_eq!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            &binding.generation,
            &binding.prefix,
            SLOTS_PER_EPOCH,
        )
        .unwrap(),
        None
    );
}

#[test]
fn end_to_end_multi_chunk_streaming_compaction_matches_compact_v2_reader() {
    let dir = tempfile::tempdir().unwrap();
    let chunks_root = dir.path().join("finalized-chunks");
    let archive_out = dir.path().join("epoch-1-archive");

    let hot_key = [0x10; 32]; // Appears in every tx across both chunks -> highest frequency!
    let cold_key = [0x20; 32];
    let alt_key = [0x30; 32];
    let loaded_w = [0x40; 32];
    let mint = [0x50; 32];
    let owner = [0x51; 32];
    let token_prog = [0x52; 32];
    let reward_key = [0x60; 32];

    let tail_bh_older = [0x70; 32];
    let tail_bh_parent = [0x71; 32];
    let bh_0 = [0x72; 32];
    let bh_2 = [0x73; 32];
    let bh_4 = [0x74; 32];
    let bh_7 = [0x75; 32];
    let durable_nonce = [0xee; 32]; // Not in rolling window -> stays Nonce

    let s0 = SLOTS_PER_EPOCH; // 432_000

    // Chunk 1: [s0 ..= s0 + 3]
    // s0: Legacy (recent_blockhash = tail_bh_parent -> Id(-1)) + V0 (recent_blockhash = tail_bh_older -> Id(-2))
    let b0 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0,
            parent_slot: s0 - 1,
            blockhash: bh_0,
            previous_blockhash: tail_bh_parent,
            block_time: Some(1_700_000_100),
            block_height: Some(1_000),
            consensus_block_id: [0x80; 32],
            markers: vec![vec![9, 9, 9]],
            rewards_proto: rewards_proto(reward_key, 2_500),
            entries: vec![ArchiveEntry {
                num_hashes: 3,
                hash: bh_0,
                tx_count: 2,
                signature_count: 2,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 4,
            }],
            transactions: vec![
                ArchiveTransaction {
                    wire_bytes: build_legacy_tx_wire(
                        [0xc0; 64],
                        &[hot_key, cold_key],
                        tail_bh_parent,
                        1,
                        &[0],
                        &[11, 22],
                    ),
                    status_proto: ok_status_proto(
                        5_000,
                        mint,
                        owner,
                        token_prog,
                        vec![],
                        vec!["Program log: hello".into()],
                    ),
                },
                ArchiveTransaction {
                    wire_bytes: build_v0_tx_wire(
                        [0xc1; 64],
                        &[hot_key, cold_key],
                        tail_bh_older,
                        alt_key,
                        &[0],
                        &[],
                    ),
                    status_proto: ok_status_proto(
                        5_000,
                        mint,
                        owner,
                        token_prog,
                        vec![loaded_w.to_vec()],
                        vec![],
                    ),
                },
            ],
        },
        1,
    )
    .unwrap();

    // s0 + 2: V1 failed tx referencing bh_0 -> Id(0)
    let b2 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0 + 2,
            parent_slot: s0,
            blockhash: bh_2,
            previous_blockhash: bh_0,
            block_time: Some(1_700_000_102),
            block_height: Some(1_001),
            consensus_block_id: [0x82; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 4,
                hash: bh_2,
                tx_count: 1,
                signature_count: 1,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 2,
            }],
            transactions: vec![ArchiveTransaction {
                wire_bytes: build_v1_tx_wire(
                    [0xc2; 64],
                    &[hot_key, cold_key],
                    bh_0,
                    50_000,
                    100_000,
                ),
                status_proto: failed_status_proto(5_000),
            }],
        },
        1,
    )
    .unwrap();

    let mut chunk1 = ChunkBuilder::create_default(&chunks_root, s0, s0 + 3).unwrap();
    chunk1.set_previous_tail(vec![
        TailBlockhash {
            slot: s0 - 2,
            blockhash: bs58::encode(tail_bh_older).into_string(),
        },
        TailBlockhash {
            slot: s0 - 1,
            blockhash: bs58::encode(tail_bh_parent).into_string(),
        },
    ]);
    chunk1.add_block(&b0).unwrap();
    chunk1.add_skip(s0 + 1).unwrap();
    chunk1.add_block(&b2).unwrap();
    chunk1.add_abandoned_fork(s0 + 3).unwrap();
    chunk1.finish().unwrap();

    // Chunk 2: [s0 + 4 ..= s0 + 7]
    // s0 + 4: Legacy tx using durable_nonce -> stays Nonce!
    let b4 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0 + 4,
            parent_slot: s0 + 2,
            blockhash: bh_4,
            previous_blockhash: bh_2,
            block_time: Some(1_700_000_104),
            block_height: Some(1_002),
            consensus_block_id: [0x84; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 6,
                hash: bh_4,
                tx_count: 1,
                signature_count: 1,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 3,
            }],
            transactions: vec![ArchiveTransaction {
                wire_bytes: build_legacy_tx_wire(
                    [0xc4; 64],
                    &[hot_key, hot_key],
                    durable_nonce,
                    1,
                    &[0],
                    &[99],
                ),
                status_proto: failed_status_proto(5_000),
            }],
        },
        1,
    )
    .unwrap();

    // s0 + 7: Legacy tx referencing bh_4 -> Id(2)
    let b7 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0 + 7,
            parent_slot: s0 + 4,
            blockhash: bh_7,
            previous_blockhash: bh_4,
            block_time: Some(1_700_000_107),
            block_height: Some(1_003),
            consensus_block_id: [0x87; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 7,
                hash: bh_7,
                tx_count: 1,
                signature_count: 1,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 2,
            }],
            transactions: vec![ArchiveTransaction {
                wire_bytes: build_legacy_tx_wire(
                    [0xc7; 64],
                    &[hot_key, hot_key],
                    bh_4,
                    1,
                    &[0],
                    &[100],
                ),
                status_proto: failed_status_proto(5_000),
            }],
        },
        1,
    )
    .unwrap();

    let mut chunk2 = ChunkBuilder::create_default(&chunks_root, s0 + 4, s0 + 7).unwrap();
    chunk2.add_block(&b4).unwrap();
    chunk2.add_skip(s0 + 5).unwrap();
    chunk2.add_skip(s0 + 6).unwrap();
    chunk2.add_block(&b7).unwrap();
    chunk2.finish().unwrap();

    // Run single-pass streaming compaction across both chunks!
    let source = LocalChunkSource::new(&chunks_root);
    let report = compact::compact_range_from_chunks(&source, 1, s0, s0 + 7, &archive_out, 1, None)
        .expect("streaming compaction from chunks");
    assert_eq!(report.chunks_processed, 2);
    assert_eq!(report.blocks, 4);
    assert_eq!(report.skips, 3);
    assert_eq!(report.forks, 1);
    assert_eq!(report.transactions, 5);
    assert_eq!(report.entries, 4);
    assert_eq!(report.rewards, 1);
    assert_eq!(report.nonce_recent_blockhashes, 1);
    assert_eq!(report.first_block_slot, s0);
    assert_eq!(report.last_block_slot, s0 + 7);
    assert_eq!(report.boundary_hash, tail_bh_parent);

    // Every one of the 13 Compact V2 files must exist.
    for file in EPOCH_ARCHIVE_FILES {
        assert!(
            archive_out.join(file).is_file(),
            "missing Compact V2 file {file}"
        );
    }

    // Open the output archive with the real production Compact V2 reader!
    let reader = ArchiveReader::open_trusted(
        LocalRangeSource::new(&archive_out),
        TrustedGenerationIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch: 1,
            generation_id: "chunk-compaction-test".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        },
    )
    .expect("ArchiveReader::open_trusted on compacted chunks");

    assert_eq!(reader.index().rows.len(), 4);
    assert_eq!(reader.metadata_footer().blocks, 4);
    assert_eq!(reader.metadata_footer().transactions, 5);
    assert_eq!(reader.metadata_footer().entries, 4);
    assert_eq!(reader.metadata_footer().rewards, 1);
    assert_eq!(reader.metadata_footer().nonce_recent_blockhashes, 1);

    // hot_key was counted 7 times (highest), so it must get ID 2 (ID 1 is ComputeBudget111... when absent).
    let hot_id = reader
        .compile_pubkey_filter([hot_key])
        .unwrap()
        .registry_id_for(&hot_key)
        .expect("hot_key in registry");
    let cold_id = reader
        .compile_pubkey_filter([cold_key])
        .unwrap()
        .registry_id_for(&cold_key)
        .expect("cold_key in registry");
    assert!(
        hot_id < cold_id,
        "hot_key ({hot_id}) must sort ahead of cold_key ({cold_id})"
    );

    // Verify BlockhashResolver resolves all 4 epoch blockhashes + both previous-tail blockhashes!
    let bh_reg_bytes = reader
        .source()
        .read_all_bounded(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, 1024 * 1024)
        .unwrap();
    let tail_reg_bytes = reader
        .source()
        .read_all_bounded(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, 1024 * 1024)
        .unwrap();
    let parsed_tail = parse_previous_blockhash_tail(
        &tail_reg_bytes,
        PreviousBlockhashTailSchema::CurrentHashAndSlot,
    )
    .unwrap();
    let bh_resolver = BlockhashResolver::from_bytes(&bh_reg_bytes, parsed_tail).unwrap();
    assert_eq!(bh_resolver.resolve(-2).unwrap(), tail_bh_older);
    assert_eq!(bh_resolver.resolve(-1).unwrap(), tail_bh_parent);
    assert_eq!(bh_resolver.resolve(0).unwrap(), bh_0);
    assert_eq!(bh_resolver.resolve(1).unwrap(), bh_2);
    assert_eq!(bh_resolver.resolve(2).unwrap(), bh_4);
    assert_eq!(bh_resolver.resolve(3).unwrap(), bh_7);

    // Block 0 (slot s0): Legacy (Id(-1)) + V0 (Id(-2)), rewards, markers, signatures.
    let dec0 = reader.read_block(0).unwrap();
    assert_eq!(dec0.block.header.slot, s0);
    assert_eq!(dec0.block.header.blockhash_id, 0);
    assert_eq!(dec0.block.header.previous_blockhash_id, 0);
    assert_eq!(dec0.block.consensus_block_id, Some([0x80; 32]));
    assert_eq!(dec0.block.block_markers, vec![vec![9, 9, 9]]);
    let rewards0 = dec0.block.header.rewards.as_ref().unwrap();
    assert_eq!(rewards0.decoded.len(), 1);
    assert_eq!(
        reader.resolve_pubkey(&rewards0.decoded[0].pubkey).unwrap(),
        reward_key
    );

    let tx0_row: ArchiveV2HotTxRow = dec0.block.tx_rows[0];
    let msg0 = reader
        .decode_message(
            &dec0.block.message_bytes[tx0_row.message_offset as usize
                ..(tx0_row.message_offset + tx0_row.message_len) as usize],
        )
        .unwrap();
    match msg0 {
        ArchiveV2HotMessagePayload::Legacy(m) => {
            assert!(matches!(
                m.recent_blockhash,
                OwnedCompactRecentBlockhash::Id(-1)
            ));
            assert_eq!(m.account_keys[0], CompactPubkey::Id(hot_id));
            assert_eq!(reader.resolve_pubkey(&m.account_keys[1]).unwrap(), cold_key);
        }
        other => panic!("expected Legacy message, got {other:?}"),
    }
    let meta0 = reader
        .decode_metadata(
            &dec0.block.metadata_bytes[tx0_row.metadata_offset as usize
                ..(tx0_row.metadata_offset + tx0_row.metadata_len) as usize],
        )
        .unwrap();
    assert!(meta0.err.is_none());
    assert_eq!(meta0.fee, 5_000);
    assert_eq!(meta0.pre_token_balances.len(), 1);
    assert_eq!(
        reader
            .resolve_pubkey(meta0.pre_token_balances[0].mint.as_ref().unwrap())
            .unwrap(),
        mint
    );
    assert_eq!(
        reader
            .resolve_pubkey(&meta0.return_data.as_ref().unwrap().program_id)
            .unwrap(),
        token_prog
    );
    assert_eq!(reader.read_signature_ordinal(0).unwrap(), [0xc0; 64]);
    assert_eq!(reader.read_signature_ordinal(1).unwrap(), [0xc1; 64]);

    let tx1_row = dec0.block.tx_rows[1];
    let msg1 = reader
        .decode_message(
            &dec0.block.message_bytes[tx1_row.message_offset as usize
                ..(tx1_row.message_offset + tx1_row.message_len) as usize],
        )
        .unwrap();
    match msg1 {
        ArchiveV2HotMessagePayload::V0(m) => {
            assert!(matches!(
                m.recent_blockhash,
                OwnedCompactRecentBlockhash::Id(-2)
            ));
            assert_eq!(
                reader
                    .resolve_pubkey(&m.address_table_lookups[0].account_key)
                    .unwrap(),
                alt_key
            );
        }
        other => panic!("expected V0 message, got {other:?}"),
    }

    // Block 1 (slot s0 + 2): V1 failed tx referencing bh_0 -> Id(0)!
    let dec1 = reader.read_block(1).unwrap();
    assert_eq!(dec1.block.header.slot, s0 + 2);
    assert_eq!(dec1.block.header.blockhash_id, 1);
    assert_eq!(dec1.block.header.previous_blockhash_id, 0);
    let tx2_row = dec1.block.tx_rows[0];
    let msg2 = reader
        .decode_message(
            &dec1.block.message_bytes[tx2_row.message_offset as usize
                ..(tx2_row.message_offset + tx2_row.message_len) as usize],
        )
        .unwrap();
    match msg2 {
        ArchiveV2HotMessagePayload::V1(m) => {
            assert!(matches!(
                m.recent_blockhash,
                OwnedCompactRecentBlockhash::Id(0)
            ));
            assert_eq!(m.config.priority_fee, Some(50_000));
            assert_eq!(m.config.compute_unit_limit, Some(100_000));
            assert_eq!(reader.resolve_pubkey(&m.account_keys[0]).unwrap(), hot_key);
        }
        other => panic!("expected V1 message, got {other:?}"),
    }
    let meta2 = reader
        .decode_metadata(
            &dec1.block.metadata_bytes[tx2_row.metadata_offset as usize
                ..(tx2_row.metadata_offset + tx2_row.metadata_len) as usize],
        )
        .unwrap();
    assert!(meta2.err.is_some());

    // Block 2 (slot s0 + 4): durable_nonce stays Nonce!
    let dec2 = reader.read_block(2).unwrap();
    let tx3_row = dec2.block.tx_rows[0];
    let msg3 = reader
        .decode_message(
            &dec2.block.message_bytes[tx3_row.message_offset as usize
                ..(tx3_row.message_offset + tx3_row.message_len) as usize],
        )
        .unwrap();
    match msg3 {
        ArchiveV2HotMessagePayload::Legacy(m) => {
            assert!(matches!(
                m.recent_blockhash,
                OwnedCompactRecentBlockhash::Nonce(h) if h == durable_nonce
            ));
        }
        other => panic!("expected Legacy message, got {other:?}"),
    }

    // Block 3 (slot s0 + 7): recent_blockhash bh_4 -> Id(2)!
    let dec3 = reader.read_block(3).unwrap();
    let tx4_row = dec3.block.tx_rows[0];
    let msg4 = reader
        .decode_message(
            &dec3.block.message_bytes[tx4_row.message_offset as usize
                ..(tx4_row.message_offset + tx4_row.message_len) as usize],
        )
        .unwrap();
    match msg4 {
        ArchiveV2HotMessagePayload::Legacy(m) => {
            assert!(matches!(
                m.recent_blockhash,
                OwnedCompactRecentBlockhash::Id(2)
            ));
        }
        other => panic!("expected Legacy message, got {other:?}"),
    }

    // Verify PoH and shredding sidecars match all 4 blocks.
    let mut poh_reader = WincodeLeb128FramedReader::new(
        fs::File::open(archive_out.join(ARCHIVE_V2_POH_FILE)).unwrap(),
    );
    let mut poh_slots = Vec::new();
    while let Some((_, rec)) = poh_reader.read::<WincodeArchiveV2PohRecord>().unwrap() {
        poh_slots.push((rec.block_id, rec.slot, rec.entries.len()));
    }
    assert_eq!(
        poh_slots,
        vec![(0, s0, 1), (1, s0 + 2, 1), (2, s0 + 4, 1), (3, s0 + 7, 1)]
    );

    let mut shred_reader = WincodeLeb128FramedReader::new(
        fs::File::open(archive_out.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap(),
    );
    let mut shred_slots = Vec::new();
    while let Some((_, rec)) = shred_reader
        .read::<WincodeArchiveV2ShreddingRecord>()
        .unwrap()
    {
        shred_slots.push((rec.block_id, rec.slot, rec.shredding.len()));
    }
    assert_eq!(
        shred_slots,
        vec![(0, s0, 1), (1, s0 + 2, 1), (2, s0 + 4, 1), (3, s0 + 7, 1)]
    );
}

#[test]
fn alpenglow_check_rules_cover_skips_and_abandoned_forks() {
    // No carrier footer -> falls back to parent-chain check.
    assert!(check::hole_uses_parent_chain(100, None).unwrap());
    check::classify_hole(
        100,
        None,
        Some(SlotChainRelation::JumpsOver { next_root: 101 }),
    )
    .unwrap();
    assert!(
        check::classify_hole(
            100,
            None,
            Some(SlotChainRelation::DescendsFrom { next_root: 101 }),
        )
        .is_err()
    );
    assert!(
        check::classify_hole(
            100,
            None,
            Some(SlotChainRelation::NextRootIncomplete { next_root: 101 }),
        )
        .is_err()
    );
    assert!(check::classify_hole(100, None, None).is_err());

    // Abandoned fork checks.
    check::classify_abandoned_fork(100, SlotChainRelation::JumpsOver { next_root: 101 }, None)
        .unwrap();
    assert!(
        check::classify_abandoned_fork(
            100,
            SlotChainRelation::DescendsFrom { next_root: 101 },
            None,
        )
        .is_err()
    );
    assert!(
        check::classify_abandoned_fork(
            100,
            SlotChainRelation::NextRootIncomplete { next_root: 101 },
            None,
        )
        .is_err()
    );
}

#[test]
fn compaction_refuses_rpc_only_degraded_chunks_until_replaced_by_car() {
    let dir = tempfile::tempdir().unwrap();
    let chunks_root = dir.path().join("chunks");
    let archive_out = dir.path().join("archive");
    let s0 = SLOTS_PER_EPOCH;

    let bh_prev = [0x10; 32];
    let bh0 = [0x11; 32];
    let b0 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0,
            parent_slot: s0 - 1,
            blockhash: bh0,
            previous_blockhash: bh_prev,
            block_time: Some(1_700_000_000),
            block_height: Some(1),
            consensus_block_id: [0; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![],
            shredding: vec![],
            transactions: vec![],
        },
        1,
    )
    .unwrap();

    let mut builder = ChunkBuilder::create_default(&chunks_root, s0, s0 + 1).unwrap();
    builder.set_degraded_source(crate::DEGRADED_SOURCE_RPC_ONLY);
    builder.add_block(&b0).unwrap();
    builder.add_skip(s0 + 1).unwrap();
    let sealed = builder.finish().unwrap();
    assert_eq!(
        sealed.manifest.degraded_source.as_deref(),
        Some(crate::DEGRADED_SOURCE_RPC_ONLY)
    );

    let source = LocalChunkSource::new(&chunks_root);
    let err = compact::compact_range_from_chunks(&source, 1, s0, s0 + 1, &archive_out, 1, None)
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains(crate::DEGRADED_SOURCE_RPC_ONLY) && msg.contains("CAR"),
        "unexpected error: {msg}"
    );
}

#[test]
fn chunk_window_end_snaps_mid_epoch_restarts_back_to_canonical_grid() {
    let epoch_start = SLOTS_PER_EPOCH * 10;
    let epoch_end = epoch_start + SLOTS_PER_EPOCH - 1;
    let chunk_slots = 4_096;

    // Aligned start stays on the exact canonical grid.
    assert_eq!(
        crate::chunk_window_end(epoch_start, chunk_slots).unwrap(),
        epoch_start + 4_095
    );
    assert_eq!(
        crate::chunk_window_end(epoch_start + 4_096, chunk_slots).unwrap(),
        epoch_start + 8_191
    );

    // Mid-chunk restart at offset 500 produces one partial window ending at 4095,
    // and the very next chunk snaps cleanly onto the exact canonical grid [4096..=8191].
    let partial_end = crate::chunk_window_end(epoch_start + 500, chunk_slots).unwrap();
    assert_eq!(partial_end, epoch_start + 4_095);
    assert_eq!(
        crate::chunk_window_end(partial_end + 1, chunk_slots).unwrap(),
        epoch_start + 8_191
    );

    // Final window of epoch clamps cleanly to epoch_end.
    assert_eq!(
        crate::chunk_window_end(epoch_end - 10, chunk_slots).unwrap(),
        epoch_end
    );
    assert_eq!(
        crate::chunk_window_end(epoch_end, chunk_slots).unwrap(),
        epoch_end
    );
}

#[test]
fn catalog_persists_wal_after_clean_writer_close_for_readonly_readers() {
    let dir = tempfile::tempdir().unwrap();
    let chunks_root = dir.path().join("chunks");
    let catalog_path = dir.path().join("chunk_catalog.sqlite");
    let s0 = SLOTS_PER_EPOCH;

    let b0 = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: s0,
            parent_slot: s0 - 1,
            blockhash: [0x21; 32],
            previous_blockhash: [0x20; 32],
            block_time: Some(1_700_000_000),
            block_height: Some(1),
            consensus_block_id: [0x22; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 1,
                hash: [0x21; 32],
                tx_count: 0,
                signature_count: 0,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 1,
            }],
            transactions: vec![],
        },
        1,
    )
    .unwrap();

    let mut builder = ChunkBuilder::create_default(&chunks_root, s0, s0 + 1).unwrap();
    builder.add_block(&b0).unwrap();
    builder.add_skip(s0 + 1).unwrap();
    let sealed = builder.finish().unwrap();

    let binding = ChunkCatalogBinding {
        version: 1,
        generation: "persist-wal-gen".into(),
        prefix: "finalized-chunks/test".into(),
    };
    {
        let mut writer =
            ChunkCatalogWriter::open_or_create(&catalog_path, binding.clone()).unwrap();
        let r2_key = format!(
            "{}/epoch-1/{}/{}",
            binding.prefix,
            crate::chunk_dir_name(s0, s0 + 1),
            crate::CHUNK_BUNDLES_FILE
        );
        writer
            .register_chunk(
                &sealed.manifest,
                &sealed.index_bytes,
                ChunkStorageMode::R2,
                &r2_key,
                Some("\"etag-wal-1\""),
            )
            .unwrap();
        assert!(writer.contains_chunk(s0, s0 + 1).unwrap());
        assert_eq!(writer.epoch_chunks(1).unwrap().len(), 1);
        writer.checkpoint_truncate().unwrap();
        // Drop writer cleanly!
    }

    // With SQLITE_FCNTL_PERSIST_WAL enabled, `-wal` and `-shm` stay on disk after clean close.
    let wal_path = dir.path().join("chunk_catalog.sqlite-wal");
    let shm_path = dir.path().join("chunk_catalog.sqlite-shm");
    assert!(
        wal_path.exists(),
        "-wal must persist across clean writer close"
    );
    assert!(
        shm_path.exists(),
        "-shm must persist across clean writer close"
    );

    let canonical = catalog_path.canonicalize().unwrap();
    let lookup = ChunkCatalogReader::lookup(&canonical, &binding.generation, &binding.prefix, s0)
        .unwrap()
        .unwrap();
    assert!(matches!(lookup, ChunkCatalogLookup::ProducedBlock { .. }));
}

#[test]
fn extract_epoch_successor_reads_first_produced_block_of_next_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let chunks_root = dir.path().join("chunks");
    let epoch = 1u64;
    let next_start = SLOTS_PER_EPOCH * 2;
    let last_in_prev = next_start - 3;

    let bh_prev = [0x44; 32];
    let bh_next = [0x55; 32];
    let succ_block = encode_archive_payload(
        &ArchiveBlockPayloadV1 {
            slot: next_start + 1,
            parent_slot: last_in_prev,
            blockhash: bh_next,
            previous_blockhash: bh_prev,
            block_time: Some(1_700_000_100),
            block_height: Some(500),
            consensus_block_id: [0x66; 32],
            markers: vec![],
            rewards_proto: Rewards::default().encode_to_vec(),
            entries: vec![ArchiveEntry {
                num_hashes: 1,
                hash: bh_next,
                tx_count: 0,
                signature_count: 0,
            }],
            shredding: vec![ArchiveShredGroup {
                entry_end_idx: 1,
                shred_end_idx: 1,
            }],
            transactions: vec![],
        },
        1,
    )
    .unwrap();

    // First slot of epoch 2 is skipped; second slot is the first produced block.
    let mut builder =
        ChunkBuilder::create_default(&chunks_root, next_start, next_start + 2).unwrap();
    builder.add_skip(next_start).unwrap();
    builder.add_block(&succ_block).unwrap();
    builder.add_skip(next_start + 2).unwrap();
    builder.finish().unwrap();

    let source = LocalChunkSource::new(&chunks_root);
    let successor = crate::extract_epoch_successor(&source, epoch).unwrap();
    assert_eq!(successor.slot, next_start + 1);
    assert_eq!(successor.parent_slot, last_in_prev);
    assert_eq!(successor.blockhash, bs58::encode(bh_next).into_string());
    assert_eq!(
        successor.previous_blockhash,
        bs58::encode(bh_prev).into_string()
    );
}
