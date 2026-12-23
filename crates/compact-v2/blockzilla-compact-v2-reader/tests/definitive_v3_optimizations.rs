//! End-to-end integration tests for Definitive V3 (`BZSLOF3!`, sharded `blocks-NNN.zstd`,
//! `BZF003` `frame0.zstd`, inline signatures) SDK optimizations:
//!
//! 1. `read_block` fetches ONLY `frames_len` bytes (zero trailing `raw_sigs` over-read).
//! 2. `read_block_with_signatures` fetches block + signatures in 1 range read.
//! 3. `read_transaction_signatures_by_row` fetches ONLY `sig_count * 64 B` surgically.
//! 4. `read_block_frames` (`LedgerOnly` = F0+F1, `StateWithoutTrace` = F0+F1+F2) skips
//!    unrequested frames both on the wire and in Zstd decompression.
//! 5. `filter_matching_v3_rows` / `filter_matching_v3_rows_parallel` match 100% identically
//!    with and without `frame0.zstd` and short-circuit `impossible = true` with 0 I/O.
//! 6. `CompactV2Archive::scan_v3_filtered_transactions` matches `scan_ordered_parallel`
//!    byte-for-byte for both `RequiredSigner` (`wallet-dump`) and `InvokedProgram`
//!    (`program-dump`, including inner CPI).
//! 7. `stream_epoch_firehose_with_filter` and remote `CompactV2Archive::open_with_options`
//!    stream sharded Definitive V3 over HTTP/1.1, skip non-matching blocks at Frame 0, and
//!    short-circuit `impossible = true` with 0 `blocks-*.zstd` wire bytes.

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES, ARCHIVE_V2_TX_FLAG_MESSAGE_V0,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3,
    ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD,
    ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY, ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4,
    ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V5, ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES,
    ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN,
    ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN,
    ARCHIVE_V3_SLOT_OFFSETS_VERSION, ARCHIVE_V3_STORED_FRAMES_FULL, ArchiveV2HotBlockBlob,
    ArchiveV2HotBlockHeader, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotTxRow,
    ArchiveV2HotV0Message, ArchiveV3BlockhashRegistryHeader, ArchiveV3SlotOffsetsHeader,
    ArchiveV3SlotOffsetsRow, FRAME0_SIDECAR_DATA, V3EncodeOptions, V3EncodeScratch,
    V3Frame0BlockFilter, V3KeySource, archive_v3_blocks_shard_file_name, encode_frame0_v3_header,
    encode_merged_blockhash_registry_v3, encode_slot_offsets_v3_header, encode_slot_offsets_v3_row,
    encode_v3_frames_from_hot_block_into_scratch, frame0_v3_data_offset,
    parse_slot_offsets_v3_file, slot_offsets_v3_row_offset,
};
use blockzilla_compact::{
    CompactInnerInstruction, CompactInnerInstructions, CompactMessageHeader, CompactMetaV1,
    CompactTokenBalance, CompactTransactionError, OwnedCompactRecentBlockhash,
};
use blockzilla_compact_v2_reader::{
    ArchiveIdentity, ArchiveReader, CompactV2ParallelScanConfig, HttpObjectPathLayout, OpenOptions,
    PinnedLocalRangeSource, RangeSource, SourceError, V3AccountTxHit, V3AccountTxRoles,
    V3AccountTxScanOptions, V3FrameMode, V3TxAccountScanMode,
    archive::{
        BlockView, CompactV2Archive, CompactV2LocalDescriptor, CompactV2OpenOptions,
        ExecutionStatus, FnBlockSink, ScanRequest, V3MatchedTransaction, V3TransactionMatchKind,
    },
    firehose::{
        FirehoseConfig, FirehoseDecodeLevel, FirehoseProjectedBlock, project_block_summary,
        run_epoch_firehose, stream_epoch_firehose_with_filter,
    },
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use tempfile::TempDir;

const EPOCH: u64 = 1;
const SLOTS_PER_EPOCH: u64 = 432_000;
const FIRST_SLOT: u64 = EPOCH * SLOTS_PER_EPOCH;

const WALLET_A: [u8; 32] = [0x11; 32]; // reg ID 1
const WALLET_B: [u8; 32] = [0x22; 32]; // reg ID 2
const PROG_ALPHA: [u8; 32] = [0x33; 32]; // reg ID 3
const PROG_BETA: [u8; 32] = [0x44; 32]; // reg ID 4
const MINT_X: [u8; 32] = [0x55; 32]; // reg ID 5
const OWNER_1: [u8; 32] = [0x66; 32]; // reg ID 6
const DEST_1: [u8; 32] = [0x77; 32]; // reg ID 7
const WALLET_C: [u8; 32] = [0x88; 32]; // reg ID 8
const UNKNOWN_KEY: [u8; 32] = [0xEE; 32]; // absent from registry

struct BuiltFixture {
    dir: TempDir,
    row_frame_lens: Vec<[u32; 4]>,
    row_compressed_lens: Vec<u32>,
    block_sigs: Vec<Vec<[u8; 64]>>,
}

fn compress_zstd(raw: &[u8]) -> Vec<u8> {
    zstd::bulk::compress(raw, 3).unwrap()
}

fn make_meta(
    failed: bool,
    num_accounts: usize,
    inner: Vec<CompactInnerInstructions>,
    token_balances: Vec<CompactTokenBalance>,
) -> Vec<u8> {
    let meta = CompactMetaV1 {
        err: if failed {
            Some(CompactTransactionError::AccountInUse)
        } else {
            None
        },
        fee: 5_000,
        pre_balances: vec![1_000_000; num_accounts],
        post_balances: vec![995_000; num_accounts],
        inner_instructions: Some(inner),
        logs: None,
        pre_token_balances: token_balances.clone(),
        post_token_balances: token_balances,
        rewards: Vec::new(),
        loaded_writable_addresses: Vec::new(),
        loaded_readonly_addresses: Vec::new(),
        return_data: None,
        compute_units_consumed: Some(1_500),
        cost_units: None,
    };
    wincode::config::serialize(&meta, wincode_leb128_config()).unwrap()
}

fn make_legacy_msg(
    signers: u8,
    account_ids: &[u32],
    program_id_index: u8,
    recent_blockhash_id: i32,
) -> Vec<u8> {
    let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
        header: CompactMessageHeader {
            num_required_signatures: signers,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: account_ids.iter().copied().map(CompactPubkey::Id).collect(),
        recent_blockhash: OwnedCompactRecentBlockhash::Id(recent_blockhash_id),
        instructions: vec![ArchiveV2HotInstruction {
            program_id_index,
            accounts: vec![0],
            data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3, 4]),
        }],
    });
    wincode::config::serialize(&msg, wincode_leb128_config()).unwrap()
}

struct TxSpec {
    sig_count: u8,
    failed: bool,
    has_inner: bool,
    has_token_balances: bool,
    msg: Vec<u8>,
    meta: Vec<u8>,
}

fn build_block_blob(
    slot: u64,
    parent_slot: u64,
    block_id: u32,
    block_time: i64,
    block_height: u64,
    txs: Vec<TxSpec>,
) -> ArchiveV2HotBlockBlob {
    let mut tx_rows = Vec::with_capacity(txs.len());
    let mut message_bytes = Vec::new();
    let mut metadata_bytes = Vec::new();
    for (idx, tx) in txs.into_iter().enumerate() {
        let mut flags = ARCHIVE_V2_TX_FLAG_HAS_METADATA;
        if tx.failed {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
        }
        if tx.has_inner {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
        }
        if tx.has_token_balances {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES;
        }
        let message_offset = message_bytes.len() as u32;
        message_bytes.extend_from_slice(&tx.msg);
        let metadata_offset = metadata_bytes.len() as u32;
        metadata_bytes.extend_from_slice(&tx.meta);
        tx_rows.push(ArchiveV2HotTxRow {
            tx_index: idx as u32,
            flags,
            message_offset,
            message_len: tx.msg.len() as u32,
            metadata_offset,
            metadata_len: tx.meta.len() as u32,
            signature_count: tx.sig_count,
            reserved: [0; 3],
        });
    }
    ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot,
            parent_slot,
            blockhash_id: block_id + 1, // boundary id 0 is prev epoch last hash
            previous_blockhash_id: block_id,
            block_time: Some(block_time),
            block_height: Some(block_height),
            rewards: None,
        },
        tx_count: tx_rows.len() as u32,
        tx_rows,
        message_bytes,
        metadata_bytes,
        consensus_block_id: None,
        block_markers: Vec::new(),
    }
}

fn build_sharded_definitive_v3_fixture(include_frame0_sidecar: bool) -> BuiltFixture {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // 1. registry.bin (8 pubkeys)
    let registry_keys = [
        WALLET_A, WALLET_B, PROG_ALPHA, PROG_BETA, MINT_X, OWNER_1, DEST_1, WALLET_C,
    ];
    let mut reg_bytes = Vec::with_capacity(registry_keys.len() * 32);
    for key in &registry_keys {
        reg_bytes.extend_from_slice(key);
    }
    fs::write(root.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg_bytes).unwrap();

    // 2. Three blocks across 2 shards (blocks 0,1 in shard 0; block 2 in shard 1, skipping slot +2)
    let base_time = 1_750_000_000i64;
    let base_height = 400_000u64;

    // Block 0 (slot FIRST_SLOT):
    //   tx 0 (1 sig, ok): WALLET_A -> PROG_ALPHA
    //   tx 1 (2 sigs, failed): WALLET_B + WALLET_A -> PROG_ALPHA
    let b0 = build_block_blob(
        FIRST_SLOT,
        FIRST_SLOT - 1,
        0,
        base_time,
        base_height,
        vec![
            TxSpec {
                sig_count: 1,
                failed: false,
                has_inner: true,
                has_token_balances: false,
                msg: make_legacy_msg(1, &[1, 3], 1, 0),
                meta: make_meta(false, 2, Vec::new(), Vec::new()),
            },
            TxSpec {
                sig_count: 2,
                failed: true,
                has_inner: true,
                has_token_balances: false,
                msg: make_legacy_msg(2, &[2, 1, 3], 2, 0),
                meta: make_meta(true, 3, Vec::new(), Vec::new()),
            },
        ],
    );

    // Block 1 (slot FIRST_SLOT + 1):
    //   tx 0 (1 sig, ok): WALLET_B -> PROG_BETA with token balance for MINT_X
    let b1 = build_block_blob(
        FIRST_SLOT + 1,
        FIRST_SLOT,
        1,
        base_time + 1,
        base_height + 1,
        vec![TxSpec {
            sig_count: 1,
            failed: false,
            has_inner: true,
            has_token_balances: true,
            msg: make_legacy_msg(1, &[2, 7, 4], 2, 1),
            meta: make_meta(
                false,
                3,
                Vec::new(),
                vec![CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(5)),
                    owner: Some(CompactPubkey::Id(6)),
                    program_id: Some(CompactPubkey::Id(4)),
                    amount: 500_000,
                    decimals: 6,
                }],
            ),
        }],
    );

    // Block 2 (slot FIRST_SLOT + 3, skips FIRST_SLOT + 2; placed in shard 1):
    //   tx 0 (1 sig, ok): WALLET_C -> PROG_ALPHA with inner CPI to PROG_BETA
    //   tx 1 (1 sig, ok): WALLET_A -> PROG_BETA
    let b2 = build_block_blob(
        FIRST_SLOT + 3,
        FIRST_SLOT + 1,
        2,
        base_time + 3,
        base_height + 2,
        vec![
            TxSpec {
                sig_count: 1,
                failed: false,
                has_inner: true,
                has_token_balances: false,
                msg: make_legacy_msg(1, &[8, 3, 4], 1, 2),
                meta: make_meta(
                    false,
                    3,
                    vec![CompactInnerInstructions {
                        index: 0,
                        instructions: vec![CompactInnerInstruction {
                            program_id_index: 2, // PROG_BETA (ID 4)
                            accounts: vec![0],
                            data: vec![9, 9],
                            stack_height: Some(2),
                        }],
                    }],
                    Vec::new(),
                ),
            },
            TxSpec {
                sig_count: 1,
                failed: false,
                has_inner: true,
                has_token_balances: false,
                msg: make_legacy_msg(1, &[1, 4], 1, 2),
                meta: make_meta(false, 2, Vec::new(), Vec::new()),
            },
        ],
    );

    let blocks = [
        (0u16, b0, vec![[0xA0; 64], [0xA1; 64], [0xA2; 64]]),
        (0u16, b1, vec![[0xB0; 64]]),
        (1u16, b2, vec![[0xC0; 64], [0xC1; 64]]),
    ];

    let mut shard_bufs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut f0_zstd_payloads: Vec<Vec<u8>> = Vec::new();
    let mut so_rows: Vec<(u64, ArchiveV3SlotOffsetsRow)> = Vec::new();
    let mut row_frame_lens = Vec::new();
    let mut row_compressed_lens = Vec::new();
    let mut block_sigs = Vec::new();
    let mut enc_scratch = V3EncodeScratch::default();

    for (block_id, (shard_id, block, sigs)) in blocks.into_iter().enumerate() {
        encode_v3_frames_from_hot_block_into_scratch(
            &block,
            V3EncodeOptions::default(),
            &mut enc_scratch,
        )
        .unwrap();
        let f0_raw = enc_scratch.encode_frame0_v4_into_buf().unwrap();
        let f0_z = compress_zstd(f0_raw);
        let f1_z = compress_zstd(&enc_scratch.frame1_bytes);
        let f2_z = compress_zstd(&enc_scratch.frame2_bytes);
        let f3_z = compress_zstd(&enc_scratch.frame3_bytes);

        let shard = &mut shard_bufs[shard_id as usize];
        let shard_offset = shard.len() as u32;
        shard.extend_from_slice(&f0_z);
        shard.extend_from_slice(&f1_z);
        shard.extend_from_slice(&f2_z);
        shard.extend_from_slice(&f3_z);
        for sig in &sigs {
            shard.extend_from_slice(sig);
        }

        let packed_off =
            ArchiveV3SlotOffsetsRow::pack_sharded_offset(shard_id, shard_offset).unwrap();
        let row = ArchiveV3SlotOffsetsRow {
            block_id: block_id as u32,
            compressed_offset: packed_off,
            block_time_delta: (block.header.block_time.unwrap() - base_time) as i32,
            f0_len: f0_z.len() as u32,
            f1_len: f1_z.len() as u32,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: f2_z.len() as u32,
            f3_len: f3_z.len() as u32,
            c_len: 0,
            signature_count: sigs.len() as u32,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            row_flags: 0,
        };
        row_frame_lens.push([row.f0_len, row.f1_len, row.f2_len, row.f3_len]);
        row_compressed_lens.push(row.compressed_len().unwrap());
        so_rows.push((block.header.slot, row));
        f0_zstd_payloads.push(f0_z);
        block_sigs.push(sigs);
    }

    fs::write(
        root.join(archive_v3_blocks_shard_file_name(0)),
        &shard_bufs[0],
    )
    .unwrap();
    fs::write(
        root.join(archive_v3_blocks_shard_file_name(1)),
        &shard_bufs[1],
    )
    .unwrap();

    // 3. slot_offsets.bin (BZSLOF3!)
    let blocks_bytes = (shard_bufs[0].len() + shard_bufs[1].len()) as u64;
    let so_hdr = ArchiveV3SlotOffsetsHeader {
        version: ARCHIVE_V3_SLOT_OFFSETS_VERSION,
        flags: ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS,
        epoch: EPOCH as u32,
        slot_count: SLOTS_PER_EPOCH as u32,
        first_slot: FIRST_SLOT,
        block_count: so_rows.len() as u32,
        registry_pubkey_count: registry_keys.len() as u32,
        blocks_bytes,
        prev_last_slot_delta: 1,
        first_block_height_block_id: 0,
        first_block_height: base_height,
        base_block_time: base_time,
        blockhash_tail_count: 1,
        vote_hash_row_len: 0,
        zstd_level: 3,
        shard_count: 2,
        build_id: [0u8; 16],
        registry_sha256_prefix: [0u8; 8],
        blockhash_registry_sha256_prefix: [0u8; 8],
        vote_hash_registry_sha256_prefix: [0u8; 8],
        block_version: 0,
        stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
    };
    let mut so_file = vec![0u8; so_hdr.file_len().unwrap() as usize];
    so_file[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN]
        .copy_from_slice(&encode_slot_offsets_v3_header(&so_hdr).unwrap());
    for (slot, row) in &so_rows {
        let pos = slot_offsets_v3_row_offset(&so_hdr, *slot).unwrap() as usize;
        so_file[pos..pos + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_row(row).unwrap());
    }
    fs::write(root.join(ARCHIVE_V3_SLOT_OFFSETS_FILE), &so_file).unwrap();

    // 4. Merged BZBHR001 blockhash_registry.bin (1 tail hash + 3 epoch hashes)
    let bhr_hdr = ArchiveV3BlockhashRegistryHeader {
        flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
        epoch: EPOCH,
        tail_count: 1,
        prev_last_slot: FIRST_SLOT - 1,
    };
    let bhr_bytes = encode_merged_blockhash_registry_v3(
        &bhr_hdr,
        &[[0x01; 32]],
        &[[0x10; 32], [0x20; 32], [0x30; 32]],
        SLOTS_PER_EPOCH,
    )
    .unwrap();
    fs::write(root.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bhr_bytes).unwrap();

    // 5. Optional BZF003 frame0.zstd sidecar
    if include_frame0_sidecar {
        let data_bytes: u64 = f0_zstd_payloads.iter().map(|p| p.len() as u64).sum();
        let data_start = frame0_v3_data_offset(f0_zstd_payloads.len() as u32).unwrap();
        let mut f0_file = Vec::new();
        f0_file.extend_from_slice(&encode_frame0_v3_header(
            EPOCH as u32,
            f0_zstd_payloads.len() as u32,
            data_bytes,
        ));
        let mut cur = data_start;
        f0_file.extend_from_slice(&cur.to_le_bytes());
        for payload in &f0_zstd_payloads {
            cur += payload.len() as u64;
            f0_file.extend_from_slice(&cur.to_le_bytes());
        }
        for payload in &f0_zstd_payloads {
            f0_file.extend_from_slice(payload);
        }
        fs::write(root.join(FRAME0_SIDECAR_DATA), &f0_file).unwrap();
    }

    BuiltFixture {
        dir,
        row_frame_lens,
        row_compressed_lens,
        block_sigs,
    }
}

/// Counting wrapper around `PinnedLocalRangeSource` that records every exact read.
struct CountingSource {
    inner: PinnedLocalRangeSource,
    reads: Mutex<Vec<(String, u64, usize)>>,
}

impl CountingSource {
    fn new(inner: PinnedLocalRangeSource) -> Self {
        Self {
            inner,
            reads: Mutex::new(Vec::new()),
        }
    }

    fn take_reads(&self) -> Vec<(String, u64, usize)> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
}

impl RangeSource for CountingSource {
    fn size(&self, object: &str) -> Result<Option<u64>, SourceError> {
        self.inner.size(object)
    }

    fn read_range(&self, object: &str, offset: u64, length: usize) -> Result<Vec<u8>, SourceError> {
        self.reads
            .lock()
            .unwrap()
            .push((object.to_owned(), offset, length));
        self.inner.read_range(object, offset, length)
    }

    fn read_range_into(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
    ) -> Result<(), SourceError> {
        self.reads
            .lock()
            .unwrap()
            .push((object.to_owned(), offset, length));
        self.inner
            .read_range_into(object, offset, length, destination)
    }

    fn read_range_into_slice(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
    ) -> Result<(), SourceError> {
        self.reads
            .lock()
            .unwrap()
            .push((object.to_owned(), offset, destination.len()));
        self.inner
            .read_range_into_slice(object, offset, destination)
    }
}

fn open_counting_reader(root: &Path) -> ArchiveReader<CountingSource> {
    let mut allowlist: Vec<&str> = Vec::new();
    allowlist.extend_from_slice(&blockzilla_compact_v2_reader::COMPACT_V2_REQUIRED_OBJECTS);
    allowlist.extend_from_slice(&blockzilla_compact_v2_reader::COMPACT_V2_OPTIONAL_OBJECTS);
    for extra in ["blocks-000.zstd", "blocks-001.zstd"] {
        if !allowlist.contains(&extra) {
            allowlist.push(extra);
        }
    }
    let pinned = PinnedLocalRangeSource::new_anchored(root, &allowlist).unwrap();
    let counting = CountingSource::new(pinned);
    ArchiveReader::open_pinned(
        counting,
        ArchiveIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch: EPOCH,
            generation_id: "test-definitive-v3".into(),
            first_slot: FIRST_SLOT,
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        OpenOptions {
            epoch_first_slot: Some(FIRST_SLOT),
            ..OpenOptions::default()
        },
    )
    .unwrap()
}

#[test]
fn definitive_v3_reader_zero_overread_selective_frames_and_surgical_sigs() {
    let fixture = build_sharded_definitive_v3_fixture(true);
    let reader = open_counting_reader(fixture.dir.path());
    assert!(reader.is_definitive_v3());
    assert!(reader.is_compact_hot_payload());
    let _ = reader.source().take_reads();

    // 1. `read_block(0)` fetches ONLY `frames_len` bytes (NOT trailing `raw_sigs`).
    let b0 = reader.read_block(0).unwrap();
    let reads = reader.source().take_reads();
    let f0_sum: usize = fixture.row_frame_lens[0].iter().map(|&n| n as usize).sum();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].0, "blocks-000.zstd");
    assert_eq!(reads[0].2, f0_sum);
    assert!(f0_sum < fixture.row_compressed_lens[0] as usize);
    assert_eq!(b0.block.tx_count, 2);

    // 2. `read_block_with_signatures(0)` fetches block + inline signatures in 1 range read.
    let (b0_with_sigs, sigs0) = reader.read_block_with_signatures(0).unwrap();
    let reads = reader.source().take_reads();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].0, "blocks-000.zstd");
    assert_eq!(reads[0].2, fixture.row_compressed_lens[0] as usize);
    assert_eq!(b0_with_sigs.block.tx_rows, b0.block.tx_rows);
    assert_eq!(sigs0, fixture.block_sigs[0]);

    // 3. Surgical single-tx signature reads: tx 1 in block 0 (2 sigs = 128 B) and tx 1 in block 2 (shard 1, 1 sig = 64 B).
    let tx0_1_sigs = reader.read_transaction_signatures_by_row(0, 1).unwrap();
    let reads = reader.source().take_reads();
    assert_eq!(tx0_1_sigs, vec![[0xA1; 64], [0xA2; 64]]);
    let sig_reads: Vec<_> = reads
        .iter()
        .filter(|(obj, _, _)| obj == "blocks-000.zstd")
        .collect();
    assert_eq!(sig_reads.len(), 2); // 1 Frame 0 read + 1 surgical 128 B sig read
    assert_eq!(sig_reads[0].2, fixture.row_frame_lens[0][0] as usize);
    assert_eq!(sig_reads[1].2, 128);

    let tx2_1_sigs = reader.read_transaction_signatures_by_row(2, 1).unwrap();
    let reads = reader.source().take_reads();
    assert_eq!(tx2_1_sigs, vec![[0xC1; 64]]);
    let shard1_reads: Vec<_> = reads
        .iter()
        .filter(|(obj, _, _)| obj == "blocks-001.zstd")
        .collect();
    assert_eq!(shard1_reads.len(), 2); // 1 Frame 0 read + 1 surgical 64 B sig read
    assert_eq!(shard1_reads[1].2, 64);

    // 4. Selective V3FrameMode::LedgerOnly (F0+F1) and StateWithoutTrace (F0+F1+F2).
    let b0_ledger = reader
        .read_block_frames(0, V3FrameMode::LedgerOnly)
        .unwrap();
    let reads = reader.source().take_reads();
    let f01_len = (fixture.row_frame_lens[0][0] + fixture.row_frame_lens[0][1]) as usize;
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].2, f01_len);
    assert!(f01_len < f0_sum);
    assert_eq!(b0_ledger.block.tx_rows.len(), b0.block.tx_rows.len());
    assert_eq!(b0_ledger.block.message_bytes, b0.block.message_bytes);

    let b0_state = reader
        .read_block_frames(0, V3FrameMode::StateWithoutTrace)
        .unwrap();
    let reads = reader.source().take_reads();
    let f012_len = f01_len + fixture.row_frame_lens[0][2] as usize;
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].2, f012_len);
    assert!(f012_len < f0_sum);
    assert_eq!(b0_state.block.tx_rows.len(), b0.block.tx_rows.len());
    assert_eq!(b0_state.block.message_bytes, b0.block.message_bytes);
}

#[test]
fn definitive_v3_frame0_filtering_and_archive_parity() {
    let fixture = build_sharded_definitive_v3_fixture(true);
    let reader = open_counting_reader(fixture.dir.path());
    let _ = reader.source().take_reads();

    // A. Filter with `frame0.zstd` present: ZERO reads from `blocks-*.zstd`!
    let check_filters = |r: &ArchiveReader<CountingSource>, expect_sidecar: bool| {
        let cases: &[(&str, V3Frame0BlockFilter, &[usize])] = &[
            (
                "WALLET_A",
                V3Frame0BlockFilter::for_pubkeys([1], []),
                &[0, 2],
            ),
            ("WALLET_C", V3Frame0BlockFilter::for_pubkeys([8], []), &[2]),
            (
                "PROG_BETA",
                V3Frame0BlockFilter::for_programs([4], []),
                &[1, 2],
            ),
            ("MINT_X", V3Frame0BlockFilter::for_mints([5], []), &[1]),
        ];
        for &(label, ref filter, expected) in cases {
            let _ = r.source().take_reads();
            let got = r.filter_matching_v3_rows(0..3, filter).unwrap();
            let reads = r.source().take_reads();
            assert_eq!(got, expected, "seq filter {label}");
            if expect_sidecar {
                assert!(
                    reads.iter().all(|(obj, _, _)| obj == FRAME0_SIDECAR_DATA),
                    "{label} touched non-sidecar objects: {reads:?}"
                );
            }
            let got_par = r.filter_matching_v3_rows_parallel(0..3, filter, 4).unwrap();
            assert_eq!(got_par, expected, "par filter {label}");
        }
        // Unknown key -> `impossible = true` -> 0 reads anywhere!
        let unknown_compiled = r.compile_pubkey_filter([UNKNOWN_KEY]).unwrap();
        let unknown_f0 = unknown_compiled.to_v3_frame0_filter(r.is_definitive_v3());
        assert!(unknown_f0.impossible);
        let _ = r.source().take_reads();
        assert!(
            r.filter_matching_v3_rows(0..3, &unknown_f0)
                .unwrap()
                .is_empty()
        );
        assert!(r.source().take_reads().is_empty());
    };
    check_filters(&reader, true);

    // B. Remove `frame0.zstd` and re-verify exact same matches via inline Frame 0 range reads!
    fs::remove_file(fixture.dir.path().join(FRAME0_SIDECAR_DATA)).unwrap();
    let reader_no_sidecar = open_counting_reader(fixture.dir.path());
    check_filters(&reader_no_sidecar, false);

    // C. CompactV2Archive::scan_v3_filtered_transactions == scan_ordered_parallel byte-for-byte!
    let mut archive = CompactV2Archive::open_local(
        fixture.dir.path(),
        CompactV2LocalDescriptor::mainnet(EPOCH, "test-gen").unwrap(),
    )
    .unwrap();
    assert!(archive.is_definitive_v3());
    assert!(archive.is_compact_hot_payload());

    for wallet in [WALLET_A, WALLET_B, WALLET_C, UNKNOWN_KEY] {
        let req = ScanRequest::all()
            .without_instructions()
            .with_required_signer(wallet);
        let mut expected: Vec<V3MatchedTransaction> = Vec::new();
        let mut sink = FnBlockSink::new(|block: BlockView<'_>| {
            for tx in block.transaction_views() {
                if tx.required_signers.contains(&wallet) {
                    expected.push(V3MatchedTransaction {
                        slot: block.header.slot,
                        tx_index: tx.header.tx_index,
                        status: tx.header.status,
                        primary_signature: tx.primary_signature.copied(),
                    });
                }
            }
            Ok(())
        });
        archive
            .scan_ordered_parallel(&req, &mut sink, CompactV2ParallelScanConfig::new(2))
            .unwrap();

        let mut actual = Vec::new();
        let stats = archive
            .scan_v3_filtered_transactions(
                V3TransactionMatchKind::RequiredSigner,
                wallet,
                None,
                2,
                |tx| {
                    actual.push(tx);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            actual, expected,
            "RequiredSigner parity failed for {wallet:?}"
        );
        if wallet == UNKNOWN_KEY {
            assert_eq!(stats.blocks_skipped_by_frame0, 3);
            assert_eq!(stats.blocks_decoded, 0);
        }
    }

    for prog in [PROG_ALPHA, PROG_BETA, UNKNOWN_KEY] {
        let mut req = ScanRequest::all()
            .with_instruction_programs_for([prog])
            .with_selected_primary_signatures();
        req.require_complete_cpi = true;
        let mut expected: Vec<V3MatchedTransaction> = Vec::new();
        let mut sink = FnBlockSink::new(|block: BlockView<'_>| {
            for tx in block.transaction_views() {
                if tx.instructions.iter().any(|ix| ix.program_id == Some(prog)) {
                    expected.push(V3MatchedTransaction {
                        slot: block.header.slot,
                        tx_index: tx.header.tx_index,
                        status: tx.header.status,
                        primary_signature: tx.primary_signature.copied(),
                    });
                }
            }
            Ok(())
        });
        archive
            .scan_ordered_parallel(&req, &mut sink, CompactV2ParallelScanConfig::new(2))
            .unwrap();

        let mut actual = Vec::new();
        let stats = archive
            .scan_v3_filtered_transactions(
                V3TransactionMatchKind::InvokedProgram,
                prog,
                None,
                2,
                |tx| {
                    actual.push(tx);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            actual, expected,
            "InvokedProgram parity failed for {prog:?}"
        );
        if prog == PROG_BETA {
            assert_eq!(stats.blocks_skipped_by_frame0, 1); // block 0 skipped!
            assert_eq!(stats.blocks_decoded, 2); // block 1 (outer) + block 2 (inner CPI + outer)
            assert_eq!(actual.len(), 3);
            assert_eq!(actual[0].status, ExecutionStatus::Succeeded);
        }
    }
}

struct LocalHttpServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalHttpServer {
    fn start(dir: &Path) -> Self {
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let data = fs::read(entry.path()).unwrap();
            files.insert(name, data);
        }
        let files = Arc::new(files);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let files = Arc::clone(&files);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut req_buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match stream.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        req_buf.extend_from_slice(&tmp[..n]);
                                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                            if req_buf.is_empty() {
                                return;
                            }
                            let req_str = String::from_utf8_lossy(&req_buf);
                            let mut lines = req_str.lines();
                            let Some(first) = lines.next() else { return };
                            let parts: Vec<&str> = first.split_whitespace().collect();
                            if parts.len() < 2 {
                                return;
                            }
                            let method = parts[0];
                            let path = parts[1];
                            let obj_name = path.rsplit('/').next().unwrap_or("");
                            let mut range_hdr: Option<(usize, usize)> = None;
                            for line in lines {
                                let lower = line.to_ascii_lowercase();
                                if let Some(val) = lower.strip_prefix("range: bytes=") {
                                    let mut bounds = val.trim().split('-');
                                    if let (Some(a), Some(b)) = (bounds.next(), bounds.next())
                                        && let (Ok(s), Ok(e)) =
                                            (a.parse::<usize>(), b.parse::<usize>())
                                    {
                                        range_hdr = Some((s, e));
                                    }
                                }
                            }
                            let Some(data) = files.get(obj_name) else {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            };
                            let etag = format!("\"etag-{}-{}\"", obj_name, data.len());
                            if method == "HEAD" {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(resp.as_bytes());
                            } else if let Some((s, e)) = range_hdr {
                                let end = e.min(data.len().saturating_sub(1));
                                let slice = &data[s..=end];
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {s}-{end}/{}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                                    slice.len(),
                                    data.len()
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.write_all(slice);
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.write_all(data);
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for LocalHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn definitive_v3_firehose_sharded_and_frame0_skip_over_http() {
    let fixture = build_sharded_definitive_v3_fixture(true);
    let server = LocalHttpServer::start(fixture.dir.path());

    let make_cfg = || {
        let mut cfg = FirehoseConfig::foundation_epoch(EPOCH);
        cfg.epoch_url = server.base_url.clone();
        cfg.object_path_layout = HttpObjectPathLayout::FlatObjects;
        cfg.allow_insecure_http = true;
        cfg.net_workers = 4;
        cfg.decode_workers = 2;
        cfg.sub_batch_bytes = 64 * 1024;
        cfg.segment_bytes = 64 * 1024;
        cfg.progress_interval = Duration::ZERO;
        cfg
    };

    // 1. Full unfiltered firehose across both shards (`blocks-000.zstd` + `blocks-001.zstd`).
    let mut slots = Vec::new();
    let report = stream_epoch_firehose_with_filter(
        &make_cfg(),
        |_http, reg_entries, _idx, is_def_v3| {
            assert!(is_def_v3);
            assert_eq!(reg_entries, 8);
            Ok(((), None))
        },
        |_| {},
        |_, _| (),
        |_, _, borrowed| project_block_summary(borrowed, FirehoseDecodeLevel::Full),
        |blk: FirehoseProjectedBlock<()>| {
            slots.push((blk.slot, blk.transactions));
            Ok(())
        },
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(
        slots,
        vec![(FIRST_SLOT, 2), (FIRST_SLOT + 1, 1), (FIRST_SLOT + 3, 2)]
    );
    assert_eq!(report.blocks, 3);
    assert_eq!(report.transactions, 5);
    assert_eq!(report.skipped_blocks_by_frame0, 0);

    // 1b. Verify zero-materialization `run_epoch_firehose` matches `stream_epoch_firehose`
    // bit-for-bit on `Full` and succeeds cleanly across `State`, `Ledger`, and `Block`!
    for level in [
        FirehoseDecodeLevel::Full,
        FirehoseDecodeLevel::State,
        FirehoseDecodeLevel::Ledger,
        FirehoseDecodeLevel::Block,
    ] {
        let mut cfg = make_cfg();
        cfg.decode_level = level;
        let mut saw_index_v3 = false;
        let mut sum_slots = Vec::new();
        let rep = run_epoch_firehose(
            &cfg,
            |idx| {
                assert!(idx.is_definitive_v3);
                assert_eq!(idx.shard_count, 2);
                assert_eq!(idx.signatures, 6);
                saw_index_v3 = true;
            },
            |_| {},
            |blk| {
                sum_slots.push((blk.slot, blk.transactions));
                Ok(())
            },
        )
        .unwrap();
        assert!(saw_index_v3);
        assert_eq!(sum_slots, slots);
        assert_eq!(rep.blocks, 3);
        assert_eq!(rep.transactions, 5);
        if level == FirehoseDecodeLevel::Full {
            assert_eq!(rep.instructions, report.instructions);
            assert_eq!(rep.inner_instructions, report.inner_instructions);
            assert_eq!(rep.checksum, report.checksum);
        } else if matches!(
            level,
            FirehoseDecodeLevel::State | FirehoseDecodeLevel::Ledger
        ) {
            assert_eq!(rep.instructions, 5); // 5 outer instructions across the 5 txs
            assert_eq!(rep.inner_instructions, 0);
        }
    }

    // 2. Filtered firehose (`PROG_BETA` = ID 4): block 0 skipped at Frame 0, blocks 1 & 2 decoded!
    let mut skipped_slots = Vec::new();
    let mut decoded_slots = Vec::new();
    let report_filt = stream_epoch_firehose_with_filter(
        &make_cfg(),
        |_http, _reg, _idx, is_def_v3| {
            assert!(is_def_v3);
            Ok(((), Some(V3Frame0BlockFilter::for_programs([4], []))))
        },
        |_| {},
        |_, _| (),
        |_, _, borrowed| {
            let summary = project_block_summary(borrowed, FirehoseDecodeLevel::Full)?;
            Ok(FirehoseProjectedBlock {
                block_ordinal: summary.block_ordinal,
                slot: summary.slot,
                transactions: summary.transactions,
                instructions: summary.instructions,
                inner_instructions: summary.inner_instructions,
                decoded_bytes: summary.decoded_bytes,
                checksum: summary.checksum,
                value: borrowed.block.is_v3_skipped(),
            })
        },
        |blk: FirehoseProjectedBlock<bool>| {
            if blk.value {
                skipped_slots.push(blk.slot);
            } else {
                decoded_slots.push(blk.slot);
            }
            Ok(())
        },
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(report_filt.skipped_blocks_by_frame0, 1);
    assert_eq!(skipped_slots, vec![FIRST_SLOT]);
    assert_eq!(decoded_slots, vec![FIRST_SLOT + 1, FIRST_SLOT + 3]);
    assert_eq!(report_filt.transactions, 5);

    // 3. Impossible filter: 0 bytes downloaded from `blocks-*.zstd`!
    let report_imp = stream_epoch_firehose_with_filter(
        &make_cfg(),
        |_http, _reg, _idx, _is_def_v3| {
            Ok((
                (),
                Some(V3Frame0BlockFilter {
                    impossible: true,
                    ..V3Frame0BlockFilter::default()
                }),
            ))
        },
        |_| {},
        |_, _| (),
        |_, _, borrowed| project_block_summary(borrowed, FirehoseDecodeLevel::Full),
        |_| Ok(()),
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(report_imp.blocks, 3);
    assert_eq!(report_imp.skipped_blocks_by_frame0, 3);
    assert_eq!(report_imp.stream_wire_bytes, 0);

    // 4. Remote `CompactV2Archive::open_with_options` opens sharded Definitive V3 over HTTP!
    let cache_dir = TempDir::new().unwrap();
    let cache_path = cache_dir.path().canonicalize().unwrap();
    let remote_archive = CompactV2Archive::open_with_options(
        &server.base_url,
        EPOCH,
        &cache_path,
        CompactV2OpenOptions {
            allow_insecure_http: true,
        },
    )
    .unwrap();
    assert!(remote_archive.is_definitive_v3());
    let mut matched = Vec::new();
    let stats = remote_archive
        .scan_v3_filtered_transactions(
            V3TransactionMatchKind::InvokedProgram,
            PROG_BETA,
            None,
            2,
            |tx| {
                matched.push(tx);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(stats.blocks_skipped_by_frame0, 1);
    assert_eq!(matched.len(), 3);
    assert_eq!(matched[0].slot, FIRST_SLOT + 1);
    assert_eq!(matched[1].slot, FIRST_SLOT + 3);
    assert_eq!(matched[2].slot, FIRST_SLOT + 3);
}

#[test]
fn v3_streaming_tx_account_scanner_byte_budget_and_scan_v3_account_txs_parity() {
    let fixture = build_sharded_definitive_v3_fixture(true);

    // 1. Verify exact byte budgets of `visit_v3_block_tx_accounts` and `read_single_signature_by_row`.
    let reader = open_counting_reader(fixture.dir.path());
    let _ = reader.source().take_reads();
    let mut visited_txs = 0usize;
    let f0 = reader
        .visit_v3_block_tx_accounts(0, V3TxAccountScanMode::AccountsOnly, false, |_f0, tx| {
            visited_txs += 1;
            assert!(tx.loaded_writable.is_empty());
            assert!(tx.loaded_readonly.is_empty());
            assert!(tx.token_owners.is_empty());
            Ok(())
        })
        .unwrap();
    assert_eq!(f0.slot, FIRST_SLOT);
    assert_eq!(visited_txs, 2);
    let calls_f01 = reader.source().take_reads();
    assert_eq!(calls_f01.len(), 1);
    assert_eq!(
        calls_f01[0].2,
        (fixture.row_frame_lens[0][0] + fixture.row_frame_lens[0][1]) as usize,
        "F0+F1 visit must read ONLY f0_len + f1_len (zero Frame 2/3 or inline sigs)"
    );

    // F0+F1+F2 with token balances: reads ONLY f0_len + f1_len + f2_len!
    let mut saw_owner = false;
    let mut saw_mint = false;
    reader
        .visit_v3_block_tx_accounts(1, V3TxAccountScanMode::WithTokenBalances, true, |f0, tx| {
            for &o in tx.token_owners {
                if f0.resolve_local_cpk(o).unwrap() == CompactPubkey::Id(6) {
                    saw_owner = true;
                }
            }
            for &m in tx.token_mints {
                if f0.resolve_local_cpk(m).unwrap() == CompactPubkey::Id(5) {
                    saw_mint = true;
                }
            }
            Ok(())
        })
        .unwrap();
    assert!(saw_owner && saw_mint);
    let calls_f012 = reader.source().take_reads();
    assert_eq!(calls_f012.len(), 1);
    assert_eq!(
        calls_f012[0].2,
        (fixture.row_frame_lens[1][0] + fixture.row_frame_lens[1][1] + fixture.row_frame_lens[1][2])
            as usize,
        "F0+F1+F2 visit must read ONLY f0_len + f1_len + f2_len (zero Frame 3 or inline sigs)"
    );

    // `read_single_signature_by_row` reads EXACTLY 64 bytes with 0 Frame 0 re-reads!
    let sig = reader.read_single_signature_by_row(0, 1).unwrap();
    assert_eq!(sig, fixture.block_sigs[0][1]);
    let sig_calls = reader.source().take_reads();
    assert_eq!(sig_calls.len(), 1);
    assert_eq!(sig_calls[0].2, 64);

    // 2. Verify `CompactV2Archive::scan_v3_account_txs` across single-account, multi-account,
    // token owner/mint, outer program, and unknown-key short-circuit!
    let root = fixture.dir.path().canonicalize().unwrap();
    let desc = CompactV2LocalDescriptor::mainnet(EPOCH, "test-acct-tx").unwrap();
    let archive = CompactV2Archive::open_local(&root, desc).unwrap();

    // 2a. Single account (OWNER_1: appears ONLY as Frame 2 token balance owner in block 1 tx 0!)
    let mut owner_hits: Vec<V3AccountTxHit> = Vec::new();
    let st_owner = archive
        .scan_v3_account_txs(
            &[OWNER_1],
            None,
            V3AccountTxScanOptions {
                include_token_balances: true,
                include_primary_signatures: true,
                workers: 2,
            },
            |hit| {
                owner_hits.push(hit);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(st_owner.blocks_in_range, 3);
    assert_eq!(st_owner.blocks_skipped_by_frame0, 2);
    assert_eq!(st_owner.blocks_decoded, 1);
    assert_eq!(owner_hits.len(), 1);
    assert_eq!(owner_hits[0].slot, FIRST_SLOT + 1);
    assert_eq!(owner_hits[0].tx_index, 0);
    assert_eq!(owner_hits[0].account_slot, 0);
    assert_eq!(owner_hits[0].status, ExecutionStatus::Succeeded);
    assert!(owner_hits[0].roles.contains(V3AccountTxRoles::TOKEN_OWNER));
    assert!(!owner_hits[0].roles.contains(V3AccountTxRoles::SIGNER));
    assert_eq!(
        owner_hits[0].primary_signature,
        Some(fixture.block_sigs[1][0])
    );

    // 2b. Multi-account batch query: [WALLET_A, MINT_X, PROG_ALPHA]
    let mut multi_hits: Vec<V3AccountTxHit> = Vec::new();
    let st_multi = archive
        .scan_v3_account_txs(
            &[WALLET_A, MINT_X, PROG_ALPHA],
            None,
            V3AccountTxScanOptions {
                include_token_balances: true,
                include_primary_signatures: true,
                workers: 2,
            },
            |hit| {
                multi_hits.push(hit);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(st_multi.blocks_decoded, 3);
    // Block 0 tx 0: WALLET_A (slot 0: SIGNER|STATIC), PROG_ALPHA (slot 2: STATIC|OUTER_PROGRAM)
    // Block 0 tx 1 (failed): WALLET_A (slot 0: SIGNER|STATIC), PROG_ALPHA (slot 2: STATIC|OUTER_PROGRAM)
    // Block 1 tx 0: MINT_X (slot 1: TOKEN_MINT)
    // Block 2 tx 0: PROG_ALPHA (slot 2: STATIC|OUTER_PROGRAM)
    // Block 2 tx 1: WALLET_A (slot 0: SIGNER|STATIC)
    let summary: Vec<(u64, u32, usize, ExecutionStatus, u8, Option<[u8; 64]>)> = multi_hits
        .iter()
        .map(|h| {
            (
                h.slot,
                h.tx_index,
                h.account_slot,
                h.status,
                h.roles.bits(),
                h.primary_signature,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                FIRST_SLOT,
                0,
                0,
                ExecutionStatus::Succeeded,
                V3AccountTxRoles::SIGNER | V3AccountTxRoles::STATIC_ACCOUNT,
                Some(fixture.block_sigs[0][0]),
            ),
            (
                FIRST_SLOT,
                0,
                2,
                ExecutionStatus::Succeeded,
                V3AccountTxRoles::STATIC_ACCOUNT | V3AccountTxRoles::OUTER_PROGRAM,
                Some(fixture.block_sigs[0][0]),
            ),
            (
                FIRST_SLOT,
                1,
                0,
                ExecutionStatus::Failed,
                V3AccountTxRoles::SIGNER | V3AccountTxRoles::STATIC_ACCOUNT,
                Some(fixture.block_sigs[0][1]),
            ),
            (
                FIRST_SLOT,
                1,
                2,
                ExecutionStatus::Failed,
                V3AccountTxRoles::STATIC_ACCOUNT | V3AccountTxRoles::OUTER_PROGRAM,
                Some(fixture.block_sigs[0][1]),
            ),
            (
                FIRST_SLOT + 1,
                0,
                1,
                ExecutionStatus::Succeeded,
                V3AccountTxRoles::TOKEN_MINT,
                Some(fixture.block_sigs[1][0]),
            ),
            (
                FIRST_SLOT + 3,
                0,
                2,
                ExecutionStatus::Succeeded,
                V3AccountTxRoles::STATIC_ACCOUNT | V3AccountTxRoles::OUTER_PROGRAM,
                Some(fixture.block_sigs[2][0]),
            ),
            (
                FIRST_SLOT + 3,
                1,
                0,
                ExecutionStatus::Succeeded,
                V3AccountTxRoles::SIGNER | V3AccountTxRoles::STATIC_ACCOUNT,
                Some(fixture.block_sigs[2][1]),
            ),
        ]
    );

    // 2c. Unknown key short-circuits at Frame 0 with 0 decoded blocks!
    let st_unk = archive
        .scan_v3_account_txs(
            &[UNKNOWN_KEY],
            None,
            V3AccountTxScanOptions::default(),
            |_| {
                panic!("unknown key must never match");
            },
        )
        .unwrap();
    assert_eq!(st_unk.blocks_skipped_by_frame0, 3);
    assert_eq!(st_unk.blocks_decoded, 0);
}

#[test]
fn definitive_v3_archive_open_local_with_mmap_matches_pread() {
    let fixture = build_sharded_definitive_v3_fixture(true);
    let desc_pread = CompactV2LocalDescriptor::mainnet(EPOCH, "gen-pread").unwrap();
    let desc_mmap = CompactV2LocalDescriptor::mainnet(EPOCH, "gen-mmap").unwrap();

    let pread_archive = CompactV2Archive::open_local(fixture.dir.path(), desc_pread).unwrap();
    let mmap_archive =
        CompactV2Archive::open_local_with_mmap(fixture.dir.path(), desc_mmap, 4).unwrap();

    let mut pread_hits = Vec::new();
    let mut mmap_hits = Vec::new();
    let opts = V3AccountTxScanOptions {
        include_token_balances: true,
        include_primary_signatures: true,
        workers: 2,
    };
    let st_pread = pread_archive
        .scan_v3_account_txs(&[WALLET_A, MINT_X, PROG_ALPHA], None, opts, |h| {
            pread_hits.push((
                h.slot,
                h.tx_index,
                h.account_slot,
                h.roles.bits(),
                h.primary_signature,
            ));
            Ok(())
        })
        .unwrap();
    let st_mmap = mmap_archive
        .scan_v3_account_txs(&[WALLET_A, MINT_X, PROG_ALPHA], None, opts, |h| {
            mmap_hits.push((
                h.slot,
                h.tx_index,
                h.account_slot,
                h.roles.bits(),
                h.primary_signature,
            ));
            Ok(())
        })
        .unwrap();
    assert_eq!(pread_hits, mmap_hits);
    assert_eq!(st_pread.blocks_decoded, st_mmap.blocks_decoded);
    assert_eq!(
        st_pread.blocks_skipped_by_frame0,
        st_mmap.blocks_skipped_by_frame0
    );

    let mut pread_txs = Vec::new();
    let mut mmap_txs = Vec::new();
    pread_archive
        .scan_v3_filtered_transactions(
            V3TransactionMatchKind::RequiredSigner,
            WALLET_A,
            None,
            2,
            |m| {
                pread_txs.push((m.slot, m.tx_index, m.status, m.primary_signature));
                Ok(())
            },
        )
        .unwrap();
    mmap_archive
        .scan_v3_filtered_transactions(
            V3TransactionMatchKind::RequiredSigner,
            WALLET_A,
            None,
            2,
            |m| {
                mmap_txs.push((m.slot, m.tx_index, m.status, m.primary_signature));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(pread_txs, mmap_txs);
    assert!(!mmap_txs.is_empty());
}

#[test]
fn i11_visit_v3_block_tx_accounts_allows_reentrant_reads_and_partial_reads_verify_sig_count() {
    let fixture = build_sharded_definitive_v3_fixture(true);
    let reader = open_counting_reader(fixture.dir.path());

    // 1. Re-entrancy inside `visit_v3_block_tx_accounts` callback must NOT panic with BorrowMutError.
    let mut nested_slots = Vec::new();
    let f0 = reader
        .visit_v3_block_tx_accounts(
            0,
            V3TxAccountScanMode::WithTokenBalances,
            true,
            |_outer_f0, tx| {
                if tx.tx_index == 0 {
                    let nested_f0 = reader.read_v3_frame0(1)?.expect("frame0");
                    nested_slots.push(nested_f0.slot);
                    let nested_blk = reader.read_block(2)?;
                    nested_slots.push(nested_blk.block.header.slot);
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(f0.slot, FIRST_SLOT);
    assert_eq!(nested_slots, vec![FIRST_SLOT + 1, FIRST_SLOT + 3]);

    // 2. Partial reads (`read_v3_frame0` & `visit_v3_block_tx_accounts`) must reject
    // a slot_offsets.bin row whose `signature_count` disagrees with Frame 0's `signature_counts`.
    let so_path = fixture.dir.path().join("slot_offsets.bin");
    let mut so_bytes = std::fs::read(&so_path).unwrap();
    let (mut hdr, entries) = parse_slot_offsets_v3_file(&so_bytes).unwrap();
    hdr.blocks_bytes += 64;
    let mut bad_row = entries[1].row;
    bad_row.signature_count += 1;
    let hdr_bytes = encode_slot_offsets_v3_header(&hdr).unwrap();
    so_bytes[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN].copy_from_slice(&hdr_bytes);
    let r1_off = slot_offsets_v3_row_offset(&hdr, entries[1].slot).unwrap() as usize;
    let r1_bytes = encode_slot_offsets_v3_row(&bad_row).unwrap();
    so_bytes[r1_off..r1_off + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN].copy_from_slice(&r1_bytes);
    std::fs::write(&so_path, &so_bytes).unwrap();
    let shard0_path = fixture.dir.path().join("blocks-000.zstd");
    let mut shard0 = std::fs::read(&shard0_path).unwrap();
    shard0.extend_from_slice(&[0u8; 64]);
    std::fs::write(&shard0_path, &shard0).unwrap();

    let tampered_reader = open_counting_reader(fixture.dir.path());
    let err_f0 = tampered_reader
        .read_v3_frame0(1)
        .expect_err("partial Frame 0 read must reject mismatched row signature_count");
    assert!(
        err_f0.to_string().contains("signature count mismatch"),
        "unexpected error: {err_f0}"
    );
    let err_visit = tampered_reader
        .visit_v3_block_tx_accounts(1, V3TxAccountScanMode::AccountsOnly, false, |_, _| Ok(()))
        .expect_err("visit_v3_block_tx_accounts must reject mismatched row signature_count");
    assert!(
        err_visit.to_string().contains("signature count mismatch"),
        "unexpected error: {err_visit}"
    );
}

#[test]
fn v5_1b_2f_streaming_tx_account_scanner_reads_only_f0_and_f1a_and_decodes_full_blocks() {
    use blockzilla_compact::OwnedCompactAddressTableLookup;

    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let registry_keys = [
        WALLET_A,   // 1
        WALLET_B,   // 2
        PROG_ALPHA, // 3
        PROG_BETA,  // 4
        MINT_X,     // 5
        OWNER_1,    // 6
        DEST_1,     // 7
        WALLET_C,   // 8
    ];
    let mut reg_bytes = Vec::with_capacity(registry_keys.len() * 32);
    for k in &registry_keys {
        reg_bytes.extend_from_slice(k);
    }
    fs::write(root.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg_bytes).unwrap();

    let base_time = 1_750_000_000i64;
    let base_height = 350_000_000u64;

    // Build a V0 message with ALT lookup + large instruction data so F1b >> F1a.
    let v0_msg_bytes = {
        let msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2, 3],
                data: ArchiveV2HotInstructionData::Raw(vec![0xAB; 512]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(8),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        wincode::config::serialize(&msg, wincode_leb128_config()).unwrap()
    };
    let v0_meta_bytes = {
        let meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000; 4],
            post_balances: vec![995_000, 1_000_000, 1_000_000, 1_000_000],
            inner_instructions: Some(Vec::new()),
            logs: None,
            pre_token_balances: Vec::new(),
            post_token_balances: Vec::new(),
            rewards: Vec::new(),
            loaded_writable_addresses: vec![CompactPubkey::Id(7)], // DEST_1
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)], // OWNER_1
            return_data: None,
            compute_units_consumed: Some(2_500),
            cost_units: None,
        };
        wincode::config::serialize(&meta, wincode_leb128_config()).unwrap()
    };

    // Block 0: tx 0 legacy + tx 1 V0 ALT (with loaded_writable=DEST_1, loaded_readonly=OWNER_1)
    let mut b0 = build_block_blob(
        FIRST_SLOT,
        FIRST_SLOT - 1,
        0,
        base_time,
        base_height,
        vec![TxSpec {
            sig_count: 1,
            failed: false,
            has_inner: true,
            has_token_balances: false,
            msg: make_legacy_msg(1, &[2, 3], 1, 0),
            meta: make_meta(false, 2, Vec::new(), Vec::new()),
        }],
    );
    let msg_off = b0.message_bytes.len() as u32;
    b0.message_bytes.extend_from_slice(&v0_msg_bytes);
    let meta_off = b0.metadata_bytes.len() as u32;
    b0.metadata_bytes.extend_from_slice(&v0_meta_bytes);
    b0.tx_rows.push(ArchiveV2HotTxRow {
        tx_index: 1,
        flags: ARCHIVE_V2_TX_FLAG_MESSAGE_V0
            | ARCHIVE_V2_TX_FLAG_HAS_METADATA
            | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
            | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
        message_offset: msg_off,
        message_len: v0_msg_bytes.len() as u32,
        metadata_offset: meta_off,
        metadata_len: v0_meta_bytes.len() as u32,
        signature_count: 1,
        reserved: [0; 3],
    });
    b0.tx_count = 2;

    // Block 1: token balance (owner=OWNER_1, mint=MINT_X) + bulky instruction data
    let b1 = build_block_blob(
        FIRST_SLOT + 1,
        FIRST_SLOT,
        1,
        base_time + 1,
        base_height + 1,
        vec![TxSpec {
            sig_count: 1,
            failed: false,
            has_inner: true,
            has_token_balances: true,
            msg: {
                let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                    header: CompactMessageHeader {
                        num_required_signatures: 1,
                        num_readonly_signed_accounts: 0,
                        num_readonly_unsigned_accounts: 1,
                    },
                    account_keys: vec![
                        CompactPubkey::Id(2),
                        CompactPubkey::Id(7),
                        CompactPubkey::Id(4),
                    ],
                    recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
                    instructions: vec![ArchiveV2HotInstruction {
                        program_id_index: 2,
                        accounts: vec![0, 1],
                        data: ArchiveV2HotInstructionData::Raw(vec![0xCD; 512]),
                    }],
                });
                wincode::config::serialize(&msg, wincode_leb128_config()).unwrap()
            },
            meta: make_meta(
                false,
                3,
                Vec::new(),
                vec![CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(5)),
                    owner: Some(CompactPubkey::Id(6)),
                    program_id: Some(CompactPubkey::Id(4)),
                    amount: 500_000,
                    decimals: 6,
                }],
            ),
        }],
    );

    let orig_blocks = [b0, b1];
    let sigs_per_block = [vec![[0xA0; 64], [0xA1; 64]], vec![[0xB0; 64]]];
    let mut shard0 = Vec::new();
    let mut so_rows = Vec::new();
    let mut lens = Vec::new(); // (f0_zlen, f1a_zlen, f1b_zlen, f2_zlen, f3_zlen)
    let mut enc_scratch = V3EncodeScratch::default();
    let encode_opts = V3EncodeOptions {
        emit_v5: true,
        key_source: Some(V3KeySource::PostRemapRegistry(&reg_bytes)),
        ..Default::default()
    };

    for (block_id, (block, sigs)) in orig_blocks.iter().zip(sigs_per_block.iter()).enumerate() {
        encode_v3_frames_from_hot_block_into_scratch(block, encode_opts, &mut enc_scratch).unwrap();
        let f1a_z = compress_zstd(enc_scratch.frame1a_bytes());
        let f1b_z = compress_zstd(enc_scratch.frame1b_bytes());
        let f0_raw = enc_scratch
            .encode_frame0_v5_with_f1a_len_into_buf(f1a_z.len() as u32)
            .unwrap();
        let f0_z = compress_zstd(f0_raw);
        let f2_z = compress_zstd(&enc_scratch.frame2_bytes);
        let f3_z = compress_zstd(&enc_scratch.frame3_bytes);
        let f1_total_z = (f1a_z.len() + f1b_z.len()) as u32;

        let off = shard0.len() as u32;
        shard0.extend_from_slice(&f0_z);
        shard0.extend_from_slice(&f1a_z);
        shard0.extend_from_slice(&f1b_z);
        shard0.extend_from_slice(&f2_z);
        shard0.extend_from_slice(&f3_z);
        for sig in sigs {
            shard0.extend_from_slice(sig);
        }
        so_rows.push((
            block.header.slot,
            ArchiveV3SlotOffsetsRow {
                block_id: block_id as u32,
                compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(0, off).unwrap(),
                block_time_delta: (block.header.block_time.unwrap() - base_time) as i32,
                f0_len: f0_z.len() as u32,
                f1_len: f1_total_z,
                f1a_len: 0,
                f1b_len: 0,
                f2_len: f2_z.len() as u32,
                f3_len: f3_z.len() as u32,
                c_len: 0,
                signature_count: sigs.len() as u32,
                rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
                row_flags: 0,
            },
        ));
        lens.push((f0_z.len(), f1a_z.len(), f1b_z.len(), f2_z.len(), f3_z.len()));
    }
    fs::write(root.join(archive_v3_blocks_shard_file_name(0)), &shard0).unwrap();

    let so_hdr = ArchiveV3SlotOffsetsHeader {
        version: ARCHIVE_V3_SLOT_OFFSETS_VERSION,
        flags: ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V5
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY
            | ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS,
        epoch: EPOCH as u32,
        slot_count: SLOTS_PER_EPOCH as u32,
        first_slot: FIRST_SLOT,
        block_count: so_rows.len() as u32,
        registry_pubkey_count: registry_keys.len() as u32,
        blocks_bytes: shard0.len() as u64,
        prev_last_slot_delta: 1,
        first_block_height_block_id: 0,
        first_block_height: base_height,
        base_block_time: base_time,
        blockhash_tail_count: 1,
        vote_hash_row_len: 0,
        zstd_level: 3,
        shard_count: 1,
        build_id: [0u8; 16],
        registry_sha256_prefix: [0u8; 8],
        blockhash_registry_sha256_prefix: [0u8; 8],
        vote_hash_registry_sha256_prefix: [0u8; 8],
        block_version: 0,
        stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
    };
    let mut so_file = vec![0u8; so_hdr.file_len().unwrap() as usize];
    so_file[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN]
        .copy_from_slice(&encode_slot_offsets_v3_header(&so_hdr).unwrap());
    for (slot, row) in &so_rows {
        let pos = slot_offsets_v3_row_offset(&so_hdr, *slot).unwrap() as usize;
        so_file[pos..pos + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_row(row).unwrap());
    }
    fs::write(root.join(ARCHIVE_V3_SLOT_OFFSETS_FILE), &so_file).unwrap();

    let bhr_bytes = encode_merged_blockhash_registry_v3(
        &ArchiveV3BlockhashRegistryHeader {
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            epoch: EPOCH,
            tail_count: 1,
            prev_last_slot: FIRST_SLOT - 1,
        },
        &[[0x01; 32]],
        &[[0x10; 32], [0x20; 32]],
        SLOTS_PER_EPOCH,
    )
    .unwrap();
    fs::write(root.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bhr_bytes).unwrap();

    let reader = open_counting_reader(root);
    let _ = reader.source().take_reads();

    // 1. AccountsOnly on v5 (`1b-2F`): reads ONLY F0 + F1a (ZERO bytes of F1b, F2, F3, sigs!),
    //    AND still resolves V0 LUT loaded_writable + loaded_readonly + outer_program_indices!
    let mut saw_v0_lut_writable = false;
    let mut saw_v0_lut_readonly = false;
    let mut saw_outer_prog = false;
    let f0 = reader
        .visit_v3_block_tx_accounts(0, V3TxAccountScanMode::AccountsOnly, true, |f0, tx| {
            if tx.tx_index == 1 {
                saw_v0_lut_writable = tx
                    .loaded_writable
                    .iter()
                    .any(|&pk| f0.resolve_local_cpk(pk).unwrap() == CompactPubkey::Id(7));
                saw_v0_lut_readonly = tx
                    .loaded_readonly
                    .iter()
                    .any(|&pk| f0.resolve_local_cpk(pk).unwrap() == CompactPubkey::Id(6));
                saw_outer_prog = tx.outer_program_indices == [1];
            }
            Ok(())
        })
        .unwrap();
    assert!(f0.is_v5());
    assert_eq!(f0.frame1a_compressed_len as usize, lens[0].1);
    assert!(saw_v0_lut_writable && saw_v0_lut_readonly && saw_outer_prog);
    let reads_f0_f1a = reader.source().take_reads();
    let total_f0_f1a: usize = reads_f0_f1a.iter().map(|r| r.2).sum();
    assert_eq!(
        total_f0_f1a,
        lens[0].0 + lens[0].1,
        "v5 AccountsOnly MUST read ONLY f0_len + f1a_len (zero F1b/F2/F3/sigs)"
    );

    // 2. WithTokenBalances on v5 (`1b-2F`): reads ONLY F0 + F1a + F2 (ZERO bytes of F1b or F3!)
    let mut saw_owner = false;
    let mut saw_mint = false;
    reader
        .visit_v3_block_tx_accounts(1, V3TxAccountScanMode::WithTokenBalances, true, |f0, tx| {
            saw_owner |= tx
                .token_owners
                .iter()
                .any(|&pk| f0.resolve_local_cpk(pk).unwrap() == CompactPubkey::Id(6));
            saw_mint |= tx
                .token_mints
                .iter()
                .any(|&pk| f0.resolve_local_cpk(pk).unwrap() == CompactPubkey::Id(5));
            Ok(())
        })
        .unwrap();
    assert!(saw_owner && saw_mint);
    let reads_f0_f1a_f2 = reader.source().take_reads();
    let total_f0_f1a_f2: usize = reads_f0_f1a_f2.iter().map(|r| r.2).sum();
    assert_eq!(
        total_f0_f1a_f2,
        lens[1].0 + lens[1].1 + lens[1].3,
        "v5 WithTokenBalances MUST read ONLY f0_len + f1a_len + f2_len (skipping F1b & F3!)"
    );

    // 3. Full block decode, selective read_block_frames, read_block_with_signatures, and
    //    CompactV2Archive::scan_v3_account_txs all work seamlessly on v5 split Frame 1!
    for (idx, orig) in orig_blocks.iter().enumerate() {
        let dec = reader.read_block(idx).unwrap();
        assert_eq!(dec.block.header.slot, orig.header.slot);
        assert_eq!(dec.block.tx_count, orig.tx_count);
        assert_eq!(dec.block.message_bytes, orig.message_bytes);
        assert_eq!(dec.block.metadata_bytes, orig.metadata_bytes);

        let led = reader
            .read_block_frames(idx, V3FrameMode::LedgerOnly)
            .unwrap();
        assert_eq!(led.block.message_bytes, orig.message_bytes);

        let (dec_s, sigs) = reader.read_block_with_signatures(idx).unwrap();
        assert_eq!(dec_s.block.message_bytes, orig.message_bytes);
        assert_eq!(sigs, sigs_per_block[idx]);
    }

    let canon = root.canonicalize().unwrap();
    let desc = CompactV2LocalDescriptor::mainnet(EPOCH, "test-v5-1b-2f").unwrap();
    let archive = CompactV2Archive::open_local(&canon, desc).unwrap();
    let mut lut_hits = Vec::new();
    archive
        .scan_v3_account_txs(
            &[DEST_1],
            None,
            V3AccountTxScanOptions {
                include_token_balances: false,
                include_primary_signatures: true,
                workers: 2,
            },
            |hit| {
                lut_hits.push(hit);
                Ok(())
            },
        )
        .unwrap();
    assert!(
        lut_hits.iter().any(|h| h.slot == FIRST_SLOT
            && h.tx_index == 1
            && h.roles.contains(V3AccountTxRoles::LOADED_WRITABLE)
            && h.primary_signature == Some([0xA1; 64])),
        "scan_v3_account_txs (include_token_balances=false) MUST discover V0 LUT accounts from F1a alone! hits={lut_hits:?}"
    );
}
