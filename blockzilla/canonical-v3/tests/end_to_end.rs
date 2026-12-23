use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_GENERATION_MANIFEST_FILE, ARCHIVE_V2_META_FILE, ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V2_SKIPPED_SLOTS_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
    ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE, ARCHIVE_V3_FRAME0_VERSION_V6,
    ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4, ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY,
    ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA,
    ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED, ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED, ArchiveV2HotBlockBlob,
    ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndexRow, ArchiveV2HotInstruction,
    ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload,
    ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2SystemInstructionData,
    ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset, ArchiveV2VoteStateUpdate,
    ArchiveV2VoteTowerSync, ArchiveV3GenerationManifest, BLOCK_TIME_GAP_FILE, FRAME0_SIDECAR_DATA,
    FRAME0_SIDECAR_INDEX, FRAME0_SIDECAR_V3_HEADER_LEN, ReplayMetadataOverlayRecord,
    ReplayMetadataOverlayWriter, ReplayOverlayProvenance, V3EncodeOptions, V3EncodeScratch,
    WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY, WINCODE_ARCHIVE_V2_FLAG_LEB128,
    WINCODE_ARCHIVE_V2_VERSION, WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD,
    WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA, WINCODE_ARCHIVE_V3_VERSION,
    WincodeArchiveV2Footer, WincodeArchiveV2Genesis, WincodeArchiveV2GenesisEpochSchedule,
    WincodeArchiveV2GenesisFeeParams, WincodeArchiveV2GenesisInflationParams,
    WincodeArchiveV2GenesisPohParams, WincodeArchiveV2GenesisRentParams, WincodeArchiveV2Header,
    WincodeArchiveV2PohRecord, WincodeArchiveV2PohRecordLegacyNoSignatureCount,
    WincodeArchiveV2ShreddingRecord, archive_v3_blocks_shard_file_name,
    compute_archive_v3_generation_digest, decode_frame0_v3_header,
    decode_merged_blockhash_registry_header_v3, decode_v6_frame0,
    deserialize_archive_v3_hot_block_blob, encode_v3_frames_from_hot_block_into_scratch,
    frame0_v3_data_offset, frame0_v3_expected_file_len, is_merged_blockhash_registry_v3,
    is_vote_hash_registry_v2, parse_slot_offsets_v3_file, slot_offsets_v3_shard_lengths,
    write_archive_v2_hot_block_index, write_archive_v3_hot_block_index,
};
use blockzilla_canonical_v3::{
    AuditOptions, RegistryOrderMode, SealOptions, UpgradeOptions, VerifyOptions, audit_epoch_dir,
    seal_epoch, upgrade_epoch, verify_epoch,
};
use blockzilla_compact::{
    CompactInnerInstruction, CompactInnerInstructions, CompactMessageHeader, CompactMetaV1,
    CompactPohEntry, CompactPohEntryLegacyNoSignatureCount, CompactShredding, CompactTokenBalance,
    OwnedCompactRecentBlockhash, parse_logs,
};
use blockzilla_compact_v2_reader::{
    ArchiveReader as CompactArchiveReader, COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_BYTES,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, PinnedLocalRangeSource as CompactPinnedSource,
    SignedInstruction, SignedMessage, SignedMessageVersion, VoteHashRegistry,
    poh::{derive_entry_hash, signature_mixin},
    reconstruct_instruction_data_canonical, serialize_signed_message,
};
use blockzilla_primitives::{CompactPubkey, WincodeLeb128FramedWriter, wincode_leb128_config};
use blockzilla_read_sdk::{
    ArchiveReader as ReadSdkArchiveReader, PinnedLocalRangeSource as SdkPinnedSource,
};
use blockzilla_registry::KeyIndex;
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use wincode::SchemaWrite;

const SLOTS_PER_EPOCH: u64 = 64;
const TICKS_PER_SLOT: u64 = 2;
const HASHES_PER_TICK: u64 = 4;

struct WritableCleanup(Vec<PathBuf>);

impl WritableCleanup {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn watch(&mut self, path: PathBuf) {
        self.0.push(path);
    }
}

impl Drop for WritableCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            make_tree_writable(p);
        }
    }
}

fn make_tree_writable(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                if let Ok(rd) = fs::read_dir(path) {
                    for e in rd.flatten() {
                        make_tree_writable(&e.path());
                    }
                }
            } else {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
            }
        }
    }
}

fn copy_dir_writable(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_p = entry.path();
        let dst_p = dst.join(entry.file_name());
        fs::copy(&src_p, &dst_p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst_p, fs::Permissions::from_mode(0o644));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o755));
    }
}

// Mirror of LegacyPlain outer block (no consensus tail) for synthetic V2 testing.
#[derive(Serialize, SchemaWrite)]
struct TestLegacyPlainHotBlockBlob {
    header: ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows: Vec<ArchiveV2HotTxRow>,
    message_bytes: Vec<u8>,
    metadata_bytes: Vec<u8>,
}

// Mirror of May24 Legacy message (instruction data tags shifted by -2 for ComputeBudget..VoteTowerSync).
#[derive(Serialize, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
enum TestMay24Message {
    Legacy(TestMay24LegacyMessage),
}

#[derive(Serialize, SchemaWrite)]
struct TestMay24LegacyMessage {
    header: CompactMessageHeader,
    account_keys: Vec<CompactPubkey>,
    recent_blockhash: OwnedCompactRecentBlockhash,
    instructions: Vec<TestMay24Instruction>,
}

#[derive(Serialize, SchemaWrite)]
struct TestMay24Instruction {
    program_id_index: u8,
    accounts: Vec<u8>,
    data: TestMay24InstructionData,
}

#[allow(dead_code)]
#[derive(Serialize, SchemaWrite)]
enum TestMay24InstructionData {
    Raw(Vec<u8>),
    ComputeBudget(blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData),
    System(ArchiveV2SystemInstructionData),
}

// Mirror of LegacyRawError metadata (`err: Option<Vec<u8>>`).
#[derive(Serialize, SchemaWrite)]
struct TestLegacyRawErrorMeta {
    err: Option<Vec<u8>>,
    fee: u64,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    inner_instructions: Option<Vec<CompactInnerInstructions>>,
    logs: Option<blockzilla_compact::CompactLogStream>,
    pre_token_balances: Vec<CompactTokenBalance>,
    post_token_balances: Vec<CompactTokenBalance>,
    rewards: Vec<blockzilla_compact::CompactReward>,
    loaded_writable_addresses: Vec<CompactPubkey>,
    loaded_readonly_addresses: Vec<CompactPubkey>,
    return_data: Option<blockzilla_compact::CompactReturnData>,
    compute_units_consumed: Option<u64>,
    cost_units: Option<u64>,
}

fn write_framed_record_raw(writer: &mut impl Write, payload: &[u8]) {
    let mut len = payload.len() as u64;
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        writer.write_all(&[byte]).unwrap();
        if len == 0 {
            break;
        }
    }
    writer.write_all(payload).unwrap();
}

/// Convert minimal LEB128-encoded slot `0` or non-zero at byte offset 0 into padded 2-byte LEB128
/// so `HistoricalSourceLeb128` accepts it while strict `wincode_leb128_config` rejects it.
fn pad_leading_varint_u64(encoded: &[u8]) -> Vec<u8> {
    assert!(!encoded.is_empty());
    // For single-byte varints (< 128), replacing `[v]` with `[0x80 | v, 0x00]` creates a valid
    // padded LEB128 encoding for the exact same integer value `v`.
    let first = encoded[0];
    assert!(first < 0x80, "expected single-byte leading varint");
    let mut out = Vec::with_capacity(encoded.len() + 1);
    out.push(0x80 | first);
    out.push(0x00);
    out.extend_from_slice(&encoded[1..]);
    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

fn sign_tx(
    signing_key: &SigningKey,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[(u8, &[u8], &[u8])],
) -> [u8; 64] {
    let signed_ixs: Vec<SignedInstruction<'_>> = instructions
        .iter()
        .map(|(pid, accts, data)| SignedInstruction {
            program_id_index: *pid,
            accounts: accts,
            data,
        })
        .collect();
    let msg = SignedMessage {
        version: SignedMessageVersion::Legacy,
        header: CompactMessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        static_account_keys: static_keys,
        recent_blockhash,
        instructions: &signed_ixs,
    };
    let wire = serialize_signed_message(&msg).unwrap();
    signing_key.sign(&wire).to_bytes()
}

#[test]
fn canonical_v3_end_to_end_upgrades_all_9_drifts_and_fails_closed_on_tamper() {
    blockzilla_canonical_v3::profile::init_from_env();
    let tmp = TempDir::new().unwrap();
    let mut cleanup = WritableCleanup::new();

    let src_epoch0 = tmp.path().join("v2-epoch-0");
    let src_epoch1 = tmp.path().join("v2-epoch-1");
    let v3_epoch0 = tmp.path().join("v3-epoch-0");
    let v3_epoch1 = tmp.path().join("v3-epoch-1");
    let external_genesis = tmp.path().join("external-genesis.bin");
    let overlay_path = tmp.path().join("epoch0-replay-overlay.bin");
    cleanup.watch(v3_epoch0.clone());
    cleanup.watch(v3_epoch1.clone());

    fs::create_dir_all(&src_epoch0).unwrap();
    fs::create_dir_all(&src_epoch1).unwrap();

    // Shared deterministic keys:
    // Make signer_hi appear MORE often in messages/meta than signer_lo, but place signer_lo FIRST
    // in the V2 first-seen registry to test usage-sorted reordering in V3!
    let sk_lo = SigningKey::from_bytes(&[11u8; 32]);
    let sk_hi = SigningKey::from_bytes(&[22u8; 32]);
    let pk_lo: [u8; 32] = sk_lo.verifying_key().to_bytes();
    let pk_hi: [u8; 32] = sk_hi.verifying_key().to_bytes();
    let pk_dest = [33u8; 32];
    let pk_sys = blockzilla_primitives::SYSTEM_PROGRAM_ID;
    let pk_vote_prog = blockzilla_primitives::VOTE_PROGRAM_ID;
    let pk_mint = [44u8; 32];
    let pk_token_prog = [55u8; 32];

    let src_reg_e0 = vec![pk_lo, pk_hi, pk_dest, pk_sys];
    // IDs (1-based): lo=1, hi=2, dest=3, sys=4.

    // -----------------------------------------------------------------------
    // 1. Build Dirty V2 Epoch 0 (drifts 2, 3, 4, 5, 6, 7, 8, 9)
    // -----------------------------------------------------------------------
    let genesis_bin_bytes = b"synthetic-canonical-v3-genesis-bin-payload-2026".to_vec();
    fs::write(&external_genesis, &genesis_bin_bytes).unwrap();
    let genesis_hash = sha256(&genesis_bin_bytes);

    // Block 0 (slot 0, parent 0) & Block 1 (slot 2, parent 0) -> slot 1 is skipped.
    // Tx(0,0): signer = hi, NO metadata (will be backfilled with bit 11).
    // Tx(0,1): signer = hi, failed tx with LegacyRawError metadata, missing inner_ix/logs/token_balances (bits 12, 13, 14).
    // Tx(2,0): signer = hi, existing logs (must NOT be overwritten by overlay!).
    // Tx(2,1): signer = lo, valid metadata (makes `lo` appear only 1 time vs `hi` 3 times -> proves reordering).
    let sys_transfer_bytes = {
        let mut v = vec![2, 0, 0, 0];
        v.extend_from_slice(&500u64.to_le_bytes());
        v
    };

    // Derive authentic PoH hashes BEFORE signing txs? Wait: tx signs blockhash, and blockhash IS the
    // final entry hash (which mixes tx signatures)! In Solana, tx references PREVIOUS blockhash!
    // Block 0 references genesis_hash (`previous_blockhash_id = 0` in no-boundary layout? Wait: in no-boundary
    // V2 layout, block 0 has `blockhash_id = 0, previous_blockhash_id = 0` and uses `recent_blockhash = Nonce(genesis_hash)`
    // or in boundary-less V2 block 1 references `Id(0)` = block 0's hash!).
    let b0_tx0_sig = sign_tx(
        &sk_hi,
        &[pk_hi, pk_dest, pk_sys],
        genesis_hash,
        &[(2, &[0, 1], &sys_transfer_bytes)],
    );
    let b0_tx1_sig = sign_tx(
        &sk_hi,
        &[pk_hi, pk_dest, pk_sys],
        genesis_hash,
        &[(2, &[0, 1], &sys_transfer_bytes)],
    );
    let b0_mixin = signature_mixin([&b0_tx0_sig, &b0_tx1_sig]).unwrap();
    let b0_hash = derive_entry_hash(genesis_hash, 1, 2, Some(b0_mixin)).unwrap();

    // Block 1 (slot 2, parent 0) uses recent_blockhash = Id(0) -> resolves to b0_hash in source!
    let b1_tx0_sig = sign_tx(
        &sk_hi,
        &[pk_hi, pk_dest, pk_sys],
        b0_hash,
        &[(2, &[0, 1], &sys_transfer_bytes)],
    );
    let b1_tx1_sig = sign_tx(
        &sk_lo,
        &[pk_lo, pk_dest, pk_sys],
        b0_hash,
        &[(2, &[0, 1], &sys_transfer_bytes)],
    );
    let b1_mixin = signature_mixin([&b1_tx0_sig, &b1_tx1_sig]).unwrap();
    let b1_hash = derive_entry_hash(b0_hash, 1, 2, Some(b1_mixin)).unwrap();

    // Serialize May24 messages for Block 0 & Block 1 (using legacy IDs: hi=2, lo=1, dest=3, sys=4).
    let make_may24_msg = |signer_id: u32, rbh: OwnedCompactRecentBlockhash| {
        let m = TestMay24Message::Legacy(TestMay24LegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(signer_id),
                CompactPubkey::Id(3),
                CompactPubkey::Id(4),
            ],
            recent_blockhash: rbh,
            instructions: vec![TestMay24Instruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: TestMay24InstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                    lamports: 500,
                }),
            }],
        });
        wincode::config::serialize(&m, wincode_leb128_config()).unwrap()
    };

    let b0_msg0 = make_may24_msg(2, OwnedCompactRecentBlockhash::Nonce(genesis_hash));
    let b0_msg1 = make_may24_msg(2, OwnedCompactRecentBlockhash::Nonce(genesis_hash));
    // LegacyRawError metadata (StoredTransactionError::InsufficientFundsForFee serialized raw tag u32 LE = 4).
    let raw_err_bytes = 4u32.to_le_bytes().to_vec();
    let b0_meta1 = wincode::config::serialize(
        &TestLegacyRawErrorMeta {
            err: Some(raw_err_bytes),
            fee: 5000,
            pre_balances: vec![10_000, 0, 1],
            post_balances: vec![5000, 0, 1],
            inner_instructions: None,
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: Some(200),
        },
        wincode_leb128_config(),
    )
    .unwrap();

    let empty_keys = KeyIndex::build_from_slice_low_memory(&[]);
    let source_logs = parse_logs(&["Program log: keep_source_log".to_owned()], &empty_keys);
    let b1_msg0 = make_may24_msg(2, OwnedCompactRecentBlockhash::Id(0));
    let b1_msg1 = make_may24_msg(1, OwnedCompactRecentBlockhash::Id(0));
    let b1_meta0 = wincode::config::serialize(
        &TestLegacyRawErrorMeta {
            err: None,
            fee: 5000,
            pre_balances: vec![20_000, 500, 1],
            post_balances: vec![14_500, 1000, 1],
            inner_instructions: None,
            logs: Some(source_logs),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        },
        wincode_leb128_config(),
    )
    .unwrap();
    let b1_meta1 = wincode::config::serialize(
        &TestLegacyRawErrorMeta {
            err: None,
            fee: 5000,
            pre_balances: vec![9_000, 0, 1],
            post_balances: vec![4_000, 0, 1],
            inner_instructions: None,
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        },
        wincode_leb128_config(),
    )
    .unwrap();

    // Encode Block 0 as LegacyPlain WITH PADDED LEB128 (`slot = 0` padded to `[0x80, 0x00]`)!
    let mut b0_msg_bytes = b0_msg0.clone();
    b0_msg_bytes.extend_from_slice(&b0_msg1);
    let b0_blob = TestLegacyPlainHotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 0,
            parent_slot: 0,
            blockhash_id: 0,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(0),
            rewards: None,
        },
        tx_count: 2,
        tx_rows: vec![
            ArchiveV2HotTxRow {
                tx_index: 0,
                flags: 0, // absent metadata -> backfilled!
                message_offset: 0,
                message_len: b0_msg0.len() as u32,
                metadata_offset: 0,
                metadata_len: 0,
                signature_count: 1,
                reserved: [0; 3],
            },
            ArchiveV2HotTxRow {
                tx_index: 1,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_ERROR,
                message_offset: b0_msg0.len() as u32,
                message_len: b0_msg1.len() as u32,
                metadata_offset: 0,
                metadata_len: b0_meta1.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            },
        ],
        message_bytes: b0_msg_bytes,
        metadata_bytes: b0_meta1.clone(),
    };
    let b0_raw = pad_leading_varint_u64(
        &wincode::config::serialize(&b0_blob, wincode_leb128_config()).unwrap(),
    );
    // Assert strict V3 refuses this dirty V2 block!
    assert!(deserialize_archive_v3_hot_block_blob(&b0_raw).is_err());

    let mut b1_msg_bytes = b1_msg0.clone();
    b1_msg_bytes.extend_from_slice(&b1_msg1);
    let mut b1_meta_bytes = b1_meta0.clone();
    b1_meta_bytes.extend_from_slice(&b1_meta1);
    let b1_blob = TestLegacyPlainHotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 2,
            parent_slot: 0,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_005), // 5s gap > 1s + 1 missing slot -> exercises block-time-gaps!
            block_height: Some(1),
            rewards: None,
        },
        tx_count: 2,
        tx_rows: vec![
            ArchiveV2HotTxRow {
                tx_index: 0,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_LOGS,
                message_offset: 0,
                message_len: b1_msg0.len() as u32,
                metadata_offset: 0,
                metadata_len: b1_meta0.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            },
            ArchiveV2HotTxRow {
                tx_index: 1,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                message_offset: b1_msg0.len() as u32,
                message_len: b1_msg1.len() as u32,
                metadata_offset: b1_meta0.len() as u32,
                metadata_len: b1_meta1.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            },
        ],
        message_bytes: b1_msg_bytes,
        metadata_bytes: b1_meta_bytes,
    };
    let b1_raw = wincode::config::serialize(&b1_blob, wincode_leb128_config()).unwrap();

    // Compress at zstd level 1 (drift #9)!
    let b0_comp = zstd::bulk::compress(&b0_raw, 1).unwrap();
    let b1_comp = zstd::bulk::compress(&b1_raw, 1).unwrap();
    let mut blocks_e0 = Vec::new();
    blocks_e0.extend_from_slice(&b0_comp);
    blocks_e0.extend_from_slice(&b1_comp);
    fs::write(src_epoch0.join(ARCHIVE_V2_BLOCKS_FILE), &blocks_e0).unwrap();

    let e0_index_rows = vec![
        ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: 0,
            compressed_offset: 0,
            compressed_len: b0_comp.len() as u32,
            uncompressed_len: b0_raw.len() as u32,
            tx_count: 2,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 2,
        },
        ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: 2,
            compressed_offset: b0_comp.len() as u64,
            compressed_len: b1_comp.len() as u32,
            uncompressed_len: b1_raw.len() as u32,
            tx_count: 2,
            first_tx_ordinal: 2,
            first_signature_ordinal: 2,
            signature_count: 2,
        },
    ];
    write_archive_v2_hot_block_index(
        &src_epoch0.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
        blocks_e0.len() as u64,
        1,
        0,
        &e0_index_rows,
    )
    .unwrap();

    // Write meta.wincode v2 with FIRST_SEEN_REGISTRY and Genesis discriminant `4`!
    {
        let meta_file =
            BufWriter::new(File::create(src_epoch0.join(ARCHIVE_V2_META_FILE)).unwrap());
        let mut w = WincodeLeb128FramedWriter::new(meta_file);
        w.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128 | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
        }))
        .unwrap();
        let mut inner = w.into_inner();

        let genesis_rec = ArchiveV2HotMetaRecord::Genesis(WincodeArchiveV2Genesis {
            genesis_hash,
            genesis_bin_len: genesis_bin_bytes.len() as u64,
            creation_time_unix: 1_699_999_999,
            cluster_id: 0,
            ticks_per_slot: TICKS_PER_SLOT,
            poh_params: WincodeArchiveV2GenesisPohParams {
                tick_duration_secs: 0,
                tick_duration_nanos: 400_000,
                tick_count: Some(TICKS_PER_SLOT),
                hashes_per_tick: Some(HASHES_PER_TICK),
            },
            fees: WincodeArchiveV2GenesisFeeParams {
                target_lamports_per_sig: 10_000,
                target_sigs_per_slot: 20_000,
                min_lamports_per_sig: 5000,
                max_lamports_per_sig: 100_000,
                burn_percent: 50,
            },
            rent: WincodeArchiveV2GenesisRentParams {
                lamports_per_byte_year: 3480,
                exemption_threshold: 2.0,
                burn_percent: 50,
            },
            inflation: WincodeArchiveV2GenesisInflationParams {
                initial: 0.08,
                terminal: 0.015,
                taper: 0.15,
                foundation: 0.05,
                foundation_term: 7.0,
                padding: [0; 8],
            },
            epoch_schedule: WincodeArchiveV2GenesisEpochSchedule {
                slots_per_epoch: SLOTS_PER_EPOCH,
                leader_schedule_slot_offset: SLOTS_PER_EPOCH,
                warmup: false,
                first_normal_epoch: 0,
                first_normal_slot: 0,
            },
            accounts: vec![],
            builtins: vec![],
            reward_pools: vec![],
        });
        let mut g_bytes =
            wincode::config::serialize(&genesis_rec, wincode_leb128_config()).unwrap();
        assert_eq!(g_bytes[0], 1);
        g_bytes[0] = 4; // Historical discriminant 4 hack!
        write_framed_record_raw(&mut inner, &g_bytes);

        let footer = ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks: 2,
            transactions: 4,
            entries: 2,
            ..Default::default()
        });
        let f_bytes = wincode::config::serialize(&footer, wincode_leb128_config()).unwrap();
        write_framed_record_raw(&mut inner, &f_bytes);
        inner.flush().unwrap();
    }

    // Write registry.bin (first-seen order), blockhash_registry.bin (ONLY `blocks` records, NO boundary!), signatures.bin, vote_hash_registry.bin.
    {
        let mut rb = Vec::new();
        for k in &src_reg_e0 {
            rb.extend_from_slice(k);
        }
        fs::write(src_epoch0.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &rb).unwrap();

        let mut bhr = Vec::new();
        bhr.extend_from_slice(&b0_hash);
        bhr.extend_from_slice(&b1_hash);
        fs::write(src_epoch0.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bhr).unwrap();

        let mut sigs = Vec::new();
        sigs.extend_from_slice(&b0_tx0_sig);
        sigs.extend_from_slice(&b0_tx1_sig);
        sigs.extend_from_slice(&b1_tx0_sig);
        sigs.extend_from_slice(&b1_tx1_sig);
        fs::write(src_epoch0.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs).unwrap();
        fs::write(
            src_epoch0.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            [0u8; 2 * 65],
        )
        .unwrap();
    }

    // Headerless LegacyNoSignatureCount PoH + headerless shredding.
    {
        let pf = BufWriter::new(File::create(src_epoch0.join(ARCHIVE_V2_POH_FILE)).unwrap());
        let mut pw = WincodeLeb128FramedWriter::new(pf);
        pw.write(&WincodeArchiveV2PohRecordLegacyNoSignatureCount {
            block_id: 0,
            slot: 0,
            entries: vec![CompactPohEntryLegacyNoSignatureCount {
                num_hashes: 1,
                hash: b0_hash,
                tx_count: 2,
            }],
        })
        .unwrap();
        pw.write(&WincodeArchiveV2PohRecordLegacyNoSignatureCount {
            block_id: 1,
            slot: 2,
            entries: vec![CompactPohEntryLegacyNoSignatureCount {
                num_hashes: 1,
                hash: b1_hash,
                tx_count: 2,
            }],
        })
        .unwrap();
        pw.into_inner().flush().unwrap();

        let sf = BufWriter::new(File::create(src_epoch0.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap());
        let mut sw = WincodeLeb128FramedWriter::new(sf);
        for (bid, slot) in [(0u32, 0u64), (1u32, 2u64)] {
            sw.write(&WincodeArchiveV2ShreddingRecord {
                block_id: bid,
                slot,
                shredding: vec![CompactShredding {
                    entry_end_idx: 0,
                    shred_end_idx: 0,
                }],
            })
            .unwrap();
        }
        sw.into_inner().flush().unwrap();
    }

    // Drop May24 marker + a second legacy metadata marker (stray markers drift!).
    fs::write(
        src_epoch0.join(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE),
        COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_BYTES,
    )
    .unwrap();
    fs::write(
        src_epoch0.join("archive-v2-metadata-schema-legacy-raw-error-v1.marker"),
        include_bytes!("../../../crates/compact-v2/blockzilla-compact-v2-reader/assets/archive-v2-metadata-schema-legacy-raw-error-v1.marker"),
    )
    .unwrap();

    // Build BZRMO001 Replay Metadata Overlay for Epoch 0:
    // - (0, 0): fill full missing metadata (`bit 11`)
    // - (0, 1): fill inner_ix + logs + token_balances (`bits 12 | 13 | 14`) while source keeps err/fee/balances
    // - (2, 0): has non-empty source logs -> overlay tries supplying different log with bit 13 -> MUST NOT overwrite!
    {
        let prov = ReplayOverlayProvenance {
            replay_git_rev: "deadbeef1234".to_owned(),
            opening_snapshot_blake3: "00".repeat(32),
            closing_snapshot_blake3: "ff".repeat(32),
            epoch: 0,
        };
        let mut writer = ReplayMetadataOverlayWriter::new(
            BufWriter::new(File::create(&overlay_path).unwrap()),
            &prov,
        )
        .unwrap();
        writer
            .write_record(&ReplayMetadataOverlayRecord {
                slot: 0,
                tx_index: 0,
                field_mask: ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
                meta: CompactMetaV1 {
                    err: None,
                    fee: 5000,
                    pre_balances: vec![10_000, 0, 1],
                    post_balances: vec![5000, 500, 1],
                    inner_instructions: None,
                    logs: None,
                    pre_token_balances: vec![],
                    post_token_balances: vec![],
                    rewards: vec![],
                    loaded_writable_addresses: vec![],
                    loaded_readonly_addresses: vec![],
                    return_data: None,
                    compute_units_consumed: Some(100),
                    cost_units: Some(100),
                },
            })
            .unwrap();
        let replay_logs_1 = parse_logs(&["Program log: replayed_log".to_owned()], &empty_keys);
        writer
            .write_record(&ReplayMetadataOverlayRecord {
                slot: 0,
                tx_index: 1,
                field_mask: ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED
                    | ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED
                    | ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED,
                meta: CompactMetaV1 {
                    err: None,
                    fee: 999999, // MUST NOT overwrite source fee=5000!
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: Some(vec![CompactInnerInstructions {
                        index: 0,
                        instructions: vec![CompactInnerInstruction {
                            program_id_index: 2,
                            accounts: vec![0, 1],
                            data: vec![7, 7],
                            stack_height: Some(2),
                        }],
                    }]),
                    logs: Some(replay_logs_1),
                    pre_token_balances: vec![CompactTokenBalance {
                        account_index: 0,
                        mint: Some(CompactPubkey::Raw(pk_mint)),
                        owner: Some(CompactPubkey::Raw(pk_hi)),
                        program_id: Some(CompactPubkey::Raw(pk_token_prog)),
                        amount: 42,
                        decimals: 6,
                    }],
                    post_token_balances: vec![CompactTokenBalance {
                        account_index: 0,
                        mint: Some(CompactPubkey::Raw(pk_mint)),
                        owner: Some(CompactPubkey::Raw(pk_hi)),
                        program_id: Some(CompactPubkey::Raw(pk_token_prog)),
                        amount: 84,
                        decimals: 6,
                    }],
                    rewards: vec![],
                    loaded_writable_addresses: vec![],
                    loaded_readonly_addresses: vec![],
                    return_data: None,
                    compute_units_consumed: None,
                    cost_units: None,
                },
            })
            .unwrap();
        let attempted_overwrite_logs =
            parse_logs(&["Program log: MUST_NOT_OVERWRITE".to_owned()], &empty_keys);
        writer
            .write_record(&ReplayMetadataOverlayRecord {
                slot: 2,
                tx_index: 0,
                field_mask: ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
                meta: CompactMetaV1 {
                    err: None,
                    fee: 5000,
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: None,
                    logs: Some(attempted_overwrite_logs),
                    pre_token_balances: vec![],
                    post_token_balances: vec![],
                    rewards: vec![],
                    loaded_writable_addresses: vec![],
                    loaded_readonly_addresses: vec![],
                    return_data: None,
                    compute_units_consumed: None,
                    cost_units: None,
                },
            })
            .unwrap();
        writer
            .finish()
            .unwrap()
            .into_inner()
            .unwrap()
            .flush()
            .unwrap();
    }

    // -----------------------------------------------------------------------
    // 2. Build Dirty V2 Epoch 1 (drifts 1, 7, 9: TowerSync oracle + 32B tail)
    // -----------------------------------------------------------------------
    let sk_v = SigningKey::from_bytes(&[77u8; 32]);
    let pk_v: [u8; 32] = sk_v.verifying_key().to_bytes();
    let pk_vote_acct = [88u8; 32];
    let src_reg_e1 = vec![pk_v, pk_vote_acct, pk_vote_prog];
    // IDs: v=1, vote_acct=2, vote_prog=3.

    let bank_hash_e1_b0 = [0x11u8; 32];
    let block_id_e1_b0 = [0x22u8; 32];
    let switch_hash_e1_b0 = [0x33u8; 32];
    let mut e1_vote_hash_bytes = vec![0u8; 2 * 65];
    e1_vote_hash_bytes[0] = 0x03;
    e1_vote_hash_bytes[1..33].copy_from_slice(&bank_hash_e1_b0);
    e1_vote_hash_bytes[33..65].copy_from_slice(&block_id_e1_b0);
    let e1_vote_reg = VoteHashRegistry::from_bytes(&e1_vote_hash_bytes).unwrap();

    let tower = ArchiveV2VoteTowerSync {
        update: ArchiveV2VoteStateUpdate {
            root: Some(63),
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 1,
                confirmation_count: 1,
            }],
            hash: ArchiveV2VoteHashRef::Block(0),
            timestamp: Some(1_700_000_100),
        },
        block_id_hash: ArchiveV2VoteHashRef::Block(0),
    };
    let tower_ix = ArchiveV2HotInstructionData::VoteTowerSync(tower.clone());
    let tower_canon_bytes =
        reconstruct_instruction_data_canonical(&tower_ix, Some(&e1_vote_reg)).unwrap();
    let switch_ix = ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
        tower: tower.clone(),
        switch_proof_hash: ArchiveV2VoteHashRef::Raw(switch_hash_e1_b0),
    };
    let switch_canon_bytes =
        reconstruct_instruction_data_canonical(&switch_ix, Some(&e1_vote_reg)).unwrap();

    // Epoch 1 Block 0 (slot 64, parent 2):
    // - Tx 0: Verbatim `UnknownVote` payload (e.g. a pre-patched historical TowerSync) using `Id(-1)` (b1_hash from epoch 0)!
    // - Tx 1: Canonical VoteTowerSync!
    let mut legacy_unknown_vote_bytes = Vec::new();
    legacy_unknown_vote_bytes.extend_from_slice(&14u32.to_le_bytes());
    legacy_unknown_vote_bytes.extend_from_slice(&1u64.to_le_bytes());
    legacy_unknown_vote_bytes.extend_from_slice(&64u64.to_le_bytes());
    legacy_unknown_vote_bytes.extend_from_slice(&1u32.to_le_bytes());
    legacy_unknown_vote_bytes.push(1);
    legacy_unknown_vote_bytes.extend_from_slice(&63u64.to_le_bytes());
    legacy_unknown_vote_bytes.extend_from_slice(&bank_hash_e1_b0);
    legacy_unknown_vote_bytes.push(1);
    legacy_unknown_vote_bytes.extend_from_slice(&1_700_000_100i64.to_le_bytes());
    legacy_unknown_vote_bytes.extend_from_slice(&block_id_e1_b0);

    let e1_b0_tx0_sig = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, pk_vote_prog],
        b1_hash,
        &[(2, &[1, 0], &legacy_unknown_vote_bytes)],
    );
    let e1_b0_tx1_sig = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, pk_vote_prog],
        b1_hash,
        &[(2, &[1, 0], &tower_canon_bytes)],
    );
    let e1_b0_mixin = signature_mixin([&e1_b0_tx0_sig, &e1_b0_tx1_sig]).unwrap();
    let e1_b0_hash = derive_entry_hash(b1_hash, 1, 2, Some(e1_b0_mixin)).unwrap();

    // Epoch 1 Block 1 (slot 65, parent 64):
    // - Tx 0: Canonical VoteTowerSyncSwitch referencing Id(0) (e1_b0_hash)!
    let e1_b1_tx0_sig = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, pk_vote_prog],
        e1_b0_hash,
        &[(2, &[1, 0], &switch_canon_bytes)],
    );
    let e1_b1_mixin = signature_mixin([&e1_b1_tx0_sig]).unwrap();
    let e1_b1_hash = derive_entry_hash(e1_b0_hash, 1, 1, Some(e1_b1_mixin)).unwrap();

    let encode_e1_msg = |rbh: OwnedCompactRecentBlockhash, ix_data: ArchiveV2HotInstructionData| {
        let m = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
            ],
            recent_blockhash: rbh,
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![1, 0],
                data: ix_data,
            }],
        });
        wincode::config::serialize(&m, wincode_leb128_config()).unwrap()
    };

    let e1_b0_m0 = encode_e1_msg(
        OwnedCompactRecentBlockhash::Id(-1),
        ArchiveV2HotInstructionData::UnknownVote(legacy_unknown_vote_bytes),
    );
    let e1_b0_m1 = encode_e1_msg(
        OwnedCompactRecentBlockhash::Id(-1),
        ArchiveV2HotInstructionData::VoteTowerSync(tower.clone()),
    );
    let mut e1_b0_msgs = e1_b0_m0.clone();
    e1_b0_msgs.extend_from_slice(&e1_b0_m1);
    let e1_b0_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: SLOTS_PER_EPOCH,
            parent_slot: 2,
            blockhash_id: 0,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_200),
            block_height: Some(2),
            rewards: None,
        },
        tx_count: 2,
        tx_rows: vec![
            ArchiveV2HotTxRow {
                tx_index: 0,
                flags: ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
                message_offset: 0,
                message_len: e1_b0_m0.len() as u32,
                metadata_offset: 0,
                metadata_len: 0,
                signature_count: 1,
                reserved: [0; 3],
            },
            ArchiveV2HotTxRow {
                tx_index: 1,
                flags: ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
                message_offset: e1_b0_m0.len() as u32,
                message_len: e1_b0_m1.len() as u32,
                metadata_offset: 0,
                metadata_len: 0,
                signature_count: 1,
                reserved: [0; 3],
            },
        ],
        message_bytes: e1_b0_msgs,
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        // Exercise Alpenglow `block_markers` + `BZSLOF3!` bit 26 (`has_alpenglow_markers`) end-to-end
        // across both direct V2 -> Definitive V3 and Zero-Recompression Early-V3 -> Definitive V3 splice.
        block_markers: vec![vec![0x01, 0x00, 0x01, 0x00, 0x00]],
    };
    let e1_b1_m0 = encode_e1_msg(OwnedCompactRecentBlockhash::Id(0), switch_ix);
    let e1_b1_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: SLOTS_PER_EPOCH + 1,
            parent_slot: SLOTS_PER_EPOCH,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_201),
            block_height: Some(3),
            rewards: None,
        },
        tx_count: 1,
        tx_rows: vec![ArchiveV2HotTxRow {
            tx_index: 0,
            flags: ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            message_offset: 0,
            message_len: e1_b1_m0.len() as u32,
            metadata_offset: 0,
            metadata_len: 0,
            signature_count: 1,
            reserved: [0; 3],
        }],
        message_bytes: e1_b1_m0,
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        block_markers: Vec::new(),
    };

    let e1_b0_raw = wincode::config::serialize(&e1_b0_blob, wincode_leb128_config()).unwrap();
    let e1_b1_raw = wincode::config::serialize(&e1_b1_blob, wincode_leb128_config()).unwrap();
    let e1_b0_comp = zstd::bulk::compress(&e1_b0_raw, 1).unwrap();
    let e1_b1_comp = zstd::bulk::compress(&e1_b1_raw, 1).unwrap();
    let mut blocks_e1 = Vec::new();
    blocks_e1.extend_from_slice(&e1_b0_comp);
    blocks_e1.extend_from_slice(&e1_b1_comp);
    fs::write(src_epoch1.join(ARCHIVE_V2_BLOCKS_FILE), &blocks_e1).unwrap();
    let e1_rows = vec![
        ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: SLOTS_PER_EPOCH,
            compressed_offset: 0,
            compressed_len: e1_b0_comp.len() as u32,
            uncompressed_len: e1_b0_raw.len() as u32,
            tx_count: 2,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 2,
        },
        ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: SLOTS_PER_EPOCH + 1,
            compressed_offset: e1_b0_comp.len() as u64,
            compressed_len: e1_b1_comp.len() as u32,
            uncompressed_len: e1_b1_raw.len() as u32,
            tx_count: 1,
            first_tx_ordinal: 2,
            first_signature_ordinal: 2,
            signature_count: 1,
        },
    ];
    write_archive_v2_hot_block_index(
        &src_epoch1.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
        blocks_e1.len() as u64,
        1,
        0,
        &e1_rows,
    )
    .unwrap();
    {
        let meta_file =
            BufWriter::new(File::create(src_epoch1.join(ARCHIVE_V2_META_FILE)).unwrap());
        let mut w = WincodeLeb128FramedWriter::new(meta_file);
        w.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
        }))
        .unwrap();
        w.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks: 2,
            transactions: 3,
            entries: 2,
            ..Default::default()
        }))
        .unwrap();
        w.into_inner().flush().unwrap();

        let mut rb = Vec::new();
        for k in &src_reg_e1 {
            rb.extend_from_slice(k);
        }
        fs::write(src_epoch1.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &rb).unwrap();

        let mut bhr = Vec::new();
        bhr.extend_from_slice(&e1_b0_hash);
        bhr.extend_from_slice(&e1_b1_hash);
        fs::write(src_epoch1.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bhr).unwrap();

        // Legacy 32-byte hash-only prev_blockhash_tail.bin!
        let mut legacy_tail = Vec::new();
        legacy_tail.extend_from_slice(&b0_hash);
        legacy_tail.extend_from_slice(&b1_hash);
        fs::write(
            src_epoch1.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE),
            &legacy_tail,
        )
        .unwrap();

        let mut sigs = Vec::new();
        sigs.extend_from_slice(&e1_b0_tx0_sig);
        sigs.extend_from_slice(&e1_b0_tx1_sig);
        sigs.extend_from_slice(&e1_b1_tx0_sig);
        fs::write(src_epoch1.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs).unwrap();
        fs::write(
            src_epoch1.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            &e1_vote_hash_bytes,
        )
        .unwrap();

        // Headerless CurrentAllZeroDerived PoH (signature_count = 0)!
        let pf = BufWriter::new(File::create(src_epoch1.join(ARCHIVE_V2_POH_FILE)).unwrap());
        let mut pw = WincodeLeb128FramedWriter::new(pf);
        pw.write(&WincodeArchiveV2PohRecord {
            block_id: 0,
            slot: SLOTS_PER_EPOCH,
            entries: vec![CompactPohEntry {
                num_hashes: 1,
                hash: e1_b0_hash,
                tx_count: 2,
                signature_count: 0,
            }],
        })
        .unwrap();
        pw.write(&WincodeArchiveV2PohRecord {
            block_id: 1,
            slot: SLOTS_PER_EPOCH + 1,
            entries: vec![CompactPohEntry {
                num_hashes: 1,
                hash: e1_b1_hash,
                tx_count: 1,
                signature_count: 0,
            }],
        })
        .unwrap();
        pw.into_inner().flush().unwrap();

        let sf = BufWriter::new(File::create(src_epoch1.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap());
        let mut sw = WincodeLeb128FramedWriter::new(sf);
        for (bid, slot) in [(0u32, SLOTS_PER_EPOCH), (1u32, SLOTS_PER_EPOCH + 1)] {
            sw.write(&WincodeArchiveV2ShreddingRecord {
                block_id: bid,
                slot,
                shredding: vec![CompactShredding {
                    entry_end_idx: 0,
                    shred_end_idx: 0,
                }],
            })
            .unwrap();
        }
        sw.into_inner().flush().unwrap();
    }

    // -----------------------------------------------------------------------
    // 3. Audit dirty V2 -> Upgrade to V3 -> Audit V3 -> Verify V3 + Readers
    // -----------------------------------------------------------------------
    let audit_v2_e0 = audit_epoch_dir(
        &src_epoch0,
        AuditOptions {
            epoch: Some(0),
            slots_per_epoch: SLOTS_PER_EPOCH,
            scan_missing_metadata: true,
        },
    )
    .unwrap();
    assert!(!audit_v2_e0.is_canonical_v3);
    assert!(audit_v2_e0.epoch0_legacy_genesis_tag_4);
    assert!(audit_v2_e0.drifts.contains(&"zstd-level-1".to_owned()));
    assert!(
        audit_v2_e0
            .drifts
            .contains(&"blockhash-registry-no-boundary-prefix".to_owned())
    );
    assert!(audit_v2_e0.drifts.contains(&"poh-headerless".to_owned()));
    assert!(
        audit_v2_e0
            .drifts
            .contains(&"shredding-headerless".to_owned())
    );
    assert!(
        audit_v2_e0
            .drifts
            .contains(&"message-schema-may24".to_owned())
    );
    assert!(
        audit_v2_e0
            .drifts
            .contains(&"stray-marker-files".to_owned())
    );

    let audit_v2_e1 = audit_epoch_dir(
        &src_epoch1,
        AuditOptions {
            epoch: Some(1),
            slots_per_epoch: SLOTS_PER_EPOCH,
            scan_missing_metadata: false,
        },
    )
    .unwrap();
    assert!(!audit_v2_e1.is_canonical_v3);
    assert!(
        audit_v2_e1
            .drifts
            .contains(&"prev-blockhash-tail-headerless-32b".to_owned())
    );

    let up_e0 = upgrade_epoch(UpgradeOptions {
        source: src_epoch0.clone(),
        target: v3_epoch0.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        prev_epoch_dir: None,
        genesis_bin: Some(external_genesis.clone()),
        external_poh: None,
        external_shredding: None,
        replay_metadata_overlay: Some(overlay_path.clone()),
        cluster_id: "mainnet-beta".to_owned(),
        generation_id: Some("e0-v3-test".to_owned()),
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Auto,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert_eq!(up_e0.blockhash_shift_applied, 1);
    assert!(up_e0.definitive_v3);
    assert!(!up_e0.early_v3_spliced);
    assert_eq!(up_e0.vote_hash_row_len, 0);
    assert!(up_e0.compact_hot_payload);
    assert_eq!(up_e0.zstd_level, 3);
    assert_eq!(up_e0.registry_order, "usage-sorted");
    assert_eq!(up_e0.inline_verified_blocks, 2);
    assert_eq!(up_e0.replay_metadata_txs, 1);
    assert_eq!(up_e0.replay_inner_ix_txs, 1);
    assert_eq!(up_e0.replay_logs_txs, 1); // Only tx (0,1), NOT tx (2,0)!
    assert_eq!(up_e0.replay_token_balances_txs, 1);
    // Assert all 8 eliminated legacy files + empty vote_hash_registry.bin are absent!
    for legacy in [
        ARCHIVE_V2_BLOCKS_FILE,
        ARCHIVE_V2_BLOCK_INDEX_FILE,
        ARCHIVE_V2_META_FILE,
        ARCHIVE_V2_SIGNATURES_FILE,
        ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
        ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
        ARCHIVE_V2_SKIPPED_SLOTS_FILE,
        BLOCK_TIME_GAP_FILE,
        ARCHIVE_V2_GENERATION_MANIFEST_FILE,
        ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ] {
        assert!(
            !v3_epoch0.join(legacy).exists(),
            "unexpected legacy file {legacy} in epoch 0"
        );
    }
    assert_eq!(up_e0.shard_count, 1);
    assert!(!v3_epoch0.join(ARCHIVE_V3_BLOCKS_FILE).exists());
    assert!(
        v3_epoch0
            .join(archive_v3_blocks_shard_file_name(0))
            .exists()
    );
    assert!(v3_epoch0.join(ARCHIVE_V3_SLOT_OFFSETS_FILE).exists());
    assert!(
        v3_epoch0
            .join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)
            .exists()
    );

    let up_e1 = upgrade_epoch(UpgradeOptions {
        source: src_epoch1.clone(),
        target: v3_epoch1.clone(),
        epoch: Some(1),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        prev_epoch_dir: Some(v3_epoch0.clone()),
        genesis_bin: None,
        external_poh: None,
        external_shredding: None,
        replay_metadata_overlay: None,
        cluster_id: "mainnet-beta".to_owned(),
        generation_id: Some("e1-v3-test".to_owned()),
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert_eq!(up_e1.blockhash_shift_applied, 1);
    assert!(up_e1.definitive_v3);
    assert_eq!(up_e1.vote_hash_row_len, 64);
    assert!(up_e1.compact_hot_payload);
    assert!(is_vote_hash_registry_v2(
        &fs::read(v3_epoch1.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE)).unwrap()
    ));

    // Re-audit upgraded epochs -> zero drifts!
    let audit_v3_e0 = audit_epoch_dir(
        &v3_epoch0,
        AuditOptions {
            epoch: Some(0),
            slots_per_epoch: SLOTS_PER_EPOCH,
            scan_missing_metadata: true,
        },
    )
    .unwrap();
    assert!(
        audit_v3_e0.is_canonical_v3,
        "drifts: {:?}",
        audit_v3_e0.drifts
    );
    assert!(audit_v3_e0.definitive_v3);
    assert_eq!(audit_v3_e0.vote_hash_format, "omitted");
    assert!(audit_v3_e0.compact_hot_payload);
    assert_eq!(audit_v3_e0.blockhash_registry_layout, "bzbhr001");
    assert!(!v3_epoch0.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE).exists());
    let audit_v3_e1 = audit_epoch_dir(
        &v3_epoch1,
        AuditOptions {
            epoch: Some(1),
            slots_per_epoch: SLOTS_PER_EPOCH,
            scan_missing_metadata: false,
        },
    )
    .unwrap();
    assert!(
        audit_v3_e1.is_canonical_v3,
        "drifts: {:?}",
        audit_v3_e1.drifts
    );
    assert!(audit_v3_e1.definitive_v3);
    assert_eq!(audit_v3_e1.vote_hash_format, "bzvhr002-64b");
    assert!(audit_v3_e1.compact_hot_payload);
    assert_eq!(audit_v3_e1.blockhash_registry_layout, "bzbhr001");
    assert_eq!(audit_v3_e1.prev_blockhash_tail_format, "merged-in-bzbhr001");
    assert!(!v3_epoch1.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE).exists());
    let e1_bzbhr = fs::read(v3_epoch1.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)).unwrap();
    assert!(is_merged_blockhash_registry_v3(&e1_bzbhr));
    let e1_bzbhr_hdr =
        decode_merged_blockhash_registry_header_v3(&e1_bzbhr, Some(1), SLOTS_PER_EPOCH).unwrap();
    assert_eq!(e1_bzbhr_hdr.tail_count, 2);
    assert_eq!(e1_bzbhr_hdr.prev_last_slot, 2);

    // Full verify (including V2 parity, Ed25519 under CanonicalTowerSync, and real PoH hashes)!
    let ver_e0 = verify_epoch(VerifyOptions {
        target: v3_epoch0.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        prev_epoch_dir: None,
        compare_v2_source: Some(src_epoch0.clone()),
        verify_ed25519: true,
        verify_poh_hashes: true,
        poh_ticks_per_slot: Some(TICKS_PER_SLOT),
        poh_hashes_per_tick: Some(HASHES_PER_TICK),
        skip_perm_check: false,
        ..VerifyOptions::default()
    })
    .unwrap();
    assert!(
        ver_e0.compact_reader_canonical_v3
            && ver_e0.read_sdk_canonical_v3
            && ver_e0.compact_hot_payload
            && ver_e0.sealed
            && ver_e0.zstd_level == 3
            && ver_e0.registry_order == "usage-sorted"
            && ver_e0.tower_sync_canonical
            && ver_e0.has_replay_backfilled_metadata
            && ver_e0.ed25519_verified
            && ver_e0.poh_hashes_verified
            && ver_e0.source_parity_verified
    );

    let ver_e1 = verify_epoch(VerifyOptions {
        target: v3_epoch1.clone(),
        epoch: Some(1),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        prev_epoch_dir: Some(v3_epoch0.clone()),
        compare_v2_source: Some(src_epoch1.clone()),
        verify_ed25519: true,
        verify_poh_hashes: true,
        poh_ticks_per_slot: Some(TICKS_PER_SLOT),
        poh_hashes_per_tick: Some(HASHES_PER_TICK),
        skip_perm_check: false,
        v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..VerifyOptions::default()
    })
    .unwrap();
    assert!(
        ver_e1.compact_reader_canonical_v3
            && ver_e1.read_sdk_canonical_v3
            && ver_e1.compact_hot_payload
            && ver_e1.sealed
            && ver_e1.tower_sync_canonical
            && !ver_e1.has_replay_backfilled_metadata
            && ver_e1.ed25519_verified
            && ver_e1.poh_hashes_verified
            && ver_e1.source_parity_verified
    );

    // Check usage-sorted reordering: pk_hi must precede pk_lo in V3 registry.bin!
    let v3_e0_reg: Vec<[u8; 32]> = fs::read(v3_epoch0.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE))
        .unwrap()
        .chunks_exact(32)
        .map(|c| c.try_into().unwrap())
        .collect();
    let pos_hi = v3_e0_reg.iter().position(|k| *k == pk_hi).unwrap();
    let pos_lo = v3_e0_reg.iter().position(|k| *k == pk_lo).unwrap();
    assert!(
        pos_hi < pos_lo,
        "registry must be usage-sorted with pk_hi before pk_lo"
    );

    // Check that tx (2, 0) in V3 epoch 0 preserved existing logs and did NOT set bit 13!
    let e0_reader = CompactArchiveReader::open(CompactPinnedSource::new(&v3_epoch0)).unwrap();
    let e0_blocks: Vec<_> = e0_reader.blocks().map(|b| b.unwrap()).collect();
    let tx_2_0 = &e0_blocks[1].block.tx_rows[0];
    assert_eq!(tx_2_0.flags & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED, 0);
    assert!(
        e0_blocks[0].block.tx_rows[0].flags & ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED != 0
    );
    assert!(
        e0_blocks[0].block.tx_rows[1].flags
            & (ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED
                | ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED
                | ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED)
            == (ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED
                | ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED
                | ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED)
    );

    // Check that in V3 epoch 1, historical VoteTowerSync became UnknownVote and canonical VoteTowerSync stayed VoteTowerSync!
    let e1_reader = CompactArchiveReader::open(CompactPinnedSource::new(&v3_epoch1)).unwrap();
    let e1_b0 = e1_reader.blocks().next().unwrap().unwrap();
    let tx0_m = &e1_b0.block.message_bytes[e1_b0.block.tx_rows[0].message_offset as usize
        ..e1_b0.block.tx_rows[0].message_offset as usize
            + e1_b0.block.tx_rows[0].message_len as usize];
    let tx1_m = &e1_b0.block.message_bytes[e1_b0.block.tx_rows[1].message_offset as usize
        ..e1_b0.block.tx_rows[1].message_offset as usize
            + e1_b0.block.tx_rows[1].message_len as usize];
    let decoded0: ArchiveV2HotMessagePayload =
        wincode::config::deserialize(tx0_m, wincode_leb128_config()).unwrap();
    let decoded1: ArchiveV2HotMessagePayload =
        wincode::config::deserialize(tx1_m, wincode_leb128_config()).unwrap();
    let ix0 = match decoded0 {
        ArchiveV2HotMessagePayload::Legacy(m) => m.instructions,
        _ => unreachable!(),
    };
    let ix1 = match decoded1 {
        ArchiveV2HotMessagePayload::Legacy(m) => m.instructions,
        _ => unreachable!(),
    };
    assert!(matches!(
        ix0[0].data,
        ArchiveV2HotInstructionData::UnknownVote(_)
    ));
    assert!(matches!(
        ix1[0].data,
        ArchiveV2HotInstructionData::VoteTowerSync(_)
    ));

    // Also confirm `slot_offsets.bin` encodes slot 1 skipped (all-zero canary row) and exact timestamps!
    let (so_hdr0, so_ents0) = parse_slot_offsets_v3_file(
        &fs::read(v3_epoch0.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(so_hdr0.block_count, 2);
    assert_eq!(so_ents0[0].slot, 0);
    assert_eq!(so_ents0[1].slot, 2);
    assert_eq!(so_ents0[1].parent_slot, 0);
    assert_eq!(
        so_ents0[0].row.block_time_opt(&so_hdr0),
        Some(1_700_000_000)
    );
    assert_eq!(
        so_ents0[1].row.block_time_opt(&so_hdr0),
        Some(1_700_000_005)
    );

    // -----------------------------------------------------------------------
    // 4. Eight Fail-Closed Negative Tamper Tests (Definitive V3)
    // -----------------------------------------------------------------------
    // Helper to resign `generation.json` digest after deliberate file mutation when testing reader lockstep!
    let resign_v3_manifest = |dir: &Path, tweak: &dyn Fn(&mut ArchiveV3GenerationManifest)| {
        let mut m: ArchiveV3GenerationManifest = serde_json::from_str(
            &fs::read_to_string(dir.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        let mut by_name: HashMap<String, _> =
            m.files.drain(..).map(|f| (f.name.clone(), f)).collect();
        for name in by_name.keys().cloned().collect::<Vec<_>>() {
            let mut f = File::open(dir.join(&name)).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            let entry = by_name.get_mut(&name).unwrap();
            entry.size = buf.len() as u64;
            entry.sha256 = hex::encode(Sha256::digest(&buf));
        }
        m.files = by_name.into_values().collect();
        m.files
            .sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        tweak(&mut m);
        m.generation_digest = compute_archive_v3_generation_digest(&m).unwrap();
        fs::write(
            dir.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
    };

    // Tamper 1: Stray .marker file in V3 dir -> verify_epoch fails.
    {
        let d = tmp.path().join("tamper-1");
        copy_dir_writable(&v3_epoch0, &d);
        fs::write(d.join("archive-v2-stray-test.marker"), b"x").unwrap();
        assert!(
            verify_epoch(VerifyOptions {
                target: d,
                epoch: Some(0),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                skip_perm_check: true,
                ..VerifyOptions::default()
            })
            .is_err()
        );
    }

    // Tamper 2: zstd_level = 1 in generation.json -> both readers reject.
    {
        let d = tmp.path().join("tamper-2");
        copy_dir_writable(&v3_epoch0, &d);
        let mpath = d.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE);
        let mut m: ArchiveV3GenerationManifest =
            serde_json::from_str(&fs::read_to_string(&mpath).unwrap()).unwrap();
        m.zstd_level = 1;
        fs::write(&mpath, serde_json::to_string_pretty(&m).unwrap()).unwrap();
        assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
        assert!(
            ReadSdkArchiveReader::open(
                SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
            )
            .is_err()
        );
    }

    // Tamper 3a: Separate prev_blockhash_tail.bin added to V3 BZBHR001 epoch 1 -> rejected!
    {
        let d = tmp.path().join("tamper-3");
        copy_dir_writable(&v3_epoch1, &d);
        let mut hdrless = Vec::new();
        hdrless.extend_from_slice(&b0_hash);
        hdrless.extend_from_slice(&0u64.to_le_bytes());
        fs::write(d.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE), &hdrless).unwrap();
        assert!(
            verify_epoch(VerifyOptions {
                target: d,
                epoch: Some(1),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                skip_perm_check: true,
                ..VerifyOptions::default()
            })
            .is_err()
        );
    }

    // Tamper 3b: Raw headerless blockhash_registry.bin in V3 epoch 1 -> verify rejects non-BZBHR001!
    {
        let d = tmp.path().join("tamper-3b");
        copy_dir_writable(&v3_epoch1, &d);
        let mut raw_bh = Vec::new();
        raw_bh.extend_from_slice(&b1_hash);
        raw_bh.extend_from_slice(&e1_b0_hash);
        raw_bh.extend_from_slice(&e1_b1_hash);
        fs::write(d.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &raw_bh).unwrap();
        resign_v3_manifest(&d, &|_| {});
        assert!(
            verify_epoch(VerifyOptions {
                target: d,
                epoch: Some(1),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                skip_perm_check: true,
                ..VerifyOptions::default()
            })
            .is_err()
        );
    }

    // Tamper 4: Headerless poh.wincode in V3 -> open_poh_framed_reader / verify fails closed!
    {
        let d = tmp.path().join("tamper-4");
        copy_dir_writable(&v3_epoch0, &d);
        fs::copy(
            src_epoch0.join(ARCHIVE_V2_POH_FILE),
            d.join(ARCHIVE_V2_POH_FILE),
        )
        .unwrap();
        resign_v3_manifest(&d, &|_| {});
        assert!(
            verify_epoch(VerifyOptions {
                target: d,
                epoch: Some(0),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                verify_poh_hashes: true,
                poh_ticks_per_slot: Some(TICKS_PER_SLOT),
                poh_hashes_per_tick: Some(HASHES_PER_TICK),
                skip_perm_check: true,
                ..VerifyOptions::default()
            })
            .is_err()
        );
    }

    // Tamper 5: Clear manifest replay_metadata_provenance while slot_offsets.bin retains bit 6 -> BOTH readers reject!
    {
        let d = tmp.path().join("tamper-5");
        copy_dir_writable(&v3_epoch0, &d);
        resign_v3_manifest(&d, &|m| {
            assert!(WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA != 0);
            m.replay_metadata_provenance = None;
        });
        assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
        assert!(
            ReadSdkArchiveReader::open(
                SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
            )
            .is_err()
        );
    }

    // Tamper 6: Corrupt slot_offsets.bin version (`3 -> 1`) -> BOTH readers reject!
    {
        let d = tmp.path().join("tamper-6");
        copy_dir_writable(&v3_epoch0, &d);
        let mut so_bytes = fs::read(d.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap();
        so_bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        fs::write(d.join(ARCHIVE_V3_SLOT_OFFSETS_FILE), &so_bytes).unwrap();
        resign_v3_manifest(&d, &|_| {});
        assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
        assert!(
            ReadSdkArchiveReader::open(
                SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
            )
            .is_err()
        );
    }

    // Tamper 7: Clear slot_offsets.bin flags -> BOTH readers reject!
    {
        let d = tmp.path().join("tamper-7");
        copy_dir_writable(&v3_epoch0, &d);
        let mut so_bytes = fs::read(d.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap();
        so_bytes[14..16].copy_from_slice(&0u16.to_le_bytes());
        fs::write(d.join(ARCHIVE_V3_SLOT_OFFSETS_FILE), &so_bytes).unwrap();
        resign_v3_manifest(&d, &|_| {});
        assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
        assert!(
            ReadSdkArchiveReader::open(
                SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
            )
            .is_err()
        );
    }

    // Tamper 8: Claim manifest.registry_order = "first-seen" when slot_offsets.bin has usage-sorted -> BOTH readers reject!
    {
        let d = tmp.path().join("tamper-8");
        copy_dir_writable(&v3_epoch0, &d);
        resign_v3_manifest(&d, &|m| {
            m.registry_order = "first-seen".to_owned();
        });
        assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
        assert!(
            ReadSdkArchiveReader::open(
                SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
            )
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 5. Fast-Path 1-Pass Recompact (Zstd L6 + staging + defer_manifest + seal)
    // -----------------------------------------------------------------------
    {
        let v3_e1_l6 = tmp.path().join("v3-epoch-1-l6");
        let nvme_stage = tmp.path().join("nvme-stage");
        cleanup.watch(v3_e1_l6.clone());

        let rep = upgrade_epoch(UpgradeOptions {
            source: v3_epoch1.clone(),
            target: v3_e1_l6.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            staging_dir: Some(nvme_stage.clone()),
            inline_verify: true,
            defer_manifest: true,
            hardlink_unchanged: true,
            preserve_registry_order: true,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            rep.fast_path_one_pass,
            "expected 1-pass fast path on clean V3/V2 registry"
        );
        assert!(rep.definitive_v3);
        assert!(rep.manifest_deferred);
        assert!(rep.compact_hot_payload);
        assert_eq!(rep.zstd_level, 6);
        assert_eq!(rep.registry_order, "usage-sorted");
        assert_eq!(rep.inline_verified_blocks, 2);
        assert!(
            !v3_e1_l6
                .join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)
                .exists()
        );

        // Sealed verify must fail closed on unsealed dir!
        assert!(
            verify_epoch(VerifyOptions {
                target: v3_e1_l6.clone(),
                epoch: Some(1),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                ..VerifyOptions::default()
            })
            .is_err()
        );

        // Unsealed verify with V2/V3 source parity + Ed25519 + PoH succeeds!
        let unsealed_ver = verify_epoch(VerifyOptions {
            target: v3_e1_l6.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(v3_epoch1.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            allow_unsealed: true,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(!unsealed_ver.sealed);
        assert!(unsealed_ver.compact_reader_canonical_v3);
        assert!(unsealed_ver.compact_hot_payload);
        assert_eq!(unsealed_ver.zstd_level, 6);
        assert!(unsealed_ver.ed25519_verified);
        assert!(unsealed_ver.poh_hashes_verified);
        assert!(unsealed_ver.source_parity_verified);

        // Now seal the deferred epoch and verify with BOTH compact-v2-reader and read-sdk!
        let seal_rep = seal_epoch(SealOptions {
            target: v3_e1_l6.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            cluster_id: "mainnet-beta".to_owned(),
            generation_id: Some("e1-v3-l6-sealed".to_owned()),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            force: false,
        })
        .unwrap();
        assert_eq!(seal_rep.zstd_level, 6);
        assert!(seal_rep.compact_hot_payload);
        assert_eq!(seal_rep.registry_order, "usage-sorted");
        assert!(seal_rep.poh_hashes_verified);
        assert!(!seal_rep.generation_digest.is_empty());

        let sealed_ver = verify_epoch(VerifyOptions {
            target: v3_e1_l6.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(src_epoch1.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(sealed_ver.sealed);
        assert!(sealed_ver.compact_reader_canonical_v3 && sealed_ver.read_sdk_canonical_v3);
        assert!(sealed_ver.compact_hot_payload);
        assert_eq!(sealed_ver.zstd_level, 6);
        assert!(sealed_ver.source_parity_verified);

        let audit_l6 = audit_epoch_dir(
            &v3_e1_l6,
            AuditOptions {
                epoch: Some(1),
                slots_per_epoch: SLOTS_PER_EPOCH,
                scan_missing_metadata: false,
            },
        )
        .unwrap();
        assert!(audit_l6.is_canonical_v3, "drifts: {:?}", audit_l6.drifts);
        assert_eq!(audit_l6.zstd_level, Some(6));
        assert!(audit_l6.compact_hot_payload);
    }

    // -----------------------------------------------------------------------
    // 6. First-Seen Registry Definitive V3 (1-pass preserved + sealed + verified)
    // -----------------------------------------------------------------------
    {
        let fs_src = tmp.path().join("v3-first-seen-src-e1");
        let fs_v3 = tmp.path().join("v3-first-seen-e1");
        cleanup.watch(fs_v3.clone());
        copy_dir_writable(&v3_epoch1, &fs_src);
        // Remove manifest and flip BZSLOF3! v4 header flag to FIRST_SEEN_REGISTRY so source is a valid first-seen Definitive V3 epoch.
        fs::remove_file(fs_src.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap();
        let mut so_bytes = fs::read(fs_src.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap();
        let old_flags = u16::from_le_bytes(so_bytes[14..16].try_into().unwrap());
        let new_flags = old_flags | ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY;
        so_bytes[14..16].copy_from_slice(&new_flags.to_le_bytes());
        fs::write(fs_src.join(ARCHIVE_V3_SLOT_OFFSETS_FILE), &so_bytes).unwrap();

        let fs_rep = upgrade_epoch(UpgradeOptions {
            source: fs_src.clone(),
            target: fs_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            zstd_level: 6,
            compact_hot_payload: true,
            preserve_registry_order: true,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(fs_rep.fast_path_one_pass);
        assert!(fs_rep.definitive_v3);
        assert_eq!(fs_rep.registry_order, "first-seen");
        assert_eq!(fs_rep.zstd_level, 6);

        let fs_audit = audit_epoch_dir(
            &fs_v3,
            AuditOptions {
                epoch: Some(1),
                slots_per_epoch: SLOTS_PER_EPOCH,
                scan_missing_metadata: false,
            },
        )
        .unwrap();
        assert!(fs_audit.is_canonical_v3, "drifts: {:?}", fs_audit.drifts);
        assert!(fs_audit.definitive_v3);
        assert_eq!(fs_audit.registry_order, "first-seen");
        assert!(fs_audit.compact_hot_payload);

        let fs_ver = verify_epoch(VerifyOptions {
            target: fs_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(fs_src),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(fs_ver.sealed);
        assert!(fs_ver.definitive_v3);
        assert_eq!(fs_ver.registry_order, "first-seen");
        assert!(fs_ver.compact_reader_canonical_v3 && fs_ver.read_sdk_canonical_v3);
        assert!(fs_ver.source_parity_verified);
    }

    // -----------------------------------------------------------------------
    // 7. Real NAS Shape (V2 single-frame + LEB128 registry_counts.bin + bh_shift=1)
    //    Verifies 1-pass zero-copy 3-stage pipeline + inline bh_shift + zero-alloc verify!
    // -----------------------------------------------------------------------
    {
        let nas_src = tmp.path().join("v2-nas-shape-e1");
        let nas_v3 = tmp.path().join("v3-nas-shape-e1");
        cleanup.watch(nas_v3.clone());
        fs::create_dir_all(&nas_src).unwrap();
        for name in [
            ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
            ARCHIVE_V2_POH_FILE,
            ARCHIVE_V2_SHREDDING_FILE,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
        ] {
            fs::copy(v3_epoch1.join(name), nas_src.join(name)).unwrap();
        }
        make_tree_writable(&nas_src);
        fs::copy(
            src_epoch1.join(ARCHIVE_V2_SIGNATURES_FILE),
            nas_src.join(ARCHIVE_V2_SIGNATURES_FILE),
        )
        .unwrap();
        fs::copy(
            src_epoch1.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            nas_src.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
        )
        .unwrap();

        // Rewrite blocks.zstd + blocks.index as V2 single-frame with unshifted bh_id (bh_shift = 1)
        // and strip boundary blockhash 0 from blockhash_registry.bin so len == block_count * 32!
        let v3_reader = CompactArchiveReader::open(CompactPinnedSource::new(&v3_epoch1)).unwrap();
        let mut v2_blocks_out = Vec::new();
        let mut v2_rows = Vec::new();
        let mut off = 0u64;
        let mut tx_ord = 0u64;
        let mut sig_ord = 0u64;
        for blk_res in v3_reader.blocks() {
            let b = blk_res.unwrap();
            let mut blob = b.block;
            blob.header.blockhash_id = b.index_row.block_id;
            blob.header.previous_blockhash_id = b.index_row.block_id.saturating_sub(1);
            // Unshift non-negative recent_blockhash IDs by -1 to simulate V2 bh_shift = 1 source!
            let mut new_msg_bytes = Vec::new();
            for tx in &mut blob.tx_rows {
                let s = &blob.message_bytes[tx.message_offset as usize
                    ..tx.message_offset as usize + tx.message_len as usize];
                let mut m: ArchiveV2HotMessagePayload =
                    wincode::config::deserialize(s, wincode_leb128_config()).unwrap();
                let rbh = match &mut m {
                    ArchiveV2HotMessagePayload::Legacy(x) => &mut x.recent_blockhash,
                    ArchiveV2HotMessagePayload::V0(x) => &mut x.recent_blockhash,
                    ArchiveV2HotMessagePayload::V1(x) => &mut x.recent_blockhash,
                };
                if let OwnedCompactRecentBlockhash::Id(id) = rbh
                    && *id > 0
                {
                    *id -= 1;
                }
                let enc = wincode::config::serialize(&m, wincode_leb128_config()).unwrap();
                tx.message_offset = new_msg_bytes.len() as u32;
                tx.message_len = enc.len() as u32;
                new_msg_bytes.extend_from_slice(&enc);
            }
            blob.message_bytes = new_msg_bytes;
            let raw = wincode::config::serialize(&blob, wincode_leb128_config()).unwrap();
            let comp = zstd::bulk::compress(&raw, 1).unwrap();
            let mut row = b.index_row;
            row.compressed_offset = off;
            row.compressed_len = comp.len() as u32;
            row.uncompressed_len = raw.len() as u32;
            row.first_tx_ordinal = tx_ord;
            row.first_signature_ordinal = sig_ord;
            tx_ord += u64::from(row.tx_count);
            sig_ord += u64::from(row.signature_count);
            off += comp.len() as u64;
            v2_blocks_out.extend_from_slice(&comp);
            v2_rows.push(row);
        }
        fs::write(nas_src.join(ARCHIVE_V2_BLOCKS_FILE), &v2_blocks_out).unwrap();
        write_archive_v2_hot_block_index(
            &nas_src.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
            v2_blocks_out.len() as u64,
            1,
            0,
            &v2_rows,
        )
        .unwrap();
        let bh_full = fs::read(nas_src.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)).unwrap();
        let bh_hdr =
            decode_merged_blockhash_registry_header_v3(&bh_full, Some(1), SLOTS_PER_EPOCH).unwrap();
        let epoch_bh_off =
            ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN + usize::from(bh_hdr.tail_count) * 32;
        fs::write(
            nas_src.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
            &bh_full[epoch_bh_off..],
        )
        .unwrap();
        {
            let meta_file =
                BufWriter::new(File::create(nas_src.join(ARCHIVE_V2_META_FILE)).unwrap());
            let mut w = WincodeLeb128FramedWriter::new(meta_file);
            w.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
                version: WINCODE_ARCHIVE_V2_VERSION,
                flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
            }))
            .unwrap();
            w.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
                blocks: 2,
                transactions: 3,
                entries: 2,
                ..Default::default()
            }))
            .unwrap();
            w.into_inner().flush().unwrap();
        }

        let nas_rep = upgrade_epoch(UpgradeOptions {
            source: nas_src.clone(),
            target: nas_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            inline_verify: true,
            verify_stride: 1,
            preserve_registry_order: true,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            nas_rep.fast_path_one_pass,
            "NAS V2 bh_shift=1 + LEB128 counts must hit 1-pass fast path!"
        );
        assert_eq!(nas_rep.blockhash_shift_applied, 1);
        assert_eq!(nas_rep.inline_verified_blocks, 2);
        assert_eq!(nas_rep.registry_order, "usage-sorted");

        let nas_ver = verify_epoch(VerifyOptions {
            target: nas_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(nas_src.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(nas_ver.sealed);
        assert!(nas_ver.compact_reader_canonical_v3 && nas_ver.read_sdk_canonical_v3);
        assert!(
            nas_ver.ed25519_verified
                && nas_ver.poh_hashes_verified
                && nas_ver.source_parity_verified
        );

        // -----------------------------------------------------------------
        // 8A. 1-pass pipelined FirstSeen (+ Top-127 seed from prev_epoch_dir)
        //     on NAS V2 bh_shift=1 source -> full Ed25519 + PoH + source parity verify!
        // -----------------------------------------------------------------
        let nas_fs_v3 = tmp.path().join("nas-v3-first-seen-epoch-1");
        let nas_fs_rep = upgrade_epoch(UpgradeOptions {
            source: nas_src.clone(),
            target: nas_fs_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            inline_verify: true,
            verify_stride: 1,
            registry_order: RegistryOrderMode::FirstSeen,
            seed_prev_epoch_top: 127,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            nas_fs_rep.fast_path_one_pass,
            "FirstSeen pipeline must be 1-pass!"
        );
        assert_eq!(nas_fs_rep.registry_order, "first-seen");
        assert_eq!(nas_fs_rep.blockhash_shift_applied, 1);
        assert_eq!(nas_fs_rep.inline_verified_blocks, 2);

        let nas_fs_ver = verify_epoch(VerifyOptions {
            target: nas_fs_v3.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(nas_src.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(nas_fs_ver.sealed);
        assert_eq!(nas_fs_ver.registry_order, "first-seen");
        assert!(nas_fs_ver.compact_reader_canonical_v3 && nas_fs_ver.read_sdk_canonical_v3);
        assert!(
            nas_fs_ver.ed25519_verified
                && nas_fs_ver.poh_hashes_verified
                && nas_fs_ver.source_parity_verified
        );

        // -----------------------------------------------------------------
        // 8B. Optimized parallel 2-pass UsageSorted rebuild (`preserve_registry_order: false`)
        //     on NAS V2 bh_shift=1 source -> full Ed25519 + PoH + source parity verify!
        // -----------------------------------------------------------------
        let nas_2p_sorted = tmp.path().join("nas-v3-2p-sorted-epoch-1");
        let nas_2p_rep = upgrade_epoch(UpgradeOptions {
            source: nas_src.clone(),
            target: nas_2p_sorted.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            inline_verify: true,
            verify_stride: 1,
            preserve_registry_order: false,
            registry_order: RegistryOrderMode::UsageSorted,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(!nas_2p_rep.fast_path_one_pass);
        assert_eq!(nas_2p_rep.registry_order, "usage-sorted");
        assert_eq!(nas_2p_rep.inline_verified_blocks, 2);

        let nas_2p_ver = verify_epoch(VerifyOptions {
            target: nas_2p_sorted.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_epoch0.clone()),
            compare_v2_source: Some(nas_src),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(nas_2p_ver.sealed);
        assert_eq!(nas_2p_ver.registry_order, "usage-sorted");
        assert!(
            nas_2p_ver.ed25519_verified
                && nas_2p_ver.poh_hashes_verified
                && nas_2p_ver.source_parity_verified
        );

        // -----------------------------------------------------------------
        // 8C. Epoch-0 V3 -> V3 recompression takes 1-pass fast path, AND
        //     Epoch-0 V2 -> V3 FirstSeen (with embedded genesis) passes full verify!
        // -----------------------------------------------------------------
        let v3_e0_recomp = tmp.path().join("v3-epoch0-recomp-l6");
        let e0_recomp_rep = upgrade_epoch(UpgradeOptions {
            source: v3_epoch0.clone(),
            target: v3_e0_recomp.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            inline_verify: true,
            verify_stride: 1,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            e0_recomp_rep.fast_path_one_pass,
            "V3 epoch-0 recompression must hit 1-pass!"
        );
        let e0_recomp_ver = verify_epoch(VerifyOptions {
            target: v3_e0_recomp,
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(e0_recomp_ver.ed25519_verified && e0_recomp_ver.poh_hashes_verified);

        let v3_e0_fs = tmp.path().join("v3-epoch0-first-seen");
        let e0_fs_rep = upgrade_epoch(UpgradeOptions {
            source: v3_epoch0.clone(),
            target: v3_e0_fs.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            zstd_level: 6,
            compact_hot_payload: true,
            threads: 2,
            inline_verify: true,
            verify_stride: 1,
            registry_order: RegistryOrderMode::FirstSeen,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(e0_fs_rep.fast_path_one_pass);
        assert_eq!(e0_fs_rep.registry_order, "first-seen");
        let e0_fs_ver = verify_epoch(VerifyOptions {
            target: v3_e0_fs,
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            compare_v2_source: Some(src_epoch0.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(e0_fs_ver.registry_order, "first-seen");
        assert!(
            e0_fs_ver.ed25519_verified
                && e0_fs_ver.poh_hashes_verified
                && e0_fs_ver.source_parity_verified
        );

        // -----------------------------------------------------------------
        // 8D. Pre-NAS Guarantees + Definitive BZF003 Single-File Frame 0:
        //   (1) Direct dirty V2 Epoch-0 (May24 + LegacyRawError + Genesis) -> 1-pass FirstSeen + --emit-frame0-dir
        //   (2) Dirty V2 Epoch-1 (UnknownVote + canonical TowerSync) -> 1-pass FirstSeen + --emit-frame0 + --emit-frame0-dir
        // -----------------------------------------------------------------
        let verify_emitted_frame0_v3 =
            |f0_dir: &Path, epoch_dir: &Path, expected_epoch: u32, expected_slots: &[u64]| {
                assert!(
                    !f0_dir.join(FRAME0_SIDECAR_INDEX).exists(),
                    "Definitive BZF003 must NOT emit separate frame0.index!"
                );
                let raw = fs::read(f0_dir.join(FRAME0_SIDECAR_DATA)).unwrap();
                let hdr = decode_frame0_v3_header(&raw).unwrap();
                assert_eq!(hdr.epoch, expected_epoch);
                assert_eq!(hdr.row_count as usize, expected_slots.len());
                assert_eq!(
                    raw.len() as u64,
                    frame0_v3_expected_file_len(hdr.row_count, hdr.data_bytes).unwrap()
                );
                let data_start = frame0_v3_data_offset(hdr.row_count).unwrap();
                let (_so_hdr, so_ents) = parse_slot_offsets_v3_file(
                    &fs::read(epoch_dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
                )
                .unwrap();
                assert_eq!(so_ents.len(), expected_slots.len());
                for (i, &exp_slot) in expected_slots.iter().enumerate() {
                    let o0_pos = FRAME0_SIDECAR_V3_HEADER_LEN + i * 8;
                    let o0 = u64::from_le_bytes(raw[o0_pos..o0_pos + 8].try_into().unwrap());
                    let o1 = u64::from_le_bytes(raw[o0_pos + 8..o0_pos + 16].try_into().unwrap());
                    if i == 0 {
                        assert_eq!(o0, data_start);
                    }
                    assert_eq!(o1 - o0, u64::from(so_ents[i].row.f0_len));
                    let comp = &raw[o0 as usize..o1 as usize];
                    let cap = zstd::zstd_safe::get_frame_content_size(comp)
                        .unwrap()
                        .unwrap() as usize;
                    let f0_raw = zstd::bulk::decompress(comp, cap).unwrap();
                    assert_eq!(f0_raw[4], ARCHIVE_V3_FRAME0_VERSION_V6);
                    let f0 = decode_v6_frame0(&f0_raw, Some(exp_slot)).unwrap();
                    assert_eq!(f0.slot, exp_slot);
                    assert_eq!(
                        f0.main_sig_total(),
                        so_ents[i].row.signature_count,
                        "emitted Frame 0 must be BZV3 v6!"
                    );
                }
            };

        let v3_dirty_e0_fs = tmp.path().join("v3-dirty-e0-first-seen");
        let f0_dirty_e0 = tmp.path().join("frame0-dirty-e0");
        cleanup.watch(v3_dirty_e0_fs.clone());
        let dirty_e0_rep = upgrade_epoch(UpgradeOptions {
            source: src_epoch0.clone(),
            target: v3_dirty_e0_fs.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            genesis_bin: Some(external_genesis.clone()),
            zstd_level: 6,
            threads: 2,
            registry_order: RegistryOrderMode::FirstSeen,
            emit_frame0_dir: Some(f0_dirty_e0.clone()),
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            dirty_e0_rep.fast_path_one_pass,
            "Dirty May24 + LegacyRawError Epoch-0 must take 1-pass FirstSeen pipeline!"
        );
        assert!(dirty_e0_rep.frame0_emitted);
        assert_eq!(dirty_e0_rep.registry_order, "first-seen");
        assert!(!v3_dirty_e0_fs.join(FRAME0_SIDECAR_INDEX).exists());
        assert!(!v3_dirty_e0_fs.join(FRAME0_SIDECAR_DATA).exists());
        verify_emitted_frame0_v3(&f0_dirty_e0, &v3_dirty_e0_fs, 0, &[0, 2]);
        let dirty_e0_ver = verify_epoch(VerifyOptions {
            target: v3_dirty_e0_fs.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            compare_v2_source: Some(src_epoch0.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(dirty_e0_ver.registry_order, "first-seen");
        assert!(
            dirty_e0_ver.ed25519_verified
                && dirty_e0_ver.poh_hashes_verified
                && dirty_e0_ver.source_parity_verified
        );

        let v3_e1_coord_fs = tmp.path().join("v3-e1-coord-first-seen");
        let f0_e1_coord = tmp.path().join("frame0-e1-coord");
        cleanup.watch(v3_e1_coord_fs.clone());
        let e1_coord_rep = upgrade_epoch(UpgradeOptions {
            source: src_epoch1.clone(),
            target: v3_e1_coord_fs.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            threads: 2,
            registry_order: RegistryOrderMode::FirstSeen,
            seed_prev_epoch_top: 65_536,
            emit_frame0: true,
            emit_frame0_dir: Some(f0_e1_coord.clone()),
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(
            e1_coord_rep.fast_path_one_pass,
            "Epoch-1 FirstSeen must take 1-pass FirstSeen pipeline!"
        );
        assert!(e1_coord_rep.frame0_emitted);
        assert_eq!(e1_coord_rep.registry_order, "first-seen");
        assert!(v3_e1_coord_fs.join(FRAME0_SIDECAR_DATA).exists());
        verify_emitted_frame0_v3(&v3_e1_coord_fs, &v3_e1_coord_fs, 1, &[64, 65]);
        verify_emitted_frame0_v3(&f0_e1_coord, &v3_e1_coord_fs, 1, &[64, 65]);
        let e1_coord_audit = audit_epoch_dir(
            &v3_e1_coord_fs,
            AuditOptions {
                epoch: Some(1),
                slots_per_epoch: SLOTS_PER_EPOCH,
                scan_missing_metadata: false,
            },
        )
        .unwrap();
        assert!(
            e1_coord_audit.is_canonical_v3,
            "drifts: {:?}",
            e1_coord_audit.drifts
        );
        assert_eq!(e1_coord_audit.frame0_sidecar_format, "bzf003");
        let e1_coord_ver = verify_epoch(VerifyOptions {
            target: v3_e1_coord_fs.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            compare_v2_source: Some(src_epoch1.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(e1_coord_ver.registry_order, "first-seen");
        assert!(
            e1_coord_ver.ed25519_verified
                && e1_coord_ver.poh_hashes_verified
                && e1_coord_ver.source_parity_verified
        );

        // Path-4 (slow/merge pipeline) regression test for epoch > 0 + FirstSeen + prev_epoch seed
        // + emit_frame0_dir + replay metadata overlay (Finding 13).
        let e1_empty_ov = tmp.path().join("e1-path4-empty-overlay.bin");
        {
            let prov = ReplayOverlayProvenance {
                replay_git_rev: "path4test0".to_owned(),
                opening_snapshot_blake3: "11".repeat(32),
                closing_snapshot_blake3: "22".repeat(32),
                epoch: 1,
            };
            let w = ReplayMetadataOverlayWriter::new(
                BufWriter::new(File::create(&e1_empty_ov).unwrap()),
                &prov,
            )
            .unwrap();
            w.finish().unwrap();
        }
        let v3_e1_path4 = tmp.path().join("v3-e1-path4-first-seen");
        let f0_e1_path4 = tmp.path().join("frame0-e1-path4");
        cleanup.watch(v3_e1_path4.clone());
        let e1_path4_rep = upgrade_epoch(UpgradeOptions {
            source: src_epoch1.clone(),
            target: v3_e1_path4.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            registry_order: RegistryOrderMode::FirstSeen,
            seed_prev_epoch_top: 65_536,
            emit_frame0_dir: Some(f0_e1_path4.clone()),
            replay_metadata_overlay: Some(e1_empty_ov),
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert_eq!(
            e1_path4_rep.registry_order, "first-seen",
            "Path-4 replay merge must preserve FirstSeen ordering!"
        );
        assert!(e1_path4_rep.frame0_emitted);
        verify_emitted_frame0_v3(&f0_e1_path4, &v3_e1_path4, 1, &[64, 65]);
        let e1_path4_ver = verify_epoch(VerifyOptions {
            target: v3_e1_path4,
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            compare_v2_source: Some(src_epoch1.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(e1_path4_ver.registry_order, "first-seen");
        assert!(
            e1_path4_ver.ed25519_verified
                && e1_path4_ver.poh_hashes_verified
                && e1_path4_ver.source_parity_verified
        );

        // -----------------------------------------------------------------
        // 9. Zero-Recompression Early-V3 -> Definitive-V3 Splice Bit-for-Bit Parity Test!
        //    Synthesizes an authentic Early-V3 directory (BZV3 v3 + separate signatures.bin +
        //    65 B vote_hash_registry.bin + BZBHR001 + BZPOH001 + BZSHR001) from `v3_e1_coord_fs`,
        //    splices it into Definitive V3 WITHOUT recompressing F1/F2/F3, and asserts
        //    BYTE-FOR-BYTE EQUALITY with direct V2 -> Definitive V3 (`v3_e1_coord_fs`)!
        // -----------------------------------------------------------------
        let early_v3_dir = tmp.path().join("early-v3-e1");
        let spliced_v3_dir = tmp.path().join("spliced-definitive-v3-e1");
        let spliced_f0_dir = tmp.path().join("spliced-frame0-e1");
        cleanup.watch(spliced_v3_dir.clone());
        fs::create_dir_all(&early_v3_dir).unwrap();
        for name in [
            ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            ARCHIVE_V2_POH_FILE,
            ARCHIVE_V2_SHREDDING_FILE,
        ] {
            fs::copy(v3_e1_coord_fs.join(name), early_v3_dir.join(name)).unwrap();
        }
        make_tree_writable(&early_v3_dir);
        // Supply legacy 65 B/row vote_hash_registry.bin so splice also proves BZVHR002 compaction!
        fs::copy(
            src_epoch1.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            early_v3_dir.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
        )
        .unwrap();
        // Extract authentic Early-V3 `archive-v2-blocks.zstd` (BZV3 v3 frames)
        // + `signatures.bin` + v3 `archive-v2-blocks.index` + `archive-v2-meta.wincode`!
        let (so_hdr_c, so_ents_c) = parse_slot_offsets_v3_file(
            &fs::read(v3_e1_coord_fs.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(so_hdr_c.shard_count, 1);
        let coord_reader =
            CompactArchiveReader::open(CompactPinnedSource::new(&v3_e1_coord_fs)).unwrap();
        let mut early_blocks = Vec::new();
        let mut early_sigs = Vec::new();
        let mut early_rows = Vec::new();
        let mut tx_ord = 0u64;
        let mut sig_ord = 0u64;
        let mut comp_off = 0u64;
        let mut enc_v3_scratch = V3EncodeScratch::default();
        let mut zc = zstd::bulk::Compressor::new(6).unwrap();
        zc.include_contentsize(true).unwrap();
        for (idx_i, entry) in so_ents_c.iter().enumerate() {
            let sigs = coord_reader
                .read_block_signatures_interleaved(idx_i)
                .unwrap();
            early_sigs.extend_from_slice(&sigs);

            let decoded_blk = coord_reader.read_block(idx_i).unwrap();
            let total_sigs = decoded_blk.index_row.signature_count;
            assert_eq!(sigs.len(), total_sigs as usize * 64);
            encode_v3_frames_from_hot_block_into_scratch(
                &decoded_blk.block,
                V3EncodeOptions {
                    emit_v5: false,
                    ..Default::default()
                },
                &mut enc_v3_scratch,
            )
            .unwrap();
            let f0_v3_raw = enc_v3_scratch.frame0.encode().unwrap();
            let f0_v3_z = zc.compress(&f0_v3_raw).unwrap();
            let f1_v3_z = zc.compress(&enc_v3_scratch.frame1_bytes).unwrap();
            let f2_v3_z = zc.compress(&enc_v3_scratch.frame2_bytes).unwrap();
            let f3_v3_z = zc.compress(&enc_v3_scratch.frame3_bytes).unwrap();
            let raw_total = f0_v3_raw.len()
                + enc_v3_scratch.frame1_bytes.len()
                + enc_v3_scratch.frame2_bytes.len()
                + enc_v3_scratch.frame3_bytes.len();
            early_blocks.extend_from_slice(&f0_v3_z);
            early_blocks.extend_from_slice(&f1_v3_z);
            early_blocks.extend_from_slice(&f2_v3_z);
            early_blocks.extend_from_slice(&f3_v3_z);
            let clen = (f0_v3_z.len() + f1_v3_z.len() + f2_v3_z.len() + f3_v3_z.len()) as u32;
            let f0 = &enc_v3_scratch.frame0;
            early_rows.push(ArchiveV2HotBlockIndexRow {
                block_id: entry.row.block_id,
                slot: entry.slot,
                compressed_offset: comp_off,
                compressed_len: clen,
                uncompressed_len: raw_total as u32,
                tx_count: f0.tx_count,
                first_tx_ordinal: tx_ord,
                first_signature_ordinal: sig_ord,
                signature_count: total_sigs,
            });
            comp_off += u64::from(clen);
            tx_ord += u64::from(f0.tx_count);
            sig_ord += u64::from(total_sigs);
        }
        fs::write(early_v3_dir.join(ARCHIVE_V2_BLOCKS_FILE), &early_blocks).unwrap();
        fs::write(early_v3_dir.join(ARCHIVE_V2_SIGNATURES_FILE), &early_sigs).unwrap();
        write_archive_v3_hot_block_index(
            &early_v3_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
            early_blocks.len() as u64,
            6,
            ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
            &early_rows,
        )
        .unwrap();
        {
            let mf = BufWriter::new(File::create(early_v3_dir.join(ARCHIVE_V2_META_FILE)).unwrap());
            let mut mw = WincodeLeb128FramedWriter::new(mf);
            mw.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
                version: WINCODE_ARCHIVE_V3_VERSION,
                flags: WINCODE_ARCHIVE_V2_FLAG_LEB128
                    | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY
                    | WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD,
            }))
            .unwrap();
            mw.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
                blocks: 2,
                transactions: 3,
                entries: 2,
                ..Default::default()
            }))
            .unwrap();
            mw.into_inner().flush().unwrap();
        }

        let splice_rep = upgrade_epoch(UpgradeOptions {
            source: early_v3_dir.clone(),
            target: spliced_v3_dir.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            threads: 2,
            registry_order: RegistryOrderMode::FirstSeen,
            emit_frame0: true,
            emit_frame0_dir: Some(spliced_f0_dir.clone()),
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(splice_rep.definitive_v3);
        assert!(
            !splice_rep.early_v3_spliced,
            "Early-V3 v3 source must re-encode into Definitive V3 BZV3 v5 (never splice stale v3 frames)!"
        );
        assert!(splice_rep.fast_path_one_pass);
        assert!(splice_rep.frame0_emitted);
        assert_eq!(splice_rep.vote_hash_row_len, 64);

        // BIT-FOR-BIT EQUALITY of every single Definitive V3 payload & sidecar file against direct V2 -> V3!
        let shard0_name = archive_v3_blocks_shard_file_name(0);
        for file_name in [
            shard0_name.as_str(),
            ARCHIVE_V3_SLOT_OFFSETS_FILE,
            FRAME0_SIDECAR_DATA,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
            ARCHIVE_V2_POH_FILE,
            ARCHIVE_V2_SHREDDING_FILE,
        ] {
            let direct_bytes = fs::read(v3_e1_coord_fs.join(file_name)).unwrap();
            let spliced_bytes = fs::read(spliced_v3_dir.join(file_name)).unwrap();
            assert_eq!(
                direct_bytes, spliced_bytes,
                "Zero-recompression splice output differs from direct V2->V3 on {file_name}!"
            );
        }
        assert_eq!(
            fs::read(spliced_f0_dir.join(FRAME0_SIDECAR_DATA)).unwrap(),
            fs::read(spliced_v3_dir.join(FRAME0_SIDECAR_DATA)).unwrap()
        );
        let splice_audit = audit_epoch_dir(
            &spliced_v3_dir,
            AuditOptions {
                epoch: Some(1),
                slots_per_epoch: SLOTS_PER_EPOCH,
                scan_missing_metadata: true,
            },
        )
        .unwrap();
        assert!(
            splice_audit.is_canonical_v3,
            "drifts: {:?}",
            splice_audit.drifts
        );
        assert!(splice_audit.definitive_v3);
        assert_eq!(splice_audit.frame0_sidecar_format, "bzf003");
        assert_eq!(splice_audit.vote_hash_format, "bzvhr002-64b");

        let splice_ver = verify_epoch(VerifyOptions {
            target: spliced_v3_dir.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            compare_v2_source: Some(early_v3_dir.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(splice_ver.sealed && splice_ver.definitive_v3);
        assert_eq!(splice_ver.shard_count, 1);
        assert!(splice_ver.compact_reader_canonical_v3 && splice_ver.read_sdk_canonical_v3);
        assert!(
            splice_ver.ed25519_verified
                && splice_ver.poh_hashes_verified
                && splice_ver.source_parity_verified
        );

        // Verify v4 row bit 27 (`has_consensus_meta_v4`) is set on block 0 (has markers) and clear on block 1,
        // and that clearing bit 27 on a block with markers is caught immediately by `verify_epoch`!
        let (sp_so_hdr, sp_so_ents) = parse_slot_offsets_v3_file(
            &fs::read(spliced_v3_dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        )
        .unwrap();
        assert!(sp_so_hdr.is_v4());
        assert!(sp_so_ents[0].row.has_consensus_meta_v4());
        assert!(!sp_so_ents[1].row.has_consensus_meta_v4());

        let tampered_flag_dir = tmp.path().join("tampered-cleared-alpenglow-flag");
        fs::create_dir_all(&tampered_flag_dir).unwrap();
        for entry in fs::read_dir(&spliced_v3_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE {
                continue;
            }
            fs::copy(entry.path(), tampered_flag_dir.join(name)).unwrap();
        }
        make_tree_writable(&tampered_flag_dir);
        let so_path = tampered_flag_dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
        let mut so_bytes = fs::read(&so_path).unwrap();
        let b0_off = (sp_so_ents[0].slot - sp_so_hdr.first_slot) as usize
            * ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4
            + 128;
        // Clear bit 27 (`HAS_CONSENSUS_META`) in `f0_len_and_flags` (bytes 12..16 of the 40B v4 row).
        let mut f0_and_flags =
            u32::from_le_bytes(so_bytes[b0_off + 12..b0_off + 16].try_into().unwrap());
        assert_ne!(f0_and_flags & (1u32 << 27), 0);
        f0_and_flags &= !(1u32 << 27);
        so_bytes[b0_off + 12..b0_off + 16].copy_from_slice(&f0_and_flags.to_le_bytes());
        fs::write(&so_path, &so_bytes).unwrap();
        let flag_err = verify_epoch(VerifyOptions {
            target: tampered_flag_dir,
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            allow_unsealed: true,
            ..VerifyOptions::default()
        })
        .unwrap_err();
        let flag_msg = format!("{flag_err:#}");
        assert!(
            flag_msg.contains("has_consensus_meta") || flag_msg.contains("Frame C"),
            "expected has_consensus_meta/Frame C mismatch error, got: {flag_msg}"
        );

        // -----------------------------------------------------------------
        // 10. Multi-Shard 4 GiB Definitive V3 (`blocks-000.zstd` + `blocks-001.zstd`)
        //     - Direct V2 -> 2-shard Definitive V3 + BZF003
        //     - Path 0 Early-V3 -> 2-shard Splice bit-for-bit identical to direct V2 -> 2-shard
        //     - 2-shard Source -> Monolithic (`shard_max_bytes = 0`) + 2-shard Defer/Seal
        //     - Negative tamper tests (extra shard, mixed monolithic+sharded, missing/truncated shard)
        // -----------------------------------------------------------------
        let sharded_direct = tmp.path().join("sharded-2-direct-e1");
        let sharded_spliced = tmp.path().join("sharded-2-spliced-e1");
        let monolithic_from_sharded = tmp.path().join("monolithic-from-sharded-e1");
        let sharded_deferred = tmp.path().join("sharded-2-deferred-e1");
        cleanup.watch(sharded_direct.clone());
        cleanup.watch(sharded_spliced.clone());
        cleanup.watch(monolithic_from_sharded.clone());
        cleanup.watch(sharded_deferred.clone());

        // Set `shard_max_bytes = 300` so block 0 (~450 B) lands in blocks-000.zstd and block 1
        // rolls over into blocks-001.zstd (`shard_count == 2`).
        let direct_2s_rep = upgrade_epoch(UpgradeOptions {
            source: src_epoch1.clone(),
            target: sharded_direct.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            threads: 2,
            registry_order: RegistryOrderMode::FirstSeen,
            seed_prev_epoch_top: 65_536,
            emit_frame0: true,
            shard_max_bytes: 300,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(direct_2s_rep.definitive_v3 && direct_2s_rep.fast_path_one_pass);
        assert_eq!(direct_2s_rep.shard_count, 2);
        assert!(!sharded_direct.join(ARCHIVE_V3_BLOCKS_FILE).exists());
        assert!(sharded_direct.join("blocks-000.zstd").exists());
        assert!(sharded_direct.join("blocks-001.zstd").exists());

        let (s2_hdr, s2_ents) = parse_slot_offsets_v3_file(
            &fs::read(sharded_direct.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        )
        .unwrap();
        assert!(s2_hdr.sharded_blocks());
        assert_eq!(s2_hdr.shard_count, 2);
        assert_eq!(s2_ents[0].row.shard_id(&s2_hdr).unwrap(), 0);
        assert_eq!(s2_ents[0].row.byte_offset(&s2_hdr), 0);
        assert_eq!(s2_ents[1].row.shard_id(&s2_hdr).unwrap(), 1);
        assert_eq!(s2_ents[1].row.byte_offset(&s2_hdr), 0);
        let s2_lens = slot_offsets_v3_shard_lengths(&s2_hdr, &s2_ents).unwrap();
        assert_eq!(s2_lens.len(), 2);
        assert_eq!(
            fs::metadata(sharded_direct.join("blocks-000.zstd"))
                .unwrap()
                .len(),
            s2_lens[0]
        );
        assert_eq!(
            fs::metadata(sharded_direct.join("blocks-001.zstd"))
                .unwrap()
                .len(),
            s2_lens[1]
        );
        assert_eq!(s2_lens[0] + s2_lens[1], s2_hdr.blocks_bytes);

        let s2_audit = audit_epoch_dir(
            &sharded_direct,
            AuditOptions {
                epoch: Some(1),
                slots_per_epoch: SLOTS_PER_EPOCH,
                scan_missing_metadata: true,
            },
        )
        .unwrap();
        assert!(s2_audit.is_canonical_v3, "drifts: {:?}", s2_audit.drifts);
        assert_eq!(s2_audit.shard_count, 2);
        assert_eq!(
            s2_audit
                .missing_metadata_counts
                .as_ref()
                .unwrap()
                .total_blocks,
            2
        );

        let s2_ver = verify_epoch(VerifyOptions {
            target: sharded_direct.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            compare_v2_source: Some(src_epoch1.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..VerifyOptions::default()
        })
        .unwrap();
        assert!(s2_ver.sealed && s2_ver.definitive_v3);
        assert_eq!(s2_ver.shard_count, 2);
        assert!(s2_ver.compact_reader_canonical_v3 && s2_ver.read_sdk_canonical_v3);
        assert!(
            s2_ver.ed25519_verified && s2_ver.poh_hashes_verified && s2_ver.source_parity_verified
        );

        // Path 0 Early-V3 -> 2-shard Splice must match direct V2 -> 2-shard bit-for-bit!
        let splice_2s_rep = upgrade_epoch(UpgradeOptions {
            source: early_v3_dir.clone(),
            target: sharded_spliced.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            threads: 2,
            registry_order: RegistryOrderMode::FirstSeen,
            emit_frame0: true,
            shard_max_bytes: 300,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(!splice_2s_rep.early_v3_spliced);
        assert_eq!(splice_2s_rep.shard_count, 2);
        for fname in [
            "blocks-000.zstd",
            "blocks-001.zstd",
            ARCHIVE_V3_SLOT_OFFSETS_FILE,
            FRAME0_SIDECAR_DATA,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
        ] {
            assert_eq!(
                fs::read(sharded_direct.join(fname)).unwrap(),
                fs::read(sharded_spliced.join(fname)).unwrap(),
                "2-shard splice differs from direct V2->V3 on {fname}"
            );
        }

        // Recompact FROM 2-shard source -> Monolithic (`shard_max_bytes = 0`) & verify parity!
        let mono_rep = upgrade_epoch(UpgradeOptions {
            source: sharded_direct.clone(),
            target: monolithic_from_sharded.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 3,
            threads: 2,
            preserve_registry_order: true,
            shard_max_bytes: 0,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert!(mono_rep.fast_path_one_pass);
        assert_eq!(mono_rep.shard_count, 0);
        assert!(
            monolithic_from_sharded
                .join(ARCHIVE_V3_BLOCKS_FILE)
                .exists()
        );
        assert!(!monolithic_from_sharded.join("blocks-000.zstd").exists());
        let mono_ver = verify_epoch(VerifyOptions {
            target: monolithic_from_sharded.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            compare_v2_source: Some(sharded_direct.clone()),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(mono_ver.shard_count, 0);
        assert!(mono_ver.compact_reader_canonical_v3 && mono_ver.read_sdk_canonical_v3);
        assert!(
            mono_ver.ed25519_verified
                && mono_ver.poh_hashes_verified
                && mono_ver.source_parity_verified
        );

        // Defer manifest on 2-shard source -> 2-shard target, then `seal_epoch` + verify!
        let def_2s_rep = upgrade_epoch(UpgradeOptions {
            source: sharded_direct.clone(),
            target: sharded_deferred.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            zstd_level: 6,
            threads: 2,
            defer_manifest: true,
            shard_max_bytes: 300,
            ..UpgradeOptions::default()
        })
        .unwrap();
        assert_eq!(def_2s_rep.shard_count, 2);
        let seal_2s = seal_epoch(SealOptions {
            target: sharded_deferred.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            cluster_id: "mainnet-beta".to_owned(),
            generation_id: Some("e1-sharded-sealed".to_owned()),
            prev_epoch_dir: Some(v3_dirty_e0_fs.clone()),
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            force: false,
        })
        .unwrap();
        assert_eq!(seal_2s.shard_count, 2);
        assert!(seal_2s.poh_hashes_verified);
        let ver_2s_sealed = verify_epoch(VerifyOptions {
            target: sharded_deferred.clone(),
            epoch: Some(1),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(v3_dirty_e0_fs),
            compare_v2_source: Some(monolithic_from_sharded),
            verify_ed25519: true,
            verify_poh_hashes: true,
            poh_ticks_per_slot: Some(TICKS_PER_SLOT),
            poh_hashes_per_tick: Some(HASHES_PER_TICK),
            ..VerifyOptions::default()
        })
        .unwrap();
        assert_eq!(ver_2s_sealed.shard_count, 2);
        assert!(ver_2s_sealed.source_parity_verified);

        // Fail-closed sharding tamper tests:
        // (a) Stray extra shard `blocks-002.zstd` -> audit drifts & verify fails!
        {
            let d = tmp.path().join("tamper-shard-extra");
            copy_dir_writable(&sharded_direct, &d);
            fs::write(d.join("blocks-002.zstd"), b"stray").unwrap();
            let a = audit_epoch_dir(
                &d,
                AuditOptions {
                    epoch: Some(1),
                    slots_per_epoch: SLOTS_PER_EPOCH,
                    scan_missing_metadata: false,
                },
            )
            .unwrap();
            assert!(!a.is_canonical_v3);
            assert!(a.drifts.iter().any(|x| x.contains("extra-block-shard")));
            assert!(
                verify_epoch(VerifyOptions {
                    target: d,
                    epoch: Some(1),
                    slots_per_epoch: Some(SLOTS_PER_EPOCH),
                    skip_perm_check: true,
                    ..VerifyOptions::default()
                })
                .is_err()
            );
        }
        // (b) Mixing monolithic `blocks.zstd` alongside sharded files -> audit drifts & verify fails!
        {
            let d = tmp.path().join("tamper-shard-mixed");
            copy_dir_writable(&sharded_direct, &d);
            fs::write(d.join(ARCHIVE_V3_BLOCKS_FILE), b"mixed").unwrap();
            let a = audit_epoch_dir(
                &d,
                AuditOptions {
                    epoch: Some(1),
                    slots_per_epoch: SLOTS_PER_EPOCH,
                    scan_missing_metadata: false,
                },
            )
            .unwrap();
            assert!(!a.is_canonical_v3);
            assert!(
                a.drifts
                    .iter()
                    .any(|x| x.contains("mixed-monolithic-and-sharded"))
            );
            assert!(
                verify_epoch(VerifyOptions {
                    target: d,
                    epoch: Some(1),
                    slots_per_epoch: Some(SLOTS_PER_EPOCH),
                    skip_perm_check: true,
                    ..VerifyOptions::default()
                })
                .is_err()
            );
        }
        // (c) Missing `blocks-001.zstd` -> BOTH readers and verify fail closed!
        {
            let d = tmp.path().join("tamper-shard-missing");
            copy_dir_writable(&sharded_direct, &d);
            fs::remove_file(d.join("blocks-001.zstd")).unwrap();
            assert!(CompactArchiveReader::open(CompactPinnedSource::new(&d)).is_err());
            assert!(
                ReadSdkArchiveReader::open(
                    SdkPinnedSource::open_directory(&d.canonicalize().unwrap()).unwrap()
                )
                .is_err()
            );
            assert!(
                verify_epoch(VerifyOptions {
                    target: d,
                    epoch: Some(1),
                    slots_per_epoch: Some(SLOTS_PER_EPOCH),
                    skip_perm_check: true,
                    ..VerifyOptions::default()
                })
                .is_err()
            );
        }
    }
}

#[test]
fn fable_b2_x10_x15_interleaved_raw_parity_defer_manifest_and_block1_f1a_tamper() {
    use blockzilla_archive_v2::{encode_slot_offsets_v3_header, encode_slot_offsets_v4_row};

    let tmp = TempDir::new().unwrap();
    let mut cleanup = WritableCleanup::new();
    let src_dir = tmp.path().join("v2-src");
    let out_fast = tmp.path().join("v3-fast");
    let out_slow = tmp.path().join("v3-slow");
    let out_defer = tmp.path().join("v3-defer");
    for d in [&src_dir, &out_fast, &out_slow, &out_defer] {
        cleanup.watch(d.clone());
    }
    fs::create_dir_all(&src_dir).unwrap();

    // Build a 2-block V2 epoch whose transactions contain INTERLEAVED `Raw` and `Id` pubkeys
    // (`Raw(pk_raw_a), Id(1), Raw(pk_raw_b), Id(2)`) so `X15` 1-pass vs slow-path FirstSeen
    // key ordering is exercised directly!
    let sk_a = SigningKey::from_bytes(&[71u8; 32]);
    let sk_b = SigningKey::from_bytes(&[72u8; 32]);
    let pk_raw_a: [u8; 32] = sk_a.verifying_key().to_bytes();
    let pk_raw_b: [u8; 32] = sk_b.verifying_key().to_bytes();
    let pk_id1 = [81u8; 32];
    let pk_id2 = [82u8; 32];
    let pk_sys = blockzilla_primitives::SYSTEM_PROGRAM_ID;
    // Source registry contains ONLY `[pk_id1, pk_id2, pk_sys]` (IDs 1, 2, 3); `pk_raw_a` and
    // `pk_raw_b` are inline `CompactPubkey::Raw`!
    let mut reg_bytes = Vec::new();
    for k in [pk_id1, pk_id2, pk_sys] {
        reg_bytes.extend_from_slice(&k);
    }
    fs::write(src_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg_bytes).unwrap();

    let genesis_bytes = b"fable-test-genesis-payload";
    fs::write(src_dir.join("genesis.bin"), genesis_bytes).unwrap();
    let prev_bh = sha256(genesis_bytes);
    let xfer = {
        let mut v = vec![2, 0, 0, 0];
        v.extend_from_slice(&100u64.to_le_bytes());
        v
    };
    let sig0 = sign_tx(
        &sk_a,
        &[pk_raw_a, pk_id1, pk_raw_b, pk_id2, pk_sys],
        prev_bh,
        &[(4, &[0, 1], &xfer)],
    );
    let b0_hash =
        derive_entry_hash(prev_bh, 1, 1, Some(signature_mixin([&sig0]).unwrap())).unwrap();
    let sig1 = sign_tx(
        &sk_b,
        &[pk_raw_b, pk_id2, pk_sys],
        b0_hash,
        &[(2, &[0, 1], &xfer)],
    );
    let b1_hash =
        derive_entry_hash(b0_hash, 1, 1, Some(signature_mixin([&sig1]).unwrap())).unwrap();

    let make_msg = |keys: Vec<CompactPubkey>, prog_idx: u8, rbh: OwnedCompactRecentBlockhash| {
        let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: keys,
            recent_blockhash: rbh,
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: prog_idx,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::System(
                    ArchiveV2SystemInstructionData::Transfer { lamports: 100 },
                ),
            }],
        });
        wincode::config::serialize(&msg, wincode_leb128_config()).unwrap()
    };
    let make_meta = |n_accts: usize| {
        let mut pre = vec![10_000u64; n_accts];
        let mut post = vec![10_000u64; n_accts];
        pre[0] = 20_000;
        post[0] = 14_900;
        post[1] = 10_100;
        let meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: pre,
            post_balances: post,
            inner_instructions: Some(vec![]),
            logs: Some(blockzilla_compact::CompactLogStream {
                events: vec![],
                strings: blockzilla_primitives::StringTable::default(),
                data: blockzilla_compact::DataTable::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: Some(150),
        };
        wincode::config::serialize(&meta, wincode_leb128_config()).unwrap()
    };

    let b0_msg = make_msg(
        vec![
            CompactPubkey::Raw(pk_raw_a),
            CompactPubkey::Id(1),
            CompactPubkey::Raw(pk_raw_b),
            CompactPubkey::Id(2),
            CompactPubkey::Id(3),
        ],
        4,
        OwnedCompactRecentBlockhash::Id(0),
    );
    let b0_meta = make_meta(5);
    let b0_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 0,
            parent_slot: 0,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(0),
            rewards: None,
        },
        tx_count: 1,
        tx_rows: vec![ArchiveV2HotTxRow {
            tx_index: 0,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            message_offset: 0,
            message_len: b0_msg.len() as u32,
            metadata_offset: 0,
            metadata_len: b0_meta.len() as u32,
            signature_count: 1,
            reserved: [0; 3],
        }],
        message_bytes: b0_msg,
        metadata_bytes: b0_meta,
        consensus_block_id: None,
        block_markers: vec![],
    };

    let b1_msg = make_msg(
        vec![
            CompactPubkey::Raw(pk_raw_b),
            CompactPubkey::Id(2),
            CompactPubkey::Id(3),
        ],
        2,
        OwnedCompactRecentBlockhash::Id(1),
    );
    let b1_meta = make_meta(3);
    let b1_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 1,
            parent_slot: 0,
            blockhash_id: 2,
            previous_blockhash_id: 1,
            block_time: Some(1_700_000_001),
            block_height: Some(1),
            rewards: None,
        },
        tx_count: 1,
        tx_rows: vec![ArchiveV2HotTxRow {
            tx_index: 0,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            message_offset: 0,
            message_len: b1_msg.len() as u32,
            metadata_offset: 0,
            metadata_len: b1_meta.len() as u32,
            signature_count: 1,
            reserved: [0; 3],
        }],
        message_bytes: b1_msg,
        metadata_bytes: b1_meta,
        consensus_block_id: None,
        block_markers: vec![],
    };

    let b0_raw = wincode::config::serialize(&b0_blob, wincode_leb128_config()).unwrap();
    let b1_raw = wincode::config::serialize(&b1_blob, wincode_leb128_config()).unwrap();
    let b0_z = zstd::bulk::compress(&b0_raw, 3).unwrap();
    let b1_z = zstd::bulk::compress(&b1_raw, 3).unwrap();
    let mut blocks_bytes = Vec::new();
    blocks_bytes.extend_from_slice(&b0_z);
    blocks_bytes.extend_from_slice(&b1_z);
    fs::write(src_dir.join(ARCHIVE_V2_BLOCKS_FILE), &blocks_bytes).unwrap();
    let idx_rows = vec![
        ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: 0,
            compressed_offset: 0,
            compressed_len: b0_z.len() as u32,
            uncompressed_len: b0_raw.len() as u32,
            tx_count: 1,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 1,
        },
        ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: 1,
            compressed_offset: b0_z.len() as u64,
            compressed_len: b1_z.len() as u32,
            uncompressed_len: b1_raw.len() as u32,
            tx_count: 1,
            first_tx_ordinal: 1,
            first_signature_ordinal: 1,
            signature_count: 1,
        },
    ];
    write_archive_v2_hot_block_index(
        &src_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
        blocks_bytes.len() as u64,
        3,
        0,
        &idx_rows,
    )
    .unwrap();
    {
        let mut bh = Vec::new();
        bh.extend_from_slice(&prev_bh);
        bh.extend_from_slice(&b0_hash);
        bh.extend_from_slice(&b1_hash);
        fs::write(src_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bh).unwrap();
        let mut sigs = Vec::new();
        sigs.extend_from_slice(&sig0);
        sigs.extend_from_slice(&sig1);
        fs::write(src_dir.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs).unwrap();
    }
    {
        let mf = BufWriter::new(File::create(src_dir.join(ARCHIVE_V2_META_FILE)).unwrap());
        let mut mw = WincodeLeb128FramedWriter::new(mf);
        mw.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128 | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
        }))
        .unwrap();
        mw.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks: 2,
            transactions: 2,
            entries: 2,
            ..Default::default()
        }))
        .unwrap();
        mw.into_inner().flush().unwrap();
    }
    {
        let pf = BufWriter::new(File::create(src_dir.join(ARCHIVE_V2_POH_FILE)).unwrap());
        let mut pw = WincodeLeb128FramedWriter::new(pf);
        for (bid, slot, hash) in [(0u32, 0u64, b0_hash), (1u32, 1u64, b1_hash)] {
            pw.write(&WincodeArchiveV2PohRecord {
                block_id: bid,
                slot,
                entries: vec![CompactPohEntry {
                    num_hashes: 1,
                    hash,
                    tx_count: 1,
                    signature_count: 1,
                }],
            })
            .unwrap();
        }
        pw.into_inner().flush().unwrap();
        let sf = BufWriter::new(File::create(src_dir.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap());
        let mut sw = WincodeLeb128FramedWriter::new(sf);
        for (bid, slot) in [(0u32, 0u64), (1u32, 1u64)] {
            sw.write(&WincodeArchiveV2ShreddingRecord {
                block_id: bid,
                slot,
                shredding: vec![CompactShredding {
                    entry_end_idx: 0,
                    shred_end_idx: 0,
                }],
            })
            .unwrap();
        }
        sw.into_inner().flush().unwrap();
    }

    // 1. Run fast 1-pass FirstSeen vs slow 2-pass FirstSeen (empty replay overlay triggers Path 4)
    //    vs `--defer-manifest`.
    let empty_overlay = tmp.path().join("x15-empty-overlay.bin");
    {
        let prov = ReplayOverlayProvenance {
            replay_git_rev: "x15parity0000".to_owned(),
            opening_snapshot_blake3: "00".repeat(32),
            closing_snapshot_blake3: "ff".repeat(32),
            epoch: 0,
        };
        let w = ReplayMetadataOverlayWriter::new(
            BufWriter::new(File::create(&empty_overlay).unwrap()),
            &prov,
        )
        .unwrap();
        w.finish().unwrap();
    }

    let rep_fast = upgrade_epoch(UpgradeOptions {
        source: src_dir.clone(),
        target: out_fast.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        zstd_level: 6,
        threads: 2,
        registry_order: RegistryOrderMode::FirstSeen,
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert!(rep_fast.fast_path_one_pass);

    let rep_slow = upgrade_epoch(UpgradeOptions {
        source: src_dir.clone(),
        target: out_slow.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        zstd_level: 6,
        threads: 2,
        registry_order: RegistryOrderMode::FirstSeen,
        replay_metadata_overlay: Some(empty_overlay),
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert!(!rep_slow.fast_path_one_pass);

    let rep_defer = upgrade_epoch(UpgradeOptions {
        source: src_dir.clone(),
        target: out_defer.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        zstd_level: 6,
        threads: 2,
        registry_order: RegistryOrderMode::FirstSeen,
        defer_manifest: true,
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert!(rep_defer.fast_path_one_pass);

    // X15: 1-pass FirstSeen and slow-path FirstSeenTrack produce bit-identical `registry.bin`,
    // `registry_counts.bin`, and `blocks-000.zstd` even with interleaved `Id`/`Raw` keys!
    let shard0 = archive_v3_blocks_shard_file_name(0);
    for fname in [
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
        ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
        shard0.as_str(),
    ] {
        assert_eq!(
            fs::read(out_fast.join(fname)).unwrap(),
            fs::read(out_slow.join(fname)).unwrap(),
            "X15: 1-pass vs slow-path mismatch on {fname}"
        );
    }
    // Verify exact interleaved encounter order: [pk_raw_a, pk_id1, pk_raw_b, pk_id2, pk_sys].
    let fast_reg = fs::read(out_fast.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE)).unwrap();
    let expected_reg: Vec<u8> = [pk_raw_a, pk_id1, pk_raw_b, pk_id2, pk_sys]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(fast_reg, expected_reg);

    // X15: `--defer-manifest` produces the EXACT same content-addressed `build_id` & `slot_offsets.bin`!
    assert_eq!(
        fs::read(out_fast.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        fs::read(out_defer.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        "X15: --defer-manifest build_id/slot_offsets.bin must match normal run bit-for-bit"
    );

    // B2: Tamper `f1a_len` / `f2_len` boundary on BLOCK 1 (not block 0!) in `slot_offsets.bin` v4
    // (keeping total span length equal) and confirm BOTH readers and `verify_epoch` fail closed!
    let tamper_b2 = tmp.path().join("tamper-b2-block1");
    copy_dir_writable(&out_fast, &tamper_b2);
    fs::remove_file(tamper_b2.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap();
    {
        let so_path = tamper_b2.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
        let sh_path = tamper_b2.join(&shard0);
        let mut so_bytes = fs::read(&so_path).unwrap();
        let (hdr, ents) = parse_slot_offsets_v3_file(&so_bytes).unwrap();
        let sh_bytes = fs::read(&sh_path).unwrap();

        let b1 = &ents[1];
        let b1_off = b1.row.byte_offset(&hdr) as usize;
        let b1_f0_end = b1_off + b1.row.f0_len as usize;
        let b1_f0_raw = zstd::bulk::decompress(&sh_bytes[b1_off..b1_f0_end], 1 << 20).unwrap();
        assert_eq!(b1_f0_raw[4], ARCHIVE_V3_FRAME0_VERSION_V6);

        let mut bad_row = b1.row;
        // Shift 1 byte from f1a_len into f2_len so total span is unchanged, breaking F1a zstd boundary!
        bad_row.f1a_len = bad_row.f1a_len.saturating_sub(1);
        bad_row.f2_len = bad_row.f2_len.saturating_add(1);
        let row_pos =
            128 + (b1.slot - hdr.first_slot) as usize * ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4;
        so_bytes[row_pos..row_pos + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4]
            .copy_from_slice(&encode_slot_offsets_v4_row(&bad_row).unwrap());
        fs::write(&so_path, &so_bytes).unwrap();
    }
    // Both readers MUST reject block 1 on read (even in `open_trusted` mode without manifest)!
    {
        let mut c_opts = blockzilla_compact_v2_reader::OpenOptions::default();
        c_opts.hash_verification = blockzilla_compact_v2_reader::HashVerification::SizesOnly;
        let cr = CompactArchiveReader::open_trusted(
            CompactPinnedSource::new(&tamper_b2),
            blockzilla_compact_v2_reader::TrustedGenerationIdentity {
                cluster_id: "mainnet-beta".to_owned(),
                epoch: 0,
                generation_id: "b2-tamper".to_owned(),
                slots_per_epoch: SLOTS_PER_EPOCH,
            },
            c_opts,
        )
        .unwrap();
        let err = cr.read_block(1).unwrap_err();
        assert!(
            format!("{err:?}").contains("zstd frame") || format!("{err:?}").contains("length"),
            "B2 compact reader expected zstd frame boundary mismatch on block 1, got: {err:?}"
        );
        // N16: also exercise block iterator `cr.blocks()` across the tampered folder!
        let mut c_iter = cr.blocks();
        assert!(
            c_iter.next().unwrap().is_ok(),
            "block 0 should decode cleanly"
        );
        let iter_err = c_iter.next().unwrap().unwrap_err();
        assert!(
            format!("{iter_err:?}").contains("zstd frame")
                || format!("{iter_err:?}").contains("length"),
            "N16 compact reader blocks() expected zstd frame boundary mismatch on block 1, got: {iter_err:?}"
        );

        let mut s_opts = blockzilla_read_sdk::OpenOptions::default();
        s_opts.hash_verification = blockzilla_read_sdk::HashVerification::SizesOnly;
        let sr = ReadSdkArchiveReader::open_trusted(
            SdkPinnedSource::open_directory(&tamper_b2.canonicalize().unwrap()).unwrap(),
            blockzilla_read_sdk::manifest::TrustedGenerationIdentity {
                cluster_id: "mainnet-beta".to_owned(),
                epoch: 0,
                generation_id: "b2-tamper".to_owned(),
                slots_per_epoch: SLOTS_PER_EPOCH,
                wire_profile:
                    blockzilla_read_sdk::ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
            },
            s_opts,
        )
        .unwrap();
        let err = sr.read_block(1).unwrap_err();
        assert!(
            format!("{err:?}").contains("zstd frame") || format!("{err:?}").contains("length"),
            "B2 read-sdk expected zstd frame boundary mismatch on block 1, got: {err:?}"
        );
        // N16: exercise read-sdk `sr.blocks()` iterator across the tampered folder!
        let mut s_iter = sr.blocks();
        assert!(
            s_iter.next().unwrap().is_ok(),
            "read-sdk block 0 should decode cleanly"
        );
        let s_iter_err = s_iter.next().unwrap().unwrap_err();
        assert!(
            format!("{s_iter_err:?}").contains("zstd frame")
                || format!("{s_iter_err:?}").contains("length"),
            "N16 read-sdk blocks() expected zstd frame boundary mismatch on block 1, got: {s_iter_err:?}"
        );

        let ver_err = verify_epoch(VerifyOptions {
            target: tamper_b2,
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            allow_unsealed: true,
            skip_perm_check: true,
            ..VerifyOptions::default()
        })
        .unwrap_err();
        assert!(
            format!("{ver_err:#}").contains("zstd frame")
                || format!("{ver_err:#}").contains("length"),
            "N16 verify_epoch expected zstd frame boundary error, got: {ver_err:#}"
        );
    }

    // X10: V3 source with v4 header flag `HAS_REPLAY_BACKFILLED_METADATA` set but missing
    // `generation.json` provenance MUST fail closed in `upgrade_epoch`!
    let tamper_x10 = tmp.path().join("tamper-x10-replay-no-manifest");
    let out_x10 = tmp.path().join("out-x10");
    copy_dir_writable(&out_fast, &tamper_x10);
    fs::remove_file(tamper_x10.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap();
    {
        let so_path = tamper_x10.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
        let mut so_bytes = fs::read(&so_path).unwrap();
        let (mut hdr, _) = parse_slot_offsets_v3_file(&so_bytes).unwrap();
        hdr.flags |= ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA;
        so_bytes[0..128].copy_from_slice(&encode_slot_offsets_v3_header(&hdr).unwrap());
        fs::write(&so_path, &so_bytes).unwrap();
    }
    let x10_err = upgrade_epoch(UpgradeOptions {
        source: tamper_x10,
        target: out_x10,
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        zstd_level: 6,
        threads: 2,
        registry_order: RegistryOrderMode::FirstSeen,
        ..UpgradeOptions::default()
    })
    .unwrap_err();
    assert!(
        format!("{x10_err:#}").contains("replay") || format!("{x10_err:#}").contains("provenance"),
        "X10 expected missing replay provenance error, got: {x10_err:#}"
    );
}

#[test]
fn fable_g1_canonical_vote_hash_registry_raw_vs_refs_bit_identical() {
    use blockzilla_primitives::VOTE_PROGRAM_ID;

    let tmp = TempDir::new().unwrap();
    let mut cleanup = WritableCleanup::new();
    let src_raw = tmp.path().join("src-g1-raw");
    let src_ref = tmp.path().join("src-g1-ref");
    fs::create_dir_all(&src_raw).unwrap();
    fs::create_dir_all(&src_ref).unwrap();

    let sk_v = SigningKey::from_bytes(&[42u8; 32]);
    let pk_v = sk_v.verifying_key().to_bytes();
    let pk_vote_acct = [0x44u8; 32];
    let genesis_bytes = b"g1-canonical-vote-hash-test-genesis";
    let genesis_hash = sha256(genesis_bytes);

    let bank_b0 = [0xA1u8; 32];
    let bid_b0 = [0xB1u8; 32];
    let bank_b0_conflict = [0xC1u8; 32];
    let sw_hash = [0xD1u8; 32];
    let out_of_epoch_bank = [0xE1u8; 32];
    let out_of_epoch_bid = [0xF1u8; 32];

    // Three votes across 2 blocks (epoch 0, slots 0 & 1):
    // - b0 tx0: VoteTowerSync targeting slot 0 (sets row 0 = (bank_b0, bid_b0) -> Block(0), Block(0))
    // - b1 tx0: VoteCompactUpdateVoteStateSwitch targeting slot 0 with SAME bank_b0 (-> Block(0))
    // - b1 tx1: VoteTowerSync targeting slot 0 with CONFLICTING bank_b0_conflict (-> stays Raw)
    //           AND second ix targeting out-of-epoch slot 999 (-> stays Raw)
    let v_b0_ref = ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
        update: ArchiveV2VoteStateUpdate {
            root: None,
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 0,
                confirmation_count: 1,
            }],
            hash: ArchiveV2VoteHashRef::Block(0),
            timestamp: Some(1_700_000_000),
        },
        block_id_hash: ArchiveV2VoteHashRef::Block(0),
    });
    let v_b1_tx0_ref = ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
        update: ArchiveV2VoteStateUpdate {
            root: None,
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 0,
                confirmation_count: 2,
            }],
            hash: ArchiveV2VoteHashRef::Block(0),
            timestamp: None,
        },
        switch_proof_hash: ArchiveV2VoteHashRef::Raw(sw_hash),
    };
    let v_b1_tx1_conflict_ref =
        ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
            update: ArchiveV2VoteStateUpdate {
                root: None,
                lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                    offset: 0,
                    confirmation_count: 1,
                }],
                hash: ArchiveV2VoteHashRef::Raw(bank_b0_conflict),
                timestamp: None,
            },
            block_id_hash: ArchiveV2VoteHashRef::Block(0),
        });
    let v_b1_tx1_ooe_ref = ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
        update: ArchiveV2VoteStateUpdate {
            root: Some(998),
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 1,
                confirmation_count: 1,
            }],
            hash: ArchiveV2VoteHashRef::Raw(out_of_epoch_bank),
            timestamp: None,
        },
        block_id_hash: ArchiveV2VoteHashRef::Raw(out_of_epoch_bid),
    });

    let mut v2_vhr = vec![0u8; 2 * 65];
    v2_vhr[0] = 0x03;
    v2_vhr[1..33].copy_from_slice(&bank_b0);
    v2_vhr[33..65].copy_from_slice(&bid_b0);
    let src_vreg = VoteHashRegistry::from_bytes(&v2_vhr).unwrap();

    let w_b0 = reconstruct_instruction_data_canonical(&v_b0_ref, Some(&src_vreg)).unwrap();
    let w_b1_0 = reconstruct_instruction_data_canonical(&v_b1_tx0_ref, Some(&src_vreg)).unwrap();
    let w_b1_1a =
        reconstruct_instruction_data_canonical(&v_b1_tx1_conflict_ref, Some(&src_vreg)).unwrap();
    let w_b1_1b =
        reconstruct_instruction_data_canonical(&v_b1_tx1_ooe_ref, Some(&src_vreg)).unwrap();

    let sig_b0 = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, VOTE_PROGRAM_ID],
        genesis_hash,
        &[(2, &[1, 0], &w_b0)],
    );
    let bh0 = derive_entry_hash(
        genesis_hash,
        1,
        1,
        Some(signature_mixin([&sig_b0]).unwrap()),
    )
    .unwrap();
    let sig_b1_0 = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, VOTE_PROGRAM_ID],
        bh0,
        &[(2, &[1, 0], &w_b1_0)],
    );
    let sig_b1_1 = sign_tx(
        &sk_v,
        &[pk_v, pk_vote_acct, VOTE_PROGRAM_ID],
        bh0,
        &[(2, &[1, 0], &w_b1_1a), (2, &[1, 0], &w_b1_1b)],
    );
    let bh1 = derive_entry_hash(
        bh0,
        1,
        2,
        Some(signature_mixin([&sig_b1_0, &sig_b1_1]).unwrap()),
    )
    .unwrap();

    let write_src = |dir: &Path, use_raw: bool| {
        fs::write(dir.join("genesis.bin"), genesis_bytes).unwrap();
        let mut reg = Vec::new();
        for k in [pk_v, pk_vote_acct, VOTE_PROGRAM_ID] {
            reg.extend_from_slice(&k);
        }
        fs::write(dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg).unwrap();
        let cfg = wincode_leb128_config();
        let make_msg = |rbh: OwnedCompactRecentBlockhash, ixs: Vec<ArchiveV2HotInstructionData>| {
            let m = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![
                    CompactPubkey::Id(1),
                    CompactPubkey::Id(2),
                    CompactPubkey::Id(3),
                ],
                recent_blockhash: rbh,
                instructions: ixs
                    .into_iter()
                    .map(|data| ArchiveV2HotInstruction {
                        program_id_index: 2,
                        accounts: vec![1, 0],
                        data,
                    })
                    .collect(),
            });
            wincode::config::serialize(&m, cfg).unwrap()
        };
        let make_meta = |pre: u64, post: u64| {
            let m = CompactMetaV1 {
                err: None,
                fee: 5_000,
                pre_balances: vec![pre, 1, 1],
                post_balances: vec![post, 1, 1],
                inner_instructions: Some(vec![]),
                logs: Some(blockzilla_compact::CompactLogStream {
                    events: vec![],
                    strings: blockzilla_primitives::StringTable::default(),
                    data: blockzilla_compact::DataTable::default(),
                }),
                pre_token_balances: vec![],
                post_token_balances: vec![],
                rewards: vec![],
                loaded_writable_addresses: vec![],
                loaded_readonly_addresses: vec![],
                return_data: None,
                compute_units_consumed: Some(2_100),
                cost_units: None,
            };
            wincode::config::serialize(&m, cfg).unwrap()
        };
        let base_flags = ARCHIVE_V2_TX_FLAG_HAS_METADATA
            | ARCHIVE_V2_TX_FLAG_HAS_LOGS
            | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
            | if use_raw {
                0
            } else {
                ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
            };

        let b0_m0 = make_msg(
            OwnedCompactRecentBlockhash::Id(0),
            vec![if use_raw {
                ArchiveV2HotInstructionData::Raw(w_b0.to_vec())
            } else {
                v_b0_ref.clone()
            }],
        );
        let b0_d0 = make_meta(100_000, 95_000);
        let b0 = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 0,
                parent_slot: 0,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_700_000_000),
                block_height: Some(0),
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                tx_index: 0,
                flags: base_flags,
                message_offset: 0,
                message_len: b0_m0.len() as u32,
                metadata_offset: 0,
                metadata_len: b0_d0.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            }],
            message_bytes: b0_m0,
            metadata_bytes: b0_d0,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let b1_m0 = make_msg(
            OwnedCompactRecentBlockhash::Id(1),
            vec![if use_raw {
                ArchiveV2HotInstructionData::Raw(w_b1_0.to_vec())
            } else {
                v_b1_tx0_ref.clone()
            }],
        );
        let b1_m1 = make_msg(
            OwnedCompactRecentBlockhash::Id(1),
            if use_raw {
                vec![
                    ArchiveV2HotInstructionData::Raw(w_b1_1a.to_vec()),
                    ArchiveV2HotInstructionData::Raw(w_b1_1b.to_vec()),
                ]
            } else {
                vec![v_b1_tx1_conflict_ref.clone(), v_b1_tx1_ooe_ref.clone()]
            },
        );
        let b1_d0 = make_meta(95_000, 90_000);
        let b1_d1 = make_meta(90_000, 85_000);
        let mut b1_msgs = b1_m0.clone();
        b1_msgs.extend_from_slice(&b1_m1);
        let mut b1_metas = b1_d0.clone();
        b1_metas.extend_from_slice(&b1_d1);
        let b1 = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 1,
                parent_slot: 0,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_700_000_001),
                block_height: Some(1),
                rewards: None,
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: base_flags,
                    message_offset: 0,
                    message_len: b1_m0.len() as u32,
                    metadata_offset: 0,
                    metadata_len: b1_d0.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    flags: base_flags,
                    message_offset: b1_m0.len() as u32,
                    message_len: b1_m1.len() as u32,
                    metadata_offset: b1_d0.len() as u32,
                    metadata_len: b1_d1.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
            ],
            message_bytes: b1_msgs,
            metadata_bytes: b1_metas,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let b0_raw = wincode::config::serialize(&b0, cfg).unwrap();
        let b1_raw = wincode::config::serialize(&b1, cfg).unwrap();
        let b0_z = zstd::bulk::compress(&b0_raw, 3).unwrap();
        let b1_z = zstd::bulk::compress(&b1_raw, 3).unwrap();
        let mut blocks = Vec::new();
        blocks.extend_from_slice(&b0_z);
        blocks.extend_from_slice(&b1_z);
        fs::write(dir.join(ARCHIVE_V2_BLOCKS_FILE), &blocks).unwrap();
        write_archive_v2_hot_block_index(
            &dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
            blocks.len() as u64,
            3,
            0,
            &[
                ArchiveV2HotBlockIndexRow {
                    block_id: 0,
                    slot: 0,
                    compressed_offset: 0,
                    compressed_len: b0_z.len() as u32,
                    uncompressed_len: b0_raw.len() as u32,
                    tx_count: 1,
                    first_tx_ordinal: 0,
                    first_signature_ordinal: 0,
                    signature_count: 1,
                },
                ArchiveV2HotBlockIndexRow {
                    block_id: 1,
                    slot: 1,
                    compressed_offset: b0_z.len() as u64,
                    compressed_len: b1_z.len() as u32,
                    uncompressed_len: b1_raw.len() as u32,
                    tx_count: 2,
                    first_tx_ordinal: 1,
                    first_signature_ordinal: 1,
                    signature_count: 2,
                },
            ],
        )
        .unwrap();
        let mut bh = Vec::new();
        bh.extend_from_slice(&genesis_hash);
        bh.extend_from_slice(&bh0);
        bh.extend_from_slice(&bh1);
        fs::write(dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bh).unwrap();
        let mut sigs = Vec::new();
        sigs.extend_from_slice(&sig_b0);
        sigs.extend_from_slice(&sig_b1_0);
        sigs.extend_from_slice(&sig_b1_1);
        fs::write(dir.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs).unwrap();
        if !use_raw {
            fs::write(dir.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE), &v2_vhr).unwrap();
        }
        let mut mw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(dir.join(ARCHIVE_V2_META_FILE)).unwrap(),
        ));
        mw.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128 | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
        }))
        .unwrap();
        mw.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks: 2,
            transactions: 3,
            entries: 2,
            ..Default::default()
        }))
        .unwrap();
        mw.into_inner().flush().unwrap();

        let mut pw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(dir.join(ARCHIVE_V2_POH_FILE)).unwrap(),
        ));
        for (bid, slot, hash, txc, sc) in [(0u32, 0u64, bh0, 1u32, 1u32), (1, 1, bh1, 2, 2)] {
            pw.write(&WincodeArchiveV2PohRecord {
                block_id: bid,
                slot,
                entries: vec![CompactPohEntry {
                    num_hashes: 1,
                    hash,
                    tx_count: txc,
                    signature_count: sc,
                }],
            })
            .unwrap();
        }
        pw.into_inner().flush().unwrap();
        let mut sw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(dir.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap(),
        ));
        for (bid, slot) in [(0u32, 0u64), (1, 1)] {
            sw.write(&WincodeArchiveV2ShreddingRecord {
                block_id: bid,
                slot,
                shredding: vec![CompactShredding {
                    entry_end_idx: 0,
                    shred_end_idx: 0,
                }],
            })
            .unwrap();
        }
        sw.into_inner().flush().unwrap();
    };

    write_src(&src_raw, true);
    write_src(&src_ref, false);

    // Empty overlay to force Path 4 (slow/merge path) parity too!
    let empty_ov = tmp.path().join("g1-empty-ov.bin");
    {
        let prov = ReplayOverlayProvenance {
            replay_git_rev: "g1test0000".to_owned(),
            opening_snapshot_blake3: "00".repeat(32),
            closing_snapshot_blake3: "ff".repeat(32),
            epoch: 0,
        };
        let w = ReplayMetadataOverlayWriter::new(
            BufWriter::new(File::create(&empty_ov).unwrap()),
            &prov,
        )
        .unwrap();
        w.finish().unwrap();
    }

    for (label, order, ov) in [
        ("1pass-first-seen", RegistryOrderMode::FirstSeen, None),
        ("2pass-usage-sorted", RegistryOrderMode::UsageSorted, None),
        (
            "slow-merge",
            RegistryOrderMode::FirstSeen,
            Some(empty_ov.clone()),
        ),
    ] {
        let out_raw = tmp.path().join(format!("out-raw-{label}"));
        let out_ref = tmp.path().join(format!("out-ref-{label}"));
        cleanup.watch(out_raw.clone());
        cleanup.watch(out_ref.clone());

        let rep_raw = upgrade_epoch(UpgradeOptions {
            source: src_raw.clone(),
            target: out_raw.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            zstd_level: 6,
            threads: 2,
            registry_order: order,
            replay_metadata_overlay: ov.clone(),
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();
        let rep_ref = upgrade_epoch(UpgradeOptions {
            source: src_ref.clone(),
            target: out_ref.clone(),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            zstd_level: 6,
            threads: 2,
            registry_order: order,
            replay_metadata_overlay: ov,
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap();

        assert_eq!(
            rep_raw.vote_hash_row_len, 64,
            "{label}: raw source must emit 64B BZVHR002"
        );
        assert_eq!(
            rep_ref.vote_hash_row_len, 64,
            "{label}: ref source must emit 64B BZVHR002"
        );
        let shard0 = archive_v3_blocks_shard_file_name(0);
        for fname in [
            shard0.as_str(),
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
            ARCHIVE_V3_SLOT_OFFSETS_FILE,
        ] {
            assert_eq!(
                fs::read(out_raw.join(fname)).unwrap(),
                fs::read(out_ref.join(fname)).unwrap(),
                "G1 ({label}): raw-vote source and ref-vote source MUST produce bit-identical {fname}"
            );
        }

        // Verify BOTH outputs pass full `verify_epoch --compare-v2-source --verify-ed25519`!
        for (tag, src, out) in [("raw", &src_raw, &out_raw), ("ref", &src_ref, &out_ref)] {
            let vr = verify_epoch(VerifyOptions {
                target: out.clone(),
                epoch: Some(0),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                compare_v2_source: Some(src.clone()),
                verify_ed25519: true,
                v2_source_message_schema:
                    blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
                ..VerifyOptions::default()
            })
            .unwrap();
            assert!(
                vr.source_parity_verified && vr.ed25519_verified,
                "G1 ({label}/{tag}) failed parity/Ed25519 verification"
            );
        }
    }
}

#[test]
fn fable_g3_g4_gap_blocks_full_gap_epochs_n3_n4_n8_n11() {
    use blockzilla_archive_v2::V3Frame0BlockFilter;

    let tmp = TempDir::new().unwrap();
    let mut cleanup = WritableCleanup::new();

    let sk_p = SigningKey::from_bytes(&[91u8; 32]);
    let pk_p = sk_p.verifying_key().to_bytes();
    let pk_r = [0x61u8; 32];
    let pk_sys = blockzilla_primitives::SYSTEM_PROGRAM_ID;
    let pk_absent = [0xFEu8; 32];
    let cfg = wincode_leb128_config();

    let build_gap_epoch =
        |dir: &Path, epoch: u64, prev_dir: Option<&Path>, corrupt_b11_on_b0: bool| {
            fs::create_dir_all(dir).unwrap();
            let first_slot = epoch * SLOTS_PER_EPOCH;
            let prev_bh = if let Some(pd) = prev_dir {
                let bhr = fs::read(pd.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)).unwrap();
                let mut h = [0u8; 32];
                h.copy_from_slice(&bhr[bhr.len() - 32..]);
                h
            } else {
                let g = b"g3-g4-genesis";
                fs::write(dir.join("genesis.bin"), g).unwrap();
                sha256(g)
            };
            let mut reg = Vec::new();
            for k in [pk_p, pk_r, pk_sys] {
                reg.extend_from_slice(&k);
            }
            fs::write(dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg).unwrap();
            let prev_last_slot = if epoch > 0 {
                (epoch - 1) * SLOTS_PER_EPOCH + 2
            } else {
                0
            };
            if epoch > 0 {
                fs::write(dir.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE), &prev_bh).unwrap();
            }

            let xfer_ix =
                ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                    lamports: 100,
                });
            let xfer_wire = reconstruct_instruction_data_canonical(&xfer_ix, None).unwrap();
            let mut bhs = vec![prev_bh];
            let mut sigs_all = Vec::new();
            let mut blocks_bytes = Vec::new();
            let mut idx_rows = Vec::new();

            // 3 blocks:
            // - block 0: Some([]) logs + Some([]) inner_instructions (full empty gap block)
            // - block 1: Some([]) logs + Some([cpi]) inner_instructions (decoupled G3: logs gap ONLY!)
            // - block 2: real log line + Some([]) inner_instructions (normal non-gap block on 148; empty CPI on 157)
            for bi in 0..3u32 {
                let slot = first_slot + u64::from(bi);
                let rbh = bhs[bi as usize];
                let sig = sign_tx(
                    &sk_p,
                    &[pk_p, pk_r, pk_sys],
                    rbh,
                    &[(2, &[0, 1], &xfer_wire)],
                );
                let bh =
                    derive_entry_hash(rbh, 1, 1, Some(signature_mixin([&sig]).unwrap())).unwrap();
                bhs.push(bh);
                sigs_all.extend_from_slice(&sig);

                let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                    header: CompactMessageHeader {
                        num_required_signatures: 1,
                        num_readonly_signed_accounts: 0,
                        num_readonly_unsigned_accounts: 1,
                    },
                    account_keys: vec![
                        CompactPubkey::Id(1),
                        CompactPubkey::Id(2),
                        CompactPubkey::Id(3),
                    ],
                    recent_blockhash: OwnedCompactRecentBlockhash::Id(bi as i32),
                    instructions: vec![ArchiveV2HotInstruction {
                        program_id_index: 2,
                        accounts: vec![0, 1],
                        data: xfer_ix.clone(),
                    }],
                });
                let (logs, inner_ix) = match bi {
                    0 => (
                        Some(blockzilla_compact::CompactLogStream {
                            events: vec![],
                            strings: blockzilla_primitives::StringTable::default(),
                            data: blockzilla_compact::DataTable::default(),
                        }),
                        Some(vec![]),
                    ),
                    1 => (
                        Some(blockzilla_compact::CompactLogStream {
                            events: vec![],
                            strings: blockzilla_primitives::StringTable::default(),
                            data: blockzilla_compact::DataTable::default(),
                        }),
                        Some(vec![CompactInnerInstructions {
                            index: 0,
                            instructions: vec![CompactInnerInstruction {
                                program_id_index: 2,
                                accounts: vec![0, 1],
                                data: vec![1, 2],
                                stack_height: Some(2),
                            }],
                        }]),
                    ),
                    _ => (
                        Some(parse_logs(
                            &["Program log: ok".to_owned()],
                            &KeyIndex::build(vec![]),
                        )),
                        Some(vec![]),
                    ),
                };
                let meta = CompactMetaV1 {
                    err: None,
                    fee: 5_000,
                    pre_balances: vec![1_000_000 - u64::from(bi) * 10_000, 1000, 1],
                    post_balances: vec![994_900 - u64::from(bi) * 10_000, 1100, 1],
                    inner_instructions: inner_ix,
                    logs,
                    pre_token_balances: vec![],
                    post_token_balances: vec![],
                    rewards: vec![],
                    loaded_writable_addresses: vec![],
                    loaded_readonly_addresses: vec![],
                    return_data: None,
                    compute_units_consumed: Some(150),
                    cost_units: None,
                };
                let mb = wincode::config::serialize(&msg, cfg).unwrap();
                let db = wincode::config::serialize(&meta, cfg).unwrap();
                let mut flags = ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
                if corrupt_b11_on_b0 && bi == 0 {
                    flags &= !ARCHIVE_V2_TX_FLAG_HAS_LOGS; // intentional B11 mismatch!
                }
                let blob = ArchiveV2HotBlockBlob {
                    header: ArchiveV2HotBlockHeader {
                        slot,
                        parent_slot: if bi == 0 { prev_last_slot } else { slot - 1 },
                        blockhash_id: bi + 1,
                        previous_blockhash_id: bi,
                        block_time: Some(1_700_000_000 + i64::from(bi)),
                        block_height: Some(slot),
                        rewards: None,
                    },
                    tx_count: 1,
                    tx_rows: vec![ArchiveV2HotTxRow {
                        tx_index: 0,
                        flags,
                        message_offset: 0,
                        message_len: mb.len() as u32,
                        metadata_offset: 0,
                        metadata_len: db.len() as u32,
                        signature_count: 1,
                        reserved: [0; 3],
                    }],
                    message_bytes: mb,
                    metadata_bytes: db,
                    consensus_block_id: None,
                    block_markers: vec![],
                };
                let raw = wincode::config::serialize(&blob, cfg).unwrap();
                let z = zstd::bulk::compress(&raw, 3).unwrap();
                let off = blocks_bytes.len() as u64;
                blocks_bytes.extend_from_slice(&z);
                idx_rows.push(ArchiveV2HotBlockIndexRow {
                    block_id: bi,
                    slot,
                    compressed_offset: off,
                    compressed_len: z.len() as u32,
                    uncompressed_len: raw.len() as u32,
                    tx_count: 1,
                    first_tx_ordinal: u64::from(bi),
                    first_signature_ordinal: u64::from(bi),
                    signature_count: 1,
                });
            }

            fs::write(dir.join(ARCHIVE_V2_BLOCKS_FILE), &blocks_bytes).unwrap();
            write_archive_v2_hot_block_index(
                &dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
                blocks_bytes.len() as u64,
                3,
                0,
                &idx_rows,
            )
            .unwrap();
            let mut bh_bytes = Vec::new();
            for h in &bhs {
                bh_bytes.extend_from_slice(h);
            }
            fs::write(dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bh_bytes).unwrap();
            fs::write(dir.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs_all).unwrap();

            let mut mw = WincodeLeb128FramedWriter::new(BufWriter::new(
                File::create(dir.join(ARCHIVE_V2_META_FILE)).unwrap(),
            ));
            mw.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
                version: WINCODE_ARCHIVE_V2_VERSION,
                flags: WINCODE_ARCHIVE_V2_FLAG_LEB128 | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
            }))
            .unwrap();
            mw.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
                blocks: 3,
                transactions: 3,
                entries: 3,
                ..Default::default()
            }))
            .unwrap();
            mw.into_inner().flush().unwrap();

            let mut pw = WincodeLeb128FramedWriter::new(BufWriter::new(
                File::create(dir.join(ARCHIVE_V2_POH_FILE)).unwrap(),
            ));
            let mut sw = WincodeLeb128FramedWriter::new(BufWriter::new(
                File::create(dir.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap(),
            ));
            for bi in 0..3u32 {
                pw.write(&WincodeArchiveV2PohRecord {
                    block_id: bi,
                    slot: first_slot + u64::from(bi),
                    entries: vec![CompactPohEntry {
                        num_hashes: 1,
                        hash: bhs[(bi + 1) as usize],
                        tx_count: 1,
                        signature_count: 1,
                    }],
                })
                .unwrap();
                sw.write(&WincodeArchiveV2ShreddingRecord {
                    block_id: bi,
                    slot: first_slot + u64::from(bi),
                    shredding: vec![CompactShredding {
                        entry_end_idx: 0,
                        shred_end_idx: 0,
                    }],
                })
                .unwrap();
            }
            pw.into_inner().flush().unwrap();
            sw.into_inner().flush().unwrap();
        };

    // Build synthetic predecessor V3 epochs (147, 149, 156) as quick seed/prev dirs:
    let make_prev = |ep: u64| -> PathBuf {
        let s = tmp.path().join(format!("src-prev-{ep}"));
        build_gap_epoch(&s, ep, None, false);
        s
    };

    // --- 1. G3 Partial-Gap Epoch 148 + N8 Cross-Reader Bit-27 Parity + N4 + N11 ---
    let prev_147 = make_prev(147);
    let src_148 = tmp.path().join("src-148");
    build_gap_epoch(&src_148, 148, Some(&prev_147), false);

    let empty_ov_148 = tmp.path().join("empty-ov-148.bin");
    {
        let prov = ReplayOverlayProvenance {
            replay_git_rev: "g3test0000".to_owned(),
            opening_snapshot_blake3: "00".repeat(32),
            closing_snapshot_blake3: "ff".repeat(32),
            epoch: 148,
        };
        let w = ReplayMetadataOverlayWriter::new(
            BufWriter::new(File::create(&empty_ov_148).unwrap()),
            &prov,
        )
        .unwrap();
        w.finish().unwrap();
    }

    // N11: `--defer-manifest` + `--replay-metadata-overlay` MUST fail closed!
    let n11_err = upgrade_epoch(UpgradeOptions {
        source: src_148.clone(),
        target: tmp.path().join("out-n11"),
        epoch: Some(148),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        prev_epoch_dir: Some(prev_147.clone()),
        seed_prev_epoch_top: 0,
        defer_manifest: true,
        replay_metadata_overlay: Some(empty_ov_148.clone()),
        ..UpgradeOptions::default()
    })
    .unwrap_err();
    assert!(
        format!("{n11_err:#}").contains("defer_manifest")
            || format!("{n11_err:#}").contains("replay"),
        "N11 expected defer_manifest+replay refusal, got: {n11_err:#}"
    );

    let mut out_148_first = PathBuf::new();
    for (label, order, ov) in [
        ("1pass-first-seen", RegistryOrderMode::FirstSeen, None),
        ("2pass-usage-sorted", RegistryOrderMode::UsageSorted, None),
        (
            "slow-merge",
            RegistryOrderMode::FirstSeen,
            Some(empty_ov_148.clone()),
        ),
    ] {
        let out = tmp.path().join(format!("out-148-{label}"));
        cleanup.watch(out.clone());
        upgrade_epoch(UpgradeOptions {
            source: src_148.clone(),
            target: out.clone(),
            epoch: Some(148),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(prev_147.clone()),
            seed_prev_epoch_top: 0,
            zstd_level: 6,
            threads: 2,
            registry_order: order,
            emit_frame0: true,
            replay_metadata_overlay: ov.clone(),
            ..UpgradeOptions::default()
        })
        .unwrap();

        // Inspect decoded blocks & slot_offsets v4 row bit 28 (`INCOMPLETE_METADATA`):
        let (so_hdr, entries) =
            parse_slot_offsets_v3_file(&fs::read(out.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap())
                .unwrap();
        assert!(
            entries[0].row.has_incomplete_metadata_for(&so_hdr),
            "G3 ({label}): block 0 (0-log,0-CPI) must set INCOMPLETE_METADATA"
        );
        assert!(
            !entries[1].row.has_incomplete_metadata_for(&so_hdr),
            "G3 ({label}): block 1 (0-log,non-empty CPI) must NOT set INCOMPLETE_METADATA"
        );
        assert!(
            !entries[2].row.has_incomplete_metadata_for(&so_hdr),
            "G3 ({label}): block 2 (has logs) must NOT set INCOMPLETE_METADATA"
        );

        let cr = CompactArchiveReader::open(CompactPinnedSource::new(&out)).unwrap();
        let dec_blocks: Vec<_> = cr.blocks().map(|r| r.unwrap().block).collect();
        let meta_of = |b: &ArchiveV2HotBlockBlob| -> CompactMetaV1 {
            let r = &b.tx_rows[0];
            wincode::config::deserialize(
                &b.metadata_bytes
                    [r.metadata_offset as usize..(r.metadata_offset + r.metadata_len) as usize],
                cfg,
            )
            .unwrap()
        };
        // Block 0: BOTH logs & inner_ix became None, bits 5 & 6 cleared!
        let m0 = meta_of(&dec_blocks[0]);
        assert!(
            m0.logs.is_none() && m0.inner_instructions.is_none(),
            "G3 ({label}) block 0"
        );
        assert_eq!(
            dec_blocks[0].tx_rows[0].flags
                & (ARCHIVE_V2_TX_FLAG_HAS_LOGS | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX),
            0
        );
        // Block 1 (decoupled G3): logs became None (bit 5 cleared), inner_ix STAYED Some([cpi]) (bit 6 kept)!
        let m1 = meta_of(&dec_blocks[1]);
        assert!(m1.logs.is_none(), "G3 ({label}) block 1 logs must be None");
        assert_eq!(
            m1.inner_instructions.as_ref().map(|v| v.len()),
            Some(1),
            "G3 ({label}) block 1 CPI must be preserved"
        );
        assert_eq!(
            dec_blocks[1].tx_rows[0].flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS,
            0
        );
        assert_ne!(
            dec_blocks[1].tx_rows[0].flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            0
        );
        // Block 2: real logs preserved, empty inner_ix preserved!
        let m2 = meta_of(&dec_blocks[2]);
        assert!(m2.logs.as_ref().is_some_and(|l| !l.events.is_empty()));
        assert_eq!(m2.inner_instructions.as_ref().map(|v| v.len()), Some(0));

        if ov.is_none() {
            let vr = verify_epoch(VerifyOptions {
                target: out.clone(),
                epoch: Some(148),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                prev_epoch_dir: Some(prev_147.clone()),
                compare_v2_source: Some(src_148.clone()),
                ..VerifyOptions::default()
            })
            .unwrap();
            assert!(
                vr.source_parity_verified,
                "G3 ({label}) verify --compare-v2-source must pass"
            );
        }
        // N4: verify generation.json carries `encoder_rules` and digest binds it!
        let manifest: ArchiveV3GenerationManifest = serde_json::from_slice(
            &fs::read(out.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            manifest.encoder_rules.as_deref(),
            Some(ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE)
        );
        let mut tampered = manifest.clone();
        tampered.encoder_rules = Some("other-rules".to_owned());
        assert_ne!(
            compute_archive_v3_generation_digest(&tampered).unwrap(),
            manifest.generation_digest,
            "N4: changing encoder_rules must change generation_digest"
        );

        if label == "1pass-first-seen" {
            out_148_first = out;
        }
    }

    // N8: Cross-reader bit-27 parity WITH and WITHOUT `frame0.zstd`, for BOTH active non-matching
    // and `impossible` filters!
    {
        let no_f0_dir = tmp.path().join("out-148-no-frame0");
        copy_dir_writable(&out_148_first, &no_f0_dir);
        fs::remove_file(no_f0_dir.join(FRAME0_SIDECAR_DATA)).unwrap();
        fs::remove_file(no_f0_dir.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap();

        let active_miss = V3Frame0BlockFilter::for_programs([999_999], []);
        let mut impossible_filter = V3Frame0BlockFilter::default();
        impossible_filter.impossible = true;

        // With `frame0.zstd`:
        let cr_with = CompactArchiveReader::open(CompactPinnedSource::new(&out_148_first)).unwrap();
        let sr_with = ReadSdkArchiveReader::open(
            SdkPinnedSource::open_directory(&out_148_first.canonicalize().unwrap()).unwrap(),
        )
        .unwrap();
        // Without `frame0.zstd` (`open_trusted`):
        let mut c_opts = blockzilla_compact_v2_reader::OpenOptions::default();
        c_opts.hash_verification = blockzilla_compact_v2_reader::HashVerification::SizesOnly;
        let cr_without = CompactArchiveReader::open_trusted(
            CompactPinnedSource::new(&no_f0_dir),
            blockzilla_compact_v2_reader::TrustedGenerationIdentity {
                cluster_id: "mainnet-beta".to_owned(),
                epoch: 148,
                generation_id: "n8-no-f0".to_owned(),
                slots_per_epoch: SLOTS_PER_EPOCH,
            },
            c_opts,
        )
        .unwrap();
        let mut s_opts = blockzilla_read_sdk::OpenOptions::default();
        s_opts.hash_verification = blockzilla_read_sdk::HashVerification::SizesOnly;
        let sr_without = ReadSdkArchiveReader::open_trusted(
            SdkPinnedSource::open_directory(&no_f0_dir.canonicalize().unwrap()).unwrap(),
            blockzilla_read_sdk::manifest::TrustedGenerationIdentity {
                cluster_id: "mainnet-beta".to_owned(),
                epoch: 148,
                generation_id: "n8-no-f0".to_owned(),
                slots_per_epoch: SLOTS_PER_EPOCH,
                wire_profile:
                    blockzilla_read_sdk::ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
            },
            s_opts,
        )
        .unwrap();

        for (name, flt) in [
            ("active_miss", &active_miss),
            ("impossible", &impossible_filter),
        ] {
            assert_eq!(
                cr_with.filter_matching_v3_rows(0..3, flt).unwrap(),
                vec![0],
                "N8 compact+f0 {name}"
            );
            assert_eq!(
                sr_with.filter_matching_v3_rows(0..3, flt).unwrap(),
                vec![0],
                "N8 sdk+f0 {name}"
            );
            assert_eq!(
                cr_without.filter_matching_v3_rows(0..3, flt).unwrap(),
                vec![0],
                "N8 compact-no-f0 {name}"
            );
            assert_eq!(
                sr_without.filter_matching_v3_rows(0..3, flt).unwrap(),
                vec![0],
                "N8 sdk-no-f0 {name}"
            );
        }
        let _ = pk_absent;
    }

    // N4 `seal_epoch` check: `--defer-manifest` followed by `seal_epoch` populates `converter_version` & `encoder_rules`!
    {
        let out_defer = tmp.path().join("out-148-defer-seal");
        cleanup.watch(out_defer.clone());
        upgrade_epoch(UpgradeOptions {
            source: src_148.clone(),
            target: out_defer.clone(),
            epoch: Some(148),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(prev_147.clone()),
            seed_prev_epoch_top: 0,
            defer_manifest: true,
            ..UpgradeOptions::default()
        })
        .unwrap();
        seal_epoch(SealOptions {
            target: out_defer.clone(),
            epoch: Some(148),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(prev_147.clone()),
            cluster_id: "mainnet-beta".to_owned(),
            generation_id: Some("sealed-148".to_owned()),
            ..SealOptions::default()
        })
        .unwrap();
        let sealed_manifest: ArchiveV3GenerationManifest = serde_json::from_slice(
            &fs::read(out_defer.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        assert!(
            sealed_manifest.converter_version.is_some(),
            "N4: seal must write converter_version"
        );
        assert_eq!(
            sealed_manifest.encoder_rules.as_deref(),
            Some(ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE),
            "N4: seal must write encoder_rules"
        );
    }

    // --- 2. G4 Full-Gap Epochs 150 (logs-only gap) & 157 (logs + CPI gap, unmerged & replay-merged) ---
    for (ep, expect_inner_none_on_b2) in [(150u64, false), (157u64, true)] {
        let prev_dir = make_prev(ep - 1);
        let src_ep = tmp.path().join(format!("src-{ep}"));
        build_gap_epoch(&src_ep, ep, Some(&prev_dir), false);

        for (label, order) in [
            ("1pass-first-seen", RegistryOrderMode::FirstSeen),
            ("2pass-usage-sorted", RegistryOrderMode::UsageSorted),
        ] {
            let out = tmp.path().join(format!("out-{ep}-{label}"));
            cleanup.watch(out.clone());
            upgrade_epoch(UpgradeOptions {
                source: src_ep.clone(),
                target: out.clone(),
                epoch: Some(ep),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                prev_epoch_dir: Some(prev_dir.clone()),
                seed_prev_epoch_top: 0,
                registry_order: order,
                ..UpgradeOptions::default()
            })
            .unwrap();

            let (so_hdr, entries) = parse_slot_offsets_v3_file(
                &fs::read(out.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
            )
            .unwrap();
            // Blocks 0 & 1 had empty logs -> became None -> `mark_absent_logs_incomplete` sets INCOMPLETE_METADATA!
            assert!(
                entries[0].row.has_incomplete_metadata_for(&so_hdr),
                "G4 ep{ep} ({label}) b0 INCOMPLETE_METADATA"
            );
            assert!(
                entries[1].row.has_incomplete_metadata_for(&so_hdr),
                "G4 ep{ep} ({label}) b1 INCOMPLETE_METADATA"
            );
            assert_eq!(
                entries[2].row.has_incomplete_metadata_for(&so_hdr),
                expect_inner_none_on_b2,
                "G4 ep{ep} ({label}) b2 INCOMPLETE_METADATA"
            );

            let cr = CompactArchiveReader::open(CompactPinnedSource::new(&out)).unwrap();
            let dec: Vec<_> = cr.blocks().map(|r| r.unwrap().block).collect();
            let meta_of = |b: &ArchiveV2HotBlockBlob| -> CompactMetaV1 {
                let r = &b.tx_rows[0];
                wincode::config::deserialize(
                    &b.metadata_bytes
                        [r.metadata_offset as usize..(r.metadata_offset + r.metadata_len) as usize],
                    cfg,
                )
                .unwrap()
            };
            let m0 = meta_of(&dec[0]);
            assert!(
                m0.logs.is_none(),
                "G4 ep{ep} ({label}) b0 empty logs -> None"
            );
            assert_eq!(
                m0.inner_instructions.is_none(),
                expect_inner_none_on_b2,
                "G4 ep{ep} ({label}) b0 empty inner_ix"
            );
            let m2 = meta_of(&dec[2]);
            assert!(m2.logs.as_ref().is_some_and(|l| !l.events.is_empty()));
            assert_eq!(m2.inner_instructions.is_none(), expect_inner_none_on_b2);

            let vr = verify_epoch(VerifyOptions {
                target: out.clone(),
                epoch: Some(ep),
                slots_per_epoch: Some(SLOTS_PER_EPOCH),
                prev_epoch_dir: Some(prev_dir.clone()),
                compare_v2_source: Some(src_ep.clone()),
                ..VerifyOptions::default()
            })
            .unwrap();
            assert!(
                vr.source_parity_verified,
                "G4 ep{ep} ({label}) verify --compare-v2-source"
            );
        }
    }

    // G4 epoch 157 WITH replay metadata overlay: backfills logs & CPI cleanly on empty-list source!
    {
        let prev_156 = make_prev(156);
        let src_157 = tmp.path().join("src-157-replay");
        build_gap_epoch(&src_157, 157, Some(&prev_156), false);
        let ov_157 = tmp.path().join("ov-157.bin");
        {
            let prov = ReplayOverlayProvenance {
                replay_git_rev: "g4replay0000".to_owned(),
                opening_snapshot_blake3: "11".repeat(32),
                closing_snapshot_blake3: "22".repeat(32),
                epoch: 157,
            };
            let mut w = ReplayMetadataOverlayWriter::new(
                BufWriter::new(File::create(&ov_157).unwrap()),
                &prov,
            )
            .unwrap();
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 157 * SLOTS_PER_EPOCH,
                tx_index: 0,
                field_mask: ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED
                    | ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED,
                meta: CompactMetaV1 {
                    err: None,
                    fee: 5_000,
                    pre_balances: vec![],
                    post_balances: vec![],
                    inner_instructions: Some(vec![CompactInnerInstructions {
                        index: 0,
                        instructions: vec![CompactInnerInstruction {
                            program_id_index: 2,
                            accounts: vec![0, 1],
                            data: vec![9, 9],
                            stack_height: Some(2),
                        }],
                    }]),
                    logs: Some(parse_logs(
                        &["Program log: replayed157".to_owned()],
                        &KeyIndex::build(vec![]),
                    )),
                    pre_token_balances: vec![],
                    post_token_balances: vec![],
                    rewards: vec![],
                    loaded_writable_addresses: vec![],
                    loaded_readonly_addresses: vec![],
                    return_data: None,
                    compute_units_consumed: None,
                    cost_units: None,
                },
            })
            .unwrap();
            w.finish().unwrap();
        }
        let out_157_rep = tmp.path().join("out-157-replayed");
        cleanup.watch(out_157_rep.clone());
        upgrade_epoch(UpgradeOptions {
            source: src_157,
            target: out_157_rep.clone(),
            epoch: Some(157),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            prev_epoch_dir: Some(prev_156),
            seed_prev_epoch_top: 0,
            replay_metadata_overlay: Some(ov_157),
            ..UpgradeOptions::default()
        })
        .unwrap();
        let (so_hdr, entries) = parse_slot_offsets_v3_file(
            &fs::read(out_157_rep.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap(),
        )
        .unwrap();
        // Block 0 was fully backfilled (has logs + inner_ix) -> INCOMPLETE_METADATA is 0! Blocks 1 & 2 still have gaps -> 1!
        assert!(
            !entries[0].row.has_incomplete_metadata_for(&so_hdr),
            "G4 ep157 replayed b0 should be complete"
        );
        assert!(
            entries[1].row.has_incomplete_metadata_for(&so_hdr),
            "G4 ep157 unmerged b1 still incomplete"
        );
        assert!(
            entries[2].row.has_incomplete_metadata_for(&so_hdr),
            "G4 ep157 unmerged b2 still incomplete"
        );
        let cr = CompactArchiveReader::open(CompactPinnedSource::new(&out_157_rep)).unwrap();
        let b0 = cr.read_block(0).unwrap().block;
        let f = b0.tx_rows[0].flags;
        assert_ne!(f & ARCHIVE_V2_TX_FLAG_HAS_LOGS, 0);
        assert_ne!(f & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, 0);
        assert_ne!(f & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED, 0);
        assert_ne!(f & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED, 0);
    }

    // --- 3. N3 Hard-Fail on B11 Flag Mismatch ---
    {
        let src_b11 = tmp.path().join("src-n3-b11");
        build_gap_epoch(&src_b11, 0, None, true);
        let b11_err = upgrade_epoch(UpgradeOptions {
            source: src_b11,
            target: tmp.path().join("out-n3-b11"),
            epoch: Some(0),
            slots_per_epoch: Some(SLOTS_PER_EPOCH),
            source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
            ..UpgradeOptions::default()
        })
        .unwrap_err();
        assert!(
            format!("{b11_err:#}").contains("HAS_LOGS") || format!("{b11_err:#}").contains("B11"),
            "N3: B11 flag mismatch MUST fail hard instead of falling back, got: {b11_err:#}"
        );
    }
}

#[test]
fn bzv3_v6_vote_lane_main_lane_g1_consensus_only_and_two_stage_filter() {
    use blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData;
    use blockzilla_primitives::{COMPUTE_BUDGET_PROGRAM_ID, SYSTEM_PROGRAM_ID, VOTE_PROGRAM_ID};

    let tmp = TempDir::new().unwrap();
    let mut cleanup = WritableCleanup::new();
    let src = tmp.path().join("src-v6-e10");
    let out = tmp.path().join("out-v6-e10");
    cleanup.watch(src.clone());
    cleanup.watch(out.clone());
    fs::create_dir_all(&src).unwrap();

    let cfg = wincode_leb128_config();
    let sk_user = SigningKey::from_bytes(&[101u8; 32]);
    let sk_vote = SigningKey::from_bytes(&[102u8; 32]);
    let pk_user: [u8; 32] = sk_user.verifying_key().to_bytes();
    let pk_vote: [u8; 32] = sk_vote.verifying_key().to_bytes();
    let pk_dest = [103u8; 32];
    let pk_vote_acct = [104u8; 32];
    let pk_vote_only_acct = [105u8; 32];

    // Registry IDs (1-based):
    // 1=pk_user, 2=pk_dest, 3=SYSTEM_PROGRAM_ID, 4=pk_vote, 5=pk_vote_acct,
    // 6=VOTE_PROGRAM_ID, 7=COMPUTE_BUDGET_PROGRAM_ID, 8=pk_vote_only_acct
    let reg_keys = [
        pk_user,
        pk_dest,
        SYSTEM_PROGRAM_ID,
        pk_vote,
        pk_vote_acct,
        VOTE_PROGRAM_ID,
        COMPUTE_BUDGET_PROGRAM_ID,
        pk_vote_only_acct,
    ];
    let mut reg_bytes = Vec::new();
    for k in &reg_keys {
        reg_bytes.extend_from_slice(k);
    }
    fs::write(src.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg_bytes).unwrap();
    let mut counts = Vec::new();
    for _ in 0..reg_keys.len() {
        counts.extend_from_slice(&10u64.to_le_bytes());
    }
    fs::write(src.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE), &counts).unwrap();

    let genesis_bytes = b"genesis-v6-e2e";
    let prev_bh: [u8; 32] = Sha256::digest(genesis_bytes).into();
    let bank_hash_b0 = [0x51u8; 32];
    let block_id_b0 = [0x52u8; 32];
    let main_vote_bank_hash = [0x61u8; 32];
    let main_vote_block_id = [0x62u8; 32];

    // Tx 0 (Main Lane): System transfer (pk_user -> pk_dest), succeeds
    let tx0_ix = ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
        lamports: 1_000,
    });
    let tx0_ix_raw = reconstruct_instruction_data_canonical(&tx0_ix, None).unwrap();
    let tx0_sig = sign_tx(
        &sk_user,
        &[pk_user, pk_dest, SYSTEM_PROGRAM_ID],
        prev_bh,
        &[(2, &[0, 1], &tx0_ix_raw)],
    );
    let tx0_msg = wincode::config::serialize(
        &ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: tx0_ix,
            }],
        }),
        cfg,
    )
    .unwrap();
    let tx0_meta = wincode::config::serialize(
        &CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 0, 1],
            post_balances: vec![994_000, 1_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(parse_logs(
                &[
                    "Program 11111111111111111111111111111111 invoke [1]".to_owned(),
                    "Program 11111111111111111111111111111111 success".to_owned(),
                ],
                &KeyIndex::build(vec![]),
            )),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: Some(300),
        },
        cfg,
    )
    .unwrap();

    // Tx 1 (Vote Lane): Pure consensus VoteTowerSync (single ix, legacy, VOTE_PROGRAM_ID, uses pk_vote_only_acct)
    let tx1_tower = ArchiveV2VoteTowerSync {
        update: ArchiveV2VoteStateUpdate {
            root: None,
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 0,
                confirmation_count: 1,
            }],
            hash: ArchiveV2VoteHashRef::Raw(bank_hash_b0),
            timestamp: Some(1_700_000_000),
        },
        block_id_hash: ArchiveV2VoteHashRef::Raw(block_id_b0),
    };
    let tx1_ix = ArchiveV2HotInstructionData::VoteTowerSync(tx1_tower);
    let tx1_ix_raw = reconstruct_instruction_data_canonical(&tx1_ix, None).unwrap();
    let tx1_sig = sign_tx(
        &sk_vote,
        &[pk_vote, pk_vote_only_acct, VOTE_PROGRAM_ID],
        prev_bh,
        &[(2, &[1, 0], &tx1_ix_raw)],
    );
    let tx1_msg = wincode::config::serialize(
        &ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(4),
                CompactPubkey::Id(8),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![1, 0],
                data: tx1_ix,
            }],
        }),
        cfg,
    )
    .unwrap();
    let tx1_meta = wincode::config::serialize(
        &CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![500_000, 100_000, 1],
            post_balances: vec![495_000, 100_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(parse_logs(
                &[
                    "Program Vote111111111111111111111111111111111111111 invoke [1]".to_owned(),
                    "Program Vote111111111111111111111111111111111111111 success".to_owned(),
                ],
                &KeyIndex::build(vec![]),
            )),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: Some(3_428),
        },
        cfg,
    )
    .unwrap();

    // Tx 2 (Main Lane!): VoteWithdraw (non-consensus discriminant 3 -> MUST stay in Main Lane!)
    let mut withdraw_bytes = Vec::new();
    withdraw_bytes.extend_from_slice(&3u32.to_le_bytes()); // VoteWithdraw discriminant = 3
    withdraw_bytes.extend_from_slice(&500u64.to_le_bytes());
    let tx2_ix = ArchiveV2HotInstructionData::UnknownVote(withdraw_bytes.clone());
    let tx2_sig = sign_tx(
        &sk_vote,
        &[pk_vote, pk_vote_acct, VOTE_PROGRAM_ID],
        prev_bh,
        &[(2, &[1, 0], &withdraw_bytes)],
    );
    let tx2_msg = wincode::config::serialize(
        &ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(4),
                CompactPubkey::Id(5),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![1, 0],
                data: tx2_ix,
            }],
        }),
        cfg,
    )
    .unwrap();

    // Tx 3 (Main Lane!): ComputeBudget + VoteTowerSync (2 ixs -> Main Lane! G1 MUST keep hashes Raw!)
    // Also fails with an error so `exclude_failed` can distinguish Tx 0/2 from Tx 3!
    let tx3_cb = ArchiveV2HotInstructionData::ComputeBudget(
        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(10_000),
    );
    let tx3_cb_raw = reconstruct_instruction_data_canonical(&tx3_cb, None).unwrap();
    let tx3_tower = ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
        update: ArchiveV2VoteStateUpdate {
            root: None,
            lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                offset: 0,
                confirmation_count: 1,
            }],
            hash: ArchiveV2VoteHashRef::Raw(main_vote_bank_hash),
            timestamp: Some(1_700_000_001),
        },
        block_id_hash: ArchiveV2VoteHashRef::Raw(main_vote_block_id),
    });
    let tx3_tower_raw = reconstruct_instruction_data_canonical(&tx3_tower, None).unwrap();
    let tx3_sig = sign_tx(
        &sk_user,
        &[
            pk_user,
            pk_vote_acct,
            COMPUTE_BUDGET_PROGRAM_ID,
            VOTE_PROGRAM_ID,
        ],
        prev_bh,
        &[(2, &[], &tx3_cb_raw), (3, &[1, 0], &tx3_tower_raw)],
    );
    let tx3_msg = wincode::config::serialize(
        &ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(5),
                CompactPubkey::Id(7),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: tx3_cb,
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![1, 0],
                    data: tx3_tower,
                },
            ],
        }),
        cfg,
    )
    .unwrap();
    let tx3_meta = wincode::config::serialize(
        &CompactMetaV1 {
            err: Some(blockzilla_compact::CompactTransactionError::AccountNotFound),
            fee: 5_000,
            pre_balances: vec![994_000, 100_000, 1, 1],
            post_balances: vec![989_000, 100_000, 1, 1],
            inner_instructions: Some(vec![]),
            logs: Some(parse_logs(&[], &KeyIndex::build(vec![]))),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(450),
            cost_units: Some(900),
        },
        cfg,
    )
    .unwrap();

    // Combine all 4 txs into Block 0 (hybrid: BOTH Vote Lane AND Alpenglow consensus_block_id + block_markers!)
    let mut msg_bytes = Vec::new();
    let mut meta_bytes = Vec::new();
    let mut tx_rows = Vec::new();
    let specs = [
        (
            &tx0_msg,
            Some(&tx0_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
        ),
        (
            &tx1_msg,
            Some(&tx1_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
        ),
        (&tx2_msg, None, ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX),
        (
            &tx3_msg,
            Some(&tx3_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
        ),
    ];
    for (ti, (m, meta_opt, flags)) in specs.iter().enumerate() {
        let moff = msg_bytes.len() as u32;
        msg_bytes.extend_from_slice(m);
        let (meta_off, meta_len) = match meta_opt {
            Some(mb) => {
                let mo = meta_bytes.len() as u32;
                meta_bytes.extend_from_slice(mb);
                (mo, mb.len() as u32)
            }
            None => (meta_bytes.len() as u32, 0),
        };
        tx_rows.push(ArchiveV2HotTxRow {
            tx_index: ti as u32,
            flags: *flags,
            message_offset: moff,
            message_len: m.len() as u32,
            metadata_offset: meta_off,
            metadata_len: meta_len,
            signature_count: 1,
            reserved: [0; 3],
        });
    }

    let b0_mixin = signature_mixin([&tx0_sig, &tx1_sig, &tx2_sig, &tx3_sig]).unwrap();
    let b0_hash = derive_entry_hash(prev_bh, 1, 4, Some(b0_mixin)).unwrap();
    let b0_consensus_id = [0xC9u8; 32];
    let b0_markers = vec![vec![0x01, 0x02, 0x03, 0x04]];

    let blob0 = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 0,
            parent_slot: 0,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(0),
            rewards: None,
        },
        tx_count: 4,
        tx_rows,
        message_bytes: msg_bytes,
        metadata_bytes: meta_bytes,
        consensus_block_id: Some(b0_consensus_id),
        block_markers: b0_markers.clone(),
    };
    let raw0 = wincode::config::serialize(&blob0, cfg).unwrap();
    let comp0 = zstd::bulk::compress(&raw0, 3).unwrap();
    fs::write(src.join(ARCHIVE_V2_BLOCKS_FILE), &comp0).unwrap();
    let mut sigs_bin = Vec::new();
    for s in [tx0_sig, tx1_sig, tx2_sig, tx3_sig] {
        sigs_bin.extend_from_slice(&s);
    }
    fs::write(src.join(ARCHIVE_V2_SIGNATURES_FILE), &sigs_bin).unwrap();
    write_archive_v2_hot_block_index(
        &src.join(ARCHIVE_V2_BLOCK_INDEX_FILE),
        comp0.len() as u64,
        3,
        0,
        &[ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: 0,
            compressed_offset: 0,
            compressed_len: comp0.len() as u32,
            uncompressed_len: raw0.len() as u32,
            tx_count: 4,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 4,
        }],
    )
    .unwrap();
    let mut bhr = Vec::new();
    bhr.extend_from_slice(&prev_bh);
    bhr.extend_from_slice(&b0_hash);
    fs::write(src.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE), &bhr).unwrap();
    {
        let mut pw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(src.join(ARCHIVE_V2_POH_FILE)).unwrap(),
        ));
        pw.write(&WincodeArchiveV2PohRecord {
            block_id: 0,
            slot: 0,
            entries: vec![CompactPohEntry {
                num_hashes: 1,
                hash: b0_hash,
                tx_count: 4,
                signature_count: 4,
            }],
        })
        .unwrap();
        pw.into_inner().flush().unwrap();
    }
    {
        let mut sw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(src.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap(),
        ));
        sw.write(&WincodeArchiveV2ShreddingRecord {
            block_id: 0,
            slot: 0,
            shredding: vec![CompactShredding {
                entry_end_idx: 0,
                shred_end_idx: 0,
            }],
        })
        .unwrap();
        sw.into_inner().flush().unwrap();
    }
    fs::write(src.join("genesis.bin"), genesis_bytes).unwrap();
    {
        let mut mw = WincodeLeb128FramedWriter::new(BufWriter::new(
            File::create(src.join(ARCHIVE_V2_META_FILE)).unwrap(),
        ));
        mw.write(&ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
            version: WINCODE_ARCHIVE_V2_VERSION,
            flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
        }))
        .unwrap();
        mw.write(&ArchiveV2HotMetaRecord::Genesis(WincodeArchiveV2Genesis {
            genesis_hash: prev_bh,
            genesis_bin_len: genesis_bytes.len() as u64,
            creation_time_unix: 1_699_999_999,
            cluster_id: 0,
            ticks_per_slot: TICKS_PER_SLOT,
            poh_params: WincodeArchiveV2GenesisPohParams {
                tick_duration_secs: 0,
                tick_duration_nanos: 400_000,
                tick_count: Some(TICKS_PER_SLOT),
                hashes_per_tick: Some(HASHES_PER_TICK),
            },
            fees: WincodeArchiveV2GenesisFeeParams {
                target_lamports_per_sig: 10_000,
                target_sigs_per_slot: 20_000,
                min_lamports_per_sig: 5_000,
                max_lamports_per_sig: 100_000,
                burn_percent: 50,
            },
            rent: WincodeArchiveV2GenesisRentParams {
                lamports_per_byte_year: 3480,
                exemption_threshold: 2.0,
                burn_percent: 50,
            },
            inflation: WincodeArchiveV2GenesisInflationParams {
                initial: 0.08,
                terminal: 0.015,
                taper: 0.15,
                foundation: 0.05,
                foundation_term: 7.0,
                padding: [0; 8],
            },
            epoch_schedule: WincodeArchiveV2GenesisEpochSchedule {
                slots_per_epoch: SLOTS_PER_EPOCH,
                leader_schedule_slot_offset: SLOTS_PER_EPOCH,
                warmup: false,
                first_normal_epoch: 0,
                first_normal_slot: 0,
            },
            accounts: vec![],
            builtins: vec![],
            reward_pools: vec![],
        }))
        .unwrap();
        mw.write(&ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
            blocks: 1,
            transactions: 4,
            entries: 1,
            ..Default::default()
        }))
        .unwrap();
        mw.into_inner().flush().unwrap();
    }

    // Upgrade V2 -> BZSLOF3! v4 + BZV3 v6 (1-pass FirstSeen)
    let up = upgrade_epoch(UpgradeOptions {
        source: src.clone(),
        target: out.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        genesis_bin: Some(src.join("genesis.bin")),
        zstd_level: 6,
        threads: 2,
        registry_order: RegistryOrderMode::FirstSeen,
        emit_frame0: true,
        source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..UpgradeOptions::default()
    })
    .unwrap();
    assert!(up.definitive_v3 && up.fast_path_one_pass);
    assert_eq!(up.vote_hash_row_len, 64);

    // Full verify: Ed25519 + PoH + source parity + Frame 0 filter audit + votes=false + consensus_only!
    let ver = verify_epoch(VerifyOptions {
        target: out.clone(),
        epoch: Some(0),
        slots_per_epoch: Some(SLOTS_PER_EPOCH),
        compare_v2_source: Some(src.clone()),
        verify_ed25519: true,
        verify_poh_hashes: true,
        poh_ticks_per_slot: Some(TICKS_PER_SLOT),
        poh_hashes_per_tick: Some(HASHES_PER_TICK),
        v2_source_message_schema: blockzilla_canonical_v3::SourceMessageSchemaOverride::Current,
        ..VerifyOptions::default()
    })
    .unwrap();
    assert!(
        ver.sealed && ver.ed25519_verified && ver.poh_hashes_verified && ver.source_parity_verified
    );

    // Inspect BZSLOF3! v4 row + BZV3 v6 Frame 0 + readers!
    let (so_hdr, so_ents) =
        parse_slot_offsets_v3_file(&fs::read(out.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).unwrap())
            .unwrap();
    assert!(so_hdr.is_v4() && so_hdr.frame0_v6());
    assert!(so_ents[0].row.has_vote_lane_v4());
    assert!(so_ents[0].row.has_consensus_meta_v4());
    // Main lane has Tx 0, Tx 2 (VoteWithdraw), Tx 3 (ComputeBudget+VoteTowerSync) = 3 sigs!
    assert_eq!(so_ents[0].row.signature_count, 3);

    let cr = CompactArchiveReader::open(CompactPinnedSource::new(&out)).unwrap();
    let sr = ReadSdkArchiveReader::open(
        SdkPinnedSource::open_directory(&out.canonicalize().unwrap()).unwrap(),
    )
    .unwrap();
    assert!(cr.is_v6_definitive() && sr.is_v6_definitive());

    // 1. Frame 0: main_tx_count=3, vote_tx_count=1 (Tx 1 ONLY!), pk_vote_only_acct in 7b (NOT 7a!)
    let f0 = cr.read_v3_frame0_v6(0).unwrap().unwrap();
    assert_eq!(f0.main_tx_count, 3);
    assert_eq!(f0.vote_tx_count, 1);
    assert!(!f0.is_vote_tx(0));
    assert!(f0.is_vote_tx(1));
    assert!(!f0.is_vote_tx(2));
    assert!(!f0.is_vote_tx(3));
    // Vote hash registry ref must ONLY be from Vote-Lane Tx 1 (block_id 0)!
    assert_eq!(f0.block_vote_refs.len(), 1);
    assert_eq!(f0.block_vote_refs[0].block_id, 0);

    // 2. `votes=false` (`read_block_without_votes`): 3 Main-Lane txs (Tx 0, Tx 2 VoteWithdraw, Tx 3 CB+Vote)
    let no_votes_c = cr.read_block_without_votes(0).unwrap();
    let no_votes_s = sr.read_block_without_votes(0).unwrap();
    assert_eq!(no_votes_c.block.tx_count, 3);
    assert_eq!(no_votes_s.block.tx_count, 3);
    assert_eq!(
        no_votes_c.block.message_bytes,
        no_votes_s.block.message_bytes
    );
    // Main-Lane Tx 3 kept its raw vote hashes intact (zero vote_hash_registry dependency for votes=false!)
    let tx3_r = &no_votes_c.block.tx_rows[2];
    let tx3_dec: ArchiveV2HotMessagePayload = wincode::config::deserialize(
        &no_votes_c.block.message_bytes
            [tx3_r.message_offset as usize..(tx3_r.message_offset + tx3_r.message_len) as usize],
        cfg,
    )
    .unwrap();
    let ArchiveV2HotMessagePayload::Legacy(ref tx3_leg) = tx3_dec else {
        panic!("expected legacy tx3");
    };
    let ArchiveV2HotInstructionData::VoteTowerSync(ref t3) = tx3_leg.instructions[1].data else {
        panic!("expected VoteTowerSync on tx3");
    };
    assert_eq!(
        t3.update.hash,
        ArchiveV2VoteHashRef::Raw(main_vote_bank_hash)
    );
    assert_eq!(
        t3.block_id_hash,
        ArchiveV2VoteHashRef::Raw(main_vote_block_id)
    );

    // 3. `mode=consensus` (`read_block_consensus_only`): extracts Alpenglow block_id + markers directly!
    let cmeta_c = cr.read_block_consensus_only(0).unwrap().unwrap();
    let cmeta_s = sr.read_block_consensus_only(0).unwrap().unwrap();
    assert_eq!(cmeta_c, cmeta_s);
    assert_eq!(cmeta_c.consensus_block_id, Some(b0_consensus_id));
    assert_eq!(cmeta_c.block_markers, b0_markers);
    assert!(cmeta_c.has_vote_lane);

    // 4. Surgical O(1) signature reads on BOTH Main-Lane (0, 2, 3) and Vote-Lane (1) txs!
    let expected_sigs = [tx0_sig, tx1_sig, tx2_sig, tx3_sig];
    for (ti, exp) in expected_sigs.iter().enumerate() {
        assert_eq!(
            cr.read_transaction_signatures_by_row(0, ti).unwrap(),
            vec![*exp]
        );
        assert_eq!(
            sr.read_transaction_signatures_by_row(0, ti).unwrap(),
            vec![*exp]
        );
    }
    let (_, all_sigs_c) = cr.read_block_with_signatures(0).unwrap();
    let (_, all_sigs_s) = sr.read_block_with_signatures(0).unwrap();
    assert_eq!(all_sigs_c, expected_sigs);
    assert_eq!(all_sigs_s, expected_sigs);

    // 5. Two-Stage Account Filter (`find_v6_block_matching_txs`):
    let reg_out = fs::read(out.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE)).unwrap();
    let find_eid = |pk: [u8; 32]| -> u32 {
        reg_out
            .chunks_exact(32)
            .position(|c| c == pk)
            .expect("pubkey in output registry") as u32
            + 1
    };
    let eid_user = find_eid(pk_user);
    let eid_vote = find_eid(pk_vote);
    let eid_vote_only = find_eid(pk_vote_only_acct);
    assert!(f0.vote_only_pubkey_ids.contains(&eid_vote_only));
    assert!(!f0.main_pubkey_ids.contains(&eid_vote_only));

    // pk_user appears in Tx 0 (success) and Tx 3 (failed)!
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_user], false, false)
            .unwrap(),
        vec![0, 3]
    );
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_user], false, true)
            .unwrap(),
        vec![0]
    );
    assert_eq!(
        sr.find_v6_block_matching_txs(0, &[eid_user], false, true)
            .unwrap(),
        vec![0]
    );
    // pk_vote appears in Tx 1 (Vote Lane) and Tx 2 (Main Lane VoteWithdraw)!
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_vote], false, false)
            .unwrap(),
        vec![2]
    );
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_vote], true, false)
            .unwrap(),
        vec![1, 2]
    );
    // pk_vote_only_acct appears ONLY in Tx 1 (Vote Lane)!
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_vote_only], false, false)
            .unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(
        cr.find_v6_block_matching_txs(0, &[eid_vote_only], true, false)
            .unwrap(),
        vec![1]
    );
    assert_eq!(
        sr.find_v6_block_matching_txs(0, &[eid_vote_only], true, false)
            .unwrap(),
        vec![1]
    );
}
