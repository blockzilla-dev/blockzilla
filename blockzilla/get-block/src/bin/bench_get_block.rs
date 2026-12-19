//! Pure-Rust microbenchmark for Cloudflare Worker and Foundation getBlock hot paths.
//! Models a 1,609-transaction / ~2,000-pubkey Compact V2 block (slot 438,782,541 profile).

use blockzilla_archive_v2::{
    ARCHIVE_V2_HOT_TX_ROW_LEN, ARCHIVE_V2_TX_FLAG_HAS_METADATA, ArchiveV2BlockAccessBlob,
    ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey, ArchiveV2BlockAccessVoteHash,
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotRewards, ArchiveV2HotTxRow,
    ArchiveV2HotV0Message, ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset,
    ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
};
use blockzilla_compact::{
    CompactInnerInstruction, CompactInnerInstructions, CompactLogStream, CompactMessageHeader,
    CompactMetaV1, CompactReward, CompactTokenBalance, LogEvent, OwnedCompactAddressTableLookup,
    OwnedCompactRecentBlockhash,
};
use blockzilla_get_block::{
    range_resolver::{RangePlanConfig, plan_ranges},
    slot_references::{
        TailSchema, collect, collect_borrowed, resolve_with_scratch, validate_resolution,
    },
    slot_resolution::{LocatorV1, NamedSourceObject, SourceObjectIdentity, decode_checked, encode},
    worker::bench_support::{
        decode_hot_block_zero_copy, decode_tx_slot_bundle, encode_tx_slot_bundle,
        plan_registry_ranges_32, plan_registry_ranges_32_s3, prepare_fetched_block,
        render_base64_json_buffered, render_base64_json_streamed,
        render_base64_json_streamed_after_collect, render_single_tx_json, render_single_tx_wincode,
        render_slot_txs_batch,
    },
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use bytes::Bytes;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    fs::File,
    hint::black_box,
    io::Write,
    os::unix::fs::FileExt,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Instant,
};
use tx_locator_wire::{
    COMMITMENT_FINALIZED, GetTransactionStatusResponseV1, MSG_STATUS_FOUND, MessageOccurrenceV1,
    RECENT_BLOCKHASH_WINDOW, RecentBlockhashesV1, SingleTxBundleV1, TX_ERR_UNKNOWN, TxLocator,
    WIRE_VERSION_V1,
};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACKING.load(Ordering::Relaxed) {
            let _ = LIVE_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(layout.size()))
            });
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
            let live = if new_size >= layout.size() {
                LIVE_BYTES.fetch_add(new_size - layout.size(), Ordering::Relaxed)
                    + (new_size - layout.size())
            } else {
                LIVE_BYTES
                    .fetch_sub(layout.size() - new_size, Ordering::Relaxed)
                    .saturating_sub(layout.size() - new_size)
            };
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[derive(Debug, Clone, Copy)]
struct AllocStats {
    allocs: usize,
    total_bytes: usize,
    peak_bytes: usize,
}

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocStats) {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    LIVE_BYTES.store(0, Ordering::SeqCst);
    PEAK_BYTES.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let out = f();
    TRACKING.store(false, Ordering::SeqCst);
    let stats = AllocStats {
        allocs: ALLOC_COUNT.load(Ordering::SeqCst),
        total_bytes: ALLOC_BYTES.load(Ordering::SeqCst),
        peak_bytes: PEAK_BYTES.load(Ordering::SeqCst),
    };
    (out, stats)
}

const SLOT: u64 = 438_782_541;
const PARENT_SLOT: u64 = 438_782_540;
const TX_COUNT: usize = 1_609;

struct Fixture {
    hot_bytes: Bytes,
    hot_row: ArchiveV2HotBlockIndexRow,
    access: ArchiveV2BlockAccessBlob,
    worker_scattered_pubkey_ids: Vec<u64>,
    foundation_dir: PathBuf,
    foundation_files: Vec<(String, File)>,
    foundation_objects: Vec<NamedSourceObject>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.foundation_dir);
    }
}

fn det_bytes_32(seed: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    for chunk in out.chunks_exact_mut(8) {
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    if out == [0u8; 32] {
        out[0] = 1;
    }
    out
}

fn det_bytes_64(seed: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&det_bytes_32(seed));
    out[32..].copy_from_slice(&det_bytes_32(seed ^ 0x55aa_55aa_55aa_55aa));
    out
}

fn build_fixture() -> Fixture {
    // Keep local Foundation registry compact (~65,536 pubkeys = 2 MiB on disk) while
    // retaining realistic intra-page clustering + occasional page jumps.
    let total_local_pubkeys = 65_536u32;
    let mut used_pubkey_ids = Vec::<u32>::with_capacity(2_048);
    // 1,600 clustered accounts + 400 scattered accounts = 2,000 unique pubkeys.
    for i in 0..1_600u32 {
        used_pubkey_ids.push(8_000 + i * 24);
    }
    for i in 0..400u32 {
        used_pubkey_ids.push(100 + i * 160 % 7_800);
    }
    used_pubkey_ids.sort_unstable();
    used_pubkey_ids.dedup();

    // Separate 120M-record ID set for Worker S3/R2 range-coalescing planner benchmark
    // (models mainnet epoch-1015 registry.bin layout that triggered 1,595 S3 GETs on slot 438782541).
    let mut worker_scattered_pubkey_ids = Vec::<u64>::with_capacity(2_000);
    for i in 0..1_600u64 {
        worker_scattered_pubkey_ids.push(85_000_000 + i * 140);
    }
    for i in 0..400u64 {
        worker_scattered_pubkey_ids.push(250_000 + i * 210_000);
    }
    worker_scattered_pubkey_ids.sort_unstable();
    worker_scattered_pubkey_ids.dedup();

    let mut message_bytes = Vec::with_capacity(700 * 1024);
    let mut metadata_bytes = Vec::with_capacity(900 * 1024);
    let mut tx_rows = Vec::with_capacity(TX_COUNT);
    let mut signature_counts = Vec::with_capacity(TX_COUNT);
    let mut signatures = Vec::with_capacity(TX_COUNT * 96);

    let vote_block_ids = [10u32, 11, 12, 13, 14, 15, 16, 17];
    let blockhash_ids = [20i32, 21, 22, 23, 24, 25];

    for tx_idx in 0..TX_COUNT {
        let is_vote = tx_idx % 3 != 0; // ~67% votes, ~33% V0 DeFi swaps
        let sig_count: u8 = if is_vote || tx_idx % 5 != 0 { 1 } else { 2 };
        signature_counts.push(sig_count);
        for s in 0..sig_count {
            signatures.extend_from_slice(&det_bytes_64((tx_idx as u64) * 17 + u64::from(s)));
        }

        let base_pk = (tx_idx * 7) % used_pubkey_ids.len();
        let pk = |offset: usize| {
            CompactPubkey::Id(used_pubkey_ids[(base_pk + offset) % used_pubkey_ids.len()])
        };
        let bh_id = blockhash_ids[tx_idx % blockhash_ids.len()];

        let (msg_payload, meta_payload) = if is_vote {
            // Unambiguous Legacy VoteCompactUpdateVoteState so we benchmark pure serialization
            // & table resolution without Ed25519 signature verification dominating.
            let v_bid = vote_block_ids[tx_idx % vote_block_ids.len()];
            let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                header: CompactMessageHeader {
                    num_required_signatures: sig_count,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 2,
                },
                account_keys: vec![pk(0), pk(1), pk(2), pk(3)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(bh_id),
                instructions: vec![ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![1, 0],
                    data: ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(
                        ArchiveV2VoteStateUpdate {
                            root: Some(SLOT - 32),
                            lockout_offsets: vec![
                                ArchiveV2VoteLockoutOffset {
                                    offset: 1,
                                    confirmation_count: 31,
                                },
                                ArchiveV2VoteLockoutOffset {
                                    offset: 1,
                                    confirmation_count: 30,
                                },
                                ArchiveV2VoteLockoutOffset {
                                    offset: 1,
                                    confirmation_count: 29,
                                },
                            ],
                            hash: ArchiveV2VoteHashRef::Block(v_bid),
                            timestamp: Some(1_760_000_000),
                        },
                    ),
                }],
            });
            let meta = CompactMetaV1 {
                err: None,
                fee: 5_000,
                pre_balances: vec![12_500_000_000, 1_000_000_000, 1, 1],
                post_balances: vec![12_499_995_000, 1_000_000_000, 1, 1],
                inner_instructions: None,
                logs: Some(CompactLogStream {
                    events: vec![
                        LogEvent::Invoke {
                            program: pk(3),
                            depth: 1,
                        },
                        LogEvent::Consumed {
                            program: pk(3),
                            used: 2_100,
                            limit: 200_000,
                        },
                        LogEvent::Success { program: pk(3) },
                    ],
                    strings: Default::default(),
                    data: Default::default(),
                }),
                pre_token_balances: Vec::new(),
                post_token_balances: Vec::new(),
                rewards: Vec::new(),
                loaded_writable_addresses: Vec::new(),
                loaded_readonly_addresses: Vec::new(),
                return_data: None,
                compute_units_consumed: Some(2_100),
                cost_units: Some(2_100),
            };
            let _ = ArchiveV2VoteTowerSync {
                update: ArchiveV2VoteStateUpdate {
                    root: None,
                    lockout_offsets: Vec::new(),
                    hash: ArchiveV2VoteHashRef::Zero,
                    timestamp: None,
                },
                block_id_hash: ArchiveV2VoteHashRef::Zero,
            };
            (msg, meta)
        } else {
            let mut keys = Vec::with_capacity(14);
            for k in 0..14 {
                keys.push(pk(k));
            }
            let raw_ix_data = vec![0xe4u8; 40];
            let msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                header: CompactMessageHeader {
                    num_required_signatures: sig_count,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 5,
                },
                account_keys: keys,
                recent_blockhash: OwnedCompactRecentBlockhash::Id(bh_id),
                address_table_lookups: vec![OwnedCompactAddressTableLookup {
                    account_key: pk(14),
                    writable_indexes: vec![0, 3, 7, 11],
                    readonly_indexes: vec![1, 2, 9],
                }],
                instructions: vec![
                    ArchiveV2HotInstruction {
                        program_id_index: 10,
                        accounts: Vec::new(),
                        data: ArchiveV2HotInstructionData::ComputeBudget(
                            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(400_000),
                        ),
                    },
                    ArchiveV2HotInstruction {
                        program_id_index: 10,
                        accounts: Vec::new(),
                        data: ArchiveV2HotInstructionData::ComputeBudget(
                            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(25_000),
                        ),
                    },
                    ArchiveV2HotInstruction {
                        program_id_index: 11,
                        accounts: vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 14, 15, 16],
                        data: ArchiveV2HotInstructionData::Raw(raw_ix_data),
                    },
                ],
            });
            let meta = CompactMetaV1 {
                err: None,
                fee: 15_000,
                pre_balances: vec![50_000_000_000; 21],
                post_balances: vec![49_999_985_000; 21],
                inner_instructions: Some(vec![CompactInnerInstructions {
                    index: 2,
                    instructions: vec![
                        CompactInnerInstruction {
                            program_id_index: 12,
                            accounts: vec![1, 2, 0],
                            data: vec![3, 64, 66, 15, 0, 0, 0, 0, 0],
                            stack_height: Some(2),
                        },
                        CompactInnerInstruction {
                            program_id_index: 12,
                            accounts: vec![3, 4, 5],
                            data: vec![3, 128, 150, 152, 0, 0, 0, 0, 0],
                            stack_height: Some(2),
                        },
                    ],
                }]),
                logs: Some(CompactLogStream {
                    events: vec![
                        LogEvent::Invoke {
                            program: pk(11),
                            depth: 1,
                        },
                        LogEvent::Invoke {
                            program: pk(12),
                            depth: 2,
                        },
                        LogEvent::Success { program: pk(12) },
                        LogEvent::Consumed {
                            program: pk(11),
                            used: 118_450,
                            limit: 400_000,
                        },
                        LogEvent::Success { program: pk(11) },
                    ],
                    strings: Default::default(),
                    data: Default::default(),
                }),
                pre_token_balances: vec![
                    CompactTokenBalance {
                        account_index: 1,
                        mint: Some(pk(15)),
                        owner: Some(pk(0)),
                        program_id: Some(pk(12)),
                        amount: 1_500_000_000,
                        decimals: 9,
                    },
                    CompactTokenBalance {
                        account_index: 3,
                        mint: Some(pk(16)),
                        owner: Some(pk(0)),
                        program_id: Some(pk(12)),
                        amount: 420_123_456,
                        decimals: 6,
                    },
                ],
                post_token_balances: vec![
                    CompactTokenBalance {
                        account_index: 1,
                        mint: Some(pk(15)),
                        owner: Some(pk(0)),
                        program_id: Some(pk(12)),
                        amount: 1_400_000_000,
                        decimals: 9,
                    },
                    CompactTokenBalance {
                        account_index: 3,
                        mint: Some(pk(16)),
                        owner: Some(pk(0)),
                        program_id: Some(pk(12)),
                        amount: 519_876_543,
                        decimals: 6,
                    },
                ],
                rewards: Vec::new(),
                loaded_writable_addresses: vec![pk(17), pk(18), pk(19), pk(20)],
                loaded_readonly_addresses: vec![pk(21), pk(22), pk(23)],
                return_data: None,
                compute_units_consumed: Some(118_450),
                cost_units: Some(132_000),
            };
            (msg, meta)
        };

        let msg_enc = wincode::config::serialize(&msg_payload, wincode_leb128_config()).unwrap();
        let meta_enc = wincode::config::serialize(&meta_payload, wincode_leb128_config()).unwrap();
        let msg_offset = message_bytes.len() as u32;
        let meta_offset = metadata_bytes.len() as u32;
        message_bytes.extend_from_slice(&msg_enc);
        metadata_bytes.extend_from_slice(&meta_enc);
        tx_rows.push(ArchiveV2HotTxRow {
            tx_index: tx_idx as u32,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
            message_offset: msg_offset,
            message_len: msg_enc.len() as u32,
            metadata_offset: meta_offset,
            metadata_len: meta_enc.len() as u32,
            signature_count: sig_count,
            reserved: [0; 3],
        });
    }

    let reward_pubkey_id = used_pubkey_ids[0];
    let block_blob = ArchiveV2HotBlockBlob {
        consensus_block_id: Some(det_bytes_32(999_001)),
        block_markers: Vec::new(),
        header: ArchiveV2HotBlockHeader {
            slot: SLOT,
            parent_slot: PARENT_SLOT,
            blockhash_id: 25,
            previous_blockhash_id: 24,
            block_time: Some(1_760_000_001),
            block_height: Some(412_345_678),
            rewards: Some(ArchiveV2HotRewards {
                num_partitions: None,
                decoded: vec![CompactReward {
                    pubkey: CompactPubkey::Id(reward_pubkey_id),
                    lamports: 12_450_000,
                    post_balance: 500_012_450_000,
                    reward_type: 1,
                    commission: None,
                }],
            }),
        },
        tx_count: TX_COUNT as u32,
        tx_rows,
        message_bytes,
        metadata_bytes,
    };

    let hot_vec = wincode::config::serialize(&block_blob, wincode_leb128_config()).unwrap();
    let total_sigs: u32 = signature_counts.iter().map(|&c| u32::from(c)).sum();
    let hot_row = ArchiveV2HotBlockIndexRow {
        block_id: 25,
        slot: SLOT,
        compressed_offset: 0,
        compressed_len: (hot_vec.len() / 3) as u32,
        uncompressed_len: hot_vec.len() as u32,
        tx_count: TX_COUNT as u32,
        first_tx_ordinal: 0,
        first_signature_ordinal: 0,
        signature_count: total_sigs,
    };

    // Build local Foundation table files on disk for pread / read_at benchmarking.
    let foundation_dir =
        std::env::temp_dir().join(format!("bz-bench-get-block-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&foundation_dir);
    std::fs::create_dir_all(&foundation_dir).unwrap();

    let mut registry_bytes = Vec::with_capacity(total_local_pubkeys as usize * 32);
    for id in 0..total_local_pubkeys {
        registry_bytes.extend_from_slice(&det_bytes_32(10_000 + u64::from(id)));
    }
    let mut blockhash_registry_bytes = Vec::with_capacity(64 * 32);
    for id in 0..64u64 {
        blockhash_registry_bytes.extend_from_slice(&det_bytes_32(200_000 + id));
    }
    let mut tail_bytes = Vec::with_capacity(300 * 40);
    for i in 0..300u64 {
        tail_bytes.extend_from_slice(&det_bytes_32(300_000 + i));
        tail_bytes.extend_from_slice(&(SLOT - 300 + i).to_le_bytes());
    }
    let mut vote_registry_bytes = Vec::with_capacity(64 * 65);
    for id in 0..64u64 {
        vote_registry_bytes.push(3); // both bank_hash & block_id_hash present
        vote_registry_bytes.extend_from_slice(&det_bytes_32(400_000 + id));
        vote_registry_bytes.extend_from_slice(&det_bytes_32(500_000 + id));
    }

    let raw_files: [(&str, &[u8]); 6] = [
        ("registry.bin", &registry_bytes),
        ("blockhash_registry.bin", &blockhash_registry_bytes),
        ("prev_blockhash_tail.bin", &tail_bytes),
        ("vote_hash_registry.bin", &vote_registry_bytes),
        (
            "archive-v2-blocks.zstd",
            &hot_vec[..hot_row.compressed_len as usize],
        ),
        ("signatures.bin", &signatures),
    ];

    let mut foundation_files = Vec::new();
    let mut foundation_objects = Vec::new();
    for (name, content) in raw_files {
        let path = foundation_dir.join(name);
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(content).unwrap();
        }
        let f = File::open(&path).unwrap();
        foundation_files.push((name.to_string(), f));
        foundation_objects.push(NamedSourceObject {
            name: name.to_string(),
            identity: SourceObjectIdentity {
                length: content.len() as u64,
                etag: format!("\"{name}-etag\""),
            },
        });
    }
    foundation_objects.sort_by(|a, b| a.name.cmp(&b.name));

    // Build matching ArchiveV2BlockAccessBlob via real Foundation resolution!
    let borrowed = deserialize_archive_v2_hot_block_blob_borrowed_current(&hot_vec).unwrap();
    let refs = collect_borrowed(&borrowed, &hot_row, 0, 0).unwrap();
    let mut scratch = Vec::with_capacity(64 * 1024);
    let resolved = resolve_with_scratch(
        &refs,
        &hot_row,
        &foundation_objects,
        TailSchema::HashAndSlot40,
        &mut scratch,
        |name, offset, len, buf| {
            let (_, file) = foundation_files.iter().find(|(n, _)| n == name).unwrap();
            buf.resize(len, 0);
            file.read_exact_at(buf, offset)
                .map_err(|e| format!("pread {name}: {e}"))
        },
    )
    .unwrap();

    let access = ArchiveV2BlockAccessBlob {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: resolved.blockhash,
        previous_blockhash: resolved.previous_blockhash,
        signature_counts,
        signatures,
        pubkeys: resolved
            .pubkeys
            .iter()
            .map(|p| ArchiveV2BlockAccessPubkey {
                id: p.id,
                pubkey: p.pubkey,
            })
            .collect(),
        blockhashes: resolved
            .blockhashes
            .iter()
            .map(|b| ArchiveV2BlockAccessBlockhash {
                id: b.id,
                blockhash: b.blockhash,
            })
            .collect(),
        vote_hashes: resolved
            .vote_hashes
            .iter()
            .map(|v| ArchiveV2BlockAccessVoteHash {
                block_id: v.block_id,
                bank_hash: v.bank_hash,
                block_id_hash: v.block_id_hash,
            })
            .collect(),
    };

    Fixture {
        hot_bytes: Bytes::from(hot_vec),
        hot_row,
        access,
        worker_scattered_pubkey_ids,
        foundation_dir,
        foundation_files,
        foundation_objects,
    }
}

fn clone_access(src: &ArchiveV2BlockAccessBlob) -> ArchiveV2BlockAccessBlob {
    ArchiveV2BlockAccessBlob {
        version: src.version,
        flags: src.flags,
        blockhash: src.blockhash,
        previous_blockhash: src.previous_blockhash,
        signature_counts: src.signature_counts.clone(),
        signatures: src.signatures.clone(),
        pubkeys: src.pubkeys.clone(),
        blockhashes: src.blockhashes.clone(),
        vote_hashes: src.vote_hashes.clone(),
    }
}

fn median_us(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn main() {
    let fixture = build_fixture();
    let hot_len = fixture.hot_bytes.len();
    println!(
        "# Blockzilla getBlock Microbenchmark (Slot {} Profile: {} txs, {} KiB hot blob, {} pubkeys)\n",
        SLOT,
        TX_COUNT,
        hot_len / 1024,
        fixture.access.pubkeys.len()
    );

    // 1. Worker stored registry planner (strict adjacency vs 32 KiB gap coalescing).
    let records_total = 120_000_000u64;
    let before_plan =
        plan_registry_ranges_32(&fixture.worker_scattered_pubkey_ids, records_total, false)
            .unwrap();
    let after_plan =
        plan_registry_ranges_32(&fixture.worker_scattered_pubkey_ids, records_total, true).unwrap();
    let mut plan_samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let res = plan_registry_ranges_32(
            black_box(&fixture.worker_scattered_pubkey_ids),
            records_total,
            true,
        )
        .unwrap();
        black_box(res);
        plan_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    println!("## 1. Cloudflare Worker `stored` Registry Range Planner (2,000 pubkeys / 120M rows)");
    println!(
        "| Policy | Page Size | Pages | Edge Cache Probes | S3/R2 Range GETs | Total Range KiB | Plan Median (µs) |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|");
    println!(
        "| Strict adjacency (before) | {} B | {} | {} | **{}** | {:.1} KiB | — |",
        before_plan.page_bytes,
        before_plan.page_count,
        before_plan.page_count,
        before_plan.range_count,
        before_plan.total_range_bytes as f64 / 1024.0,
    );
    println!(
        "| R2 32 KiB gap-bridge + `<4 KiB` cache skip (Round 1) | {} B | {} | **{}** | **{}** | {:.1} KiB | {:.1} µs |",
        after_plan.page_bytes,
        after_plan.page_count,
        after_plan.edge_cache_probes,
        after_plan.range_count,
        after_plan.total_range_bytes as f64 / 1024.0,
        median_us(plan_samples),
    );
    let mut r2_dp_ids = fixture.worker_scattered_pubkey_ids.clone();
    r2_dp_ids.sort_unstable();
    r2_dp_ids.dedup();
    let r2_dp_plan =
        plan_ranges::<32>(&r2_dp_ids, records_total, RangePlanConfig::R2_RANGE).unwrap();
    let r2_dp_bytes: u64 = r2_dp_plan
        .iter()
        .map(|r| r.byte_len::<32>().unwrap() as u64)
        .sum();
    let mut r2_dp_samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let mut ids = fixture.worker_scattered_pubkey_ids.clone();
        let t0 = Instant::now();
        ids.sort_unstable();
        ids.dedup();
        let res =
            plan_ranges::<32>(black_box(&ids), records_total, RangePlanConfig::R2_RANGE).unwrap();
        black_box(res);
        r2_dp_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    println!(
        "| R2 exact O(K) DP `range_resolver` (Option B: 64 KiB / 1 MiB) | 32 B | {} | **0** | **{}** | {:.1} KiB | {:.1} µs |",
        r2_dp_ids.len(),
        r2_dp_plan.len(),
        r2_dp_bytes as f64 / 1024.0,
        median_us(r2_dp_samples),
    );
    let s3_plan =
        plan_registry_ranges_32_s3(&fixture.worker_scattered_pubkey_ids, records_total).unwrap();
    let mut s3_plan_samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let res = plan_registry_ranges_32_s3(
            black_box(&fixture.worker_scattered_pubkey_ids),
            records_total,
        )
        .unwrap();
        black_box(res);
        s3_plan_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    println!(
        "| S3 exact O(K) DP `range_resolver` (fallback: 512 KiB / 2 MiB) | 32 B | {} | **{}** | **{}** | {:.1} KiB | {:.1} µs |\n",
        s3_plan.page_count,
        s3_plan.edge_cache_probes,
        s3_plan.range_count,
        s3_plan.total_range_bytes as f64 / 1024.0,
        median_us(s3_plan_samples),
    );

    // 2. Hot-block decode: Owned vs Borrowed vs Worker HotBlockData::decode_bytes(Bytes).
    let mut owned_samples = Vec::with_capacity(200);
    let mut owned_copied_bytes = 0usize;
    for _ in 0..200 {
        let t0 = Instant::now();
        let decoded = deserialize_archive_v2_hot_block_blob(black_box(&fixture.hot_bytes)).unwrap();
        owned_copied_bytes = decoded.tx_rows.len() * ARCHIVE_V2_HOT_TX_ROW_LEN
            + decoded.message_bytes.len()
            + decoded.metadata_bytes.len();
        black_box(&decoded);
        owned_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    let mut borrowed_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let borrowed =
            deserialize_archive_v2_hot_block_blob_borrowed_current(black_box(&fixture.hot_bytes))
                .unwrap();
        black_box(&borrowed);
        borrowed_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    let mut worker_zc_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        let slice = fixture.hot_bytes.clone();
        let t0 = Instant::now();
        let dims = decode_hot_block_zero_copy(black_box(slice)).unwrap();
        black_box(dims);
        worker_zc_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    let owned_med = median_us(owned_samples);
    let borrowed_med = median_us(borrowed_samples);
    let worker_zc_med = median_us(worker_zc_samples);
    let hot_mib = hot_len as f64 / (1024.0 * 1024.0);
    println!(
        "## 2. Hot-Block Wincode Outer Decode ({:.2} MiB uncompressed)",
        hot_mib
    );
    println!("| Path | Median (µs) | Throughput (MiB/s) | Copied Region Bytes |");
    println!("|---|---:|---:|---:|");
    println!(
        "| Owned `deserialize_archive_v2_hot_block_blob` (before) | {:.2} µs | {:.0} MiB/s | {:.1} KiB |",
        owned_med,
        hot_mib / (owned_med * 1e-6),
        owned_copied_bytes as f64 / 1024.0
    );
    println!(
        "| Foundation `deserialize_..._borrowed_current` (after) | **{:.2} µs** | **{:.0} MiB/s** | **0 B** |",
        borrowed_med,
        hot_mib / (borrowed_med * 1e-6),
    );
    println!(
        "| Worker `HotBlockData::decode_bytes(Bytes)` (after) | **{:.2} µs** | **{:.0} MiB/s** | **0 B** |\n",
        worker_zc_med,
        hot_mib / (worker_zc_med * 1e-6),
    );

    // 3. Worker Base64 JSON rendering: Buffered vs 64 KiB Chunk-Streamed.
    // Warm up once and verify exact SHA-256 parity.
    let (buf_bytes, buf_peak_cap, buf_sha) = render_base64_json_buffered(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .unwrap();
    let stream_check = render_base64_json_streamed(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .unwrap();
    assert_eq!(
        buf_bytes, stream_check.total_bytes,
        "JSON byte length parity"
    );
    assert_eq!(buf_sha, stream_check.sha256, "JSON SHA-256 parity");

    let mut buf_samples_ms = Vec::with_capacity(25);
    for _ in 0..25 {
        let hot = fixture.hot_bytes.clone();
        let access = clone_access(&fixture.access);
        let t0 = Instant::now();
        let res = render_base64_json_buffered(hot, fixture.hot_row, access).unwrap();
        black_box(res);
        buf_samples_ms.push(t0.elapsed().as_secs_f64() * 1e3);
    }

    let mut stream_samples_ms = Vec::with_capacity(25);
    for _ in 0..25 {
        let hot = fixture.hot_bytes.clone();
        let access = clone_access(&fixture.access);
        let t0 = Instant::now();
        let res = render_base64_json_streamed(hot, fixture.hot_row, access).unwrap();
        black_box(res);
        stream_samples_ms.push(t0.elapsed().as_secs_f64() * 1e3);
    }

    let (_, pre_check) = render_base64_json_streamed_after_collect(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .unwrap();
    assert_eq!(buf_sha, pre_check.sha256, "Predecoded JSON SHA-256 parity");

    let mut pre_samples_ms = Vec::with_capacity(25);
    for _ in 0..25 {
        let hot = fixture.hot_bytes.clone();
        let access = clone_access(&fixture.access);
        let (render_ms, stats) =
            render_base64_json_streamed_after_collect(hot, fixture.hot_row, access).unwrap();
        black_box(stats);
        pre_samples_ms.push(render_ms);
    }

    let buf_med_ms = median_us(buf_samples_ms);
    let stream_med_ms = median_us(stream_samples_ms);
    let pre_med_ms = median_us(pre_samples_ms);
    let json_mib = buf_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "## 3. Worker Base64 JSON Rendering ({:.2} MiB JSON output, SHA-256 verified identical)",
        json_mib
    );
    println!("| Mode | Median (ms) | Throughput (MiB/s) | Chunks | Peak Output Buffer |");
    println!("|---|---:|---:|---:|---:|");
    println!(
        "| Buffered `JsonByteWriter::with_capacity` | {:.2} ms | {:.1} MiB/s | 1 | {:.2} MiB |",
        buf_med_ms,
        json_mib / (buf_med_ms * 1e-3),
        buf_peak_cap as f64 / (1024.0 * 1024.0)
    );
    println!(
        "| Streamed `JsonByteWriter::channel(64 KiB)` | **{:.2} ms** | **{:.1} MiB/s** | {} | **{:.1} KiB** |",
        stream_med_ms,
        json_mib / (stream_med_ms * 1e-3),
        stream_check.chunk_count,
        stream_check.peak_chunk_capacity as f64 / 1024.0
    );
    println!(
        "| Streamed + predecoded reuse (Foundation path) | **{:.2} ms** | **{:.1} MiB/s** | {} | **{:.1} KiB** |\n",
        pre_med_ms,
        json_mib / (pre_med_ms * 1e-3),
        pre_check.chunk_count,
        pre_check.peak_chunk_capacity as f64 / 1024.0
    );

    // 4. Foundation Native Resolver Pipeline (owned BTree collect vs zero-copy Vec collect + scratch pread + single-pass encode).
    let decoded_owned_once = deserialize_archive_v2_hot_block_blob(&fixture.hot_bytes).unwrap();
    let mut collect_owned_samples = Vec::with_capacity(60);
    for _ in 0..60 {
        let t0 = Instant::now();
        let block = deserialize_archive_v2_hot_block_blob(black_box(&fixture.hot_bytes)).unwrap();
        let refs = collect(&block, &fixture.hot_row, 0, 0).unwrap();
        black_box(refs);
        collect_owned_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let _ = decoded_owned_once;

    let mut collect_zc_samples = Vec::with_capacity(60);
    let mut resolve_samples = Vec::with_capacity(60);
    let mut encode_samples = Vec::with_capacity(60);
    let mut validate_samples = Vec::with_capacity(60);
    let mut pread_calls = 0usize;
    let mut pread_bytes = 0usize;
    let mut encoded_len = 0usize;
    let mut scratch = Vec::with_capacity(64 * 1024);

    let blocks_obj = fixture
        .foundation_objects
        .iter()
        .find(|o| o.name == "archive-v2-blocks.zstd")
        .unwrap()
        .identity
        .clone();
    let sigs_obj = fixture
        .foundation_objects
        .iter()
        .find(|o| o.name == "signatures.bin")
        .unwrap()
        .identity
        .clone();

    for iter in 0..60 {
        let t_collect = Instant::now();
        let borrowed =
            deserialize_archive_v2_hot_block_blob_borrowed_current(black_box(&fixture.hot_bytes))
                .unwrap();
        let refs = collect_borrowed(&borrowed, &fixture.hot_row, 0, 0).unwrap();
        collect_zc_samples.push(t_collect.elapsed().as_secs_f64() * 1e6);

        let mut iter_calls = 0usize;
        let mut iter_bytes = 0usize;
        let t_resolve = Instant::now();
        let resolved = resolve_with_scratch(
            &refs,
            &fixture.hot_row,
            &fixture.foundation_objects,
            TailSchema::HashAndSlot40,
            &mut scratch,
            |name, offset, len, buf| {
                iter_calls += 1;
                iter_bytes += len;
                let (_, file) = fixture
                    .foundation_files
                    .iter()
                    .find(|(n, _)| n == name)
                    .unwrap();
                buf.resize(len, 0);
                file.read_exact_at(buf, offset)
                    .map_err(|e| format!("pread {name}: {e}"))
            },
        )
        .unwrap();
        resolve_samples.push(t_resolve.elapsed().as_secs_f64() * 1e6);
        if iter == 0 {
            pread_calls = iter_calls;
            pread_bytes = iter_bytes;
        }

        let t_encode = Instant::now();
        let locator = LocatorV1 {
            version: 1,
            source_prefix: "compact-v2".into(),
            generation: "epoch-1015-gen1".into(),
            epoch: SLOT / 432_000,
            hot: fixture.hot_row.into(),
            parent_slot: refs.parent_slot,
            blockhash: resolved.blockhash,
            previous_blockhash: resolved.previous_blockhash,
            message_schema: 0,
            metadata_schema: 0,
            blocks: blocks_obj.clone(),
            signatures: sigs_obj.clone(),
        };
        let resolution = resolved
            .into_resolution(&refs, locator, fixture.foundation_objects.clone())
            .unwrap();
        let wire = encode(&resolution).unwrap();
        encode_samples.push(t_encode.elapsed().as_secs_f64() * 1e6);
        encoded_len = wire.len();

        let t_val = Instant::now();
        let checked = decode_checked(&wire).unwrap();
        validate_resolution(&checked, &refs).unwrap();
        black_box(checked);
        validate_samples.push(t_val.elapsed().as_secs_f64() * 1e6);
    }

    let c_owned = median_us(collect_owned_samples);
    let c_zc = median_us(collect_zc_samples);
    let r_med = median_us(resolve_samples);
    let e_med = median_us(encode_samples);
    let v_med = median_us(validate_samples);

    println!(
        "## 4. Foundation Native Resolver Pipeline (`BZSLRS1!` payload = {:.1} KiB, {} `pread` calls / {:.1} KiB)",
        encoded_len as f64 / 1024.0,
        pread_calls,
        pread_bytes as f64 / 1024.0
    );
    println!("| Stage | Median (µs) | Notes |");
    println!("|---|---:|---|");
    println!(
        "| `owned decode + collect` | {:.1} µs | Includes full hot-block region copy |",
        c_owned
    );
    println!(
        "| `borrowed decode + collect_borrowed` (after) | **{:.1} µs** | Zero hot-block region copy, flat `Vec` dedup |",
        c_zc
    );
    println!(
        "| `resolve_with_scratch` (`pread` OS page coalesced) | **{:.1} µs** | {} `pread` syscalls, 1 reusable 64 KiB scratch buffer |",
        r_med, pread_calls
    );
    println!(
        "| `into_resolution + slot_resolution::encode` | **{:.1} µs** | Single-pass `serialize_into`, 0 Wincode re-parses |",
        e_med
    );
    println!(
        "| `decode_checked + validate_resolution` | **{:.1} µs** | Streaming zero-alloc suffix validation + SHA-256 |",
        v_med
    );
    println!(
        "| **Total Foundation cold resolve (`collect` + `resolve` + `encode`)** | **{:.2} ms** | End-to-end native service CPU/local I/O |\n",
        (c_zc + r_med + e_med) / 1000.0
    );

    // 5. Unified Archival RPC: Single-Tx `.bin`/JSON/Base64, Shared Slot Cache, `tx-status`, `recentBlockhash`, JSON-RPC Parse + Allocation Audit.
    let prepared = prepare_fetched_block(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .unwrap();
    // Pick a rich V0 DeFi swap transaction (tx_idx = 3 is V0 with LUTs, ComputeBudget, token balances, inner ixs, logs).
    let sample_tx_idx = 3u32;

    let (bin_tx, bin_alloc) =
        measure_allocs(|| render_single_tx_wincode(&prepared, sample_tx_idx).unwrap());
    let (json_tx, json_alloc) =
        measure_allocs(|| render_single_tx_json(&prepared, sample_tx_idx, false).unwrap());
    let (b64_tx, b64_alloc) =
        measure_allocs(|| render_single_tx_json(&prepared, sample_tx_idx, true).unwrap());
    let _ = SingleTxBundleV1::from_wincode_bytes(&bin_tx).unwrap();

    let mut bin_samples = Vec::with_capacity(500);
    let mut json_samples = Vec::with_capacity(500);
    let mut b64_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        black_box(render_single_tx_wincode(&prepared, sample_tx_idx).unwrap());
        bin_samples.push(t0.elapsed().as_secs_f64() * 1e6);

        let t0 = Instant::now();
        black_box(render_single_tx_json(&prepared, sample_tx_idx, false).unwrap());
        json_samples.push(t0.elapsed().as_secs_f64() * 1e6);

        let t0 = Instant::now();
        black_box(render_single_tx_json(&prepared, sample_tx_idx, true).unwrap());
        b64_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // 100-tx same-slot batch render
    let batch_100: Vec<u32> = (0..100).map(|i| (i * 15) as u32).collect();
    let (batch_bytes, batch_alloc) =
        measure_allocs(|| render_slot_txs_batch(&prepared, &batch_100, false).unwrap());
    let mut batch_samples = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        black_box(render_slot_txs_batch(&prepared, &batch_100, false).unwrap());
        batch_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // Shared tx-slot uncompressed zero-copy bundle encode/decode
    let (slot_bundle, enc_bundle_alloc) =
        measure_allocs(|| encode_tx_slot_bundle(&prepared).unwrap());
    let slot_bundle_bytes = Bytes::from(slot_bundle);
    let (_, dec_bundle_alloc) =
        measure_allocs(|| decode_tx_slot_bundle(SLOT, slot_bundle_bytes.clone()).unwrap());
    let mut dec_bundle_samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let b = slot_bundle_bytes.clone();
        let t0 = Instant::now();
        black_box(decode_tx_slot_bundle(SLOT, b).unwrap());
        dec_bundle_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // RecentBlockhashesV1 (300 entries, ~12 KiB) check_blockhash (active & expired) + GetTransactionStatusResponseV1 Wincode vs JSON
    let ring_entries: Vec<(u64, [u8; 32])> = (0..RECENT_BLOCKHASH_WINDOW as u64)
        .map(|i| (SLOT - 300 + i, det_bytes_32(99_000 + i)))
        .collect();
    let active_bh = ring_entries[290].1;
    let expired_bh = det_bytes_32(1);
    let ring = RecentBlockhashesV1::new(SLOT - 1, ring_entries);
    let ring_wincode = ring.to_wincode_bytes().unwrap();

    let mut ring_hit_ns = Vec::with_capacity(1000);
    let mut ring_miss_ns = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t0 = Instant::now();
        for _ in 0..100 {
            black_box(ring.check_blockhash(black_box(&active_bh)));
        }
        ring_hit_ns.push(t0.elapsed().as_secs_f64() * 1e9 / 100.0);

        let t0 = Instant::now();
        for _ in 0..100 {
            black_box(ring.check_blockhash(black_box(&expired_bh)));
        }
        ring_miss_ns.push(t0.elapsed().as_secs_f64() * 1e9 / 100.0);
    }

    let status_resp = GetTransactionStatusResponseV1 {
        version: WIRE_VERSION_V1,
        status: MSG_STATUS_FOUND,
        context_slot: SLOT,
        occurrences: vec![MessageOccurrenceV1 {
            locator: TxLocator::try_new(SLOT, sample_tx_idx).unwrap().raw(),
            commitment: COMMITMENT_FINALIZED,
            err_flag: TX_ERR_UNKNOWN,
            signature: Some(det_bytes_64(42)),
        }],
    };
    let status_wincode = status_resp.to_wincode_bytes().unwrap();
    let (_, status_dec_alloc) = measure_allocs(|| {
        GetTransactionStatusResponseV1::from_wincode_bytes(&status_wincode).unwrap()
    });

    // JSON-RPC POST parse comparison: untyped serde_json::Value vs lightweight typed struct
    let rpc_sample = br#"{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["438782541.3",{"encoding":"json","maxSupportedTransactionVersion":2}]}"#;
    #[derive(serde::Deserialize)]
    struct TypedRpcReq<'a> {
        #[serde(borrow)]
        method: &'a str,
        #[serde(default)]
        id: Option<&'a serde_json::value::RawValue>,
        #[serde(default)]
        params: Option<&'a serde_json::value::RawValue>,
    }
    let (_, val_parse_alloc) = measure_allocs(|| {
        let v: serde_json::Value = serde_json::from_slice(rpc_sample).unwrap();
        black_box(v)
    });
    let (_, typed_parse_alloc) = measure_allocs(|| {
        let r: TypedRpcReq<'_> = serde_json::from_slice(rpc_sample).unwrap();
        black_box((r.method, r.id.map(|v| v.get()), r.params.map(|v| v.get())))
    });
    let mut val_parse_samples = Vec::with_capacity(1000);
    let mut typed_parse_samples = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t0 = Instant::now();
        let v: serde_json::Value = serde_json::from_slice(black_box(rpc_sample)).unwrap();
        black_box(v);
        val_parse_samples.push(t0.elapsed().as_secs_f64() * 1e6);

        let t0 = Instant::now();
        let r: TypedRpcReq<'_> = serde_json::from_slice(black_box(rpc_sample)).unwrap();
        black_box(r.method);
        typed_parse_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    println!(
        "## 5. Unified Archival RPC Hot Paths & Heap Allocation Audit (V0 DeFi tx_index={sample_tx_idx})"
    );
    println!(
        "| Operation | Payload Size | Median Time | Heap Allocs | Total Alloc Bytes | Peak Live Bytes |"
    );
    println!("|---|---:|---:|---:|---:|---:|");
    println!(
        "| `SingleTxBundleV1` (`.bin` first-class Wincode) | **{} B** | **{:.2} µs** | {} | {} B | {} B |",
        bin_tx.len(),
        median_us(bin_samples),
        bin_alloc.allocs,
        bin_alloc.total_bytes,
        bin_alloc.peak_bytes,
    );
    println!(
        "| `tx_render` JSON (`?encoding=json`) | {} B | {:.2} µs | {} | {} B | {} B |",
        json_tx.len(),
        median_us(json_samples),
        json_alloc.allocs,
        json_alloc.total_bytes,
        json_alloc.peak_bytes,
    );
    println!(
        "| `tx_render` Base64 (`?encoding=base64`) | {} B | {:.2} µs | {} | {} B | {} B |",
        b64_tx.len(),
        median_us(b64_samples),
        b64_alloc.allocs,
        b64_alloc.total_bytes,
        b64_alloc.peak_bytes,
    );
    println!(
        "| `tx_render` 100-tx same-slot batch (JSON) | {:.1} KiB | **{:.2} µs** | {} | {:.1} KiB | {:.1} KiB |",
        batch_bytes as f64 / 1024.0,
        median_us(batch_samples),
        batch_alloc.allocs,
        batch_alloc.total_bytes as f64 / 1024.0,
        batch_alloc.peak_bytes as f64 / 1024.0,
    );
    println!(
        "| `tx-slot-v1` uncompressed bundle encode (cold fill) | {:.1} KiB | — | {} | {:.1} KiB | {:.1} KiB |",
        slot_bundle_bytes.len() as f64 / 1024.0,
        enc_bundle_alloc.allocs,
        enc_bundle_alloc.total_bytes as f64 / 1024.0,
        enc_bundle_alloc.peak_bytes as f64 / 1024.0,
    );
    println!(
        "| `tx-slot-v1` uncompressed bundle decode (warm hit) | {:.1} KiB | **{:.2} µs** | {} | {:.1} KiB | {:.1} KiB |",
        slot_bundle_bytes.len() as f64 / 1024.0,
        median_us(dec_bundle_samples),
        dec_bundle_alloc.allocs,
        dec_bundle_alloc.total_bytes as f64 / 1024.0,
        dec_bundle_alloc.peak_bytes as f64 / 1024.0,
    );
    println!(
        "| `RecentBlockhashesV1` (300 blocks) active HIT | {} B | **{:.1} ns** | 0 | 0 B | 0 B |",
        ring_wincode.len(),
        median_us(ring_hit_ns),
    );
    println!(
        "| `RecentBlockhashesV1` (300 blocks) expired MISS | {} B | **{:.1} ns** | 0 | 0 B | 0 B |",
        ring_wincode.len(),
        median_us(ring_miss_ns),
    );
    println!(
        "| `GetTransactionStatusResponseV1` Wincode decode | {} B | — | {} | {} B | {} B |",
        status_wincode.len(),
        status_dec_alloc.allocs,
        status_dec_alloc.total_bytes,
        status_dec_alloc.peak_bytes,
    );
    println!(
        "| JSON-RPC `POST /` parse: `serde_json::Value` (current) | {} B | {:.2} µs | {} | {} B | {} B |",
        rpc_sample.len(),
        median_us(val_parse_samples),
        val_parse_alloc.allocs,
        val_parse_alloc.total_bytes,
        val_parse_alloc.peak_bytes,
    );
    println!(
        "| JSON-RPC `POST /` parse: zero-copy `TypedRpcReq<&RawValue>` | {} B | **{:.2} µs** | **{}** | **{} B** | **{} B** |\n",
        rpc_sample.len(),
        median_us(typed_parse_samples),
        typed_parse_alloc.allocs,
        typed_parse_alloc.total_bytes,
        typed_parse_alloc.peak_bytes,
    );

    // 6. Dependency Microbenchmarks: ruzstd vs libzstd, ed25519-dalek verify_strict, five8, base64.
    let mut zstd_enc = zstd::bulk::Compressor::new(3).unwrap();
    zstd_enc.include_checksum(true).unwrap();
    let compressed_hot_cksum = zstd_enc.compress(&fixture.hot_bytes).unwrap();
    let mut zstd_enc_no_cksum = zstd::bulk::Compressor::new(3).unwrap();
    zstd_enc_no_cksum.include_checksum(false).unwrap();
    let compressed_hot_plain = zstd_enc_no_cksum.compress(&fixture.hot_bytes).unwrap();

    let mut frame_dec = ruzstd::decoding::FrameDecoder::new();
    let mut ruzstd_out = Vec::with_capacity(fixture.hot_bytes.len());
    // Warm up reusable ringbuffer once.
    {
        use std::io::Read;
        let mut dec = ruzstd::decoding::StreamingDecoder::new_with_decoder(
            compressed_hot_cksum.as_slice(),
            &mut frame_dec,
        )
        .unwrap();
        ruzstd_out.clear();
        dec.read_to_end(&mut ruzstd_out).unwrap();
        assert_eq!(ruzstd_out.as_slice(), fixture.hot_bytes.as_ref());
    }
    let mut ruzstd_cksum_samples = Vec::with_capacity(40);
    let mut ruzstd_plain_samples = Vec::with_capacity(40);
    let mut libzstd_samples = Vec::with_capacity(40);
    for _ in 0..40 {
        use std::io::Read;
        let t0 = Instant::now();
        let mut dec = ruzstd::decoding::StreamingDecoder::new_with_decoder(
            black_box(compressed_hot_cksum.as_slice()),
            &mut frame_dec,
        )
        .unwrap();
        ruzstd_out.clear();
        dec.read_to_end(&mut ruzstd_out).unwrap();
        black_box(ruzstd_out.len());
        ruzstd_cksum_samples.push(t0.elapsed().as_secs_f64() * 1e6);

        let t0 = Instant::now();
        let mut dec = ruzstd::decoding::StreamingDecoder::new_with_decoder(
            black_box(compressed_hot_plain.as_slice()),
            &mut frame_dec,
        )
        .unwrap();
        ruzstd_out.clear();
        dec.read_to_end(&mut ruzstd_out).unwrap();
        black_box(ruzstd_out.len());
        ruzstd_plain_samples.push(t0.elapsed().as_secs_f64() * 1e6);

        let t0 = Instant::now();
        let dec = zstd::bulk::decompress(
            black_box(&compressed_hot_cksum),
            fixture.hot_bytes.len() + 64,
        )
        .unwrap();
        black_box(dec.len());
        libzstd_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // RFC 8032 Section 7.1 Test Vector 3.
    let ed_pk_bytes: [u8; 32] = [
        0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0,
        0x58, 0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90,
        0x80, 0x25,
    ];
    let ed_sig_bytes: [u8; 64] = [
        0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02, 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01,
        0xa3, 0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44, 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a,
        0xc3, 0xac, 0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90, 0xae, 0x67, 0xf7, 0x60, 0x98,
        0x4d, 0xc6, 0x59, 0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d, 0xc0, 0x27, 0xbe, 0xce,
        0xea, 0x1e, 0xc4, 0x0a,
    ];
    let ed_msg = [0xafu8, 0x82u8];
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk_bytes).unwrap();
    let ed_sig = ed25519_dalek::Signature::from_bytes(&ed_sig_bytes);
    vk.verify_strict(&ed_msg, &ed_sig).unwrap();
    let mut ed_samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(black_box(&ed_pk_bytes)).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(black_box(&ed_sig_bytes));
        vk.verify_strict(black_box(&ed_msg), &sig).unwrap();
        ed_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    let mut b64_crate_samples = Vec::with_capacity(200);
    let b64_input = &fixture.hot_bytes[..64 * 1024];
    let mut b64_buf = String::with_capacity(b64_input.len() * 4 / 3 + 4);
    for _ in 0..200 {
        use base64::Engine;
        let t0 = Instant::now();
        b64_buf.clear();
        base64::engine::general_purpose::STANDARD.encode_string(black_box(b64_input), &mut b64_buf);
        black_box(b64_buf.len());
        b64_crate_samples.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    let mut five8_samples = Vec::with_capacity(1000);
    let mut five8_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    for _ in 0..1000 {
        let t0 = Instant::now();
        let n = five8::encode_32(black_box(&ed_pk_bytes), &mut five8_buf);
        black_box(n);
        five8_samples.push(t0.elapsed().as_secs_f64() * 1e9);
    }

    let ruzstd_cksum_us = median_us(ruzstd_cksum_samples);
    let ruzstd_plain_us = median_us(ruzstd_plain_samples);
    let libzstd_us = median_us(libzstd_samples);
    let hot_mib = fixture.hot_bytes.len() as f64 / (1024.0 * 1024.0);
    println!("## 6. Dependency Microbenchmarks");
    println!("| Crate / Operation | Input Size | Median | Throughput |");
    println!("|---|---:|---:|---:|");
    println!(
        "| `ruzstd` reusable `FrameDecoder` (checksummed frame) | {:.1} KiB -> {:.1} KiB | **{:.1} µs** | **{:.1} MiB/s** |",
        compressed_hot_cksum.len() as f64 / 1024.0,
        fixture.hot_bytes.len() as f64 / 1024.0,
        ruzstd_cksum_us,
        hot_mib / (ruzstd_cksum_us / 1e6),
    );
    println!(
        "| `ruzstd` reusable `FrameDecoder` (no-checksum frame) | {:.1} KiB -> {:.1} KiB | **{:.1} µs** | **{:.1} MiB/s** |",
        compressed_hot_plain.len() as f64 / 1024.0,
        fixture.hot_bytes.len() as f64 / 1024.0,
        ruzstd_plain_us,
        hot_mib / (ruzstd_plain_us / 1e6),
    );
    println!(
        "| `zstd` (native C libzstd reference) | {:.1} KiB -> {:.1} KiB | {:.1} µs | {:.1} MiB/s |",
        compressed_hot_cksum.len() as f64 / 1024.0,
        fixture.hot_bytes.len() as f64 / 1024.0,
        libzstd_us,
        hot_mib / (libzstd_us / 1e6),
    );
    println!(
        "| `ed25519-dalek` `verify_strict` (RFC 8032 TV3) | 32 B pk + 64 B sig | **{:.2} µs** | — |",
        median_us(ed_samples),
    );
    let b64_crate_us = median_us(b64_crate_samples);
    println!(
        "| `base64` crate `STANDARD.encode_string` | 64.0 KiB | {:.2} µs | {:.1} MiB/s |",
        b64_crate_us,
        (64.0 / 1024.0) / (b64_crate_us / 1e6),
    );
    println!(
        "| `five8::encode_32` | 32 B pubkey | **{:.1} ns** | — |\n",
        median_us(five8_samples),
    );
}
