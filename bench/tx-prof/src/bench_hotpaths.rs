use crate::{AllocSnapshot, sampler::CpuSampler, snapshot_allocs, write_flamegraph_svg};
use anyhow::{Context, Result, bail};
use blockzilla_archive_v2::{ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader, ArchiveV2HotTxRow};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    hint::black_box,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use tx_index::{AddressTxShardReader, AddressTxStore, MemoryAddressTxStore};
use tx_locator_wire::{
    AccountTxPosting, AddressTxPageV1, GetTransactionsForAddressRequestV1,
    GetTransactionsRequestV1, OrientedAccountStream, PdaScopeV1, Pubkey32, RELATION_PDA_SEED,
    RELATION_SPL_TOKEN_ATA, REQ_FLAG_DESCENDING, REQ_FLAG_INCLUDE_BLOCK_TIMES,
    REQ_FLAG_INCLUDE_STATUS_BITMAP, RegisteredPda, RelatedAccountMeta, SlotTxBatchPlan,
    TX_REQ_FLAG_BASE64_ENCODING, TX_REQ_FLAG_SUPPORT_V1, TxLocator, WIRE_VERSION_V1,
    coalesce_signature_ranges, merge_streams_into_page, slice_hot_block_blob,
};
use tx_resolver::{GetTransactionOptions, LocalCompactV2Resolver, TransactionEncoding};

fn mk_pk(seed: u32) -> Pubkey32 {
    let mut p = [0u8; 32];
    p[0..4].copy_from_slice(&seed.to_le_bytes());
    p[28..32].copy_from_slice(&seed.wrapping_mul(2654435761).to_le_bytes());
    p
}

#[derive(Debug, Clone)]
pub struct BenchCaseMetrics {
    pub name: String,
    pub ops: usize,
    pub elapsed_ms: f64,
    pub us_per_op: f64,
    pub ops_per_sec: f64,
    pub alloc_calls: u64,
    pub realloc_calls: u64,
    pub alloc_bytes: u64,
    pub peak_live_bytes: u64,
    pub allocs_per_op: f64,
    pub reallocs_per_op: f64,
    pub bytes_per_op: f64,
}

impl BenchCaseMetrics {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "ops": self.ops,
            "elapsed_ms": (self.elapsed_ms * 1000.0).round() / 1000.0,
            "us_per_op": (self.us_per_op * 100.0).round() / 100.0,
            "ops_per_sec": (self.ops_per_sec * 10.0).round() / 10.0,
            "alloc_calls": self.alloc_calls,
            "realloc_calls": self.realloc_calls,
            "alloc_bytes": self.alloc_bytes,
            "peak_live_bytes": self.peak_live_bytes,
            "allocs_per_op": (self.allocs_per_op * 100.0).round() / 100.0,
            "reallocs_per_op": (self.reallocs_per_op * 100.0).round() / 100.0,
            "bytes_per_op": (self.bytes_per_op * 10.0).round() / 10.0,
        })
    }
}

fn measure_case<F: FnMut() -> Result<()>>(
    name: &str,
    warmup: usize,
    ops: usize,
    mut f: F,
) -> Result<BenchCaseMetrics> {
    for _ in 0..warmup {
        f()?;
    }
    crate::reset_alloc_counters();
    let t0 = Instant::now();
    for _ in 0..ops {
        f()?;
    }
    let elapsed = t0.elapsed();
    let snap: AllocSnapshot = snapshot_allocs();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    let ops_f = ops.max(1) as f64;
    Ok(BenchCaseMetrics {
        name: name.to_owned(),
        ops,
        elapsed_ms,
        us_per_op: (elapsed.as_secs_f64() * 1_000_000.0) / ops_f,
        ops_per_sec: ops_f / elapsed.as_secs_f64().max(1e-9),
        alloc_calls: snap.alloc_calls,
        realloc_calls: snap.realloc_calls,
        alloc_bytes: snap.alloc_bytes,
        peak_live_bytes: snap.peak_live_bytes,
        allocs_per_op: snap.alloc_calls as f64 / ops_f,
        reallocs_per_op: snap.realloc_calls as f64 / ops_f,
        bytes_per_op: snap.alloc_bytes as f64 / ops_f,
    })
}

fn build_realistic_pda_streams(
    num_pdas: usize,
    num_slots: usize,
) -> (
    GetTransactionsForAddressRequestV1,
    Vec<OrientedAccountStream>,
) {
    let wallet = mk_pk(1);
    let progs = [mk_pk(10), mk_pk(11), mk_pk(12), mk_pk(13)];
    let base_slot = 480_000_000u64;

    let mut base_items = Vec::with_capacity(num_slots * 2);
    let mut pda_items: Vec<Vec<AccountTxPosting>> = (0..num_pdas)
        .map(|_| Vec::with_capacity(num_slots / 2))
        .collect();

    // Generate descending streams (matching real query order) across `num_slots` slots:
    // ~65% Single slots, ~25% Inline (2..=6 txs), ~10% Summary (12 txs)
    for s in 0..num_slots {
        let slot = base_slot - (s as u64) * 3;
        let bt = Some(1_760_000_000 - (s as i64) * 2);
        let txs_in_slot = if s % 10 == 0 {
            12
        } else if s % 4 == 0 {
            4
        } else {
            1
        };
        for j in (0..txs_in_slot).rev() {
            let tx_idx = (j as u32) * 17 + ((s as u32) % 31);
            let loc = TxLocator::try_new(slot, tx_idx).unwrap();
            let err = (s + j) % 19 == 0;
            let posting = AccountTxPosting {
                locator: loc,
                err,
                block_time: bt,
            };
            let h = (s * 7 + j * 13) % 10;
            if h < 7 {
                base_items.push(posting);
            }
            // Touch 1..3 PDAs with power-law skew (hottest PDAs at indices 0..3)
            let p1 = (s * 3 + j) % (num_pdas.min(4));
            pda_items[p1].push(posting);
            if h % 3 == 0 && num_pdas > 4 {
                let p2 = 4 + ((s * 5 + j * 11) % (num_pdas - 4));
                pda_items[p2].push(posting);
            }
            if h == 0 && num_pdas > 8 {
                let p3 = (s + j * 3) % num_pdas;
                if p3 != p1 {
                    pda_items[p3].push(posting);
                }
            }
        }
    }

    let mut streams = Vec::with_capacity(num_pdas + 1);
    streams.push(OrientedAccountStream {
        related_meta: None,
        items: base_items,
    });
    for (i, items) in pda_items.into_iter().enumerate() {
        streams.push(OrientedAccountStream {
            related_meta: Some(RelatedAccountMeta {
                address: mk_pk(1000 + i as u32),
                owner_program: progs[i % progs.len()],
                relation_kind: if i % 2 == 0 {
                    RELATION_SPL_TOKEN_ATA
                } else {
                    RELATION_PDA_SEED
                },
            }),
            items,
        });
    }

    let req = GetTransactionsForAddressRequestV1 {
        version: WIRE_VERSION_V1,
        flags: REQ_FLAG_DESCENDING | REQ_FLAG_INCLUDE_STATUS_BITMAP | REQ_FLAG_INCLUDE_BLOCK_TIMES,
        pubkey: wallet,
        pda_scope: PdaScopeV1::All,
        cursor: 0,
        until_cursor: 0,
        max_slots: num_slots as u32,
        max_inline_offsets: 8,
    };
    (req, streams)
}

fn build_megablock_blob(tx_count: usize) -> ArchiveV2HotBlockBlob {
    let mut tx_rows = Vec::with_capacity(tx_count);
    let mut msg_off = 0u32;
    let mut meta_off = 0u32;
    for i in 0..tx_count {
        let msg_len = 180u32;
        let meta_len = if i % 3 == 0 { 96u32 } else { 0u32 };
        let sig_count = if i % 7 == 0 { 2u8 } else { 1u8 };
        tx_rows.push(ArchiveV2HotTxRow {
            tx_index: i as u32,
            flags: 0,
            message_offset: msg_off,
            message_len: msg_len,
            metadata_offset: meta_off,
            metadata_len: meta_len,
            signature_count: sig_count,
            reserved: [0; 3],
        });
        msg_off += msg_len;
        meta_off += meta_len;
    }
    ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 435_956_939,
            parent_slot: 435_956_938,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_760_000_000),
            block_height: Some(410_000_000),
            rewards: None,
        },
        tx_count: tx_count as u32,
        tx_rows,
        message_bytes: vec![0xabu8; msg_off as usize],
        metadata_bytes: vec![0xcdu8; meta_off as usize],
        consensus_block_id: None,
        block_markers: Vec::new(),
    }
}

pub struct HotpathBenchConfig {
    pub suite: String,
    pub iters_scale: usize,
    pub fixture: Option<PathBuf>,
    pub flamegraph_svg: Option<PathBuf>,
    pub folded_out: Option<PathBuf>,
    pub freq: i32,
    pub label: String,
}

pub fn run_hotpaths(cfg: &HotpathBenchConfig) -> Result<()> {
    let scale = cfg.iters_scale.max(1);
    let want = |s: &str| cfg.suite == "all" || cfg.suite == s;

    // Pre-build fixtures BEFORE starting the CPU sampler so setup never pollutes the flamegraph!
    let (pda_req, pda_streams_template) = if want("address_page") || want("address_merge") {
        let (r, s) = build_realistic_pda_streams(24, 1_000);
        (Some(r), Some(s))
    } else {
        (None, None)
    };

    let sample_page: Option<AddressTxPageV1> =
        if let (Some(req), Some(streams)) = (&pda_req, &pda_streams_template) {
            let cloned: Vec<OrientedAccountStream> = streams
                .iter()
                .map(|s| OrientedAccountStream {
                    related_meta: s.related_meta.clone(),
                    items: s.items.clone(),
                })
                .collect();
            Some(merge_streams_into_page(req, true, 1_000, true, cloned)?)
        } else {
            None
        };
    let sample_page_wire: Option<Vec<u8>> = sample_page
        .as_ref()
        .map(|p| p.to_wincode_bytes())
        .transpose()?;

    // Pre-build BZAX01 shard + MemoryAddressTxStore
    let (bzax_mem, bzax_reader, bzax_req, bzax_shard_tmp) = if want("bzax_shard") {
        let wallet = mk_pk(500);
        let prog_a = mk_pk(501);
        let prog_b = mk_pk(502);
        let mut mem = MemoryAddressTxStore::new();
        let num_pdas = 40u32;
        for i in 0..num_pdas {
            // Half the PDAs are old (slots 10_000..=50_000) -> pruned by cursor window!
            let (first_slot, last_slot) = if i < num_pdas / 2 {
                (10_000, 50_000)
            } else {
                (100_000, 200_000)
            };
            mem.register_pda(RegisteredPda {
                wallet,
                pda: mk_pk(2000 + i),
                owner_program: if i % 2 == 0 { prog_a } else { prog_b },
                relation_kind: RELATION_SPL_TOKEN_ATA,
                first_slot,
                last_slot,
            });
        }
        // Populate 6,000 txs across old & recent windows
        for i in 0..6_000u64 {
            let is_recent = i >= 3_000;
            let slot = if is_recent {
                100_000 + (i - 3_000) * 30
            } else {
                10_000 + i * 10
            };
            let loc = TxLocator::try_new(slot, (i % 500) as u32).unwrap();
            let pda_idx = if is_recent {
                (num_pdas / 2) + ((i as u32) % (num_pdas / 2))
            } else {
                (i as u32) % (num_pdas / 2)
            };
            let pda = mk_pk(2000 + pda_idx);
            let accts = if i % 2 == 0 {
                vec![wallet, pda]
            } else {
                vec![pda]
            };
            mem.ingest_tx(loc, i % 17 == 0, Some(1_750_000_000 + i as i64), &accts);
        }
        let shard_path =
            std::env::temp_dir().join(format!("tx-prof-bzax01-{}.shard", std::process::id()));
        mem.write_shard(&shard_path)?;
        let reader = AddressTxShardReader::open(&shard_path)?;
        let req = GetTransactionsForAddressRequestV1 {
            version: WIRE_VERSION_V1,
            flags: REQ_FLAG_DESCENDING
                | REQ_FLAG_INCLUDE_STATUS_BITMAP
                | REQ_FLAG_INCLUDE_BLOCK_TIMES,
            pubkey: wallet,
            pda_scope: PdaScopeV1::All,
            cursor: 0,
            until_cursor: TxLocator::try_new(90_000, 0).unwrap().raw(),
            max_slots: 250,
            max_inline_offsets: 8,
        };
        (Some(mem), Some(reader), Some(req), Some(shard_path))
    } else {
        (None, None, None, None)
    };

    // Pre-build mega-block blob (68,230 txs = epoch 1009 peak!) + 100-locator batch
    let (megablock, batch_locators, slice_indices) = if want("locator_slice") {
        let blob = build_megablock_blob(68_230);
        let mut locs = Vec::with_capacity(100);
        for i in 0..100u32 {
            let slot = 470_987_960 + u64::from(i / 10) * 3;
            let tx_idx = (i % 10) * 37 + 5;
            locs.push(TxLocator::try_new(slot, tx_idx).unwrap());
        }
        let idxs: Vec<u32> = vec![
            0, 5, 42, 128, 1024, 4096, 8192, 16384, 25000, 32768, 45000, 55000, 65535, 65536,
            67000, 68229,
        ];
        (Some(blob), Some(locs), Some(idxs))
    } else {
        (None, None, None)
    };

    // Pre-load real mainnet Compact V2 block fixture
    let (resolver, fixture_slot, fixture_batch_locs, fixture_hot_account) = if want("compact_v2") {
        let fixture_path = cfg.fixture.clone().unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../bench/sample-block/fixtures/block.compact-v2.zst")
        });
        if !fixture_path.exists() {
            bail!(
                "Compact V2 fixture not found at {} (pass --fixture <path>)",
                fixture_path.display()
            );
        }
        let mut r = LocalCompactV2Resolver::new();
        let slot = r
            .add_single_block_zst(&fixture_path)
            .with_context(|| format!("load {}", fixture_path.display()))?;
        let mut store = MemoryAddressTxStore::new();
        let total_txs = r.ingest_single_blocks_into_address_store(&mut store)?;
        let count = total_txs.min(32);
        let step = (total_txs / count.max(1)).max(1);
        let batch: Vec<TxLocator> = (0..count)
            .map(|i| TxLocator::try_new(slot, (i * step) as u32).unwrap())
            .collect();
        // Pick a real account from the first transaction of the fixture (Vote/ComputeBudget/System)
        let first_tx = r
            .resolve_by_locator(
                TxLocator::try_new(slot, 0).unwrap(),
                GetTransactionOptions {
                    encoding: TransactionEncoding::Json,
                    max_supported_transaction_version: Some(1),
                    ..GetTransactionOptions::default()
                },
            )?
            .context("fixture slot has no tx 0")?;
        let acct_b58 = first_tx.transaction["message"]["accountKeys"][0]
            .as_str()
            .context("tx 0 missing accountKeys[0]")?;
        let hot_acct = tx_index::parse_pubkey_bs58(acct_b58).map_err(anyhow::Error::msg)?;
        (Some(r), slot, batch, hot_acct)
    } else {
        (None, 0, Vec::new(), [0u8; 32])
    };

    let merge_ops = 80 * scale;
    let mut merge_pool: Vec<Vec<OrientedAccountStream>> =
        if let Some(template) = pda_streams_template.as_ref() {
            (0..merge_ops + 5)
                .map(|_| {
                    template
                        .iter()
                        .map(|s| OrientedAccountStream {
                            related_meta: s.related_meta.clone(),
                            items: s.items.clone(),
                        })
                        .collect()
                })
                .collect()
        } else {
            Vec::new()
        };

    // Start CPU sampler strictly around benchmark execution
    let sampler = CpuSampler::start(cfg.freq)?;
    let mut results: Vec<BenchCaseMetrics> = Vec::new();

    if want("address_page") || want("address_merge") {
        let req = pda_req.as_ref().unwrap();
        let mut pool_iter = merge_pool.drain(..);
        results.push(measure_case(
            "address_merge_pda_24x1000",
            5,
            merge_ops,
            || {
                let streams = pool_iter.next().unwrap();
                let page = merge_streams_into_page(req, true, 1_000, true, streams)?;
                black_box(page);
                Ok(())
            },
        )?);
    }

    if want("address_page") {
        let page = sample_page.as_ref().unwrap();
        let wire = sample_page_wire.as_ref().unwrap();

        results.push(measure_case(
            "address_page_wincode_encode",
            10,
            600 * scale,
            || {
                let bytes = page.to_wincode_bytes()?;
                black_box(bytes);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "address_page_wincode_decode_entries",
            10,
            300 * scale,
            || {
                let p = AddressTxPageV1::from_wincode_bytes(wire)?;
                let decoded = p.decode_entries().map_err(anyhow::Error::msg)?;
                black_box(decoded);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "address_page_to_json",
            5,
            150 * scale,
            || {
                let val = page.to_json_value().map_err(anyhow::Error::msg)?;
                black_box(val);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "address_page_to_json_bytes",
            5,
            300 * scale,
            || {
                let bytes = page.to_json_bytes().map_err(anyhow::Error::msg)?;
                black_box(bytes);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "address_page_visit_entries",
            10,
            600 * scale,
            || {
                let p = AddressTxPageV1::from_wincode_bytes(wire)?;
                let mut count = 0u64;
                p.visit_entries(|ev| {
                    black_box(&ev);
                    count += 1;
                })
                .map_err(anyhow::Error::msg)?;
                black_box(count);
                Ok(())
            },
        )?);
    }

    if want("bzax_shard") {
        let mem = bzax_mem.as_ref().unwrap();
        let reader = bzax_reader.as_ref().unwrap();
        let req = bzax_req.as_ref().unwrap();

        results.push(measure_case(
            "bzax_shard_query_pda",
            5,
            250 * scale,
            || {
                let page = reader.query_address_page(req)?;
                black_box(page);
                Ok(())
            },
        )?);

        results.push(measure_case("mem_store_query_pda", 5, 250 * scale, || {
            let page = mem.query_address_page(req)?;
            black_box(page);
            Ok(())
        })?);

        let write_path =
            std::env::temp_dir().join(format!("tx-prof-bzax01-write-{}.shard", std::process::id()));
        results.push(measure_case(
            "bzax_shard_write_6000tx",
            2,
            15 * scale,
            || {
                let stats = mem.write_shard(&write_path)?;
                black_box(stats);
                Ok(())
            },
        )?);
        let _ = fs::remove_file(&write_path);
    }

    if want("locator_slice") {
        let blob = megablock.as_ref().unwrap();
        let locs = batch_locators.as_ref().unwrap();
        let idxs = slice_indices.as_ref().unwrap();
        let flags = TX_REQ_FLAG_BASE64_ENCODING | TX_REQ_FLAG_SUPPORT_V1;
        let wreq_bytes = GetTransactionsRequestV1::from_locators(locs, flags)
            .map_err(anyhow::Error::msg)?
            .to_wincode_bytes()?;

        results.push(measure_case(
            "locator_batch_100_encode_plan",
            20,
            4_000 * scale,
            || {
                let req = GetTransactionsRequestV1::from_locators(locs, flags)
                    .map_err(anyhow::Error::msg)?;
                let wire = req.to_wincode_bytes()?;
                let back = GetTransactionsRequestV1::from_wincode_bytes(&wire)?;
                let (_dlocs, plan) = SlotTxBatchPlan::from_wincode_request(&back, 1024)
                    .map_err(anyhow::Error::msg)?;
                black_box(plan);
                Ok(())
            },
        )?);
        black_box(wreq_bytes);

        results.push(measure_case(
            "megablock_68230_slice_16txs",
            10,
            600 * scale,
            || {
                let slices =
                    slice_hot_block_blob(blob, 100_000, idxs).map_err(anyhow::Error::msg)?;
                let specs: Vec<_> = slices
                    .iter()
                    .filter_map(|s| s.as_ref().map(|x| x.spec))
                    .collect();
                let ranges = coalesce_signature_ranges(&specs, 4096, 65536);
                black_box((slices, ranges));
                Ok(())
            },
        )?);
    }

    if want("compact_v2") {
        let r = resolver.as_ref().unwrap();
        let opts_json = GetTransactionOptions {
            encoding: TransactionEncoding::Json,
            max_supported_transaction_version: Some(1),
            ..GetTransactionOptions::default()
        };
        let opts_b64 = GetTransactionOptions {
            encoding: TransactionEncoding::Base64,
            max_supported_transaction_version: Some(1),
            ..GetTransactionOptions::default()
        };

        results.push(measure_case(
            "compact_v2_batch32_json_rpc_value",
            3,
            40 * scale,
            || {
                let hits = r.resolve_batch_by_locators(&fixture_batch_locs, opts_json)?;
                let vals: Vec<Value> = hits
                    .into_iter()
                    .map(|(_, tx)| tx.map(|t| t.into_solana_rpc_value()).unwrap_or(Value::Null))
                    .collect();
                black_box(vals);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "compact_v2_batch32_base64_rpc_value",
            3,
            80 * scale,
            || {
                let hits = r.resolve_batch_by_locators(&fixture_batch_locs, opts_b64)?;
                let vals: Vec<Value> = hits
                    .into_iter()
                    .map(|(_, tx)| tx.map(|t| t.into_solana_rpc_value()).unwrap_or(Value::Null))
                    .collect();
                black_box(vals);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "compact_v2_batch32_json_bytes",
            3,
            80 * scale,
            || {
                let batch =
                    r.resolve_batch_by_locators_json_bytes(&fixture_batch_locs, opts_json)?;
                black_box(batch);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "compact_v2_batch32_base64_json_bytes",
            3,
            100 * scale,
            || {
                let batch =
                    r.resolve_batch_by_locators_json_bytes(&fixture_batch_locs, opts_b64)?;
                black_box(batch);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "compact_v2_slot_for_account",
            2,
            25 * scale,
            || {
                let hits =
                    r.resolve_slot_for_account(fixture_slot, &fixture_hot_account, opts_b64)?;
                black_box(hits);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "compact_v2_ingest_block_to_addr_store",
            2,
            30 * scale,
            || {
                let mut store = MemoryAddressTxStore::new();
                let n = r.ingest_single_blocks_into_address_store(&mut store)?;
                black_box((n, store));
                Ok(())
            },
        )?);
    }

    if want("message_hash") {
        use blockzilla_compact_v2_reader::DomainBlake3Batcher;
        use tx_index::{SOLANA_MESSAGE_HASH_DOMAIN, sha256_message_hash, solana_message_hash};

        // 1,024 synthetic Solana-shaped wire messages (~180..320 bytes, mix of vote/transfer/v0).
        const MSG_BATCH: usize = 1_024;
        let messages: Vec<Vec<u8>> = (0..MSG_BATCH)
            .map(|i| {
                let len = match i % 8 {
                    0..=4 => 180 + (i % 48), // typical vote / simple transfer
                    5..=6 => 240 + (i % 64), // medium token/swap tx
                    _ => 420 + (i % 180),    // larger DeFi v0 tx
                };
                (0..len)
                    .map(|j| ((i.wrapping_mul(31) ^ j.wrapping_mul(17) ^ 0x5a) & 0xff) as u8)
                    .collect()
            })
            .collect();

        results.push(measure_case(
            "message_hash_blake3_single_1024",
            5,
            200 * scale,
            || {
                let mut xor_acc = 0u8;
                for m in &messages {
                    let h = solana_message_hash(black_box(m));
                    xor_acc ^= h[0];
                }
                black_box(xor_acc);
                Ok(())
            },
        )?);

        let mut batcher = DomainBlake3Batcher::new(SOLANA_MESSAGE_HASH_DOMAIN);
        results.push(measure_case(
            "message_hash_blake3_8way_batcher_1024",
            5,
            200 * scale,
            || {
                let mut xor_acc = 0u8;
                batcher.clear_pending();
                for (idx, m) in messages.iter().enumerate() {
                    batcher.push_message_bytes(idx as u32, black_box(m), |_, h| {
                        xor_acc ^= h[0];
                    });
                }
                batcher.flush(|_, h| {
                    xor_acc ^= h[0];
                });
                black_box(xor_acc);
                Ok(())
            },
        )?);

        results.push(measure_case(
            "message_hash_sha256_plain_1024",
            5,
            200 * scale,
            || {
                let mut xor_acc = 0u8;
                for m in &messages {
                    let h = sha256_message_hash(black_box(m));
                    xor_acc ^= h[0];
                }
                black_box(xor_acc);
                Ok(())
            },
        )?);
    }

    let (stacks, total_samples, dropped_samples) = sampler.stop_and_symbolize()?;

    if let Some(p) = bzax_shard_tmp {
        let _ = fs::remove_file(p);
    }

    let title = format!(
        "tx-prof hotpaths [{}] (suite={}, samples={total_samples})",
        cfg.label, cfg.suite
    );
    if let Some(ref svg_path) = cfg.flamegraph_svg {
        write_flamegraph_svg(svg_path, &title, &stacks, total_samples)?;
    }
    if let Some(ref folded_path) = cfg.folded_out {
        write_folded(folded_path, &stacks)?;
    }

    let (top_self, top_inclusive) = crate::summarize_stacks(&stacks, total_samples);
    let results_json: Vec<Value> = results.iter().map(BenchCaseMetrics::to_json).collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "label": cfg.label,
            "suite": cfg.suite,
            "total_samples": total_samples,
            "dropped_samples": dropped_samples,
            "benchmarks": results_json,
            "top_self": top_self,
            "top_inclusive": top_inclusive,
        }))?
    );
    Ok(())
}

fn write_folded(path: &Path, stacks: &[(Vec<String>, usize)]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(File::create(path)?);
    let mut sorted = stacks.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1));
    for (frames, count) in sorted {
        writeln!(w, "{} {}", frames.join(";"), count)?;
    }
    w.flush()?;
    Ok(())
}
