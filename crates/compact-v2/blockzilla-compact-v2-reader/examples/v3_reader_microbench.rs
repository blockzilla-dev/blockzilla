//! Comprehensive Definitive V3 Reader Microbenchmark Suite.
//!
//! Measures wall time, throughput, exact heap allocation count & bytes (via a custom
//! `CountingAlloc` wrapping `std::alloc::System`), Linux `getrusage` minor/major page faults,
//! voluntary/involuntary context switches, and peak RSS (`VmHWM`) across all hot reader paths:
//!
//!   1. `frame0_filter_*`: BZF003 sidecar (`frame0.zstd`) & inline Frame-0 filtering (1t & Nt)
//!      - rare wallet (1 key), multi-wallet (16 keys), program ID filter
//!   2. `scan_v3_account_txs_*` & `scan_v3_filtered_txs_*`: end-to-end parallel wallet/program scans
//!      (sparse & dense, with/without token balances & primary signatures)
//!   3. `read_block_*`: sequential & parallel block decoding (`Full`, `StateWithoutTrace`,
//!      `LedgerOnly`, `read_block_with_signatures`, surgical 64B `read_single_signature_by_row`,
//!      and zero-materialization `count_v3_block_with_scratch` F0..F3)
//!   4. `registry_mmap_*`: random 2M-key `MmapPubkeyRegistry` gathers (`resolve_ids_batch_into`
//!      & `resolve_id`) exposing TLB / `MADV_HUGEPAGE` and prefetch effects
//!   5. `source_local_mt_*`: multi-thread `PinnedLocalRangeSource` 64B range reads across shards
//!      exposing counter false-sharing & file-lookup overhead
//!
//! Usage:
//!   v3_reader_microbench <epoch_dir> <epoch_num> [workers] [block_sample_count]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V3_SLOT_OFFSETS_FILE, FRAME0_SIDECAR_DATA, V3Frame0BlockFilter, V3KeySource,
    V3TxAccountScanMode, V3TxAccountScanScratch, V6DecodeScratch, V6DirectCursor,
    V6DirectCursorMode, V6F1aScanScratch, archive_v3_blocks_file_name, count_v3_block_with_scratch,
    decode_v3_frame0_with_context, decode_v6_frame0, find_v6_f1a_matching_txs,
    split_v6_frame_c_compressed,
    v2::wire_decode::{MessageScratch, MetaScratch},
};
use blockzilla_compact_v2_reader::{
    ArchiveIdentity, ArchiveReader, HashVerification, MmapPubkeyRegistry, OpenOptions, V3FrameMode,
    archive::{
        CompactV2Archive, CompactV2LocalDescriptor, V3AccountTxScanOptions, V3TransactionMatchKind,
    },
};
use blockzilla_source::RangeSource;
use blockzilla_source_local::PinnedLocalRangeSource;

struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[derive(Clone, Copy, Default)]
struct RusageSnap {
    minflt: i64,
    majflt: i64,
    nvcsw: i64,
    nivcsw: i64,
    user_us: i64,
    sys_us: i64,
    maxrss_kb: i64,
}

#[cfg(unix)]
fn snap_rusage() -> RusageSnap {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return RusageSnap::default();
    }
    let ru = unsafe { ru.assume_init() };
    RusageSnap {
        minflt: ru.ru_minflt as i64,
        majflt: ru.ru_majflt as i64,
        nvcsw: ru.ru_nvcsw as i64,
        nivcsw: ru.ru_nivcsw as i64,
        user_us: (ru.ru_utime.tv_sec as i64) * 1_000_000 + (ru.ru_utime.tv_usec as i64),
        sys_us: (ru.ru_stime.tv_sec as i64) * 1_000_000 + (ru.ru_stime.tv_usec as i64),
        maxrss_kb: ru.ru_maxrss as i64,
    }
}

#[cfg(not(unix))]
fn snap_rusage() -> RusageSnap {
    RusageSnap::default()
}

struct BenchSnap {
    t0: Instant,
    allocs: u64,
    reallocs: u64,
    bytes: u64,
    ru: RusageSnap,
}

impl BenchSnap {
    fn start() -> Self {
        Self {
            t0: Instant::now(),
            allocs: ALLOC_COUNT.load(Ordering::Relaxed),
            reallocs: REALLOC_COUNT.load(Ordering::Relaxed),
            bytes: ALLOC_BYTES.load(Ordering::Relaxed),
            ru: snap_rusage(),
        }
    }

    fn report(&self, name: &str, units: u64, unit_label: &str, extra: &str) -> Duration {
        let elapsed = self.t0.elapsed();
        let secs = elapsed.as_secs_f64().max(1e-9);
        let allocs = ALLOC_COUNT
            .load(Ordering::Relaxed)
            .saturating_sub(self.allocs);
        let reallocs = REALLOC_COUNT
            .load(Ordering::Relaxed)
            .saturating_sub(self.reallocs);
        let bytes = ALLOC_BYTES
            .load(Ordering::Relaxed)
            .saturating_sub(self.bytes);
        let ru1 = snap_rusage();
        let minflt = ru1.minflt - self.ru.minflt;
        let majflt = ru1.majflt - self.ru.majflt;
        let nvcsw = ru1.nvcsw - self.ru.nvcsw;
        let nivcsw = ru1.nivcsw - self.ru.nivcsw;
        let user_ms = (ru1.user_us - self.ru.user_us) as f64 / 1000.0;
        let sys_ms = (ru1.sys_us - self.ru.sys_us) as f64 / 1000.0;
        let rate = units as f64 / secs;
        println!(
            "{name:<34} | {:7.1} ms | {:10.1} {unit_label}/s | allocs={:<9} reallocs={:<7} alloc_mib={:7.1} | minflt={:<7} majflt={:<4} csw={}/{} | usr={:.0}ms sys={:.0}ms | {extra}",
            elapsed.as_secs_f64() * 1000.0,
            rate,
            allocs,
            reallocs,
            bytes as f64 / (1024.0 * 1024.0),
            minflt,
            majflt,
            nvcsw,
            nivcsw,
            user_ms,
            sys_ms,
        );
        elapsed
    }
}

fn open_raw_reader(
    dir: &Path,
    epoch: u64,
    first_slot: u64,
    mmap_reads: bool,
) -> ArchiveReader<PinnedLocalRangeSource> {
    let mut allowlist: Vec<String> = Vec::new();
    for o in blockzilla_compact_v2_reader::COMPACT_V2_REQUIRED_OBJECTS {
        allowlist.push((*o).to_string());
    }
    for o in blockzilla_compact_v2_reader::COMPACT_V2_OPTIONAL_OBJECTS {
        if !allowlist.iter().any(|x| x == o) {
            allowlist.push((*o).to_string());
        }
    }
    // Discover all blocks-NNN.zstd shards present in `dir`.
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut shards: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("blocks-") && n.ends_with(".zstd"))
            .collect();
        shards.sort();
        for s in shards {
            if !allowlist.iter().any(|x| x == &s) {
                allowlist.push(s);
            }
        }
    }
    let refs: Vec<&str> = allowlist.iter().map(|s| s.as_str()).collect();
    let pinned = PinnedLocalRangeSource::new_anchored(dir, &refs)
        .expect("pin local source")
        .with_mmap_reads(mmap_reads);
    ArchiveReader::open_pinned(
        pinned,
        ArchiveIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch,
            generation_id: format!("bench-e{epoch}"),
            first_slot,
            slots_per_epoch: 432_000,
        },
        OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            epoch_first_slot: Some(first_slot),
            ..OpenOptions::default()
        },
    )
    .expect("open ArchiveReader")
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let mmap_reads = raw_args.iter().any(|a| a == "--mmap");
    let args: Vec<String> = raw_args.into_iter().filter(|a| a != "--mmap").collect();
    if args.len() < 3 {
        eprintln!(
            "Usage: {} <epoch_dir> <epoch_num> [workers=8] [block_sample=2000] [--mmap]",
            args[0]
        );
        std::process::exit(2);
    }
    let dir = PathBuf::from(&args[1]);
    let epoch: u64 = args[2].parse().expect("epoch");
    let workers: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(8);
    let block_sample: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let first_slot = epoch * 432_000;

    let open_snap = BenchSnap::start();
    let reader = Arc::new(open_raw_reader(&dir, epoch, first_slot, mmap_reads));
    let local_desc = CompactV2LocalDescriptor::mainnet(epoch, &format!("bench-e{epoch}")).unwrap();
    let archive = if mmap_reads {
        CompactV2Archive::open_local_with_mmap(&dir, local_desc, workers)
    } else {
        CompactV2Archive::open_local(&dir, local_desc)
    }
    .expect("open CompactV2Archive");
    open_snap.report(
        "0. open_reader+archive",
        1,
        "op",
        &format!(
            "def_v3={} mmap={} blocks={} reg_entries={} has_f0_sidecar={}",
            reader.is_definitive_v3(),
            mmap_reads,
            reader.index().rows.len(),
            reader.registry_entries(),
            reader
                .source()
                .size(FRAME0_SIDECAR_DATA)
                .ok()
                .flatten()
                .is_some(),
        ),
    );

    let total_rows = reader.index().rows.len();
    let sample_n = block_sample.min(total_rows);
    let mid_start = (total_rows / 2).min(total_rows.saturating_sub(sample_n));
    let sample_range = mid_start..(mid_start + sample_n);
    let is_v6 = reader
        .slot_offsets_v3()
        .is_some_and(|s| s.header.frame0_v6());

    if let Some(si) = reader.slot_offsets_v3()
        && si.header.is_v4()
    {
        let (
            mut sum_f0,
            mut sum_f1a,
            mut sum_f2,
            mut sum_f1b,
            mut sum_f3,
            mut sum_msigs,
            mut sum_c,
            mut vote_blocks,
            mut cons_blocks,
        ) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for e in &si.entries {
            sum_f0 += u64::from(e.row.f0_len);
            sum_f1a += u64::from(e.row.f1a_len);
            sum_f2 += u64::from(e.row.f2_len);
            sum_f1b += u64::from(e.row.f1b_len);
            sum_f3 += u64::from(e.row.f3_len);
            sum_msigs += e.row.main_sigs_bytes_for(&si.header);
            sum_c += u64::from(e.row.c_len);
            if e.row.has_vote_lane_v4() {
                vote_blocks += 1;
            }
            if e.row.has_consensus_meta_v4() {
                cons_blocks += 1;
            }
        }
        let total_b = sum_f0 + sum_f1a + sum_f2 + sum_f1b + sum_f3 + sum_msigs + sum_c;
        let f_total = total_b.max(1) as f64;
        let main_end = sum_f0 + sum_f1a + sum_f2 + sum_f1b + sum_f3 + sum_msigs;
        let state_pfx = sum_f0 + sum_f1a + sum_f2;
        let acct_pfx = sum_f0 + sum_f1a;
        println!(
            "# V6_SIZES epoch={epoch} blocks={} shards={} vote_blocks={vote_blocks} cons_blocks={cons_blocks} total_B={total_b} ({:.4} GiB)",
            si.entries.len(),
            si.header.shard_count,
            total_b as f64 / (1024.0 * 1024.0 * 1024.0),
        );
        println!(
            "# V6_FRAMES F0={sum_f0} ({:.2}%) F1a={sum_f1a} ({:.2}%) F2={sum_f2} ({:.2}%) F1b={sum_f1b} ({:.2}%) F3={sum_f3} ({:.2}%) main_sigs={sum_msigs} ({:.2}%) C={sum_c} ({:.2}%)",
            sum_f0 as f64 * 100.0 / f_total,
            sum_f1a as f64 * 100.0 / f_total,
            sum_f2 as f64 * 100.0 / f_total,
            sum_f1b as f64 * 100.0 / f_total,
            sum_f3 as f64 * 100.0 / f_total,
            sum_msigs as f64 * 100.0 / f_total,
            sum_c as f64 * 100.0 / f_total,
        );
        println!(
            "# V6_PREFIXES F0+F1a={acct_pfx} ({:.2}%) F0+F1a+F2={state_pfx} ({:.2}%) votes=false={main_end} ({:.2}%)",
            acct_pfx as f64 * 100.0 / f_total,
            state_pfx as f64 * 100.0 / f_total,
            main_end as f64 * 100.0 / f_total,
        );
    }

    // Pick deterministic real target pubkeys/programs from mid_start block's Frame 0!
    let (sample_pks, sample_progs): (Vec<u32>, Vec<u32>) = if is_v6 {
        let f0 = reader
            .read_v3_frame0_v6(mid_start)
            .expect("read sample v6 frame0")
            .expect("v6 frame0");
        let progs: Vec<u32> = f0
            .main_program_lids
            .iter()
            .filter_map(|&lid| {
                f0.main_pubkey_ids
                    .get(lid.saturating_sub(1) as usize)
                    .copied()
            })
            .collect();
        (f0.main_pubkey_ids, progs)
    } else {
        let f0 = reader
            .read_v3_frame0(mid_start)
            .expect("read sample frame0")
            .expect("v3 frame0");
        (f0.block_pubkey_ids, f0.block_program_ids)
    };
    let reg_entries = reader.registry_entries();
    let reg_path = dir.join("registry.bin");
    let reg_mmap = MmapPubkeyRegistry::open(&reg_path, reg_entries).expect("mmap registry.bin");

    // Pick:
    // - rare_id: high ID near end of epoch (appears in very few blocks)
    // - medium_id: ID from middle of sample Frame 0 (typically 100..5000 blocks)
    // - active_prog_id: a real program ID from sample Frame 0 (appears in many blocks)
    let rare_id = (reg_entries.saturating_sub(17)).max(1);
    let medium_id = *sample_pks.get(sample_pks.len() * 3 / 4).unwrap_or(&1);
    let active_prog_id = *sample_progs.get(sample_progs.len() / 2).unwrap_or(&1);
    let multi_16_ids: Vec<u32> = (0..16)
        .map(|i| reg_entries.saturating_sub(100 + i * 731).max(1))
        .collect();
    let multi_8_keys: Vec<[u8; 32]> = (0..8)
        .filter_map(|i| {
            let idx = (sample_pks.len() * (i + 1) / 9).min(sample_pks.len().saturating_sub(1));
            let id = *sample_pks.get(idx)?;
            reg_mmap.resolve_id(id).copied()
        })
        .collect();
    let rare_key = *reg_mmap.resolve_id(rare_id).expect("rare key");
    let medium_key = *reg_mmap.resolve_id(medium_id).expect("medium key");
    let _active_prog_key = *reg_mmap.resolve_id(active_prog_id).expect("prog key");

    println!(
        "# epoch={epoch} total_rows={total_rows} workers={workers} sample_range={}..{} rare_id={rare_id} medium_id={medium_id} prog_id={active_prog_id}",
        sample_range.start, sample_range.end
    );

    // =========================================================================
    // 1. FRAME-0 FILTERING (BZF003 sidecar + inline blocks-NNN.zstd)
    // =========================================================================
    let f0_rare = V3Frame0BlockFilter::for_pubkeys([rare_id], []);
    let f0_multi16 = V3Frame0BlockFilter::for_pubkeys(multi_16_ids.iter().copied(), []);
    let f0_prog = V3Frame0BlockFilter::for_programs([active_prog_id], []);

    {
        let s = BenchSnap::start();
        let hits = reader
            .filter_matching_v3_rows(0..total_rows, &f0_rare)
            .unwrap();
        s.report(
            "1a. f0_sidecar_rare_1t",
            total_rows as u64,
            "blk",
            &format!("hits={}", hits.len()),
        );
    }
    {
        let s = BenchSnap::start();
        let hits = reader
            .filter_matching_v3_rows_parallel(0..total_rows, &f0_rare, workers)
            .unwrap();
        s.report(
            &format!("1b. f0_sidecar_rare_{workers}t"),
            total_rows as u64,
            "blk",
            &format!("hits={}", hits.len()),
        );
    }
    {
        let s = BenchSnap::start();
        let hits = reader
            .filter_matching_v3_rows_parallel(0..total_rows, &f0_multi16, workers)
            .unwrap();
        s.report(
            &format!("1c. f0_sidecar_multi16_{workers}t"),
            total_rows as u64,
            "blk",
            &format!("hits={}", hits.len()),
        );
    }
    {
        let s = BenchSnap::start();
        let hits = reader
            .filter_matching_v3_rows_parallel(0..total_rows, &f0_prog, workers)
            .unwrap();
        s.report(
            &format!("1d. f0_sidecar_prog_{workers}t"),
            total_rows as u64,
            "blk",
            &format!("hits={}", hits.len()),
        );
    }
    {
        // Inline Frame 0 read over sample_n * 4 blocks (no sidecar).
        let inline_n = (sample_n * 4).min(total_rows - mid_start);
        let s = BenchSnap::start();
        let mut hits = 0u64;
        for row in mid_start..(mid_start + inline_n) {
            if is_v6 {
                if let Some(f0) = reader.read_v3_frame0_v6(row).unwrap()
                    && (f0.main_pubkey_ids.binary_search(&rare_id).is_ok()
                        || f0.vote_only_pubkey_ids.binary_search(&rare_id).is_ok())
                {
                    hits += 1;
                }
            } else if let Some(f0) = reader.read_v3_frame0(row).unwrap()
                && f0_rare.matches(&f0)
            {
                hits += 1;
            }
        }
        s.report(
            "1e. f0_inline_read_1t",
            inline_n as u64,
            "blk",
            &format!("hits={hits}"),
        );
    }

    // =========================================================================
    // 2. END-TO-END ACCOUNT-TX & FILTERED-TX SCANS
    // =========================================================================
    {
        let s = BenchSnap::start();
        let mut hits = 0u64;
        let st = archive
            .scan_v3_account_txs(
                &[rare_key],
                None,
                V3AccountTxScanOptions {
                    include_token_balances: true,
                    include_primary_signatures: true,
                    workers,
                },
                |_| {
                    hits += 1;
                    Ok(())
                },
            )
            .unwrap();
        s.report(
            &format!("2a. acct_txs_rare_full_{workers}t"),
            total_rows as u64,
            "blk",
            &format!(
                "decoded={} hits={} f0_ms={:.1} dec_ms={:.1}",
                st.blocks_decoded,
                hits,
                st.frame0_filter_elapsed.as_secs_f64() * 1000.0,
                st.decode_elapsed.as_secs_f64() * 1000.0,
            ),
        );
    }
    {
        // Dense multi-block range scan (forces multiple parallel chunks -> exposes thread-spawn & mutex churn!)
        let dense_n = (sample_n * 2).min(total_rows - mid_start);
        let scan_range = blockzilla_compact_v2_reader::archive::ScanRange {
            first_block: mid_start as u32,
            block_count: std::num::NonZeroU32::new(dense_n as u32).unwrap(),
        };
        let s = BenchSnap::start();
        let mut hits = 0u64;
        let st = archive
            .scan_v3_account_txs(
                &[medium_key],
                Some(scan_range),
                V3AccountTxScanOptions {
                    include_token_balances: false,
                    include_primary_signatures: true,
                    workers,
                },
                |_| {
                    hits += 1;
                    Ok(())
                },
            )
            .unwrap();
        s.report(
            &format!("2b. acct_txs_dense_1key_{workers}t"),
            st.blocks_decoded.max(1),
            "decblk",
            &format!(
                "range={dense_n} decoded={} hits={} dec_ms={:.1}",
                st.blocks_decoded,
                hits,
                st.decode_elapsed.as_secs_f64() * 1000.0,
            ),
        );
    }
    {
        let dense_n = sample_n.min(total_rows - mid_start);
        let scan_range = blockzilla_compact_v2_reader::archive::ScanRange {
            first_block: mid_start as u32,
            block_count: std::num::NonZeroU32::new(dense_n as u32).unwrap(),
        };
        let s = BenchSnap::start();
        let mut hits = 0u64;
        let st = archive
            .scan_v3_account_txs(
                &multi_8_keys,
                Some(scan_range),
                V3AccountTxScanOptions {
                    include_token_balances: true,
                    include_primary_signatures: false,
                    workers,
                },
                |_| {
                    hits += 1;
                    Ok(())
                },
            )
            .unwrap();
        s.report(
            &format!("2c. acct_txs_dense_8key_tok_{workers}t"),
            st.blocks_decoded.max(1),
            "decblk",
            &format!(
                "range={dense_n} decoded={} hits={} dec_ms={:.1}",
                st.blocks_decoded,
                hits,
                st.decode_elapsed.as_secs_f64() * 1000.0,
            ),
        );
    }
    {
        let dense_n = sample_n.min(total_rows - mid_start);
        let scan_range = blockzilla_compact_v2_reader::archive::ScanRange {
            first_block: mid_start as u32,
            block_count: std::num::NonZeroU32::new(dense_n as u32).unwrap(),
        };
        let s = BenchSnap::start();
        let mut hits = 0u64;
        let st = archive
            .scan_v3_filtered_transactions(
                V3TransactionMatchKind::RequiredSigner,
                medium_key,
                Some(scan_range),
                workers,
                |_| {
                    hits += 1;
                    Ok(())
                },
            )
            .unwrap();
        s.report(
            &format!("2d. filtered_txs_signer_{workers}t"),
            st.blocks_decoded.max(1),
            "decblk",
            &format!(
                "range={dense_n} decoded={} hits={} dec_ms={:.1}",
                st.blocks_decoded,
                hits,
                st.decode_elapsed.as_secs_f64() * 1000.0,
            ),
        );
    }

    // =========================================================================
    // 3. BLOCK DECODE PATHS (Full, StateWithoutTrace, LedgerOnly, Count, Sigs)
    // =========================================================================
    let decode_n = sample_n.min(1000);
    let dec_rows: Vec<usize> = (mid_start..(mid_start + decode_n)).collect();

    // 3a. Single-thread read_block (Full F0..F3)
    {
        let s = BenchSnap::start();
        let mut txs = 0u64;
        for &r in &dec_rows {
            let b = reader.read_block(r).unwrap();
            txs += u64::from(b.block.tx_count);
        }
        s.report(
            "3a. read_block_full_1t",
            txs,
            "tx",
            &format!("blocks={decode_n}"),
        );
    }
    // 3b. Multi-thread read_block (Full F0..F3)
    {
        let s = BenchSnap::start();
        let next = AtomicU64::new(0);
        let txs = AtomicU64::new(0);
        thread::scope(|sc| {
            for _ in 0..workers {
                let reader = &reader;
                let dec_rows = &dec_rows;
                let next = &next;
                let txs = &txs;
                sc.spawn(move || {
                    let mut local_txs = 0u64;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= dec_rows.len() {
                            break;
                        }
                        let b = reader.read_block(dec_rows[i]).unwrap();
                        local_txs += u64::from(b.block.tx_count);
                    }
                    txs.fetch_add(local_txs, Ordering::Relaxed);
                });
            }
        });
        s.report(
            &format!("3b. read_block_full_{workers}t"),
            txs.load(Ordering::Relaxed),
            "tx",
            &format!("blocks={decode_n}"),
        );
    }
    // 3c. Multi-thread read_block_frames(StateWithoutTrace)
    {
        let s = BenchSnap::start();
        let next = AtomicU64::new(0);
        let txs = AtomicU64::new(0);
        thread::scope(|sc| {
            for _ in 0..workers {
                let reader = &reader;
                let dec_rows = &dec_rows;
                let next = &next;
                let txs = &txs;
                sc.spawn(move || {
                    let mut local_txs = 0u64;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= dec_rows.len() {
                            break;
                        }
                        let b = reader
                            .read_block_frames(dec_rows[i], V3FrameMode::StateWithoutTrace)
                            .unwrap();
                        local_txs += u64::from(b.block.tx_count);
                    }
                    txs.fetch_add(local_txs, Ordering::Relaxed);
                });
            }
        });
        s.report(
            &format!("3c. read_block_state_{workers}t"),
            txs.load(Ordering::Relaxed),
            "tx",
            &format!("blocks={decode_n}"),
        );
    }
    // 3d. Multi-thread read_block_frames(LedgerOnly)
    {
        let s = BenchSnap::start();
        let next = AtomicU64::new(0);
        let txs = AtomicU64::new(0);
        thread::scope(|sc| {
            for _ in 0..workers {
                let reader = &reader;
                let dec_rows = &dec_rows;
                let next = &next;
                let txs = &txs;
                sc.spawn(move || {
                    let mut local_txs = 0u64;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= dec_rows.len() {
                            break;
                        }
                        let b = reader
                            .read_block_frames(dec_rows[i], V3FrameMode::LedgerOnly)
                            .unwrap();
                        local_txs += u64::from(b.block.tx_count);
                    }
                    txs.fetch_add(local_txs, Ordering::Relaxed);
                });
            }
        });
        s.report(
            &format!("3d. read_block_ledger_{workers}t"),
            txs.load(Ordering::Relaxed),
            "tx",
            &format!("blocks={decode_n}"),
        );
    }
    // 3e. Multi-thread visit_v3/v6_block_tx_accounts (AccountsOnly / F1a SoA)
    {
        let s = BenchSnap::start();
        let next = AtomicU64::new(0);
        let txs = AtomicU64::new(0);
        thread::scope(|sc| {
            for _ in 0..workers {
                let reader = &reader;
                let dec_rows = &dec_rows;
                let next = &next;
                let txs = &txs;
                sc.spawn(move || {
                    let mut local_txs = 0u64;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= dec_rows.len() {
                            break;
                        }
                        if is_v6 {
                            let _ = reader
                                .visit_v6_block_tx_accounts(
                                    dec_rows[i],
                                    |_f0, _tx| {
                                        local_txs += 1;
                                        Ok(())
                                    },
                                    |_| (),
                                )
                                .unwrap();
                        } else {
                            let _ = reader
                                .visit_v3_block_tx_accounts(
                                    dec_rows[i],
                                    V3TxAccountScanMode::AccountsOnly,
                                    true,
                                    |_f0, _tx| {
                                        local_txs += 1;
                                        Ok(())
                                    },
                                )
                                .unwrap();
                        }
                    }
                    txs.fetch_add(local_txs, Ordering::Relaxed);
                });
            }
        });
        s.report(
            &format!("3e. visit_tx_accounts_{workers}t"),
            txs.load(Ordering::Relaxed).max(1),
            "tx",
            &format!("blocks={decode_n}"),
        );
    }
    // 3v. BZV3 v6 Exclusive Fast Paths (`votes=false`, `mode=consensus`, Two-Stage `F0->F1a` Account Filter)
    if is_v6 {
        // 3v1. Multi-thread read_block_without_votes (drops 100% of Frame C + vote sigs!)
        {
            let s = BenchSnap::start();
            let next = AtomicU64::new(0);
            let txs = AtomicU64::new(0);
            thread::scope(|sc| {
                for _ in 0..workers {
                    let reader = &reader;
                    let dec_rows = &dec_rows;
                    let next = &next;
                    let txs = &txs;
                    sc.spawn(move || {
                        let mut local_txs = 0u64;
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                            if i >= dec_rows.len() {
                                break;
                            }
                            let b = reader.read_block_without_votes(dec_rows[i]).unwrap();
                            local_txs += u64::from(b.block.tx_count);
                        }
                        txs.fetch_add(local_txs, Ordering::Relaxed);
                    });
                }
            });
            s.report(
                &format!("3v1. read_block_novotes_{workers}t"),
                txs.load(Ordering::Relaxed).max(1),
                "tx",
                &format!("blocks={decode_n}"),
            );
        }
        // 3v2. Multi-thread read_block_consensus_only (Frame C only, 0 F0/registry decode!)
        {
            let s = BenchSnap::start();
            let next = AtomicU64::new(0);
            let with_meta = AtomicU64::new(0);
            thread::scope(|sc| {
                for _ in 0..workers {
                    let reader = &reader;
                    let dec_rows = &dec_rows;
                    let next = &next;
                    let with_meta = &with_meta;
                    sc.spawn(move || {
                        let mut local = 0u64;
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                            if i >= dec_rows.len() {
                                break;
                            }
                            if reader
                                .read_block_consensus_only(dec_rows[i])
                                .unwrap()
                                .is_some()
                            {
                                local += 1;
                            }
                        }
                        with_meta.fetch_add(local, Ordering::Relaxed);
                    });
                }
            });
            s.report(
                &format!("3v2. read_consensus_only_{workers}t"),
                decode_n as u64,
                "blk",
                &format!("with_c={}", with_meta.load(Ordering::Relaxed)),
            );
        }
        // 3v3..3v5. Two-Stage `find_v6_block_matching_txs` (`F0 -> F1a SoA` across `sample_n` blocks)
        let filter_rows: Vec<usize> = sample_range.clone().collect();
        for (label, inc_votes, ex_fail) in [
            ("3v3. v6_find_1key_nv", false, false),
            ("3v4. v6_find_1key_votes", true, false),
            ("3v5. v6_find_1key_nofail", false, true),
        ] {
            let s = BenchSnap::start();
            let next = AtomicU64::new(0);
            let hits = AtomicU64::new(0);
            thread::scope(|sc| {
                for _ in 0..workers {
                    let reader = &reader;
                    let filter_rows = &filter_rows;
                    let next = &next;
                    let hits = &hits;
                    sc.spawn(move || {
                        let mut local_hits = 0u64;
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                            if i >= filter_rows.len() {
                                break;
                            }
                            let m = reader
                                .find_v6_block_matching_txs(
                                    filter_rows[i],
                                    &[medium_id],
                                    inc_votes,
                                    ex_fail,
                                )
                                .unwrap();
                            local_hits += m.len() as u64;
                        }
                        hits.fetch_add(local_hits, Ordering::Relaxed);
                    });
                }
            });
            s.report(
                &format!("{label}_{workers}t"),
                filter_rows.len() as u64,
                "blk",
                &format!("tx_hits={}", hits.load(Ordering::Relaxed)),
            );
        }
    }

    // 3f. Pure in-memory decode ceiling (zero-IO pure V3/V6 codec CPU + BMI2!)
    if is_v6 {
        let pure_n = decode_n.min(256);
        let slot_index = reader.slot_offsets_v3().expect("definitive v3");
        struct PreV6Block {
            f0: Vec<u8>,
            f0_dec: blockzilla_archive_v2::ArchiveV3Frame0V6,
            f1a: Vec<u8>,
            f2: Vec<u8>,
            f1b: Vec<u8>,
            f3: Vec<u8>,
            fc: Vec<u8>,
            rewards_kind: u8,
            tx_keys: Vec<[u8; 32]>,
            target_lid: u32,
        }
        let mut pre_blocks: Vec<PreV6Block> = Vec::with_capacity(pure_n);
        let mut dec = zstd::bulk::Decompressor::new().unwrap();
        let dec_opt = |dec: &mut zstd::bulk::Decompressor<'_>, s: &[u8]| -> Vec<u8> {
            if s.is_empty() {
                Vec::new()
            } else {
                dec.decompress(s, 64 * 1024 * 1024).unwrap()
            }
        };
        for &r in &dec_rows[..pure_n] {
            let entry = &slot_index.entries[r];
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let span_len = entry.row.compressed_len_for(&slot_index.header).unwrap() as usize;
            let raw = reader
                .source()
                .read_range(&obj, entry.row.byte_offset(&slot_index.header), span_len)
                .unwrap();
            let mut off = 0usize;
            let f0 = dec_opt(&mut dec, &raw[off..off + entry.row.f0_len as usize]);
            off += entry.row.f0_len as usize;
            let f1a = dec_opt(&mut dec, &raw[off..off + entry.row.f1a_len as usize]);
            off += entry.row.f1a_len as usize;
            let f2 = dec_opt(&mut dec, &raw[off..off + entry.row.f2_len as usize]);
            off += entry.row.f2_len as usize;
            let f1b = dec_opt(&mut dec, &raw[off..off + entry.row.f1b_len as usize]);
            off += entry.row.f1b_len as usize;
            let f3 = dec_opt(&mut dec, &raw[off..off + entry.row.f3_len as usize]);
            off += entry.row.f3_len as usize;
            off += entry.row.main_sigs_bytes_for(&slot_index.header) as usize;
            let f0_dec = decode_v6_frame0(&f0, Some(entry.slot)).unwrap();
            let fc = if entry.row.c_len > 0 {
                let (c_zstd, _) = split_v6_frame_c_compressed(
                    &raw[off..off + entry.row.c_len as usize],
                    f0_dec.vote_sig_total(),
                )
                .unwrap();
                dec_opt(&mut dec, c_zstd)
            } else {
                Vec::new()
            };
            let mut tx_keys = Vec::with_capacity(f0_dec.tx_pubkey_count());
            for &id in f0_dec
                .main_pubkey_ids
                .iter()
                .chain(f0_dec.vote_only_pubkey_ids.iter())
            {
                tx_keys.push(*reg_mmap.resolve_id(id).unwrap());
            }
            let target_lid = f0_dec
                .main_pubkey_ids
                .binary_search(&medium_id)
                .map(|i| (i + 1) as u32)
                .unwrap_or(1);
            pre_blocks.push(PreV6Block {
                f0,
                f0_dec,
                f1a,
                f2,
                f1b,
                f3,
                fc,
                rewards_kind: entry.row.rewards_kind,
                tx_keys,
                target_lid,
            });
        }
        // 3f1. Pure Stage-2 F1a SoA account filter CPU ceiling
        {
            let s = BenchSnap::start();
            let mut scan_s = V6F1aScanScratch::default();
            let mut hits_buf = Vec::new();
            let mut total_txs = 0u64;
            let mut total_hits = 0u64;
            for _ in 0..4 {
                for b in &pre_blocks {
                    let f0 = decode_v6_frame0(&b.f0, None).unwrap();
                    total_txs += u64::from(f0.main_tx_count);
                    find_v6_f1a_matching_txs(
                        &f0,
                        &b.f1a,
                        &[b.target_lid],
                        false,
                        &mut scan_s,
                        &mut hits_buf,
                    )
                    .unwrap();
                    total_hits += hits_buf.len() as u64;
                }
            }
            s.report(
                "3f1. pure_v6_f1a_soa_filter_1t",
                total_txs.max(1),
                "tx",
                &format!("blocks={} hits={total_hits}", pure_n * 4),
            );
        }
        // 3f2. Pure V6DirectCursor StateOnly (F0+F1a+F2, skips F1b/F3/C & O(1) reward skip!)
        {
            let s = BenchSnap::start();
            let mut v6_s = V6DecodeScratch::default();
            let mut msg_s = MessageScratch::default();
            let mut meta_s = MetaScratch::default();
            let mut total_txs = 0u64;
            let mut total_fees = 0u64;
            for _ in 0..4 {
                for b in &pre_blocks {
                    let (mut cur, _rstream) = V6DirectCursor::open(
                        &b.f0_dec,
                        b.rewards_kind,
                        V6DirectCursorMode::StateOnly,
                        &b.f1a,
                        Some(&b.f2),
                        None,
                        None,
                        None,
                        None,
                        &mut v6_s,
                    )
                    .unwrap();
                    while let Some(_tm) = cur.next_tx_into(&mut msg_s, &mut meta_s).unwrap() {
                        total_txs += 1;
                        total_fees = total_fees.wrapping_add(meta_s.fee);
                    }
                }
            }
            std::hint::black_box(total_fees);
            s.report(
                "3f2. pure_v6_cursor_state_1t",
                total_txs.max(1),
                "tx",
                &format!("blocks={}", pure_n * 4),
            );
        }
        // 3f3. Pure V6DirectCursor Full (F0..F3 + C)
        {
            let s = BenchSnap::start();
            let mut v6_s = V6DecodeScratch::default();
            let mut msg_s = MessageScratch::default();
            let mut meta_s = MetaScratch::default();
            let mut total_txs = 0u64;
            let mut total_ix = 0u64;
            for _ in 0..4 {
                for b in &pre_blocks {
                    let (mut cur, _rstream) = V6DirectCursor::open(
                        &b.f0_dec,
                        b.rewards_kind,
                        V6DirectCursorMode::Full,
                        &b.f1a,
                        Some(&b.f2),
                        Some(&b.f1b),
                        Some(&b.f3),
                        (!b.fc.is_empty()).then_some(b.fc.as_slice()),
                        Some(V3KeySource::Frame0Resolved(&b.tx_keys)),
                        &mut v6_s,
                    )
                    .unwrap();
                    while let Some(_tm) = cur.next_tx_into(&mut msg_s, &mut meta_s).unwrap() {
                        total_txs += 1;
                        total_ix += msg_s.instructions.len() as u64;
                    }
                }
            }
            std::hint::black_box(total_ix);
            s.report(
                "3f3. pure_v6_cursor_full_1t",
                total_txs.max(1),
                "tx",
                &format!("blocks={} ix={total_ix}", pure_n * 4),
            );
        }
    } else {
        // Pre-decompress 256 v4/v5 blocks into memory
        let pure_n = decode_n.min(256);
        let slot_index = reader.slot_offsets_v3().expect("definitive v3");
        let mut pre_blocks: Vec<(
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            blockzilla_archive_v2::ArchiveV3Frame0Context,
        )> = Vec::with_capacity(pure_n);
        let mut dec = zstd::bulk::Decompressor::new().unwrap();
        for &r in &dec_rows[..pure_n] {
            let entry = &slot_index.entries[r];
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let f0_len = entry.row.f0_len as usize;
            let f1_len = entry.row.f1_len as usize;
            let f2_len = entry.row.f2_len as usize;
            let f3_len = entry.row.f3_len as usize;
            let raw = reader
                .source()
                .read_range(
                    &obj,
                    entry.row.byte_offset(&slot_index.header),
                    f0_len + f1_len + f2_len + f3_len,
                )
                .unwrap();
            let f0 = dec.decompress(&raw[..f0_len], 64 * 1024 * 1024).unwrap();
            let f1 = dec
                .decompress(&raw[f0_len..f0_len + f1_len], 64 * 1024 * 1024)
                .unwrap();
            let f2 = dec
                .decompress(
                    &raw[f0_len + f1_len..f0_len + f1_len + f2_len],
                    64 * 1024 * 1024,
                )
                .unwrap();
            let f3 = dec
                .decompress(&raw[f0_len + f1_len + f2_len..], 64 * 1024 * 1024)
                .unwrap();
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .unwrap();
            pre_blocks.push((f0, f1, f2, f3, ctx));
        }
        let s = BenchSnap::start();
        let mut scratch = V3TxAccountScanScratch::default();
        let mut total_txs = 0u64;
        let mut total_ix = 0u64;
        for _pass in 0..4 {
            for (f0_b, f1_b, f2_b, f3_b, ctx) in &pre_blocks {
                let f0 = decode_v3_frame0_with_context(f0_b, Some(*ctx)).unwrap();
                let c =
                    count_v3_block_with_scratch(&f0, f1_b, Some(f2_b), Some(f3_b), &mut scratch)
                        .unwrap();
                total_txs += c.transactions;
                total_ix += c.instructions + c.inner_instructions;
            }
        }
        s.report(
            "3f. pure_v3_decode_count_1t",
            total_txs,
            "tx",
            &format!("blocks={} ix={total_ix}", pure_n * 4),
        );
    }
    // 3g. Surgical 64B `read_single_signature_by_row` (10,000 calls, 1t & Nt)
    {
        let sig_ops = 10_000usize;
        let s = BenchSnap::start();
        let mut xor = 0u8;
        for i in 0..sig_ops {
            let r = dec_rows[i % dec_rows.len()];
            let sig = reader.read_single_signature_by_row(r, 0).unwrap();
            xor ^= sig[0];
        }
        std::hint::black_box(xor);
        s.report("3g. surgical_sig_64b_1t", sig_ops as u64, "sig", "");
    }
    {
        let sig_ops = 40_000usize;
        let s = BenchSnap::start();
        let next = AtomicU64::new(0);
        let xor_acc = AtomicU64::new(0);
        thread::scope(|sc| {
            for _ in 0..workers {
                let reader = &reader;
                let dec_rows = &dec_rows;
                let next = &next;
                let xor_acc = &xor_acc;
                sc.spawn(move || {
                    let mut x = 0u64;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= sig_ops {
                            break;
                        }
                        let r = dec_rows[i % dec_rows.len()];
                        let sig = reader.read_single_signature_by_row(r, 0).unwrap();
                        x ^= u64::from(sig[0]);
                    }
                    xor_acc.fetch_xor(x, Ordering::Relaxed);
                });
            }
        });
        std::hint::black_box(xor_acc.load(Ordering::Relaxed));
        s.report(
            &format!("3h. surgical_sig_64b_{workers}t"),
            sig_ops as u64,
            "sig",
            "",
        );
    }
    if is_v6 {
        let main_rows: Vec<usize> = dec_rows
            .iter()
            .copied()
            .filter(|&r| {
                reader
                    .slot_offsets_v3()
                    .is_some_and(|si| si.entries[r].row.signature_count > 0)
            })
            .collect();
        if !main_rows.is_empty() {
            let sig_ops = 10_000usize;
            let s = BenchSnap::start();
            let mut xor = 0u8;
            for i in 0..sig_ops {
                let r = main_rows[i % main_rows.len()];
                let sig = reader.read_v6_main_signature_by_row(r, 0).unwrap();
                xor ^= sig[0];
            }
            std::hint::black_box(xor);
            s.report("3g2. surgical_v6_main_sig_1t", sig_ops as u64, "sig", "");

            let sig_ops_mt = 40_000usize;
            let s = BenchSnap::start();
            let next = AtomicU64::new(0);
            let xor_acc = AtomicU64::new(0);
            thread::scope(|sc| {
                for _ in 0..workers {
                    let reader = &reader;
                    let main_rows = &main_rows;
                    let next = &next;
                    let xor_acc = &xor_acc;
                    sc.spawn(move || {
                        let mut x = 0u64;
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed) as usize;
                            if i >= sig_ops_mt {
                                break;
                            }
                            let r = main_rows[i % main_rows.len()];
                            let sig = reader.read_v6_main_signature_by_row(r, 0).unwrap();
                            x ^= u64::from(sig[0]);
                        }
                        xor_acc.fetch_xor(x, Ordering::Relaxed);
                    });
                }
            });
            std::hint::black_box(xor_acc.load(Ordering::Relaxed));
            s.report(
                &format!("3h2. surgical_v6_main_sig_{workers}t"),
                sig_ops_mt as u64,
                "sig",
                "",
            );
        }
    }

    // =========================================================================
    // 4. MmapPubkeyRegistry RANDOM GATHER (TLB / MADV_HUGEPAGE / PREFETCH)
    // =========================================================================
    {
        const LOOKUPS: usize = 2_000_000;
        let mut ids = Vec::with_capacity(LOOKUPS);
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let modulus = reg_entries.max(1) as u64;
        for _ in 0..LOOKUPS {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ids.push(((rng >> 16) % modulus) as u32 + 1);
        }
        // Re-open fresh mmap so cold page faults + TLB setup are captured honestly!
        let (fresh_reg, _) = MmapPubkeyRegistry::open_with_prewarm(&reg_path, reg_entries, false)
            .expect("fresh mmap");
        let mut out = Vec::with_capacity(65_536);

        let s_cold = BenchSnap::start();
        let mut acc = 0u64;
        for chunk in ids.chunks(65_536) {
            fresh_reg.resolve_ids_batch_into(chunk, &mut out).unwrap();
            acc ^= u64::from(out[0][0]) ^ u64::from(out[out.len() - 1][31]);
        }
        std::hint::black_box(acc);
        s_cold.report(
            "4a. reg_batch_2M_cold",
            LOOKUPS as u64,
            "key",
            &format!("reg_mib={:.1}", (reg_entries as f64 * 32.0) / 1048576.0),
        );

        let s_warm = BenchSnap::start();
        for chunk in ids.chunks(65_536) {
            fresh_reg.resolve_ids_batch_into(chunk, &mut out).unwrap();
            acc ^= u64::from(out[0][0]);
        }
        std::hint::black_box(acc);
        s_warm.report("4b. reg_batch_2M_warm", LOOKUPS as u64, "key", "");

        let s_single = BenchSnap::start();
        for &id in &ids {
            let k = fresh_reg.resolve_id(id).unwrap();
            acc ^= u64::from(k[0]);
        }
        std::hint::black_box(acc);
        s_single.report("4c. reg_single_2M_warm", LOOKUPS as u64, "key", "");
    }

    // =========================================================================
    // 5. PinnedLocalRangeSource MULTI-THREAD CONTENTION (64B reads across shards)
    // =========================================================================
    {
        let ops_per_thread = 50_000usize;
        let total_ops = ops_per_thread * workers;
        let slot_index = reader.slot_offsets_v3().expect("definitive v3");
        let targets: Vec<(String, u64)> = dec_rows
            .iter()
            .take(512)
            .map(|&r| {
                let e = &slot_index.entries[r];
                (
                    archive_v3_blocks_file_name(e.row.shard_id(&slot_index.header)).into_owned(),
                    e.row.byte_offset(&slot_index.header),
                )
            })
            .collect();
        let s = BenchSnap::start();
        let xor_acc = AtomicU64::new(0);
        thread::scope(|sc| {
            for tid in 0..workers {
                let src = reader.source();
                let targets = &targets;
                let xor_acc = &xor_acc;
                sc.spawn(move || {
                    let mut buf = [0u8; 64];
                    let mut x = 0u64;
                    let n = targets.len();
                    for i in 0..ops_per_thread {
                        let (obj, off) = &targets[(i + tid * 31) % n];
                        src.read_range_into_slice(obj, *off, &mut buf).unwrap();
                        x ^= u64::from(buf[0]);
                    }
                    xor_acc.fetch_xor(x, Ordering::Relaxed);
                });
            }
        });
        std::hint::black_box(xor_acc.load(Ordering::Relaxed));
        s.report(
            &format!("5a. source_local_64b_{workers}t"),
            total_ops as u64,
            "op",
            &format!("shards={}", slot_index.header.shard_count),
        );
    }

    let final_ru = snap_rusage();
    println!(
        "# DONE peak_rss_mib={:.1} total_minflt={} total_majflt={} ({})",
        final_ru.maxrss_kb as f64 / 1024.0,
        final_ru.minflt,
        final_ru.majflt,
        ARCHIVE_V3_SLOT_OFFSETS_FILE,
    );
}
