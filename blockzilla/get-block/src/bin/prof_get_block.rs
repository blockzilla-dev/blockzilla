//! Allocation-counted & `SIGPROF` flamegraph hot-path profiler for `blockzilla-get-block`.
//!
//! Benchmarks all 13 Worker + Foundation hot paths on the realistic 1,609-tx / 1,795-pubkey
//! slot 438,782,541 profile and verifies SHA-256 byte-for-byte output parity across every run.

use anyhow::Result;
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash,
    ArchiveV2BlockAccessPubkey, ArchiveV2BlockAccessVoteHash,
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotRewards, ArchiveV2HotTxRow,
    ArchiveV2HotV0Message, ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset,
    ArchiveV2VoteStateUpdate, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    deserialize_archive_v2_hot_block_blob_borrowed_current,
};
use blockzilla_compact::{
    CompactInnerInstruction, CompactInnerInstructions, CompactLogStream, CompactMessageHeader,
    CompactMetaV1, CompactReward, CompactTokenBalance, LogEvent, OwnedCompactAddressTableLookup,
    OwnedCompactRecentBlockhash,
};
use blockzilla_get_block::{
    range_resolver::{RangePlanConfig, plan_ranges},
    slot_references::{TailSchema, collect_borrowed, resolve_with_scratch, validate_resolution},
    slot_resolution::{LocatorV1, NamedSourceObject, SourceObjectIdentity, decode_checked, encode},
    worker::bench_support::{
        decode_block_access_full, decode_hot_block_zero_copy, decode_zstd_hot_block,
        plan_registry_ranges_32_s3, render_base64_json_buffered, render_base64_json_streamed,
        render_base64_json_streamed_after_collect, render_lite_json_streamed,
    },
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use bytes::Bytes;
use clap::Parser;
use serde_json::{Value, json};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    hint::black_box,
    io::{BufWriter, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

struct CountingAllocator;

static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static DEALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static REALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn record_live_add(bytes: u64) {
    ALLOC_BYTES.fetch_add(bytes, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    let mut prev = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while live > prev {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            prev,
            live,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(cur) => prev = cur,
        }
    }
}

#[inline(always)]
fn record_live_sub(bytes: u64) {
    let mut cur = LIVE_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(bytes);
        match LIVE_BYTES.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        record_live_add(layout.size() as u64);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        record_live_add(layout.size() as u64);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        record_live_sub(layout.size() as u64);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        let old_sz = layout.size() as u64;
        let new_sz = new_size as u64;
        if new_sz > old_sz {
            record_live_add(new_sz - old_sz);
        } else {
            record_live_sub(old_sz - new_sz);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

struct AllocSnapshot {
    alloc_calls: u64,
    realloc_calls: u64,
    alloc_bytes: u64,
    peak_live_bytes: u64,
}

fn reset_alloc_counters() {
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    DEALLOC_CALLS.store(0, Ordering::SeqCst);
    REALLOC_CALLS.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    LIVE_BYTES.store(0, Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(0, Ordering::SeqCst);
}

fn snapshot_allocs() -> AllocSnapshot {
    AllocSnapshot {
        alloc_calls: ALLOC_CALLS.load(Ordering::SeqCst),
        realloc_calls: REALLOC_CALLS.load(Ordering::SeqCst),
        alloc_bytes: ALLOC_BYTES.load(Ordering::SeqCst),
        peak_live_bytes: PEAK_LIVE_BYTES.load(Ordering::SeqCst),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod sampler {
    use anyhow::{Context, Result};
    use std::{
        cell::UnsafeCell,
        collections::{BTreeSet, HashMap},
        io::Write,
        process::{Command, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
    };

    const MAX_SAMPLES: usize = 65_536;
    const MAX_DEPTH: usize = 48;

    struct SampleRing {
        frames: UnsafeCell<[[usize; MAX_DEPTH]; MAX_SAMPLES]>,
    }
    unsafe impl Sync for SampleRing {}

    static SAMPLES: SampleRing = SampleRing {
        frames: UnsafeCell::new([[0usize; MAX_DEPTH]; MAX_SAMPLES]),
    };
    const ZERO_DEPTH: AtomicUsize = AtomicUsize::new(0);
    static SAMPLE_DEPTHS: [AtomicUsize; MAX_SAMPLES] = [ZERO_DEPTH; MAX_SAMPLES];
    static SAMPLE_CURSOR: AtomicUsize = AtomicUsize::new(0);
    static DROPPED_SAMPLES: AtomicUsize = AtomicUsize::new(0);
    static STACK_LO: AtomicUsize = AtomicUsize::new(0);
    static STACK_HI: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" {
        fn _dyld_get_image_header(image_index: u32) -> *const libc::c_void;
        fn pthread_get_stackaddr_np(thread: libc::pthread_t) -> *mut libc::c_void;
        fn pthread_get_stacksize_np(thread: libc::pthread_t) -> libc::size_t;
    }

    extern "C" fn sigprof_handler(
        _sig: libc::c_int,
        _info: *mut libc::siginfo_t,
        uctx: *mut libc::c_void,
    ) {
        if uctx.is_null() {
            return;
        }
        let idx = SAMPLE_CURSOR.fetch_add(1, Ordering::Relaxed);
        if idx >= MAX_SAMPLES {
            DROPPED_SAMPLES.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let uc = unsafe { &*(uctx as *const libc::ucontext_t) };
        if uc.uc_mcontext.is_null() {
            return;
        }
        let ss = unsafe { &(*uc.uc_mcontext).__ss };
        let pc = (ss.__pc as usize) & 0x0000_7fff_ffff_ffff;
        let mut fp = ss.__fp as usize;
        let sp = ss.__sp as usize;
        let stack_lo = STACK_LO.load(Ordering::Relaxed);
        let stack_hi = STACK_HI.load(Ordering::Relaxed);

        let slot = unsafe {
            std::slice::from_raw_parts_mut(
                SAMPLES.frames.get().cast::<usize>().add(idx * MAX_DEPTH),
                MAX_DEPTH,
            )
        };
        let mut depth = 0usize;
        if pc >= 0x1000 {
            slot[0] = pc;
            depth = 1;
        }
        if stack_lo > 0 && sp >= stack_lo && sp < stack_hi {
            while depth < MAX_DEPTH
                && fp >= sp
                && fp >= stack_lo
                && fp.saturating_add(16) <= stack_hi
                && (fp & 7) == 0
            {
                let pair = unsafe { *(fp as *const [usize; 2]) };
                let next_fp = pair[0];
                let ret_lr = pair[1] & 0x0000_7fff_ffff_ffff;
                if ret_lr < 0x1000 {
                    break;
                }
                slot[depth] = ret_lr.saturating_sub(4);
                depth += 1;
                if next_fp <= fp || next_fp >= stack_hi {
                    break;
                }
                fp = next_fp;
            }
        }
        SAMPLE_DEPTHS[idx].store(depth, Ordering::Release);
    }

    pub struct CpuSampler {
        prev_action: libc::sigaction,
    }

    impl CpuSampler {
        pub fn start(freq_hz: i32) -> Result<Self> {
            let count = SAMPLE_CURSOR.swap(0, Ordering::SeqCst).min(MAX_SAMPLES);
            for d in &SAMPLE_DEPTHS[..count] {
                d.store(0, Ordering::Relaxed);
            }
            DROPPED_SAMPLES.store(0, Ordering::SeqCst);

            let me = unsafe { libc::pthread_self() };
            let hi = unsafe { pthread_get_stackaddr_np(me) as usize };
            let sz = unsafe { pthread_get_stacksize_np(me) };
            STACK_HI.store(hi, Ordering::SeqCst);
            STACK_LO.store(hi.saturating_sub(sz), Ordering::SeqCst);

            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = sigprof_handler as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            unsafe { libc::sigemptyset(&mut sa.sa_mask) };

            let mut prev_action: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(libc::SIGPROF, &sa, &mut prev_action) } != 0 {
                return Err(std::io::Error::last_os_error()).context("sigaction(SIGPROF)");
            }
            let usec = (1_000_000 / freq_hz.max(1)) as libc::suseconds_t;
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: usec.max(100),
            };
            let timer = libc::itimerval {
                it_interval: tv,
                it_value: tv,
            };
            if unsafe { libc::setitimer(libc::ITIMER_PROF, &timer, std::ptr::null_mut()) } != 0 {
                unsafe { libc::sigaction(libc::SIGPROF, &prev_action, std::ptr::null_mut()) };
                return Err(std::io::Error::last_os_error()).context("setitimer(ITIMER_PROF)");
            }
            Ok(Self { prev_action })
        }

        pub fn stop_and_symbolize(self) -> Result<(Vec<(Vec<String>, usize)>, usize, usize)> {
            let zero = libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                it_value: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
            };
            unsafe {
                libc::setitimer(libc::ITIMER_PROF, &zero, std::ptr::null_mut());
                libc::sigaction(libc::SIGPROF, &self.prev_action, std::ptr::null_mut());
            }

            let raw_cursor = SAMPLE_CURSOR.load(Ordering::Acquire);
            let sample_count = raw_cursor.min(MAX_SAMPLES);
            let dropped = DROPPED_SAMPLES.load(Ordering::Acquire);

            let mut unique_addrs: BTreeSet<usize> = BTreeSet::new();
            let mut raw_stacks: Vec<Vec<usize>> = Vec::with_capacity(sample_count);
            for idx in 0..sample_count {
                let depth = SAMPLE_DEPTHS[idx].load(Ordering::Acquire).min(MAX_DEPTH);
                if depth == 0 {
                    continue;
                }
                let row = unsafe {
                    std::slice::from_raw_parts(
                        SAMPLES.frames.get().cast::<usize>().add(idx * MAX_DEPTH),
                        depth,
                    )
                };
                for &pc in row {
                    unique_addrs.insert(pc);
                }
                raw_stacks.push(row.to_vec());
            }

            let exe_path = std::env::current_exe().context("current_exe")?;
            let load_addr = unsafe { _dyld_get_image_header(0) as usize };
            let resolved = symbolize_macos_atos(&exe_path, load_addr, &unique_addrs)?;

            let mut aggregated: HashMap<Vec<String>, usize> = HashMap::new();
            for pcs in raw_stacks {
                let mut stack_names = Vec::with_capacity(pcs.len() * 2);
                for &pc in pcs.iter().rev() {
                    if let Some(frames) = resolved.get(&pc) {
                        for name in frames.iter().rev() {
                            stack_names.push(name.clone());
                        }
                    } else {
                        stack_names.push(format!("[ext:0x{pc:x}]"));
                    }
                }
                if !stack_names.is_empty() {
                    *aggregated.entry(stack_names).or_default() += 1;
                }
            }
            let valid_samples = aggregated.values().sum();
            Ok((aggregated.into_iter().collect(), valid_samples, dropped))
        }
    }

    fn clean_atos_frame(raw: &str) -> String {
        let s = raw.trim();
        let before_in = s.split(" (in ").next().unwrap_or(s).trim();
        if let Some((prefix, suffix)) = before_in.rsplit_once("::h")
            && suffix.len() == 16
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return prefix.to_owned();
        }
        before_in.to_owned()
    }

    fn demangle_batch(raw_names: &BTreeSet<String>) -> HashMap<String, String> {
        let mut map = HashMap::with_capacity(raw_names.len());
        if raw_names.is_empty() {
            return map;
        }
        let candidates = [
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-cxxfilt",
            "llvm-cxxfilt",
            "/usr/bin/c++filt",
        ];
        let ordered: Vec<&String> = raw_names.iter().collect();
        for tool in candidates {
            let Ok(mut child) = Command::new(tool)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            else {
                continue;
            };
            if let Some(mut stdin) = child.stdin.take() {
                for name in &ordered {
                    let _ = writeln!(stdin, "{name}");
                }
            }
            if let Ok(output) = child.wait_with_output()
                && output.status.success()
            {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for (raw, demangled) in ordered.iter().zip(stdout.lines()) {
                    let clean = demangled.trim();
                    let stripped = if let Some((prefix, suffix)) = clean.rsplit_once("::h")
                        && suffix.len() == 16
                        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        prefix
                    } else {
                        clean
                    };
                    map.insert((*raw).clone(), stripped.to_owned());
                }
                return map;
            }
        }
        map
    }

    fn symbolize_macos_atos(
        exe_path: &std::path::Path,
        load_addr: usize,
        addrs: &BTreeSet<usize>,
    ) -> Result<HashMap<usize, Vec<String>>> {
        let mut raw_by_addr: HashMap<usize, Vec<String>> = HashMap::new();
        let mut unique_raw: BTreeSet<String> = BTreeSet::new();
        if addrs.is_empty() {
            return Ok(raw_by_addr);
        }
        const DELIM: &str = "---ATOS_END---";
        let addr_vec: Vec<usize> = addrs.iter().copied().collect();
        for chunk in addr_vec.chunks(256) {
            let mut cmd = Command::new("/usr/bin/atos");
            cmd.arg("-o")
                .arg(exe_path)
                .arg("-l")
                .arg(format!("0x{load_addr:x}"))
                .arg("-i")
                .arg("-d")
                .arg(DELIM);
            for &a in chunk {
                cmd.arg(format!("0x{a:x}"));
            }
            let Ok(output) = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).output() else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut addr_idx = 0usize;
            let mut cur_frames: Vec<String> = Vec::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed == DELIM {
                    if let Some(&addr) = chunk.get(addr_idx) {
                        if cur_frames.is_empty() {
                            cur_frames.push("[libc/system]".to_owned());
                        }
                        raw_by_addr.insert(addr, std::mem::take(&mut cur_frames));
                    }
                    addr_idx += 1;
                    continue;
                }
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with("0x") {
                    cur_frames.push("[libc/system]".to_owned());
                    continue;
                }
                let sym = clean_atos_frame(trimmed);
                if !sym.is_empty() {
                    unique_raw.insert(sym.clone());
                    cur_frames.push(sym);
                }
            }
        }
        let demangled = demangle_batch(&unique_raw);
        let mut out = HashMap::with_capacity(raw_by_addr.len());
        for (addr, frames) in raw_by_addr {
            let mapped = frames
                .into_iter()
                .map(|f| demangled.get(&f).cloned().unwrap_or(f))
                .collect();
            out.insert(addr, mapped);
        }
        Ok(out)
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
mod sampler {
    use anyhow::{Context, Result};
    pub struct CpuSampler;
    impl CpuSampler {
        pub fn start(_freq_hz: i32) -> Result<Self> {
            Ok(Self)
        }
        pub fn stop_and_symbolize(self) -> Result<(Vec<(Vec<String>, usize)>, usize, usize)> {
            Ok((Vec::new(), 0, 0))
        }
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn warm_color(name: &str) -> String {
    let mut h = 2166136261u32;
    for b in name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16777619);
    }
    let r = 205 + (h % 50);
    let g = 80 + ((h >> 8) % 130);
    let b = 30 + ((h >> 16) % 55);
    format!("rgb({r},{g},{b})")
}

fn write_flamegraph_svg(
    path: &Path,
    title: &str,
    stacks: &[(Vec<String>, usize)],
    total: usize,
) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    #[derive(Default)]
    struct Node {
        count: usize,
        children: BTreeMap<String, Node>,
    }
    let mut root = Node {
        count: total.max(1),
        children: BTreeMap::new(),
    };
    for (frames, count) in stacks {
        let mut cur = &mut root;
        for f in frames {
            cur = cur.children.entry(f.clone()).or_default();
            cur.count += *count;
        }
    }
    fn max_depth(node: &Node) -> usize {
        1 + node.children.values().map(max_depth).max().unwrap_or(0)
    }
    struct Rect {
        x: f64,
        w: f64,
        depth: usize,
        name: String,
        count: usize,
    }
    let width = 1400.0_f64;
    let xpad = 12.0_f64;
    let usable_w = width - 2.0 * xpad;
    let total_f = total.max(1) as f64;
    let mut rects = Vec::new();
    fn collect_rects(
        node: &Node,
        name: String,
        depth: usize,
        x: f64,
        usable_w: f64,
        total_f: f64,
        out: &mut Vec<Rect>,
    ) {
        let w = (node.count as f64 / total_f) * usable_w;
        if w < 0.35 {
            return;
        }
        out.push(Rect {
            x,
            w,
            depth,
            name,
            count: node.count,
        });
        let mut cx = x;
        for (cname, cnode) in &node.children {
            let cw = (cnode.count as f64 / total_f) * usable_w;
            collect_rects(cnode, cname.clone(), depth + 1, cx, usable_w, total_f, out);
            cx += cw;
        }
    }
    collect_rects(
        &root,
        "all".to_string(),
        0,
        xpad,
        usable_w,
        total_f,
        &mut rects,
    );
    let depth_cnt = max_depth(&root).max(2);
    let box_h = 16.0_f64;
    let header_h = 40.0_f64;
    let bottom_pad = 24.0_f64;
    let height = header_h + (depth_cnt as f64) * box_h + bottom_pad;

    let mut out = BufWriter::new(File::create(path)?);
    writeln!(
        out,
        r##"<?xml version="1.0" standalone="no"?>
<svg version="1.1" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" xmlns="http://www.w3.org/2000/svg">
<defs><linearGradient id="bg" y1="0" y2="1" x1="0" x2="0"><stop stop-color="#eeeeee" offset="5%"/><stop stop-color="#eeeeb0" offset="95%"/></linearGradient></defs>
<style type="text/css">
  .func_g:hover {{ stroke:black; stroke-width:0.5; cursor:pointer; }}
  text {{ font-family: monospace; fill: #000000; }}
</style>
<rect x="0" y="0" width="{width:.0}" height="{height:.0}" fill="url(#bg)"/>
<text text-anchor="middle" x="{:.1}" y="24" font-size="16">{}</text>"##,
        width / 2.0,
        xml_escape(title)
    )?;
    for (idx, r) in rects.iter().enumerate() {
        let y = height - bottom_pad - ((r.depth + 1) as f64) * box_h;
        let pct = (r.count as f64 * 100.0) / total_f;
        let fill = if r.depth == 0 {
            "rgb(230,230,230)".to_string()
        } else {
            warm_color(&r.name)
        };
        let label = xml_escape(&r.name);
        let max_chars = ((r.w - 4.0) / 6.2).floor() as isize;
        let visible = if max_chars >= 3 {
            let mc = max_chars as usize;
            if r.name.chars().count() > mc {
                let mut s: String = r.name.chars().take(mc - 2).collect();
                s.push_str("..");
                xml_escape(&s)
            } else {
                label.clone()
            }
        } else {
            String::new()
        };
        writeln!(
            out,
            r#"<g class="func_g" id="g{idx}"><title>{label} ({} samples, {pct:.2}%)</title><rect x="{:.2}" y="{:.2}" width="{:.2}" height="{:.1}" fill="{fill}" rx="1" ry="1"/>"#,
            r.count,
            r.x,
            y,
            (r.w - 0.3).max(0.5),
            box_h - 1.0
        )?;
        if !visible.is_empty() {
            writeln!(
                out,
                r#"<text x="{:.2}" y="{:.2}" font-size="10.5">{visible}</text>"#,
                r.x + 3.0,
                y + 11.5
            )?;
        }
        writeln!(out, "</g>")?;
    }
    writeln!(out, "</svg>")?;
    out.flush()?;
    Ok(())
}

fn summarize_stacks(
    stacks: &[(Vec<String>, usize)],
    total_samples: usize,
) -> (Vec<Value>, Vec<Value>) {
    let mut self_counts: HashMap<String, usize> = HashMap::new();
    let mut inclusive_counts: HashMap<String, usize> = HashMap::new();
    for (frames, count) in stacks {
        if let Some(leaf) = frames.last() {
            *self_counts.entry(leaf.clone()).or_default() += *count;
        }
        let mut seen = HashSet::new();
        for name in frames {
            if seen.insert(name.clone()) {
                *inclusive_counts.entry(name.clone()).or_default() += *count;
            }
        }
    }
    let to_top_list = |map: HashMap<String, usize>| -> Vec<Value> {
        let mut vec: Vec<_> = map.into_iter().collect();
        vec.sort_by(|a, b| b.1.cmp(&a.1));
        let denom = total_samples.max(1) as f64;
        vec.into_iter()
            .take(25)
            .map(|(name, samples)| {
                json!({
                    "fn": name,
                    "samples": samples,
                    "pct": ((samples as f64 * 100.0) / denom * 100.0).round() / 100.0,
                })
            })
            .collect()
    };
    (to_top_list(self_counts), to_top_list(inclusive_counts))
}

#[derive(Parser, Debug)]
struct Cli {
    #[arg(long, default_value = "all")]
    suite: String,
    #[arg(long, default_value_t = 1)]
    iters_scale: usize,
    #[arg(long, default_value_t = 999)]
    freq: i32,
    #[arg(long, default_value = "baseline")]
    label: String,
    #[arg(long)]
    flamegraph_svg: Option<PathBuf>,
    #[arg(long)]
    folded_out: Option<PathBuf>,
}

const SLOT: u64 = 438_782_541;
const PARENT_SLOT: u64 = 438_782_540;
const TX_COUNT: usize = 1_609;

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

struct Fixture {
    hot_bytes: Bytes,
    hot_zstd: Vec<u8>,
    hot_row: ArchiveV2HotBlockIndexRow,
    access: ArchiveV2BlockAccessBlob,
    access_wire: Vec<u8>,
    worker_scattered_pubkey_ids: Vec<u64>,
    foundation_dir: PathBuf,
    foundation_files: Vec<(String, File)>,
    foundation_objects: Vec<NamedSourceObject>,
    resolution_wire: Vec<u8>,
    refs: blockzilla_get_block::slot_references::SlotReferences,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.foundation_dir);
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

fn build_fixture() -> Fixture {
    let total_local_pubkeys = 65_536u32;
    let mut used_pubkey_ids = Vec::<u32>::with_capacity(2_048);
    for i in 0..1_600u32 {
        used_pubkey_ids.push(8_000 + i * 24);
    }
    for i in 0..400u32 {
        used_pubkey_ids.push(100 + i * 160 % 7_800);
    }
    used_pubkey_ids.sort_unstable();
    used_pubkey_ids.dedup();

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
        let is_vote = tx_idx % 3 != 0;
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
                    commission_bps: None,
                }],
            }),
        },
        tx_count: TX_COUNT as u32,
        tx_rows,
        message_bytes,
        metadata_bytes,
    };

    let hot_vec = wincode::config::serialize(&block_blob, wincode_leb128_config()).unwrap();
    let hot_zstd = zstd::bulk::compress(&hot_vec, 3).unwrap();
    let total_sigs: u32 = signature_counts.iter().map(|&c| u32::from(c)).sum();
    let hot_row = ArchiveV2HotBlockIndexRow {
        block_id: 25,
        slot: SLOT,
        compressed_offset: 0,
        compressed_len: hot_zstd.len() as u32,
        uncompressed_len: hot_vec.len() as u32,
        tx_count: TX_COUNT as u32,
        first_tx_ordinal: 0,
        first_signature_ordinal: 0,
        signature_count: total_sigs,
    };

    let foundation_dir =
        std::env::temp_dir().join(format!("bz-prof-get-block-{}", std::process::id()));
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
        vote_registry_bytes.push(3);
        vote_registry_bytes.extend_from_slice(&det_bytes_32(400_000 + id));
        vote_registry_bytes.extend_from_slice(&det_bytes_32(500_000 + id));
    }

    let raw_files: [(&str, &[u8]); 6] = [
        ("registry.bin", &registry_bytes),
        ("blockhash_registry.bin", &blockhash_registry_bytes),
        ("prev_blockhash_tail.bin", &tail_bytes),
        ("vote_hash_registry.bin", &vote_registry_bytes),
        ("archive-v2-blocks.zstd", &hot_zstd),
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
    let access_wire = wincode::config::serialize(&access, wincode_leb128_config()).unwrap();

    let blocks_obj = foundation_objects
        .iter()
        .find(|o| o.name == "archive-v2-blocks.zstd")
        .unwrap()
        .identity
        .clone();
    let sigs_obj = foundation_objects
        .iter()
        .find(|o| o.name == "signatures.bin")
        .unwrap()
        .identity
        .clone();
    let locator = LocatorV1 {
        version: 1,
        source_prefix: "compact-v2".into(),
        generation: "epoch-1015-gen1".into(),
        epoch: SLOT / 432_000,
        hot: hot_row.into(),
        parent_slot: refs.parent_slot,
        blockhash: resolved.blockhash,
        previous_blockhash: resolved.previous_blockhash,
        message_schema: 0,
        metadata_schema: 0,
        blocks: blocks_obj,
        signatures: sigs_obj,
    };
    let resolution = resolved
        .into_resolution(&refs, locator, foundation_objects.clone())
        .unwrap();
    let resolution_wire = encode(&resolution).unwrap();

    Fixture {
        hot_bytes: Bytes::from(hot_vec),
        hot_zstd,
        hot_row,
        access,
        access_wire,
        worker_scattered_pubkey_ids,
        foundation_dir,
        foundation_files,
        foundation_objects,
        resolution_wire,
        refs,
    }
}

fn measure_case<F: FnMut() -> Result<()>>(
    name: &str,
    warmup: usize,
    ops: usize,
    mut f: F,
) -> Result<Value> {
    for _ in 0..warmup {
        f()?;
    }
    reset_alloc_counters();
    let t0 = Instant::now();
    for _ in 0..ops {
        f()?;
    }
    let elapsed = t0.elapsed();
    let snap = snapshot_allocs();
    let ops_f = ops.max(1) as f64;
    let us_per_op = (elapsed.as_secs_f64() * 1e6) / ops_f;
    Ok(json!({
        "name": name,
        "ops": ops,
        "elapsed_ms": (elapsed.as_secs_f64() * 1e3 * 1000.0).round() / 1000.0,
        "us_per_op": (us_per_op * 100.0).round() / 100.0,
        "ops_per_sec": ((ops_f / elapsed.as_secs_f64().max(1e-9)) * 10.0).round() / 10.0,
        "alloc_calls": snap.alloc_calls,
        "realloc_calls": snap.realloc_calls,
        "alloc_bytes": snap.alloc_bytes,
        "peak_live_bytes": snap.peak_live_bytes,
        "allocs_per_op": ((snap.alloc_calls as f64 / ops_f) * 100.0).round() / 100.0,
        "reallocs_per_op": ((snap.realloc_calls as f64 / ops_f) * 100.0).round() / 100.0,
        "bytes_per_op": ((snap.alloc_bytes as f64 / ops_f) * 10.0).round() / 10.0,
    }))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let scale = cli.iters_scale.max(1);
    let want = |s: &str| cli.suite == "all" || cli.suite == s;
    let fixture = build_fixture();

    // Pre-clone access pools BEFORE starting CPU sampler so setup cloning is excluded!
    let base64_buf_ops = 15 * scale;
    let base64_stream_ops = 15 * scale;
    let base64_pre_ops = 15 * scale;
    let lite_stream_ops = 20 * scale;

    let mut pool_buf: Vec<_> = if want("render_base64") {
        (0..base64_buf_ops + 2)
            .map(|_| clone_access(&fixture.access))
            .collect()
    } else {
        Vec::new()
    };
    let mut pool_stream: Vec<_> = if want("render_base64") {
        (0..base64_stream_ops + 2)
            .map(|_| clone_access(&fixture.access))
            .collect()
    } else {
        Vec::new()
    };
    let mut pool_pre: Vec<_> = if want("render_base64") {
        (0..base64_pre_ops + 2)
            .map(|_| clone_access(&fixture.access))
            .collect()
    } else {
        Vec::new()
    };
    let mut pool_lite: Vec<_> = if want("render_lite") {
        (0..lite_stream_ops + 2)
            .map(|_| clone_access(&fixture.access))
            .collect()
    } else {
        Vec::new()
    };

    // Pre-verify SHA-256 parity across buffered, streamed, and predecoded base64 renders!
    let (ref_bytes, _, ref_sha) = render_base64_json_buffered(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .map_err(anyhow::Error::msg)?;
    let s_check = render_base64_json_streamed(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .map_err(anyhow::Error::msg)?;
    assert_eq!(ref_bytes, s_check.total_bytes);
    assert_eq!(ref_sha, s_check.sha256);
    let lite_check = render_lite_json_streamed(
        fixture.hot_bytes.clone(),
        fixture.hot_row,
        clone_access(&fixture.access),
    )
    .map_err(anyhow::Error::msg)?;
    let lite_sha = lite_check.sha256;

    let sampler = sampler::CpuSampler::start(cli.freq)?;
    let mut benchmarks: Vec<Value> = Vec::new();

    if want("render_base64") {
        let mut it_buf = pool_buf.drain(..);
        benchmarks.push(measure_case(
            "gb_render_base64_buffered",
            2,
            base64_buf_ops,
            || {
                let access = it_buf.next().unwrap();
                let (len, _, sha) =
                    render_base64_json_buffered(fixture.hot_bytes.clone(), fixture.hot_row, access)
                        .map_err(anyhow::Error::msg)?;
                assert_eq!(sha, ref_sha);
                black_box(len);
                Ok(())
            },
        )?);

        let mut it_stream = pool_stream.drain(..);
        benchmarks.push(measure_case(
            "gb_render_base64_streamed",
            2,
            base64_stream_ops,
            || {
                let access = it_stream.next().unwrap();
                let stats =
                    render_base64_json_streamed(fixture.hot_bytes.clone(), fixture.hot_row, access)
                        .map_err(anyhow::Error::msg)?;
                assert_eq!(stats.sha256, ref_sha);
                black_box(stats);
                Ok(())
            },
        )?);

        let mut it_pre = pool_pre.drain(..);
        benchmarks.push(measure_case(
            "gb_render_base64_streamed_predecoded",
            2,
            base64_pre_ops,
            || {
                let access = it_pre.next().unwrap();
                let (_, stats) = render_base64_json_streamed_after_collect(
                    fixture.hot_bytes.clone(),
                    fixture.hot_row,
                    access,
                )
                .map_err(anyhow::Error::msg)?;
                assert_eq!(stats.sha256, ref_sha);
                black_box(stats);
                Ok(())
            },
        )?);
    }

    if want("render_lite") {
        let mut it_lite = pool_lite.drain(..);
        benchmarks.push(measure_case(
            "gb_render_lite_json_streamed",
            2,
            lite_stream_ops,
            || {
                let access = it_lite.next().unwrap();
                let stats =
                    render_lite_json_streamed(fixture.hot_bytes.clone(), fixture.hot_row, access)
                        .map_err(anyhow::Error::msg)?;
                assert_eq!(stats.sha256, lite_sha);
                black_box(stats);
                Ok(())
            },
        )?);
    }

    if want("binary_codec") {
        benchmarks.push(measure_case(
            "gb_hot_block_decode_zero_copy",
            20,
            2_000 * scale,
            || {
                let dims = decode_hot_block_zero_copy(fixture.hot_bytes.clone())
                    .map_err(anyhow::Error::msg)?;
                black_box(dims);
                Ok(())
            },
        )?);

        benchmarks.push(measure_case(
            "gb_access_blob_decode",
            5,
            150 * scale,
            || {
                let n = decode_block_access_full(&fixture.access_wire, &fixture.hot_row)
                    .map_err(anyhow::Error::msg)?;
                black_box(n);
                Ok(())
            },
        )?);

        benchmarks.push(measure_case(
            "gb_zstd_decode_ruzstd",
            3,
            25 * scale,
            || {
                let n =
                    decode_zstd_hot_block(SLOT, &fixture.hot_zstd).map_err(anyhow::Error::msg)?;
                black_box(n);
                Ok(())
            },
        )?);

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
        let mut scratch = Vec::with_capacity(64 * 1024);
        let template_resolved = resolve_with_scratch(
            &fixture.refs,
            &fixture.hot_row,
            &fixture.foundation_objects,
            TailSchema::HashAndSlot40,
            &mut scratch,
            |name, offset, len, buf| {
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
        .map_err(anyhow::Error::msg)?;
        let template_locator = LocatorV1 {
            version: 1,
            source_prefix: "compact-v2".into(),
            generation: "epoch-1015-gen1".into(),
            epoch: SLOT / 432_000,
            hot: fixture.hot_row.into(),
            parent_slot: fixture.refs.parent_slot,
            blockhash: template_resolved.blockhash,
            previous_blockhash: template_resolved.previous_blockhash,
            message_schema: 0,
            metadata_schema: 0,
            blocks: blocks_obj,
            signatures: sigs_obj,
        };
        let template_resolution = template_resolved
            .into_resolution(
                &fixture.refs,
                template_locator,
                fixture.foundation_objects.clone(),
            )
            .map_err(anyhow::Error::msg)?;

        benchmarks.push(measure_case(
            "gb_slot_resolution_encode",
            5,
            250 * scale,
            || {
                let wire = encode(&template_resolution).map_err(anyhow::Error::msg)?;
                black_box(wire);
                Ok(())
            },
        )?);

        benchmarks.push(measure_case(
            "gb_slot_resolution_decode_validate",
            5,
            250 * scale,
            || {
                let checked =
                    decode_checked(&fixture.resolution_wire).map_err(anyhow::Error::msg)?;
                validate_resolution(&checked, &fixture.refs).map_err(anyhow::Error::msg)?;
                black_box(checked);
                Ok(())
            },
        )?);
    }

    if want("foundation") {
        benchmarks.push(measure_case("gb_collect_borrowed", 3, 50 * scale, || {
            let borrowed = deserialize_archive_v2_hot_block_blob_borrowed_current(black_box(
                &fixture.hot_bytes,
            ))
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let refs =
                collect_borrowed(&borrowed, &fixture.hot_row, 0, 0).map_err(anyhow::Error::msg)?;
            black_box(refs);
            Ok(())
        })?);

        let mut scratch = Vec::with_capacity(64 * 1024);
        benchmarks.push(measure_case(
            "gb_resolve_with_scratch",
            5,
            150 * scale,
            || {
                let resolved = resolve_with_scratch(
                    &fixture.refs,
                    &fixture.hot_row,
                    &fixture.foundation_objects,
                    TailSchema::HashAndSlot40,
                    &mut scratch,
                    |name, offset, len, buf| {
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
                .map_err(anyhow::Error::msg)?;
                black_box(resolved);
                Ok(())
            },
        )?);

        let mut sorted_ids = fixture.worker_scattered_pubkey_ids.clone();
        sorted_ids.sort_unstable();
        sorted_ids.dedup();
        benchmarks.push(measure_case(
            "gb_range_plan_r2_dp",
            10,
            500 * scale,
            || {
                let plan = plan_ranges::<32>(
                    black_box(&sorted_ids),
                    120_000_000,
                    RangePlanConfig::R2_RANGE,
                )
                .map_err(anyhow::Error::msg)?;
                black_box(plan);
                Ok(())
            },
        )?);

        benchmarks.push(measure_case(
            "gb_range_plan_s3_dp",
            10,
            500 * scale,
            || {
                let plan = plan_registry_ranges_32_s3(
                    black_box(&fixture.worker_scattered_pubkey_ids),
                    120_000_000,
                )
                .map_err(anyhow::Error::msg)?;
                black_box(plan);
                Ok(())
            },
        )?);
    }

    let (stacks, total_samples, dropped_samples) = sampler.stop_and_symbolize()?;
    let title = format!(
        "prof-get-block [{}] (suite={}, samples={total_samples})",
        cli.label, cli.suite
    );
    if let Some(ref svg) = cli.flamegraph_svg {
        write_flamegraph_svg(svg, &title, &stacks, total_samples)?;
    }
    if let Some(ref folded) = cli.folded_out {
        if let Some(parent) = folded.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut w = BufWriter::new(File::create(folded)?);
        let mut sorted = stacks.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        for (frames, count) in sorted {
            writeln!(w, "{} {}", frames.join(";"), count)?;
        }
        w.flush()?;
    }

    let (top_self, top_inclusive) = summarize_stacks(&stacks, total_samples);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "label": cli.label,
            "suite": cli.suite,
            "ref_base64_bytes": ref_bytes,
            "ref_base64_sha256": format!("{:02x?}", &ref_sha[..4]),
            "ref_lite_bytes": lite_check.total_bytes,
            "total_samples": total_samples,
            "dropped_samples": dropped_samples,
            "benchmarks": benchmarks,
            "top_self": top_self,
            "top_inclusive": top_inclusive,
        }))?
    );
    Ok(())
}
