mod bench_hotpaths;

#[allow(unused_imports)]
use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use serde_json::json;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufWriter, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tx_id_map::{
    AddressEpochIndexOptions, DEFAULT_STAGE2_CHUNK_CAP, NasIndexOptions, NasOutputMode,
    build_address_index_for_epoch, run_nas_epoch_indexer,
};
use tx_index::{MessageHashAlgo, finalize_full_msg_index_with_algo};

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
    let new_live = LIVE_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    let mut prev = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while new_live > prev {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            prev,
            new_live,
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

pub struct AllocSnapshot {
    pub alloc_calls: u64,
    pub dealloc_calls: u64,
    pub realloc_calls: u64,
    pub alloc_bytes: u64,
    pub peak_live_bytes: u64,
}

pub fn snapshot_allocs() -> AllocSnapshot {
    AllocSnapshot {
        alloc_calls: ALLOC_CALLS.load(Ordering::SeqCst),
        dealloc_calls: DEALLOC_CALLS.load(Ordering::SeqCst),
        realloc_calls: REALLOC_CALLS.load(Ordering::SeqCst),
        alloc_bytes: ALLOC_BYTES.load(Ordering::SeqCst),
        peak_live_bytes: PEAK_LIVE_BYTES.load(Ordering::SeqCst),
    }
}

pub fn reset_alloc_counters() {
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    DEALLOC_CALLS.store(0, Ordering::SeqCst);
    REALLOC_CALLS.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    LIVE_BYTES.store(0, Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(0, Ordering::SeqCst);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod sampler {
    use anyhow::{Context, Result};
    use std::{
        cell::UnsafeCell,
        collections::{BTreeSet, HashMap},
        fs,
        io::Write,
        process::{Command, Stdio},
        sync::atomic::{AtomicI32, AtomicUsize, Ordering},
    };

    const MAX_SAMPLES: usize = 65_536;
    const MAX_DEPTH: usize = 40;

    struct SampleRing {
        frames: UnsafeCell<[[usize; MAX_DEPTH]; MAX_SAMPLES]>,
    }
    unsafe impl Sync for SampleRing {}

    static SAMPLES: SampleRing = SampleRing {
        frames: UnsafeCell::new([[0usize; MAX_DEPTH]; MAX_SAMPLES]),
    };
    #[allow(clippy::declare_interior_mutable_const)]
    const ZERO_DEPTH: AtomicUsize = AtomicUsize::new(0);
    static SAMPLE_DEPTHS: [AtomicUsize; MAX_SAMPLES] = [ZERO_DEPTH; MAX_SAMPLES];
    static SAMPLE_CURSOR: AtomicUsize = AtomicUsize::new(0);
    static DROPPED_SAMPLES: AtomicUsize = AtomicUsize::new(0);
    static PROFILER_PID: AtomicI32 = AtomicI32::new(0);

    #[inline(always)]
    unsafe fn safe_read_frame_pair(pid: i32, rbp: usize) -> Option<(usize, usize)> {
        let mut pair = [0usize; 2];
        let local = libc::iovec {
            iov_base: pair.as_mut_ptr() as *mut libc::c_void,
            iov_len: std::mem::size_of::<[usize; 2]>(),
        };
        let remote = libc::iovec {
            iov_base: rbp as *mut libc::c_void,
            iov_len: std::mem::size_of::<[usize; 2]>(),
        };
        let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        if n == std::mem::size_of::<[usize; 2]>() as isize {
            Some((pair[0], pair[1]))
        } else {
            None
        }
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
        let pid = PROFILER_PID.load(Ordering::Relaxed);
        let uc = unsafe { &*(uctx as *const libc::ucontext_t) };
        let rip = uc.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
        let mut rbp = uc.uc_mcontext.gregs[libc::REG_RBP as usize] as usize;
        let rsp = uc.uc_mcontext.gregs[libc::REG_RSP as usize] as usize;

        let slot = unsafe {
            std::slice::from_raw_parts_mut(
                SAMPLES.frames.get().cast::<usize>().add(idx * MAX_DEPTH),
                MAX_DEPTH,
            )
        };
        let mut depth = 0usize;
        if rip >= 0x1000 {
            slot[0] = rip;
            depth = 1;
        }

        if pid > 0 {
            while depth < MAX_DEPTH
                && rbp != 0
                && (rbp & 7) == 0
                && rbp >= rsp
                && rbp.wrapping_sub(rsp) <= (16 << 20)
            {
                let Some((next_rbp, ret_rip)) = (unsafe { safe_read_frame_pair(pid, rbp) }) else {
                    break;
                };
                if ret_rip < 0x1000 {
                    break;
                }
                slot[depth] = ret_rip - 1;
                depth += 1;
                if next_rbp <= rbp || next_rbp - rbp > (16 << 20) {
                    break;
                }
                rbp = next_rbp;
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
            PROFILER_PID.store(unsafe { libc::getpid() }, Ordering::SeqCst);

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

            let (exe_path, exe_ranges, other_ranges, exe_base, is_pie) = read_proc_maps()?;
            let mut unique_exe_addrs: BTreeSet<usize> = BTreeSet::new();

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
                    if exe_ranges.iter().any(|&(s, e)| pc >= s && pc < e) {
                        let query_pc = if is_pie {
                            pc.saturating_sub(exe_base)
                        } else {
                            pc
                        };
                        unique_exe_addrs.insert(query_pc);
                    }
                }
                raw_stacks.push(row.to_vec());
            }

            let resolved = symbolize_exe_addrs(&exe_path, &unique_exe_addrs)?;

            let mut aggregated: HashMap<Vec<String>, usize> = HashMap::new();
            for pcs in raw_stacks {
                // Reverse leaf->root into root->leaf for folded / flamegraph format.
                let mut stack_names = Vec::with_capacity(pcs.len() * 2);
                for &pc in pcs.iter().rev() {
                    if exe_ranges.iter().any(|&(s, e)| pc >= s && pc < e) {
                        let query_pc = if is_pie {
                            pc.saturating_sub(exe_base)
                        } else {
                            pc
                        };
                        if let Some(frames) = resolved.get(&query_pc) {
                            // `addr2line -i` emits innermost-first; push outermost-first.
                            for name in frames.iter().rev() {
                                stack_names.push(name.clone());
                            }
                        } else {
                            stack_names.push(format!("[unknown:0x{query_pc:x}]"));
                        }
                    } else if let Some((_, _, label)) =
                        other_ranges.iter().find(|(s, e, _)| pc >= *s && pc < *e)
                    {
                        stack_names.push(label.clone());
                    } else {
                        stack_names.push("[kernel/unmapped]".to_string());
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

    #[allow(clippy::type_complexity)]
    fn read_proc_maps() -> Result<(
        std::path::PathBuf,
        Vec<(usize, usize)>,
        Vec<(usize, usize, String)>,
        usize,
        bool,
    )> {
        let exe_path = fs::read_link("/proc/self/exe").context("read_link /proc/self/exe")?;
        let exe_str = exe_path.to_string_lossy().into_owned();
        let elf_hdr = fs::read(&exe_path).context("read /proc/self/exe ELF header")?;
        let e_type = if elf_hdr.len() >= 18 {
            u16::from_le_bytes([elf_hdr[16], elf_hdr[17]])
        } else {
            3
        };
        let is_pie = e_type == 3; // ET_DYN

        let maps = fs::read_to_string("/proc/self/maps").context("read /proc/self/maps")?;
        let mut exe_ranges = Vec::new();
        let mut other_ranges = Vec::new();
        let mut exe_base: Option<usize> = None;

        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range_str) = parts.next() else {
                continue;
            };
            let Some(_perms) = parts.next() else {
                continue;
            };
            let Some(off_str) = parts.next() else {
                continue;
            };
            let _dev = parts.next();
            let _inode = parts.next();
            let path = parts.collect::<Vec<_>>().join(" ");
            let Some((start_s, end_s)) = range_str.split_once('-') else {
                continue;
            };
            let Ok(start) = usize::from_str_radix(start_s, 16) else {
                continue;
            };
            let Ok(end) = usize::from_str_radix(end_s, 16) else {
                continue;
            };
            let Ok(off) = usize::from_str_radix(off_str, 16) else {
                continue;
            };
            let clean_path = path.strip_suffix(" (deleted)").unwrap_or(&path);
            if clean_path == exe_str {
                if exe_base.is_none() {
                    exe_base = Some(start.saturating_sub(off));
                }
                exe_ranges.push((start, end));
            } else if !clean_path.is_empty() {
                let short = std::path::Path::new(clean_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(clean_path);
                other_ranges.push((start, end, format!("[{short}]")));
            }
        }
        Ok((
            exe_path,
            exe_ranges,
            other_ranges,
            exe_base.unwrap_or(0),
            is_pie,
        ))
    }

    fn clean_symbol(raw: &str) -> String {
        let base = raw.split(" (discriminator").next().unwrap_or(raw).trim();
        if let Some((prefix, suffix)) = base.rsplit_once("::h")
            && suffix.len() == 16
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return prefix.to_string();
        }
        base.to_string()
    }

    fn symbolize_exe_addrs(
        exe_path: &std::path::Path,
        addrs: &BTreeSet<usize>,
    ) -> Result<HashMap<usize, Vec<String>>> {
        let mut out = HashMap::new();
        if addrs.is_empty() {
            return Ok(out);
        }
        let mut child = Command::new("addr2line")
            .arg("-a")
            .arg("-f")
            .arg("-i")
            .arg("-C")
            .arg("-e")
            .arg(exe_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("spawn addr2line")?;

        {
            let stdin = child.stdin.as_mut().context("open addr2line stdin")?;
            for &addr in addrs {
                writeln!(stdin, "0x{addr:x}")?;
            }
        }
        let output = child.wait_with_output().context("wait addr2line")?;
        if !output.status.success() {
            anyhow::bail!("addr2line exited with {}", output.status);
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines().peekable();
        while let Some(line) = lines.next() {
            let trimmed = line.trim();
            if let Some(hex) = trimmed.strip_prefix("0x")
                && let Ok(addr) = usize::from_str_radix(hex, 16)
            {
                let mut frames = Vec::new();
                while let Some(&next_line) = lines.peek() {
                    let next_trim = next_line.trim();
                    if next_trim.starts_with("0x")
                        && usize::from_str_radix(&next_trim[2..], 16).is_ok()
                    {
                        break;
                    }
                    let func_line = lines.next().unwrap_or("??").trim();
                    let _file_line = lines.next(); // consume `file:line` line
                    if func_line == "??" {
                        frames.push(format!("0x{addr:x}"));
                    } else {
                        frames.push(clean_symbol(func_line));
                    }
                }
                if !frames.is_empty() {
                    out.insert(addr, frames);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod sampler {
    use anyhow::{Context, Result};
    use std::{
        cell::UnsafeCell,
        collections::{BTreeSet, HashMap},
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
    #[allow(clippy::declare_interior_mutable_const)]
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
        use std::io::Write;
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
            let output = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).output();
            let Ok(output) = output else {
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
            if !cur_frames.is_empty()
                && let Some(&addr) = chunk.get(addr_idx)
            {
                raw_by_addr.insert(addr, cur_frames);
            }
        }
        let demangled = demangle_batch(&unique_raw);
        let mut out = HashMap::with_capacity(raw_by_addr.len());
        for (addr, frames) in raw_by_addr {
            let resolved: Vec<String> = frames
                .into_iter()
                .map(|f| demangled.get(&f).cloned().unwrap_or(f))
                .collect();
            out.insert(addr, resolved);
        }
        Ok(out)
    }
}

#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
)))]
pub mod sampler {
    use anyhow::Result;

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

#[derive(Clone, Copy, ValueEnum)]
enum HashAlgoArg {
    Blake3,
    Sha256,
}

impl From<HashAlgoArg> for MessageHashAlgo {
    fn from(v: HashAlgoArg) -> Self {
        match v {
            HashAlgoArg::Blake3 => Self::Blake3,
            HashAlgoArg::Sha256 => Self::Sha256,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum NasModeArg {
    IdMap,
    HashSidecar,
    MsgIndex,
    FullMsgIndex,
    IdMapAndIndex,
    HashSidecarAndIndex,
    Null,
}

impl From<NasModeArg> for NasOutputMode {
    fn from(v: NasModeArg) -> Self {
        match v {
            NasModeArg::IdMap => Self::IdMap,
            NasModeArg::HashSidecar => Self::HashSidecar,
            NasModeArg::MsgIndex => Self::MsgIndex,
            NasModeArg::FullMsgIndex => Self::FullMsgIndex,
            NasModeArg::IdMapAndIndex => Self::IdMapAndIndex,
            NasModeArg::HashSidecarAndIndex => Self::HashSidecarAndIndex,
            NasModeArg::Null => Self::Null,
        }
    }
}

#[derive(Parser)]
#[command(name = "tx-prof")]
struct Cli {
    /// Run the hot-path serving / wire / address-index / Compact V2 benchmark + flamegraph suite.
    #[arg(long, default_value_t = false)]
    bench_hotpaths: bool,
    /// Profile the per-epoch `BZAX02` (+ optional `BZPD01`) address indexer with flamegraph + alloc counters.
    #[arg(long, default_value_t = false)]
    bench_address_epoch: bool,
    /// Optional `wallet-pda-epochs` root for `--bench-address-epoch`.
    #[arg(long)]
    pda_epochs_root: Option<PathBuf>,
    /// Exclude pure vote transactions for `--bench-address-epoch`.
    #[arg(long, default_value_t = false)]
    exclude_votes: bool,
    /// Stage 2 parallel bucket workers for `--bench-address-epoch`.
    #[arg(long, default_value_t = 4)]
    stage2_workers: usize,
    /// Max records per Stage 2 worker before chunked-concat (`4M` ≈ `80 MiB`/worker).
    #[arg(long, default_value_t = DEFAULT_STAGE2_CHUNK_CAP)]
    stage2_chunk_cap: usize,
    /// Suite filter for --bench-hotpaths: all, address_page, address_merge, bzax_shard, locator_slice, compact_v2.
    #[arg(long, default_value = "all")]
    suite: String,
    /// Iteration scale multiplier for --bench-hotpaths (increase for denser flamegraph samples).
    #[arg(long, default_value_t = 1)]
    iters_scale: usize,
    /// Path to a single-block `.compact-v2.zst` fixture for `--suite compact_v2`.
    #[arg(long)]
    fixture: Option<PathBuf>,
    /// Label printed in flamegraph title and JSON report.
    #[arg(long, default_value = "baseline")]
    label: String,
    #[arg(long, default_value = "/volume1/blockzilla/archive")]
    archive_root: PathBuf,
    #[arg(long)]
    epochs: Option<u64>,
    #[arg(long, default_value_t = 0)]
    start_row: usize,
    #[arg(long)]
    max_blocks: Option<usize>,
    #[arg(long)]
    workers: Option<usize>,
    #[arg(long, value_enum, default_value_t = NasModeArg::Null)]
    mode: NasModeArg,
    #[arg(long, value_enum, default_value_t = HashAlgoArg::Blake3)]
    hash_algo: HashAlgoArg,
    #[arg(long)]
    output_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 4096)]
    ed25519_batch_size: usize,
    #[arg(long, default_value_t = 16)]
    compressed_batch_mb: usize,
    #[arg(long, default_value_t = 10)]
    anchor_bits: u8,
    #[arg(long)]
    spill_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 4_000_000)]
    stage1_buffer_entries: usize,
    #[arg(long, default_value_t = false)]
    finalize: bool,
    #[arg(long, default_value_t = 2)]
    finalize_workers: usize,
    #[arg(long, default_value_t = false)]
    keep_stage1: bool,
    #[arg(long, default_value_t = false)]
    verify_all_ed25519: bool,
    #[arg(long, default_value_t = false)]
    no_drop_cache_behind: bool,
    #[arg(long, default_value_t = false)]
    no_prewarm_registry: bool,
    #[arg(long)]
    flamegraph_svg: Option<PathBuf>,
    #[arg(long)]
    folded_out: Option<PathBuf>,
    #[arg(long, default_value_t = 999)]
    freq: i32,
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn warm_color(name: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let r = 205 + ((h & 0x1f) as u8);
    let g = 75 + (((h >> 8) & 0x7f) as u8);
    let b = 30 + (((h >> 16) & 0x3f) as u8);
    format!("rgb({r},{g},{b})")
}

pub fn write_flamegraph_svg(
    path: &std::path::Path,
    title: &str,
    stacks: &[(Vec<String>, usize)],
    total_samples: usize,
) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    #[derive(Default)]
    struct Node {
        count: usize,
        children: HashMap<String, Node>,
    }

    let mut root = Node::default();
    for (stack, count) in stacks {
        if *count == 0 {
            continue;
        }
        root.count += *count;
        let mut cur = &mut root;
        for frame in stack {
            cur = cur.children.entry(frame.clone()).or_default();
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

    let mut rects = Vec::new();
    let total_f = total_samples.max(1) as f64;
    let width = 1400.0_f64;
    let xpad = 10.0_f64;
    let usable_w = width - 2.0 * xpad;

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
        let mut children: Vec<(&String, &Node)> = node.children.iter().collect();
        children.sort_by(|a, b| a.0.cmp(b.0));
        let mut cx = x;
        for (cname, cnode) in children {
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

pub fn summarize_stacks(
    stacks: &[(Vec<String>, usize)],
    total_samples: usize,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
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
    let to_top_list = |map: HashMap<String, usize>| -> Vec<serde_json::Value> {
        let mut vec: Vec<_> = map.into_iter().collect();
        vec.sort_by(|a, b| b.1.cmp(&a.1));
        let denom = total_samples.max(1) as f64;
        vec.into_iter()
            .take(25)
            .map(|(name, samples)| {
                json!({
                    "fn": name,
                    "samples": samples,
                    "pct": (samples as f64 * 100.0) / denom,
                })
            })
            .collect()
    };
    (to_top_list(self_counts), to_top_list(inclusive_counts))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.bench_hotpaths {
        return bench_hotpaths::run_hotpaths(&bench_hotpaths::HotpathBenchConfig {
            suite: cli.suite,
            iters_scale: cli.iters_scale,
            fixture: cli.fixture,
            flamegraph_svg: cli.flamegraph_svg,
            folded_out: cli.folded_out,
            freq: cli.freq,
            label: cli.label,
        });
    }
    if cli.bench_address_epoch {
        let epoch = cli
            .epochs
            .context("--epochs is required with --bench-address-epoch")?;
        let out_dir = cli
            .output_dir
            .clone()
            .context("--output-dir is required with --bench-address-epoch")?;
        let spill_dir = cli
            .spill_dir
            .clone()
            .unwrap_or_else(|| out_dir.with_extension("spill"));
        let workers = cli
            .workers
            .unwrap_or_else(AddressEpochIndexOptions::default_workers);
        let pda_bin = cli.pda_epochs_root.as_ref().and_then(|root| {
            let cand = root.join(format!("epoch-{epoch}")).join("pdas.bin");
            cand.is_file().then_some(cand)
        });
        let opts = AddressEpochIndexOptions {
            epoch_dir: cli.archive_root.join(format!("epoch-{epoch}")),
            epoch,
            output_dir: out_dir,
            spill_dir,
            pda_bin,
            exclude_votes: cli.exclude_votes,
            start_row: cli.start_row,
            max_blocks: cli.max_blocks,
            workers,
            stage2_workers: cli.stage2_workers,
            stage2_chunk_cap: cli.stage2_chunk_cap,
            compressed_batch_mb: cli.compressed_batch_mb,
            drop_cache_behind: !cli.no_drop_cache_behind,
            sync: false,
            overwrite: true,
            hdd_gate: None,
        };

        reset_alloc_counters();
        let sampler = sampler::CpuSampler::start(cli.freq)?;
        let report = build_address_index_for_epoch(&opts)?;
        let (stacks, total_samples, dropped_samples) = sampler.stop_and_symbolize()?;

        let alloc = snapshot_allocs();
        let txs = report.transactions_scanned.max(1) as f64;
        let postings = report.meta.total_postings.max(1) as f64;
        let title = format!(
            "addr-epoch-{epoch} ({}, w={workers}, {:.0} tx/s, {:.1}s, {:.2} allocs/tx)",
            cli.label,
            report.scan_tx_per_sec,
            report.total_elapsed_ms / 1000.0,
            alloc.alloc_calls as f64 / txs,
        );
        if let Some(ref svg_path) = cli.flamegraph_svg {
            write_flamegraph_svg(svg_path, &title, &stacks, total_samples)?;
        }
        if let Some(ref folded_path) = cli.folded_out {
            if let Some(parent) = folded_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let mut w = BufWriter::new(File::create(folded_path)?);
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
                "report": report,
                "alloc_stats": {
                    "alloc_calls": alloc.alloc_calls,
                    "dealloc_calls": alloc.dealloc_calls,
                    "realloc_calls": alloc.realloc_calls,
                    "alloc_bytes": alloc.alloc_bytes,
                    "peak_live_bytes": alloc.peak_live_bytes,
                    "allocs_per_tx": alloc.alloc_calls as f64 / txs,
                    "bytes_per_tx": alloc.alloc_bytes as f64 / txs,
                    "allocs_per_1k_postings": (alloc.alloc_calls as f64 * 1000.0) / postings,
                    "bytes_per_posting": alloc.alloc_bytes as f64 / postings,
                },
                "total_samples": total_samples,
                "dropped_samples": dropped_samples,
                "top_self": top_self,
                "top_inclusive": top_inclusive,
            }))?
        );
        return Ok(());
    }
    let epoch = cli
        .epochs
        .context("--epochs is required unless --bench-hotpaths is set")?;
    let mode: NasOutputMode = cli.mode.into();
    if mode != NasOutputMode::Null && cli.output_dir.is_none() {
        bail!("--output-dir is required unless --mode null");
    }
    if let Some(ref root) = cli.output_dir {
        fs::create_dir_all(root)?;
        if mode.wants_packed_96() {
            fs::create_dir_all(root.join("id-maps"))?;
        }
        if mode.wants_packed_32() {
            fs::create_dir_all(root.join("hash-sidecars"))?;
        }
    }

    let id_map_out = cli
        .output_dir
        .as_ref()
        .filter(|_| mode.wants_packed_96())
        .map(|r| r.join("id-maps").join(format!("epoch-{epoch}.bzid")));
    let hash_sidecar_out = cli
        .output_dir
        .as_ref()
        .filter(|_| mode.wants_packed_32())
        .map(|r| r.join("hash-sidecars").join(format!("epoch-{epoch}.bzmh")));
    let msg_index_dir = cli
        .output_dir
        .as_ref()
        .filter(|_| mode.wants_index())
        .map(|r| r.join("msg-index"));
    let full_msg_index_dir = cli
        .output_dir
        .as_ref()
        .filter(|_| mode.wants_full_msg_index())
        .map(|r| r.join("full-msg-index"));

    let workers = cli.workers.unwrap_or_else(NasIndexOptions::default_workers);
    let hash_algo: MessageHashAlgo = cli.hash_algo.into();
    let opts = NasIndexOptions {
        epoch_dir: cli.archive_root.join(format!("epoch-{epoch}")),
        epoch,
        start_row: cli.start_row,
        max_blocks: cli.max_blocks,
        workers,
        ed25519_batch_size: cli.ed25519_batch_size,
        verify_all_ed25519: cli.verify_all_ed25519,
        drop_cache_behind: !cli.no_drop_cache_behind,
        prewarm_registry: !cli.no_prewarm_registry,
        compressed_batch_mb: cli.compressed_batch_mb,
        anchor_bits: cli.anchor_bits,
        sync: false,
        hash_algo,
        mode,
        id_map_out,
        hash_sidecar_out,
        msg_index_dir,
        full_msg_index_dir: full_msg_index_dir.clone(),
        spill_dir: cli.spill_dir.clone(),
        stage1_buffer_entries: cli.stage1_buffer_entries,
    };

    reset_alloc_counters();
    let sampler = sampler::CpuSampler::start(cli.freq)?;
    let mut report = run_nas_epoch_indexer(&opts)?;
    let mut finalize_meta = None;
    let mut finalize_ms: Option<f64> = None;
    if cli.finalize
        && let Some(ref dir) = full_msg_index_dir
    {
        let t_fin = std::time::Instant::now();
        let meta = finalize_full_msg_index_with_algo(
            dir,
            cli.spill_dir.as_deref(),
            cli.anchor_bits,
            cli.finalize_workers,
            cli.keep_stage1,
            false,
            Some(hash_algo),
        )?;
        finalize_ms = Some(t_fin.elapsed().as_secs_f64() * 1000.0);
        report.output_bytes = meta.total_file_bytes;
        finalize_meta = Some(meta);
    }
    let (stacks, total_samples, dropped_samples) = sampler.stop_and_symbolize()?;

    let alloc_calls = ALLOC_CALLS.load(Ordering::SeqCst);
    let dealloc_calls = DEALLOC_CALLS.load(Ordering::SeqCst);
    let realloc_calls = REALLOC_CALLS.load(Ordering::SeqCst);
    let alloc_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let peak_live_bytes = PEAK_LIVE_BYTES.load(Ordering::SeqCst);

    let txs = report.transactions.max(1) as f64;
    let title = format!(
        "epoch-{epoch} ({mode:?}, w={workers}, {:.0} tx/s, {:.2} allocs/tx, {:.1} B/tx)",
        report.tx_per_sec,
        alloc_calls as f64 / txs,
        alloc_bytes as f64 / txs,
    );

    if let Some(ref svg_path) = cli.flamegraph_svg {
        write_flamegraph_svg(svg_path, &title, &stacks, total_samples)?;
    }

    if let Some(ref folded_path) = cli.folded_out {
        if let Some(parent) = folded_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut w = BufWriter::new(File::create(folded_path)?);
        let mut sorted = stacks.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        for (frames, count) in sorted {
            writeln!(w, "{} {}", frames.join(";"), count)?;
        }
        w.flush()?;
    }

    let mut self_counts: HashMap<String, usize> = HashMap::new();
    let mut inclusive_counts: HashMap<String, usize> = HashMap::new();
    for (frames, count) in &stacks {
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

    let to_top_list = |map: HashMap<String, usize>| -> Vec<serde_json::Value> {
        let mut vec: Vec<_> = map.into_iter().collect();
        vec.sort_by(|a, b| b.1.cmp(&a.1));
        let denom = total_samples.max(1) as f64;
        vec.into_iter()
            .take(20)
            .map(|(name, samples)| {
                json!({
                    "fn": name,
                    "samples": samples,
                    "pct": (samples as f64 * 100.0) / denom,
                })
            })
            .collect()
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "report": report,
            "finalize_meta": finalize_meta,
            "finalize_ms": finalize_ms,
            "alloc_stats": {
                "alloc_calls": alloc_calls,
                "dealloc_calls": dealloc_calls,
                "realloc_calls": realloc_calls,
                "alloc_bytes": alloc_bytes,
                "peak_live_bytes": peak_live_bytes,
                "allocs_per_tx": alloc_calls as f64 / txs,
                "bytes_per_tx": alloc_bytes as f64 / txs,
            },
            "total_samples": total_samples,
            "dropped_samples": dropped_samples,
            "top_self": to_top_list(self_counts),
            "top_inclusive": to_top_list(inclusive_counts),
        }))?
    );

    Ok(())
}
