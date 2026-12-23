//! Lightweight opt-in (`BZ_PROFILE=1`) per-stage timing and heap allocation profiler,
//! backed by `mimalloc::MiMalloc` for low-contention multi-core allocation on 24..=128 threads.
//! Zero overhead when `BZ_PROFILE` is unset; sharded across 64 cache-line-padded stripes when enabled.

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use mimalloc::MiMalloc;

static INNER: MiMalloc = MiMalloc;
static PROFILE_ENABLED: AtomicBool = AtomicBool::new(false);
static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

const NUM_STRIPES: usize = 64;

#[repr(align(64))]
struct AllocStripe {
    allocs: AtomicU64,
    reallocs: AtomicU64,
    deallocs: AtomicU64,
    alloc_bytes: AtomicU64,
    live_delta: AtomicI64,
}

impl AllocStripe {
    const fn new() -> Self {
        Self {
            allocs: AtomicU64::new(0),
            reallocs: AtomicU64::new(0),
            deallocs: AtomicU64::new(0),
            alloc_bytes: AtomicU64::new(0),
            live_delta: AtomicI64::new(0),
        }
    }
}

static STRIPES: [AllocStripe; NUM_STRIPES] = [const { AllocStripe::new() }; NUM_STRIPES];

#[inline(always)]
fn stripe_for_current_thread(stack_addr: usize) -> &'static AllocStripe {
    // Thread stacks are spaced >= 2 MiB apart; hashing `stack_addr >> 18` gives each worker
    // its own 64-byte cache-line-aligned stripe with zero TLS init recursion risk.
    let h = (stack_addr >> 18).wrapping_mul(0x9E37_79B9_7F4A_7C15usize);
    &STRIPES[(h >> 58) & (NUM_STRIPES - 1)]
}

pub fn init_from_env() {
    if std::env::var_os("BZ_PROFILE").is_some_and(|v| !v.is_empty() && v != "0") {
        PROFILE_ENABLED.store(true, Ordering::Relaxed);
    }
}

#[inline(always)]
pub fn enabled() -> bool {
    PROFILE_ENABLED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AllocSnapshot {
    pub allocs: u64,
    pub reallocs: u64,
    pub deallocs: u64,
    pub alloc_bytes: u64,
    pub live_bytes: u64,
    pub peak_live_bytes: u64,
}

#[inline]
fn sum_live_bytes() -> u64 {
    let mut sum = 0i128;
    for s in &STRIPES {
        sum += i128::from(s.live_delta.load(Ordering::Relaxed));
    }
    if sum <= 0 { 0 } else { sum as u64 }
}

pub fn alloc_snapshot() -> AllocSnapshot {
    let mut allocs = 0u64;
    let mut reallocs = 0u64;
    let mut deallocs = 0u64;
    let mut alloc_bytes = 0u64;
    let mut live_sum = 0i128;
    for s in &STRIPES {
        allocs = allocs.wrapping_add(s.allocs.load(Ordering::Relaxed));
        reallocs = reallocs.wrapping_add(s.reallocs.load(Ordering::Relaxed));
        deallocs = deallocs.wrapping_add(s.deallocs.load(Ordering::Relaxed));
        alloc_bytes = alloc_bytes.wrapping_add(s.alloc_bytes.load(Ordering::Relaxed));
        live_sum += i128::from(s.live_delta.load(Ordering::Relaxed));
    }
    let live_bytes = if live_sum <= 0 { 0 } else { live_sum as u64 };
    bump_peak(live_bytes);
    AllocSnapshot {
        allocs,
        reallocs,
        deallocs,
        alloc_bytes,
        live_bytes,
        peak_live_bytes: PEAK_LIVE_BYTES.load(Ordering::Relaxed),
    }
}

pub fn log_phase(label: &str, wall_s: f64, prev: AllocSnapshot) -> AllocSnapshot {
    let cur = alloc_snapshot();
    if enabled() {
        let da = cur.allocs.saturating_sub(prev.allocs);
        let dr = cur.reallocs.saturating_sub(prev.reallocs);
        let db = cur.alloc_bytes.saturating_sub(prev.alloc_bytes) as f64 / (1024.0 * 1024.0);
        let live_mb = cur.live_bytes as f64 / (1024.0 * 1024.0);
        let peak_mb = cur.peak_live_bytes as f64 / (1024.0 * 1024.0);
        eprintln!(
            "[bz-profile] phase={label:<24} wall={wall_s:7.2}s | allocs={da:>10} reallocs={dr:>8} alloc_MiB={db:9.1} | live={live_mb:7.1}MiB peak={peak_mb:7.1}MiB"
        );
    }
    cur
}

pub struct CountingSystemAlloc;

#[inline(always)]
fn bump_peak(live: u64) {
    let mut prev = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while live > prev {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            prev,
            live,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

unsafe impl GlobalAlloc for CountingSystemAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { INNER.alloc(layout) };
        if !ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let sz = layout.size() as u64;
            let stripe = stripe_for_current_thread(&layout as *const Layout as usize);
            let n = stripe.allocs.fetch_add(1, Ordering::Relaxed);
            stripe.alloc_bytes.fetch_add(sz, Ordering::Relaxed);
            stripe.live_delta.fetch_add(sz as i64, Ordering::Relaxed);
            if (n & 4095) == 0 || sz >= (1 << 20) {
                bump_peak(sum_live_bytes());
            }
        }
        ptr
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { INNER.alloc_zeroed(layout) };
        if !ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let sz = layout.size() as u64;
            let stripe = stripe_for_current_thread(&layout as *const Layout as usize);
            let n = stripe.allocs.fetch_add(1, Ordering::Relaxed);
            stripe.alloc_bytes.fetch_add(sz, Ordering::Relaxed);
            stripe.live_delta.fetch_add(sz as i64, Ordering::Relaxed);
            if (n & 4095) == 0 || sz >= (1 << 20) {
                bump_peak(sum_live_bytes());
            }
        }
        ptr
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { INNER.dealloc(ptr, layout) };
        if PROFILE_ENABLED.load(Ordering::Relaxed) {
            let stripe = stripe_for_current_thread(&layout as *const Layout as usize);
            stripe.deallocs.fetch_add(1, Ordering::Relaxed);
            stripe
                .live_delta
                .fetch_sub(layout.size() as i64, Ordering::Relaxed);
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { INNER.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let old_sz = layout.size() as i64;
            let new_sz = new_size as i64;
            let stripe = stripe_for_current_thread(&layout as *const Layout as usize);
            stripe.reallocs.fetch_add(1, Ordering::Relaxed);
            stripe
                .alloc_bytes
                .fetch_add(new_size as u64, Ordering::Relaxed);
            let delta = new_sz - old_sz;
            stripe.live_delta.fetch_add(delta, Ordering::Relaxed);
            if delta >= (1 << 20) {
                bump_peak(sum_live_bytes());
            }
        }
        new_ptr
    }
}
