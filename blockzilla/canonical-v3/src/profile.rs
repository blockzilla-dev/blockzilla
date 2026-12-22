//! Lightweight opt-in (`BZ_PROFILE=1`) per-stage timing and heap allocation profiler.
//! Zero overhead when `BZ_PROFILE` is unset.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static PROFILE_ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_LIVE_BYTES: AtomicU64 = AtomicU64::new(0);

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

pub fn alloc_snapshot() -> AllocSnapshot {
    AllocSnapshot {
        allocs: ALLOC_COUNT.load(Ordering::Relaxed),
        reallocs: REALLOC_COUNT.load(Ordering::Relaxed),
        deallocs: DEALLOC_COUNT.load(Ordering::Relaxed),
        alloc_bytes: ALLOC_BYTES.load(Ordering::Relaxed),
        live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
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
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let sz = layout.size() as u64;
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(sz, Ordering::Relaxed);
            let live = LIVE_BYTES
                .fetch_add(sz, Ordering::Relaxed)
                .saturating_add(sz);
            bump_peak(live);
        }
        ptr
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let sz = layout.size() as u64;
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(sz, Ordering::Relaxed);
            let live = LIVE_BYTES
                .fetch_add(sz, Ordering::Relaxed)
                .saturating_add(sz);
            bump_peak(live);
        }
        ptr
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        if PROFILE_ENABLED.load(Ordering::Relaxed) {
            DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            LIVE_BYTES.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && PROFILE_ENABLED.load(Ordering::Relaxed) {
            let old_sz = layout.size() as u64;
            let new_sz = new_size as u64;
            REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_sz, Ordering::Relaxed);
            if new_sz >= old_sz {
                let d = new_sz - old_sz;
                let live = LIVE_BYTES.fetch_add(d, Ordering::Relaxed).saturating_add(d);
                bump_peak(live);
            } else {
                LIVE_BYTES.fetch_sub(old_sz - new_sz, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}
