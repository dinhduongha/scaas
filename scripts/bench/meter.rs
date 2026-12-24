// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The one meter of the bench binaries `scripts/bench/run.sh` calls (each includes this file with `#[path]`): a counting
//! allocator, `run` (n timed calls) and one JSON line per operation, read by `scripts/bench/bench.py`. `heap_peak_mib`: the
//! process's Rust heap during the calls (stacks and C allocations not counted); `heap_added_mib`: the part above what was live
//! when they started. UNAUDITED measuring code, never part of a product build.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(n: usize) {
    PEAK.fetch_max(LIVE.fetch_add(n, Relaxed) + n, Relaxed);
}

// SAFETY: every call forwards to `System` with the caller's arguments; the counters allocate nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        grew(l.size());
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        grew(l.size());
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        LIVE.fetch_sub(l.size(), Relaxed);
        grew(new);
        System.realloc(p, l, new)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// `n` timed calls. Quantiles by the nearest index, so with few calls the p99 is the slowest one.
pub struct Stat {
    pub n: usize,
    pub first: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    pub heap_peak: f64,
    pub heap_added: f64,
}

/// `n` (at least 1) calls of `f(i)`, each timed alone; the last answer. A dropped answer is outside the clock.
pub fn run<T>(n: usize, mut f: impl FnMut(usize) -> T) -> (Stat, T) {
    const MIB: f64 = (1 << 20) as f64;
    let mut ms = Vec::with_capacity(n);
    let start = LIVE.load(Relaxed);
    PEAK.store(start, Relaxed);
    let mut last = None;
    for i in 0..n.max(1) {
        drop(last.take());
        let t = Instant::now();
        let x = f(i);
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        last = Some(x);
    }
    let peak = PEAK.load(Relaxed);
    let first = ms[0];
    ms.sort_by(f64::total_cmp);
    let q = |p: f64| ms[((ms.len() - 1) as f64 * p).round() as usize];
    let s = Stat {
        n: ms.len(),
        first,
        p50: q(0.5),
        p95: q(0.95),
        p99: q(0.99),
        max: q(1.0),
        heap_peak: peak as f64 / MIB,
        heap_added: peak.saturating_sub(start) as f64 / MIB,
    };
    (s, last.expect("one call"))
}

impl Stat {
    pub fn json(&self) -> String {
        format!(
            "{{\"n\": {}, \"first_ms\": {:.3}, \"p50_ms\": {:.3}, \"p95_ms\": {:.3}, \"p99_ms\": {:.3}, \"max_ms\": {:.3}, \
             \"heap_peak_mib\": {:.2}, \"heap_added_mib\": {:.2}}}",
            self.n, self.first, self.p50, self.p95, self.p99, self.max, self.heap_peak, self.heap_added
        )
    }
}

/// One operation's line: `prove` (or sign, seal, build) and `verify` (or open), and named numbers (`proof_bytes`, …).
pub fn line(op: &str, prove: Option<&Stat>, verify: Option<&Stat>, numbers: &[(&str, usize)]) {
    let mut s = format!("{{\"op\": \"{op}\", \"target\": \"native\"");
    for (k, x) in [("prove", prove), ("verify", verify)] {
        if let Some(x) = x {
            s += &format!(", \"{k}\": {}", x.json());
        }
    }
    for (k, v) in numbers {
        s += &format!(", \"{k}\": {v}");
    }
    println!("{s}}}");
}

/// The run's first argument at `i` as a count, `default` without one. A debug build is refused: its figures mean nothing.
pub fn count(i: usize, default: usize) -> usize {
    if cfg!(debug_assertions) {
        eprintln!("a release build only (--release)");
        std::process::exit(2);
    }
    std::env::args()
        .nth(i)
        .map_or(default, |a| a.parse().expect("runs: a number"))
}
