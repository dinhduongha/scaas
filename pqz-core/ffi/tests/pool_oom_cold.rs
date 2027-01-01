// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The memory of the pool's cached circuits, cold (final L0 + L1 review A-1, A-2, B-3): a reservation refused while the
//! provider makes them is a node fault by name, kept nowhere, never a verdict over a per-call rebuild; the next call
//! makes them and answers. Under on-demand (pqz-ffi `pool-circuit-cache-on-demand`) also: each shape's build holds at
//! most `SHAPE_RESERVE` live, and a proof over the known length builds no shape. One test: the cached circuits are per
//! process, so its order is its meaning. UNAUDITED.
#![cfg(all(feature = "pqzh", feature = "prove", feature = "test-hooks"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use pqz_ffi::{pool, selftest, NodeFault};
use pqzh_ligero::pool::{circuit_cache, rel};

struct Cap;
/// every request of at least this many bytes is refused; the first one refused since LIMIT was armed
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
static REFUSED: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Cap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.size() >= LIMIT.load(SeqCst) {
            let _ = REFUSED.compare_exchange(0, l.size(), SeqCst, SeqCst);
            return std::ptr::null_mut();
        }
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            PEAK.fetch_max(LIVE.fetch_add(l.size(), SeqCst) + l.size(), SeqCst);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), SeqCst);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Cap = Cap;

/// `f` with every request of `limit` bytes or more refused, and the first one refused
fn armed<T>(limit: usize, f: impl FnOnce() -> T) -> (T, usize) {
    REFUSED.store(0, SeqCst);
    LIMIT.store(limit, SeqCst);
    let r = f();
    LIMIT.store(usize::MAX, SeqCst);
    (r, REFUSED.load(SeqCst))
}

#[test]
fn cold_cache_out_of_memory_is_a_fault() {
    if !pqz_stmt::pool::HAS_POOL || circuit_cache::MODE == "off" || circuit_cache::MODE == "file" {
        return;
    }
    let on_demand = circuit_cache::MODE == "on-demand";
    let (st, pf) = selftest::pool_pairs()[0];
    if on_demand {
        // the row count known from a build of its own: an over-long proof is refused before the lookup
        let w = |at: usize| <[u8; 32]>::try_from(&st[at..at + 32]).unwrap();
        let max = pool::max_proof_len(12, &w(0), &w(32)).expect("a pool relation");
        let b0 = rel::BUILDS.with(|c| c.get());
        assert_eq!(pool::verify(12, st, &vec![0; max + 1]), Ok(false));
        assert_eq!(
            rel::BUILDS.with(|c| c.get()) - b0,
            0,
            "a length refusal builds no shape"
        );
    }
    let want = if on_demand {
        circuit_cache::SHAPE_RESERVE
    } else {
        circuit_cache::ALL_RESERVE
    };
    for _ in 0..2 {
        let (r, refused) = armed(want, || pool::verify(12, st, pf));
        assert_eq!(r, Err(NodeFault), "never a verdict of a rebuild");
        assert_eq!(refused, want, "the provider's reservation");
    }
    if !on_demand {
        let (r, refused) = armed(50_000, selftest::pool_digest);
        assert_eq!((r, refused), (Err(NodeFault), want), "op 15, cold");
    }
    assert_eq!(pool::verify(12, st, pf), Ok(true), "the next call answers");
    if on_demand {
        let (r, refused) = armed(want, || pool::verify(12, st, pf));
        assert_eq!((r, refused), (Ok(true), 0), "a kept shape reserves nothing");
        // the other matrix's variant, its row count known to nobody yet (rows_of records nothing): its first verify
        // records it, so an over-long proof builds not even the statement's pass
        let (st, pf) = selftest::pool_pairs()[1];
        let p = &pqz_ffi::pqzh::PARAMS;
        let max = p.max_len_rows(rel::rows_of(12, st, p).expect("a pool relation"));
        assert_eq!(pool::verify(12, st, pf), Ok(true));
        let b0 = rel::BUILDS.with(|c| c.get());
        assert_eq!(pool::verify(12, st, &vec![0; max + 1]), Ok(false));
        assert_eq!(
            rel::BUILDS.with(|c| c.get()) - b0,
            0,
            "a verify over a kept shape records the row count"
        );
        shapes_fit_their_reserve();
    }
    assert!(selftest::pool_digest().is_ok());
}

/// every variant's `build_shape` within `SHAPE_RESERVE`: its peak live bytes, its own forms added in full (those another
/// variant made first are not allocated again)
fn shapes_fit_their_reserve() {
    use pqz_stmt::pool::variants;
    use pqzh_ligero::pool::PoolMatrix;
    let mut top = (0, String::new());
    for (n, f) in variants() {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let base = LIVE.load(SeqCst);
            PEAK.store(base, SeqCst);
            let k = circuit_cache::build_shape(n, f, m, pqz_ffi::pqzh::PARAMS.ell).unwrap();
            let peak = PEAK.load(SeqCst) - base;
            let rings = k.rings.iter().flat_map(|(x, e)| x.iter().chain(e));
            let forms: std::collections::HashMap<_, _> = k
                .virt
                .iter()
                .chain(&k.lin)
                .chain(rings)
                .map(|f| (f.as_ptr(), 16 * f.len() + 16))
                .collect();
            let all = peak + forms.values().sum::<usize>();
            if all > top.0 {
                top = (all, format!("{n:?} {f:?} {m:?}"));
            }
        }
    }
    eprintln!(
        "pool_oom_cold {}: the largest shape build {} B ({})",
        pqz_stmt::SET,
        top.0,
        top.1
    );
    assert!(
        top.0 <= circuit_cache::SHAPE_RESERVE,
        "{}: {} B > SHAPE_RESERVE",
        top.1,
        top.0
    );
}
