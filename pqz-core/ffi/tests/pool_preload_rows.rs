// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Preload records every variant's row count (re-review X-2, PQP-0052): right after `pool::init()`, the first proof of
//! a variant never verified in the process that is one byte above its `max_proof_len` is refused by its length alone,
//! with no verifier reservation; with `BUILD_RESERVE` refused it is `Ok(false)`, never a node fault. A process of its
//! own (the row counts and the cached circuits are per process). UNAUDITED.
#![cfg(feature = "pqzh")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use pqz_ffi::{pool, selftest};
use pqzh_ligero::pool::{circuit_cache, rel};

struct Cap;
/// every request of at least this many bytes is refused
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

unsafe impl GlobalAlloc for Cap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.size() >= LIMIT.load(SeqCst) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Cap = Cap;

#[test]
fn preload_refuses_an_oversized_first_proof_by_length() {
    if !pqz_stmt::pool::HAS_POOL || circuit_cache::MODE != "preload" {
        return;
    }
    pool::init().expect("the cached circuits");
    let ell = pqz_ffi::pqzh::PARAMS.ell;
    for (st, _) in selftest::pool_pairs() {
        let w = |at: usize| <[u8; 32]>::try_from(&st[at..at + 32]).unwrap();
        // the bound from the cached circuit's rows: `pool::max_proof_len` would record them itself
        let (n, f) = pqz_stmt::pool::from_op_tag(12, &w(0)).expect("an op 12 pair");
        let m = rel::matrix(&w(32)).expect("a pool id");
        let k = circuit_cache::shape(n, f, m, ell)
            .expect("preloaded")
            .expect("a shape");
        let long = vec![0; pqz_ffi::pqzh::PARAMS.max_len_rows(k.m) + 1];
        LIMIT.store(rel::BUILD_RESERVE, SeqCst);
        let r = pool::verify(12, st, &long);
        LIMIT.store(usize::MAX, SeqCst);
        assert_eq!(
            r,
            Ok(false),
            "{n:?} {f:?} {m:?}: refused by its length, no reservation"
        );
    }
}
