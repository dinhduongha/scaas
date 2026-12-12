// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Review P-C on the pool prover's heap (P1b + P2 code review A-3 / B-1 / C-1): building an op 9 / 10 circuit with
//! its witness makes no separate heap copy of the kept change's a′‖ρ′ hash input (the builder's rows hold the words
//! and are wiped on drop; a gadget's own heap copy was not). Code review round 2 D-3: the test counts the heap
//! allocations made while withdraw assembles that input (the test-hooks window `pool::hooks::A2R_OPEN`) and requires
//! none; it reads no freed memory. UNAUDITED.
#![cfg(feature = "test-hooks")]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqz_stmt::pool::{PoolName, OP_TAGS};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::hooks::{A2R_OPEN, A2R_OPENED};
use pqzh_ligero::pool::rel::{self, ChangeWit, Wit};
use pqzh_ligero::pool::PoolMatrix;
use pqzh_ligero::Params;

struct Count;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if A2R_OPEN.load(Ordering::SeqCst) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if A2R_OPEN.load(Ordering::SeqCst) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if A2R_OPEN.load(Ordering::SeqCst) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Count = Count;

#[test]
fn withdraw_assembles_the_change_hash_input_off_the_heap() {
    let ell = Params::proven().ell;
    let mut n = 0;
    for (name, f) in OP_TAGS {
        if !matches!(
            name,
            PoolName::Withdraw | PoolName::WithdrawCommit | PoolName::WithdrawHidden
        ) {
            continue;
        }
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let x = honest(name, f, m);
            let Wit::Withdraw(w) = &x.wit else {
                panic!("{name:?}: a withdraw witness")
            };
            assert!(
                matches!(w.change, ChangeWit::Kept { .. }),
                "{name:?}: the fixture keeps its change"
            );
            ALLOCS.store(0, Ordering::SeqCst);
            let opened = A2R_OPENED.load(Ordering::SeqCst);
            let built = rel::build(&x.stmt, Some(&x.wit), ell).is_some();
            assert!(built, "{name:?} {f:?} {m:?}: built");
            // the positive control: the build went through the window
            assert!(
                A2R_OPENED.load(Ordering::SeqCst) > opened,
                "{name:?} {f:?} {m:?}: the a′‖ρ′ assembly never ran"
            );
            assert_eq!(
                ALLOCS.load(Ordering::SeqCst),
                0,
                "{name:?} {f:?} {m:?}: a heap allocation while assembling a′‖ρ′"
            );
            n += 1;
        }
    }
    eprintln!("pool wipe: {n} op 9 / 10 builds, no heap allocation in the a′‖ρ′ assembly");
    assert!(n >= 4, "too few builds");
}
