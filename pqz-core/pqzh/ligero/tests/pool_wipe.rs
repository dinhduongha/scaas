// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Review P-C on the pool prover's heap (P1b + P2 code review A-3 / B-1 / C-1): building an op 9 / 10 circuit with
//! its witness frees no heap buffer that still holds a word of the kept change's ρ′ (the builder's rows are wiped
//! on drop; a gadget's own heap copy is not). A global allocator scans every buffer freed while armed for the eight
//! ρ′ words of the fixture (hash outputs: no other buffer holds them by chance). UNAUDITED.
#![cfg(feature = "test-hooks")]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use pqz_stmt::pool::{PoolName, OP_TAGS};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::rel::{self, ChangeWit, Wit};
use pqzh_ligero::pool::PoolMatrix;
use pqzh_ligero::Params;

struct Scan;
static ARMED: AtomicBool = AtomicBool::new(false);
static MARKS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
static HITS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: `p` holds `l.size()` bytes until the System.dealloc below
            let b = unsafe { std::slice::from_raw_parts(p, l.size()) };
            for c in b.chunks_exact(8) {
                let w = u64::from_ne_bytes(c.try_into().unwrap());
                if MARKS.iter().any(|m| m.load(Ordering::SeqCst) == w) {
                    HITS.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Scan = Scan;

#[test]
fn withdraw_build_frees_no_copy_of_the_change_rho() {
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
            let ChangeWit::Kept { rho2 } = &w.change else {
                panic!("{name:?}: the fixture keeps its change")
            };
            for (k, r) in MARKS.iter().zip(rho2) {
                assert!(r.0 >> 32 != 0, "a marker word of 33 bits or more");
                k.store(r.0, Ordering::SeqCst);
            }
            HITS.store(0, Ordering::SeqCst);
            ARMED.store(true, Ordering::SeqCst);
            let b = rel::build(&x.stmt, Some(&x.wit), ell);
            let built = b.is_some();
            drop(b);
            ARMED.store(false, Ordering::SeqCst);
            assert!(built, "{name:?} {f:?} {m:?}: built");
            assert_eq!(
                HITS.load(Ordering::SeqCst),
                0,
                "{name:?} {f:?} {m:?}: a freed heap buffer held a word of rho'"
            );
            n += 1;
        }
    }
    eprintln!("pool wipe: {n} op 9 / 10 builds, no freed buffer held rho'");
    assert!(n >= 4, "too few builds");
}
