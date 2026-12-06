// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! L0 review group 3 (Codex C-4, R-4, E-2; Fable R-4, R-5, E-3; PQP-52, review P-D): when a pool verifier buffer cannot
//! be reserved, `pool::verify` reports `Err(NodeFault)` instead of aborting the process, and never a verdict. A global
//! allocator refuses every allocation of at least LIMIT bytes while armed (pqzh-ligero's tests/oom.rs); unarmed, it
//! records a circuit build's peak live bytes (L0+L1 review cx E-1: the sum it holds at once), which the verifier's
//! precheck (`rel::BUILD_RESERVE`) must cover. The limits stay above the largest allocation the verifier leaves infallible (a decoded `N`-word vector of the
//! statement, `8 N` bytes). UNAUDITED.
#![cfg(all(feature = "pqzh", feature = "prove", feature = "test-hooks"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use pqz_ffi::{pool, NodeFault};
use pqz_stmt::pool::{Flags, PoolName, OP_TAGS};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::{rel, PoolMatrix};
use pqzh_ligero::Params;

struct Cap;
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
static RECORD: AtomicBool = AtomicBool::new(false);
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// the bytes live now and their peak while RECORD is set (L0+L1 review cx E-1: the sum one build holds at once, not
/// only its largest request); the default `realloc` goes through `alloc` and `dealloc`
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Cap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if RECORD.load(SeqCst) {
            LARGEST.fetch_max(l.size(), SeqCst);
        }
        if l.size() >= LIMIT.load(SeqCst) {
            return std::ptr::null_mut();
        }
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let now = LIVE.fetch_add(l.size(), SeqCst) + l.size();
            if RECORD.load(SeqCst) {
                PEAK.fetch_max(now, SeqCst);
            }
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

/// one armed test at a time (the limit is global)
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn pool_verifier_out_of_memory_is_a_fault() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // a build's peak live bytes (cx E-1: the sum it holds at once; its largest request is below it), every variant and
    // matrix, within the precheck; the largest printed (byte counts, not a timing)
    let p = Params::proven();
    let mut top = (0, String::new());
    for (n, f) in OP_TAGS {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let x = honest(n, f, m);
            let st = x.bytes();
            LARGEST.store(0, SeqCst);
            let base = LIVE.load(SeqCst);
            PEAK.store(base, SeqCst);
            RECORD.store(true, SeqCst);
            let rows = rel::rows_of(x.op, &st, &p);
            RECORD.store(false, SeqCst);
            assert!(rows.is_some(), "{n:?} {f:?} {m:?}");
            let (big, peak) = (LARGEST.load(SeqCst), PEAK.load(SeqCst) - base);
            assert!(
                big <= peak,
                "{n:?} {f:?} {m:?}: the largest request {big} B within the peak {peak} B"
            );
            if peak > top.0 {
                top = (peak, format!("{n:?} {f:?} {m:?}"));
            }
            assert!(
                peak <= rel::BUILD_RESERVE,
                "{n:?} {f:?} {m:?}: a build holds {peak} B at its peak > BUILD_RESERVE {}",
                rel::BUILD_RESERVE
            );
        }
    }
    eprintln!(
        "pool_oom {}: the largest build peak {} B ({}), BUILD_RESERVE {} B",
        pqz_stmt::SET,
        top.0,
        top.1,
        rel::BUILD_RESERVE
    );
    // the largest variant (WITHDRAW-HIDDEN C1U1, P2) and a small one: 1 GiB nothing refused; just above the precheck
    // (the combination's buffers, several MB for the large variant, may be refused there); 1 MiB, 200 kB, 50 kB and
    // just above 8 N: a fault; never a verdict of false, never an abort
    let c1u1 = Flags {
        a: false,
        c: true,
        l: false,
        u: true,
    };
    let z = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    let low = 20_000usize.max(8 * pqz_stmt::N + 1);
    for (n, f, m) in [
        (PoolName::WithdrawHidden, c1u1, PoolMatrix::P2),
        (PoolName::NoteIn, z, PoolMatrix::Mds),
    ] {
        let x = honest(n, f, m);
        let st = x.bytes();
        let pf = pool::prove_seeded(x.op, &st, &x.wit, [3; 32]).expect("the honest prover");
        let r: Vec<_> = [
            1 << 30,
            rel::BUILD_RESERVE + 1,
            1 << 20,
            200_000,
            50_000,
            low,
        ]
        .map(|limit| {
            LIMIT.store(limit, SeqCst);
            let r = pool::verify(x.op, &st, &pf);
            LIMIT.store(usize::MAX, SeqCst);
            r
        })
        .to_vec();
        let f = Err(NodeFault);
        assert!(r[1] == Ok(true) || r[1] == f, "{n:?} {m:?}: {:?}", r[1]);
        assert_eq!(
            [r[0], r[2], r[3], r[4], r[5]],
            [Ok(true), f, f, f, f],
            "{n:?} {m:?}"
        );
    }
}

/// L0 review group 6 (Codex R-9): op 13's digest under a verifier fault is `Err(NodeFault)`, never a panic, and only a
/// success is cached: the same call unarmed then answers the digest
#[test]
fn pool_digest_fault_not_cached() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if !pqz_stmt::pool::HAS_POOL {
        return;
    }
    LIMIT.store(50_000, SeqCst);
    let r = std::panic::catch_unwind(pqz_ffi::selftest::pool_digest);
    LIMIT.store(usize::MAX, SeqCst);
    assert_eq!(r.ok(), Some(Err(NodeFault)), "a fault, not a panic");
    let d = pqz_ffi::selftest::pool_digest().expect("the retry computes");
    let want = pqz_ffi::selftest::pool_report()
        .expect("no fault")
        .expect("a pool");
    assert_eq!(d, want.digest);
}
