//! Review P-D: when one of the verifier's buffers cannot be reserved, `try_verify` reports `Err(Oom)` (pqz-ffi:
//! `NodeFault`) instead of aborting the process, and never a verdict. A global allocator that refuses every allocation
//! of at least LIMIT bytes while armed; the limits stay above the largest allocation `try_verify` leaves infallible (a
//! decoded public-key vector, N u64: 16 KiB at n2048-kmax1024, 20 KiB at n2560-kmax16384; the 512 KiB matrix A is built by the `prove` that makes the test proof, before
//! the allocator is armed).
#![cfg(feature = "bench")]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqzh_ligero::client::setup;
use pqzh_ligero::{prove, try_verify, Form, Oom, Params};

struct Cap;
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
/// the largest request while RECORD is set: the verifier's peak single allocation
static RECORD: AtomicBool = AtomicBool::new(false);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Cap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if RECORD.load(Ordering::SeqCst) {
            LARGEST.fetch_max(l.size(), Ordering::SeqCst);
        }
        if l.size() >= LIMIT.load(Ordering::SeqCst) {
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
fn verifier_out_of_memory_is_a_fault() {
    let s = setup();
    let p = Params::proven();
    for f in [Form::Register, Form::Transfer] {
        let (st, w) = s.rel(f);
        let pf = prove(f.op(), st, w, [1; 32], &p).unwrap();
        assert_eq!(try_verify(f.op(), st, &pf, &p), Ok(true));
        // 1 MiB: nothing refused; 200 kB: nothing refused either since spike C's `eta_pow` (owner 2026-12-07; was
        // Err(Oom): the domain H_n's table, 262 kB, is no longer built); 50 kB: the decoded w (52 kB); 20 kB: the same (above
        // a decoded public-key vector of N u64, infallible: 20,480 B at n2560-kmax16384, so 20,481 there)
        let low = 20_000usize.max(8 * pqzh_ligero::pqz_stmt::N + 1);
        let r: Vec<_> = [1 << 20, 200_000, 50_000, low]
            .map(|limit| {
                LIMIT.store(limit, Ordering::SeqCst);
                let r = try_verify(f.op(), st, &pf, &p);
                LIMIT.store(usize::MAX, Ordering::SeqCst);
                r
            })
            .to_vec();
        assert_eq!(r, [Ok(true), Ok(true), Err(Oom), Err(Oom)], "{f:?}");
        // the boundary: the verifier's largest single request (since eta_pow below 200 kB) refused is a fault, one
        // byte more is a verdict
        LARGEST.store(0, Ordering::SeqCst);
        RECORD.store(true, Ordering::SeqCst);
        assert_eq!(try_verify(f.op(), st, &pf, &p), Ok(true));
        RECORD.store(false, Ordering::SeqCst);
        let peak = LARGEST.load(Ordering::SeqCst);
        eprintln!("oom {f:?}: the verifier's largest request {peak} B");
        assert!(peak < 200_000, "{f:?}: peak {peak}");
        let at = |limit: usize| {
            LIMIT.store(limit, Ordering::SeqCst);
            let r = try_verify(f.op(), st, &pf, &p);
            LIMIT.store(usize::MAX, Ordering::SeqCst);
            r
        };
        assert_eq!(
            (at(peak + 1), at(peak)),
            (Ok(true), Err(Oom)),
            "{f:?} at {peak}"
        );
    }
}
