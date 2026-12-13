// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 15 (the pool self-test; op 13 until the owner's numbering of 2026-12-08) under a panic (L0+L1 review cx R-3 =
//! Fable R-2 = Fable E-2): the pool self-test's inputs are fixed, so a panic while it computes is a node fault, as op
//! 6's (`Err(NodeFault)`, status 4, `out` untouched), never the caller's input (status 3); nothing is cached, and the
//! next call computes the digest. A process of its own (no other test fills the
//! cache first; the hook disturbs every PQZH verify). The counted entry's count on the exits that are not a result
//! (the Merkle hash plan, Task 3): here too, for its hooks. UNAUDITED.
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Mutex;

use pqz_ffi::*;

/// one test at a time holds the process-wide hooks
static HOOKS: Mutex<()> = Mutex::new(());

fn c_abi(inp: &[u8]) -> (i32, [u8; 32]) {
    let mut out = [0xEEu8; 32];
    let rc = unsafe { pqz_precompile(inp.as_ptr(), inp.len(), out.as_mut_ptr(), 32) };
    (rc, out)
}

#[cfg(feature = "pqzh")]
#[test]
fn op15_panic_is_a_node_fault() {
    if !pqz_stmt::pool::HAS_POOL {
        return;
    }
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let op15 = [15u8, 0, 0, 0, 0];
    pqzh::TEST_PANIC.store(true, Relaxed);
    assert_eq!(
        selftest::pool_digest(),
        Err(NodeFault),
        "a panic in the pool self-test"
    );
    assert_eq!(precompile(&op15), Err(Error::NodeFault));
    assert_eq!(
        c_abi(&op15),
        (PQZ_FFI_NODE_FAULT, [0xEE; 32]),
        "status 4, out untouched"
    );
    pqzh::TEST_PANIC.store(false, Relaxed);
    let d = selftest::pool_digest().expect("computed after the fault");
    assert_ne!(d, [0; 32]);
    assert_eq!(c_abi(&op15), (PQZ_FFI_OK, d));
}

/// Final L0 + L1 review B-1: a cached circuit that is not the statement's variant's is a node fault (status 4, nothing
/// written) on an ordinary pool input, never an invalid proof; the next call answers. A provider that caches circuits
/// only (re-review X-4): off has none to swap, and file loads none without a pin
#[cfg(feature = "pqzh")]
#[test]
fn another_cached_circuit_is_a_node_fault() {
    if !pqz_stmt::pool::HAS_POOL || !matches!(pool::CIRCUIT_CACHE_MODE, "preload" | "on-demand") {
        return;
    }
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    assert!(pool::init().is_ok());
    let &(st, pf) = selftest::pool_pairs()
        .iter()
        .find(|(st, _)| st[32..64] == pqz_stmt::pool::PQZH_POOL_ID_MDS)
        .expect("an MDS pair");
    let x = stmt::input(12, st, pf);
    pqzh::TEST_OTHER_SHAPE.store(true, Relaxed);
    let r = (c_abi(&x), counted(&x));
    pqzh::TEST_OTHER_SHAPE.store(false, Relaxed);
    assert_eq!(
        r.0,
        (PQZ_FFI_NODE_FAULT, [0xEE; 32]),
        "status 4, out untouched"
    );
    assert_eq!(r.1, (PQZ_FFI_NODE_FAULT, 0, [0xEE; 48]), "count 0");
    assert_eq!(c_abi(&x), (PQZ_FFI_OK, VALID), "the control");
}

/// `pqz_precompile_bytes` with a 32-byte capacity: (status, count, the destination and a 16-byte tail); all prefilled
fn counted(inp: &[u8]) -> (i32, usize, [u8; 48]) {
    let mut out = [0xEEu8; 48];
    let mut n = usize::MAX;
    let rc = unsafe { pqz_precompile_bytes(inp.as_ptr(), inp.len(), out.as_mut_ptr(), 32, &mut n) };
    (rc, n, out)
}

/// The Merkle hash plan, Task 3 (PQP-0054 "The native boundary"): the counted entry's count on each exit that is not a
/// result. A node fault (the worker unavailable for op 6's self-test, which nothing in this process computed before):
/// status 4, count 0, nothing written. An input over `MAX_INPUT`: the revert status, the zero word, count 32. An input
/// panic (the Ligero hook in the pool verify of op 15's compiled pair, at a pool set): status 3, the zero word, count 32.
/// The tail past the capacity untouched; each beside its control.
#[test]
fn count_on_fault_exits() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let six = [6u8, 0, 0, 0, 0];
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let fault = counted(&six);
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(
        (fault.0, fault.1),
        (PQZ_FFI_NODE_FAULT, 0),
        "a node fault: count 0"
    );
    assert_eq!(fault.2, [0xEE; 48], "a node fault writes nothing");
    let (rc, n, out) = counted(&six);
    assert_eq!((rc, n), (PQZ_FFI_OK, 32), "op 6 after the fault");
    assert_eq!(out[..32], precompile(&six).unwrap());
    assert_eq!(out[32..], [0xEE; 16]);

    let big = vec![1u8; MAX_INPUT + 1];
    let (rc, n, out) = counted(&big);
    assert_eq!((rc, n), (PQZ_FFI_REVERT, 32), "over MAX_INPUT");
    assert_eq!(out[..32], [0; 32]);
    assert_eq!(out[32..], [0xEE; 16]);

    #[cfg(feature = "pqzh")]
    if pqz_stmt::pool::HAS_POOL {
        let (st, pf) = selftest::pool_pairs()[0];
        let inp = stmt::input(12, st, pf);
        let (rc, n, out) = counted(&inp);
        assert_eq!(
            (rc, n, out[..32].to_vec()),
            (PQZ_FFI_OK, 32, VALID.to_vec()),
            "the control"
        );
        pqzh::TEST_PANIC.store(true, Relaxed);
        let p = counted(&inp);
        pqzh::TEST_PANIC.store(false, Relaxed);
        assert_eq!((p.0, p.1), (PQZ_FFI_INTERNAL, 32), "an input panic");
        assert_eq!(p.2[..32], [0; 32]);
        assert_eq!(p.2[32..], [0xEE; 16]);
    }
}
