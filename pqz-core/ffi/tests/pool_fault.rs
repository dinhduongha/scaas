// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 15 (the pool self-test; op 13 until the owner's numbering of 2026-12-08) under a panic (L0+L1 review cx R-3 =
//! Fable R-2 = Fable E-2): the pool self-test's inputs are fixed, so a panic while it computes is a node fault, as op
//! 6's (`Err(NodeFault)`, status 4, `out` untouched), never the caller's input (status 3); nothing is cached, and the
//! next call computes the digest. A process of its own (no other test fills the
//! cache first; the hook disturbs every PQZH verify). UNAUDITED.
use std::sync::atomic::Ordering::Relaxed;

use pqz_ffi::*;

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
