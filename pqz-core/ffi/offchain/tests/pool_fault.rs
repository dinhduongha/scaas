// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Final L0 + L1 review B-1 through the off-chain entry: a cached circuit that is not the statement's variant's is
//! `Err(NodeFault)`, never `Ok(false)`. Feature `test-hooks` (pqz-ffi's): the hook that swaps the circuit; a build with
//! PQZH only (`required-features`, re-review X-3), under a provider that caches circuits (X-4: off has none to swap, and
//! file loads none without a pin). UNAUDITED.
use std::sync::atomic::Ordering::Relaxed;

use pqz_ffi::{pool, pqzh, selftest, stmt, NodeFault};
use pqz_offchain::{pool_selftest_digest, verify_offchain};

#[test]
fn another_cached_circuit_is_a_node_fault() {
    if !stmt::pool::HAS_POOL || !matches!(pool::CIRCUIT_CACHE_MODE, "preload" | "on-demand") {
        return;
    }
    pool_selftest_digest().expect("the start-up call");
    let &(st, pf) = selftest::pool_pairs()
        .iter()
        .find(|(st, _)| st[32..64] == stmt::pool::PQZH_POOL_ID_MDS)
        .expect("an MDS pair");
    let x = stmt::input(12, st, pf);
    assert_eq!(verify_offchain(&x), Ok(true), "the control");
    pqzh::TEST_OTHER_SHAPE.store(true, Relaxed);
    let r = verify_offchain(&x);
    pqzh::TEST_OTHER_SHAPE.store(false, Relaxed);
    assert_eq!(r, Err(NodeFault), "never a verdict");
    assert_eq!(verify_offchain(&x), Ok(true), "the next call answers");
}
