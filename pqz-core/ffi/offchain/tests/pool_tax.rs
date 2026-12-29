// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `verify_offchain` on op 17, the pool's taxed payout (spec 2026-12-22-pqz-pool-taxed-payment, plan Task PA6): served under the
//! two tax pool ids alone, every answer the precompile's. UNAUDITED.
#[path = "../../tests/pool_op17/mod.rs"]
mod pool_op17;

use pqz_ffi::{precompile, INVALID, VALID};
use pqz_offchain::{pool_selftest_digest, verify_offchain};

#[test]
fn pool_tax_answers() {
    pool_selftest_digest().expect("the start-up");
    for (name, op, st, pf) in pool_op17::positives() {
        let x = pqz_ffi::stmt::input(*op, st, pf);
        assert_eq!(
            (verify_offchain(&x), precompile(&x)),
            (Ok(true), Ok(VALID)),
            "{name}"
        );
    }
    for (name, x, _) in pool_op17::negatives() {
        assert_eq!(
            (verify_offchain(&x), precompile(&x)),
            (Ok(false), Ok(INVALID)),
            "{name}"
        );
    }
}
