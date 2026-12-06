// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pool::fixture` (test-hooks; pqz-pool L0 Task 16): every one of PQP-41's 31 variants under both matrices has an
//! honest case the honest prover proves and the verifier accepts, its statement of the variant's length. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{stmt_len, OP_TAGS};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::{rel, PoolMatrix};
use pqzh_ligero::Params;

#[test]
fn every_variant_proves() {
    let p = Params::proven();
    for (n, f) in OP_TAGS {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let x = honest(n, f, m);
            let stmt = x.bytes();
            assert_eq!(stmt.len(), stmt_len(n, f));
            let pf = rel::prove(x.op, &stmt, &x.wit, [3; 32], &p)
                .unwrap_or_else(|e| panic!("{n:?} {f:?} {m:?}: {e}"));
            assert!(rel::verify(x.op, &stmt, &pf, &p), "{n:?} {f:?} {m:?}");
        }
    }
}
