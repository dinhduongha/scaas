// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pool::fixture` (test-hooks; pqz-pool L0 Task 16): every one of PQP-0041's 31 variants under both matrices has an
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

/// L0+L1 review Fable R-1 / C-5: a typed witness word (`u64`, `Fq`) `>= q` is the prover's `"witness"`, never an
/// overflow; the honest witness of the same variant first (the positive control)
#[test]
fn witness_word_not_below_q_refused() {
    use pqz_stmt::pool::{Flags, PoolName};
    use pqzh_ligero::fq::{Fq, Q};
    use pqzh_ligero::pool::rel::{ChangeWit, Owner, Wit};
    let p = Params::proven();
    let f = |a, c| Flags {
        a,
        c,
        l: false,
        u: false,
    };
    let cases: [(PoolName, Flags, fn(&mut Wit)); 5] = [
        (PoolName::RagequitPub, f(false, false), |w| match w {
            Wit::Ragequit(r) => r.beta = u64::MAX,
            _ => unreachable!(),
        }),
        (PoolName::RagequitPub, f(false, false), |w| match w {
            Wit::Ragequit(r) => match &mut r.owner {
                Owner::Keys(k) => k.nk[3] = Fq(Q),
                Owner::Addr(_) => unreachable!(),
            },
            _ => unreachable!(),
        }),
        (PoolName::RagequitPub, f(false, false), |w| match w {
            Wit::Ragequit(r) => r.rho[0] = Fq(u64::MAX),
            _ => unreachable!(),
        }),
        (PoolName::Withdraw, f(true, true), |w| match w {
            Wit::Withdraw(x) => match &mut x.change {
                ChangeWit::Kept { rho2: d } | ChangeWit::Passed { a2: d } => d[7] = Fq(Q),
            },
            _ => unreachable!(),
        }),
        (PoolName::NoteIn, f(false, false), |w| match w {
            Wit::NoteIn(x) => x.digits[15] = Q,
            _ => unreachable!(),
        }),
    ];
    for (n, fl, edit) in cases {
        let x = honest(n, fl, PoolMatrix::Mds);
        let stmt = x.bytes();
        rel::prove(x.op, &stmt, &x.wit, [3; 32], &p).expect("the positive control");
        let mut w = x.wit.clone();
        edit(&mut w);
        assert_eq!(
            rel::prove(x.op, &stmt, &w, [3; 32], &p),
            Err("witness"),
            "{n:?} {fl:?}"
        );
    }
}
