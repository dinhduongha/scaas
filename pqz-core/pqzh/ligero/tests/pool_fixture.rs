// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pool::fixture` (test-hooks; pqz-pool L0 Task 16): every variant of the set (PQP-0041's 31, the taxed ones and
//! those with the second auditor) under both matrices has an honest case the honest prover proves and the verifier
//! accepts, its statement of the variant's length. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{stmt_len, variants};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::{rel, PoolMatrix};
use pqzh_ligero::Params;

#[test]
fn every_variant_proves() {
    let p = Params::proven();
    for (n, f) in variants() {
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

/// Final review F-1: an amount is a `u64` (two 32-bit limbs in the circuit), not a field word: a note of `q - 1`, `q`,
/// `q + 1` and the largest amount each relation takes proves and verifies, as the spent value, the change, step A's `w`
/// and the ragequit's `v` (public, and hidden from digits)
#[test]
fn amounts_not_below_q_prove() {
    use pqzh_ligero::fq::Q;
    use pqzh_ligero::pool::fixture::ragequit_link::Rq;
    use pqzh_ligero::pool::fixture::withdraw::{fixture, Amounts, Case, T};
    let p = Params::proven();
    let check = |op: u8, (stmt, wit): (Vec<u8>, rel::Wit), what: &str| {
        let pf = rel::prove(op, &stmt, &wit, [3; 32], &p)
            .unwrap_or_else(|e| panic!("{what}: the prover says {e}"));
        assert!(rel::verify(op, &stmt, &pf, &p), "{what}: refused");
    };
    for x in [Q - 1, Q, Q + 1, u64::MAX] {
        for step_a in [false, true] {
            let c = Case {
                step_a,
                a: false,
                l: false,
                m: PoolMatrix::Mds,
            };
            let fee_b = u64::from(step_a);
            let am = |w, change| Amounts {
                w,
                fee: 1,
                fee_b,
                fee_l: 0,
                change,
            };
            let rest = 1 + fee_b;
            // the spent value x; then the change and the payout x, at most what keeps v <= 2^64 - 1
            let y = x.min(u64::MAX - rest - 2);
            for (a, what) in [
                (am(2, x - rest - 2), "v"),
                (am(2, y), "change"),
                (am(y, 2), "w"),
            ] {
                check(
                    9,
                    fixture(c, a, a.v(), None, T::Honest),
                    &format!("{what} {x} step A {step_a}"),
                );
            }
        }
        // the public ragequit: v = x = the amount
        check(
            12,
            Rq {
                v: x,
                amount: x,
                ..Rq::new(false, false, false)
            }
            .make(),
            &format!("ragequit {x}"),
        );
        check(
            12,
            Rq {
                v: x,
                ..Rq::new(false, true, false)
            }
            .make(),
            &format!("hidden ragequit {x}"),
        );
    }
}

/// pqz-pool L2 Task 9 (controller Q1 of 2026-12-14): the honest builders take the token's values. `honest` is
/// `honest_at(.., &At::l0())` byte for byte (L0's rows unchanged); for another token (chain id, address, `chainUid`)
/// and another note position each relation's case proves and verifies, its header holds that token's words and its
/// statement differs from L0's.
#[test]
fn honest_at_takes_the_tokens_values() {
    use pqz_stmt::pool::Body;
    use pqzh_ligero::pool::fixture::{canon, honest_at, sink_key, At};
    use pqzh_ligero::pool::hash::pool_dom;
    let p = Params::proven();
    let mut at = At::of([2; 32], [0x33; 20], [5; 32]);
    (at.idx, at.n_dep, at.n_in) = (3, 3, 4);
    at.asp.0 = 3;
    for (n, f) in variants() {
        let m = PoolMatrix::Mds;
        let l0 = honest(n, f, m);
        assert_eq!(
            l0.bytes(),
            honest_at(n, f, m, &At::l0()).bytes(),
            "{n:?} {f:?}: L0"
        );
        let x = honest_at(n, f, m, &at);
        let stmt = x.bytes();
        assert_ne!(
            stmt,
            l0.bytes(),
            "{n:?} {f:?}: another token, another statement"
        );
        let h = &x.stmt.header;
        assert_eq!(
            (h.chain_id, h.token, h.chain_uid),
            ([2; 32], [0x33; 20], [5; 32])
        );
        let pi = match &x.stmt.body {
            Body::NoteIn(b) => b.pi,
            Body::Withdraw(b) => b.pi,
            Body::WithdrawHidden(b) | Body::WithdrawHiddenAud2(b, _) => b.pi,
            Body::NoteOut(b) | Body::NoteOutAud2(b, _) => b.pi,
            Body::Ragequit(b) => b.pi,
            Body::Link(b) => b.pi,
            Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _) => b.pi,
        };
        // π and the sink key recomputed from the token's words, not read back from `at`
        assert_eq!(
            pi,
            pool_dom(&[5; 32], &[0x33; 20]).map(|w| w.0),
            "{n:?} {f:?}: the token's π"
        );
        if let Body::NoteIn(b) = &x.stmt.body {
            assert_eq!(
                b.pk_pool,
                canon(&sink_key(&[5; 32])),
                "the token's sink key"
            );
        }
        let pf = rel::prove(x.op, &stmt, &x.wit, [3; 32], &p)
            .unwrap_or_else(|e| panic!("{n:?} {f:?}: {e}"));
        assert!(rel::verify(x.op, &stmt, &pf, &p), "{n:?} {f:?}");
    }
}
