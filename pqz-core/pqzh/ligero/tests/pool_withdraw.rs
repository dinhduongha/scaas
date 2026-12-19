// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 9, `WITHDRAW` and `WITHDRAW-COMMIT` (step A) under `LINEAGE` (`C0`), with association and link (pqz-pool L0
//! Task 10, core §7.3): positives at `A0/A1 × L0/L1`, the largest carry, and per constraint a cheat the real verifier
//! refuses (the statement and the witness computed here from `pool::hash`'s reference, the cheat's value placed by its
//! hook or carried by the statement). Each cheat's mutant (runs/2026-12-02-pqz-pool-l0-l1-mutants.py, `POOL_TASK=10`)
//! is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::decode_pool;
use pqz_stmt::pool::{op_tag, Body, Flags, PoolName};
use pqzh_ligero::fq::Q;
use pqzh_ligero::pool::fixture::withdraw::*;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel;
use pqzh_ligero::pool::{self as h, PoolMatrix};
use pqzh_ligero::Params;

fn honest(c: Case) -> bool {
    let am = Amounts::of(c);
    let (stmt, wit) = fixture(c, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(OP, &stmt, &pf, &p)
}

/// the verdict on a proof of the cheat (no prover check)
fn cheat_ok(c: Case, am: Amounts, v: u64, cheat: Option<Cheat>, t: T) -> bool {
    let (stmt, wit) = fixture(c, am, v, cheat, t);
    let p = Params::proven();
    let pf = rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    rel::verify(OP, &stmt, &pf, &p)
}

fn refused(c: Case, cheat: Option<Cheat>, t: T) -> bool {
    let am = Amounts::of(c);
    !cheat_ok(c, am, am.v(), cheat, t)
}

#[test]
fn positives() {
    for step_a in [false, true] {
        for a in [false, true] {
            for l in [false, true] {
                let c = Case {
                    step_a,
                    a,
                    l,
                    m: PoolMatrix::Mds,
                };
                assert!(honest(c), "{c:?}");
            }
        }
    }
    assert!(
        honest(Case {
            m: PoolMatrix::P2,
            ..STEP_A
        }),
        "P2"
    );
}

/// step A with the link: five addends, every low limb `2^32 - 1`, the carry 4
#[test]
fn carry_max_linked_step_a() {
    let am = Amounts {
        w: (1 << 32) + M32,
        fee: M32,
        fee_b: M32,
        fee_l: M32,
        change: (2 << 32) + M32,
    };
    assert_eq!(am.v(), (7 << 32) + (1 << 32) - 5);
    assert!(cheat_ok(STEP_A, am, am.v(), None, T::Honest));
}

#[test]
fn cheat_ak() {
    assert!(refused(PUB, Some(Cheat::Ak), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Ak), T::Honest));
}

#[test]
fn cheat_ivk() {
    assert!(refused(PUB, Some(Cheat::Ivk), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Ivk), T::Honest));
}

#[test]
fn cheat_addr() {
    assert!(refused(PUB, Some(Cheat::Addr), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Addr), T::Honest));
}

#[test]
fn cheat_nf_nk() {
    assert!(refused(PUB, Some(Cheat::NfNk), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::NfNk), T::Honest));
}

#[test]
fn cheat_root() {
    assert!(refused(PUB, None, T::Root));
}

#[test]
fn cheat_asp_leaf_raw_label() {
    assert!(refused(PUB, None, T::AspRaw));
}

#[test]
fn cheat_asp_bit() {
    assert!(refused(PUB, Some(Cheat::AspBit), T::Honest));
}

#[test]
fn cheat_asp_root() {
    assert!(refused(PUB, None, T::AspRoot));
}

#[test]
fn cheat_nf() {
    assert!(refused(PUB, None, T::Nf));
}

#[test]
fn cheat_nf_free_idx() {
    assert!(refused(PUB, Some(Cheat::NfIdx), T::Honest));
}

#[test]
fn cheat_owner2() {
    assert!(refused(PUB, Some(Cheat::Owner2), T::Honest));
}

#[test]
fn cheat_beta_prime_one() {
    assert!(refused(PUB, Some(Cheat::BetaPrimeOne), T::Honest));
}

#[test]
fn cheat_change_p() {
    assert!(refused(PUB, Some(Cheat::ChangeP), T::Honest));
}

#[test]
fn cheat_spent_p() {
    assert!(refused(PUB, Some(Cheat::SpentP), T::Honest));
}

#[test]
fn cheat_link_label() {
    assert!(refused(PUB, Some(Cheat::LinkLabel), T::Honest));
}

#[test]
fn cheat_link_commit() {
    assert!(refused(PUB, None, T::LinkCommit));
}

#[test]
fn cheat_cw() {
    assert!(refused(STEP_A, None, T::Cw));
}

/// carry 5 at five addends: refused (a refusal-only row: the intact low-limb equation refuses it too; Codex W-4)
#[test]
fn cheat_carry_5() {
    assert!(refused(STEP_A, Some(Cheat::CarryM), T::Honest));
}

/// the spike's `carry_cheat` on this relation: withdraw `v + 1` from a note of `v`, the change `q - 1 - fee` in range
/// as two limbs; the conservation holds mod `q` only, with the carry a field element outside `[0, m)` (Codex X-6,
/// controller call 198)
#[test]
fn cheat_carry_field() {
    let c = Case {
        step_a: false,
        a: false,
        l: false,
        m: PoolMatrix::Mds,
    };
    let v = 1_000_000;
    let am = Amounts {
        w: v + 1,
        fee: 7,
        fee_b: 0,
        fee_l: 0,
        change: Q - 1 - 7,
    };
    assert_eq!(
        (am.w + am.fee + am.change) % Q,
        v % Q,
        "the conservation mod q"
    );
    assert!(!cheat_ok(c, am, v, Some(Cheat::CarryField), T::Honest));
}

/// L0 review group 13 (Fable C-1, E-1): an overdraw of `X` carried by the change's low limb `q - X` (high limb 0,
/// carry 0): both conservation equations hold in `F_q` and `changeLeaf` is the hash of those words; the change's range
/// refuses it (mutant `rv13-drop-change-range` accepts it)
#[test]
fn cheat_change_limb() {
    let c = Case {
        step_a: false,
        a: false,
        l: false,
        m: PoolMatrix::Mds,
    };
    let (v, x, fee) = (1_000_000, 100, 7);
    let am = Amounts {
        w: v + x - fee,
        fee,
        fee_b: 0,
        fee_l: 0,
        change: Q - x,
    };
    assert_eq!(
        (am.w + am.fee) as u128 + am.change as u128,
        v as u128 + Q as u128,
        "v + q: the overdraw mod q"
    );
    assert!(!cheat_ok(c, am, v, Some(Cheat::ChangeLimb), T::Honest));
}

/// step A: `w`'s low limb `q - X` and the change `v + X - fees` (in range): `w` is committed in `cw` as those words;
/// `w`'s range refuses it (mutant `rv13-drop-w-range` accepts it)
#[test]
fn cheat_w_limb() {
    let (v, x) = (1_000_000, 100);
    let mut am = Amounts::of(STEP_A);
    am.w = Q - x;
    am.change = v + x - am.fee - am.fee_b - am.fee_l;
    assert!(!cheat_ok(STEP_A, am, v, Some(Cheat::WLimb), T::Honest));
}

/// the verifier's circuit, built from the statement alone, has the prover's rows and triples (no witness value moves
/// the shape); the row count per variant, `C0` and `C1`, printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for c1 in [false, true] {
        for step_a in [false, true] {
            for a in [false, true] {
                for l in [false, true] {
                    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
                        let c = Case { step_a, a, l, m };
                        let am = Amounts::of(c);
                        let (stmt, wit) = fixture(c, am, am.v(), None, T::Honest);
                        let mut s = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
                        if c1 {
                            // the same statement under CREATOR (Task 11): the C flag and the memo words
                            let name = if step_a {
                                PoolName::WithdrawCommit
                            } else {
                                PoolName::Withdraw
                            };
                            let f = Flags {
                                a,
                                c: true,
                                l,
                                u: false,
                            };
                            s.header.op_tag = op_tag(name, f);
                            let Body::Withdraw(x) = &mut s.body else {
                                unreachable!()
                            };
                            x.v_memo_salt = Some(([1, 2], [3, 4]));
                        }
                        let stmt = s.encode().expect("canonical");
                        let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
                        let verifier = rel::build(&s, None, p.ell).expect("verifier");
                        assert_eq!(prover.m(), verifier.m(), "{c:?}");
                        assert_eq!(prover.triples, verifier.triples, "{c:?}");
                        assert_eq!(rel::rows_of(OP, &stmt, &p), Some(verifier.m()));
                        eprintln!("rows c1={c1} {c:?}: {}", verifier.m());
                    }
                }
            }
        }
    }
}

/// Task 15 (Q3's forced hook, review R3-4): a `WITHDRAW A1` circuit's proof over a `WITHDRAW-COMMIT A0` statement of
/// the same length (the `A1` statement's own bytes under the other opTag, a canonical step-A statement) is refused by
/// the real verifier; the same forced prover over its own statement is accepted
#[test]
fn forced_withdraw_a1_as_commit_a0() {
    let a1 = Case {
        step_a: false,
        a: true,
        l: false,
        m: PoolMatrix::Mds,
    };
    let am = Amounts::of(a1);
    let (s_a1, w) = fixture(a1, am, am.v(), None, T::Honest);
    let mut s_c0 = s_a1.clone();
    let a0 = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    s_c0[..32].copy_from_slice(&op_tag(PoolName::WithdrawCommit, a0));
    assert!(decode_pool(OP, &s_c0).is_ok());
    let p = Params::proven();
    let own = rel::prove_forced(OP, &s_a1, &s_a1, &w, [3; 32], &p).expect("proves");
    assert!(rel::verify(OP, &s_a1, &own, &p));
    let pf = rel::prove_forced(OP, &s_c0, &s_a1, &w, [3; 32], &p).expect("proves");
    assert!(!rel::verify(OP, &s_c0, &pf, &p));
}

/// Q3: the deterministic provers regenerate byte-identical proofs from the same seed, another seed another proof
#[test]
fn seeded_is_deterministic() {
    let am = Amounts::of(PUB);
    let (stmt, wit) = fixture(PUB, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let a = rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap();
    assert_eq!(a, rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap());
    assert_eq!(
        a,
        rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, None).unwrap()
    );
    assert!(a != rel::prove(OP, &stmt, &wit, [4; 32], &p).unwrap());
}

/// the verifier's first check: a proof one byte above `max_proof_len` is refused (an honest proof padded)
#[test]
fn verify_refuses_max_plus_one() {
    let am = Amounts::of(PUB);
    let (stmt, wit) = fixture(PUB, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let mut pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap();
    assert!(rel::verify(OP, &stmt, &pf, &p));
    let max = h::max_proof_len_of(OP, &stmt).unwrap();
    pf.resize(max + 1, 0);
    assert!(!rel::verify(OP, &stmt, &pf, &p));
}
