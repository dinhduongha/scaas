// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 10, the merged hidden withdraw (`WITHDRAW-HIDDEN`, core §7.4: §7.3 with `w` hidden as the payout digits `δ`,
//! encrypted to the recipient and, under `U1`, the auditor with one short `(r, e1)`), and op 11, `R_NOTE_OUT` (§7.5,
//! step B) (pqz-pool L0 Task 13): positives at `C0/C1 × U0/U1` and `U0/U1`, both matrices; per constraint a cheat the
//! real verifier refuses, every other constraint met at its values (the shared randomness and the auditor copy at op 10
//! and op 11, the digits in the conservation, step B's `cw`, each recipient leg, the auditor leg's `e2` norm, L3's
//! remainder in its norm, op 10's key chain). Each cheat's mutant (`POOL_TASK=13`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::pool::fixture::hidden::*;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel;
use pqzh_ligero::pool::{self as h, PoolMatrix};
use pqzh_ligero::ring::N;
use pqzh_ligero::set::{BETA_2, BETA_S};
use pqzh_ligero::Params;

/// the statement and witness of op 10 or 11, or with the second auditor of op 21 or 20, by its op
fn built(op: u8, f: &Fx) -> (u8, Vec<u8>, rel::Wit) {
    let (stmt, wit) = if op == OP_H { f.hidden() } else { f.note_out() };
    let op = match (f.c2, op) {
        (false, _) => op,
        (true, OP_H) => 21,
        (true, _) => 20,
    };
    (op, stmt, wit)
}

/// the honest prover's proof of op `op`, verified
fn honest(op: u8, f: &Fx) -> bool {
    let (op, stmt, wit) = built(op, f);
    let p = Params::proven();
    let pf = rel::prove(op, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(op, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(op, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check, `f.cheat`'s hook in force) refused by the real verifier
fn refused(op: u8, f: &Fx) -> bool {
    let (op, stmt, wit) = built(op, f);
    let p = Params::proven();
    let pf = rel::prove_cheat(op, &stmt, &wit, [3; 32], &p, f.cheat).expect("proves");
    !rel::verify(op, &stmt, &pf, &p)
}

#[test]
fn hidden_positives() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            assert!(
                honest(OP_H, &Fx::new(c1, u1)),
                "C{} U{}",
                c1 as u8,
                u1 as u8
            );
        }
    }
    let mut f = Fx::new(true, true);
    f.m = PoolMatrix::P2;
    assert!(honest(OP_H, &f));
}

#[test]
fn note_out_positives() {
    for u1 in [false, true] {
        assert!(honest(OP_O, &Fx::new(false, u1)));
        let mut f = Fx::new(false, u1);
        f.m = PoolMatrix::P2;
        assert!(honest(OP_O, &f));
    }
}

/// ops 21 and 20: every shape with the second auditor's copy, both matrices (SAU-0026)
#[test]
fn second_auditor_positives() {
    for u1 in [false, true] {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            for (op, c1) in [(OP_H, false), (OP_H, true), (OP_O, false)] {
                let mut f = Fx::new(c1, u1);
                (f.m, f.c2) = (m, true);
                assert!(honest(op, &f), "op {op} C{} U{} {m:?}", c1 as u8, u1 as u8);
            }
        }
    }
}

/// `v_c` of another amount, or under another `r` than the recipient's, has no accepting proof, with the state's copy and without; the
/// honest prover refuses it too
#[test]
fn cheat_second_auditor_copy() {
    let p = Params::proven();
    for u1 in [false, true] {
        for (op, c1) in [(OP_H, false), (OP_H, true), (OP_O, false)] {
            let mut ok = Fx::new(c1, u1);
            ok.c2 = true;
            assert!(!refused(op, &ok), "op {op}: the control");
            let mut amount = ok.clone();
            amount.enc_c = Some(digits_of(W + 1));
            let mut other_r = ok.clone();
            other_r.r_c_bump = true;
            for (what, f) in [("amount", amount), ("r", other_r)] {
                assert!(refused(op, &f), "op {op} U{}: another {what}", u1 as u8);
                let (op, stmt, wit) = built(op, &f);
                let got = rel::prove(op, &stmt, &wit, [3; 32], &p);
                assert_eq!(got, Err("witness"), "op {op}: another {what}");
            }
        }
    }
}

/// the copy's `e2` one unit over `BETA_2`; at `BETA_2` the control
#[test]
fn cheat_e2c_norm() {
    let mut f = Fx::new(false, false);
    f.c2 = true;
    f.e2_c = vec![0; 16];
    f.e2_c[0] = BETA_2 as i64;
    for op in [OP_O, OP_H] {
        let mut f = f.clone();
        assert!(honest(op, &f), "op {op}: at the bound");
        f.e2_c[1] = 1;
        assert!(refused(op, &f), "op {op}");
    }
}

/// the controls of the norm cheats: the auditor leg's `e2` at `BETA_2`, `r`'s whole norm in L3's remainder
#[test]
fn bounds_at_the_limit() {
    let mut f = Fx::new(false, true);
    f.e2_a = vec![0; 16];
    f.e2_a[0] = BETA_2 as i64;
    assert!(honest(OP_H, &f));
    let mut f = Fx::new(false, false);
    f.r = vec![0; N];
    f.r[N - 1] = BETA_S as i64;
    assert!(honest(OP_H, &f));
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for (op, cs) in [(OP_H, &[false, true][..]), (OP_O, &[false][..])] {
        for &c1 in cs {
            for (u1, c2) in [(false, false), (true, false), (false, true), (true, true)] {
                for m in [PoolMatrix::Mds, PoolMatrix::P2] {
                    let mut f = Fx::new(c1, u1);
                    (f.m, f.c2) = (m, c2);
                    let (op, stmt, wit) = built(op, &f);
                    let s = pqz_stmt::pool::decode_pool(op, &stmt).expect("decodes");
                    let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
                    let verifier = rel::build(&s, None, p.ell).expect("verifier");
                    assert_eq!(prover.m(), verifier.m());
                    assert_eq!(prover.triples, verifier.triples);
                    assert_eq!(rel::rows_of(op, &stmt, &p), Some(verifier.m()));
                    eprintln!("rows op {op} c1={c1} u1={u1} {m:?}: {}", verifier.m());
                }
            }
        }
    }
}

/// the auditor leg under another `r` than the recipient's (`r_0 + 1`), at op 10 and op 11 `U1`
#[test]
fn cheat_shared_r() {
    let mut f = Fx::new(false, true);
    f.r_a_bump = true;
    f.cheat = Some(Cheat::SharedR);
    assert!(refused(OP_H, &f), "op 10");
    assert!(refused(OP_O, &f), "op 11");
}

/// the auditor copy of other digits, at op 10 and op 11 `U1`
#[test]
fn cheat_va_digits() {
    let mut f = Fx::new(false, true);
    f.enc_a = Some(digits_of(W + 1));
    assert!(refused(OP_H, &f), "op 10");
    assert!(refused(OP_O, &f), "op 11");
}

/// the digits (both legs) carry `w + 1`, the change is built from `w`
#[test]
fn cheat_w_digits_conservation() {
    let mut f = Fx::new(false, false);
    f.digits = digits_of(W + 1);
    f.cheat = Some(Cheat::WConserve);
    assert!(refused(OP_H, &f));
}

#[test]
fn cheat_noteout_cw() {
    let mut f = Fx::new(false, false);
    f.cw_other = true;
    assert!(refused(OP_O, &f));
}

/// op 10's recipient leg encrypts other digits than the witness's (norms kept), at `C0/C1 × U0/U1`
#[test]
fn cheat_h_enc() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            let mut f = Fx::new(c1, u1);
            f.enc_r = Some(digits_of(W + 1));
            assert!(refused(OP_H, &f), "C{} U{}", c1 as u8, u1 as u8);
        }
    }
}

/// L0+L1 review Fable C-1: a payout digit 16 of the same value (`d0 + 16`, `d1 - 1`), the ciphertexts over the same
/// digits: the digit range alone refuses it (ops 10 and 11; op 8's is pool_note_in's `cheat_ni_digit_16`)
#[test]
fn cheat_h_digit_16() {
    for u1 in [false, true] {
        let mut f = Fx::new(false, u1);
        f.digits[0] += 16;
        f.digits[1] -= 1;
        assert_eq!(
            f.digits[0] + 16 * f.digits[1],
            digits_of(W)[0] + 16 * digits_of(W)[1]
        );
        assert!(refused(OP_H, &f), "U{}", u1 as u8);
    }
}

#[test]
fn cheat_noteout_digit_16() {
    for u1 in [false, true] {
        let mut f = Fx::new(false, u1);
        f.digits[0] += 16;
        f.digits[1] -= 1;
        assert!(refused(OP_O, &f), "U{}", u1 as u8);
    }
}

#[test]
fn cheat_noteout_enc() {
    for u1 in [false, true] {
        let mut f = Fx::new(false, u1);
        f.enc_r = Some(digits_of(W + 1));
        assert!(refused(OP_O, &f), "U{}", u1 as u8);
    }
}

/// the auditor leg's `e2` one unit over `BETA_2`, every value in range
#[test]
fn cheat_e2a_norm() {
    let mut f = Fx::new(false, true);
    f.e2_a = vec![0; 16];
    f.e2_a[0] = BETA_2 as i64;
    f.e2_a[1] = 1;
    assert!(refused(OP_H, &f));
}

/// `r`'s squared norm `BETA_S^2 + 1`, `BETA_S^2` of it in L3's sparse remainder, the slack set from the full rows alone
#[test]
fn cheat_l3_remainder() {
    let mut f = Fx::new(false, false);
    f.r = vec![0; N];
    f.r[0] = 1;
    f.r[N - 1] = BETA_S as i64;
    f.cheat = Some(Cheat::L3Rest);
    assert!(refused(OP_H, &f));
}

fn key_cheat(c: Cheat, c1s: &[bool]) {
    for &c1 in c1s {
        let mut f = Fx::new(c1, false);
        f.cheat = Some(c);
        assert!(refused(OP_H, &f), "{c:?} C{}", c1 as u8);
    }
}

#[test]
fn cheat_h_ak() {
    key_cheat(Cheat::Ak, &[false, true]);
}

#[test]
fn cheat_h_ivk() {
    key_cheat(Cheat::Ivk, &[false, true]);
}

#[test]
fn cheat_h_addr() {
    key_cheat(Cheat::Addr, &[false, true]);
}

#[test]
fn cheat_h_nf_nk() {
    key_cheat(Cheat::NfNk, &[false]);
}
