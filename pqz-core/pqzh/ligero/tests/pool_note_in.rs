// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 8, `R_NOTE_IN` (pqz-pool L0 Task 12, core §7.2): positives under `LINEAGE` (`β` the constant 0) and `CREATOR`
//! (`β ∈ {0, 1}`), both matrices, `r`, `e1`, `e2` at their bounds; the two variants' equal length; per constraint a
//! cheat the real verifier refuses, every other constraint met at its values (the statement and the witness computed
//! here from `pool::hash` and `ring`'s reference). Each cheat's mutant (runs/2026-12-02-pqz-pool-l0-l1-mutants.py,
//! `POOL_TASK=12`) is killed by it. The U-1 check's PQZH half: PQZH op 1 and `R_NOTE_IN` prove the same bounds
//! `BETA_S`, `BETA_E`, `BETA_2` of `set.rs`. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::pool::cs::range_of;
use pqzh_ligero::pool::fixture::note_in::*;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel;
use pqzh_ligero::pool::{self as h, PoolMatrix};
use pqzh_ligero::ring::N;
use pqzh_ligero::set::{BETA_2, BETA_E, BETA_S};
use pqzh_ligero::Params;

/// the honest prover's proof, verified
fn honest(f: &Fx) -> bool {
    let (stmt, wit) = f.make();
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(OP, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check) refused by the real verifier
fn refused(f: &Fx, cheat: Option<Cheat>) -> bool {
    let (stmt, wit) = f.make();
    let p = Params::proven();
    let pf = rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    !rel::verify(OP, &stmt, &pf, &p)
}

#[test]
fn positive_c0() {
    assert!(honest(&Fx::new(false)));
}

#[test]
fn positive_c1() {
    assert!(honest(&Fx::new(true)));
    let mut f = Fx::new(true);
    f.beta = 1;
    assert!(honest(&f));
}

#[test]
fn positive_p2() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.m = PoolMatrix::P2;
        assert!(honest(&f));
    }
}

/// `r`, `e1`, `e2` each with its l2 norm exactly at its bound: accepted (the controls of the norm cheats)
#[test]
fn bounds_at_the_limit() {
    let mut f = Fx::new(true);
    f.r = vec![0; N];
    f.r[0] = BETA_S as i64;
    f.e1 = vec![0; N];
    f.e1[0] = BETA_E as i64;
    f.e2 = vec![0; 16];
    f.e2[0] = BETA_2 as i64;
    assert!(honest(&f));
}

/// both statements `560 + 16 N` bytes (37,424 at `n2304-kmax4096`), the opTags differ, each proof verifies only under
/// its own tag
#[test]
fn same_length_c0_c1() {
    let p = Params::proven();
    let (s0, w0) = Fx::new(false).make();
    let (s1, w1) = Fx::new(true).make();
    assert_eq!(s0.len(), 192 + 6 * 8 + 3 * 64 + 2 * N * 8 + 16 * 8);
    assert_eq!(s0.len(), s1.len());
    if N == 2304 {
        assert_eq!(s0.len(), 37_424);
    }
    assert_ne!(s0[..32], s1[..32], "the opTags differ");
    assert_eq!(s0[32..], s1[32..], "the same body");
    let p0 = rel::prove(OP, &s0, &w0, [3; 32], &p).expect("C0");
    let p1 = rel::prove(OP, &s1, &w1, [3; 32], &p).expect("C1");
    assert!(rel::verify(OP, &s0, &p0, &p) && rel::verify(OP, &s1, &p1, &p));
    assert!(!rel::verify(OP, &s1, &p0, &p) && !rel::verify(OP, &s0, &p1, &p));
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for c1 in [false, true] {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let mut f = Fx::new(c1);
            f.m = m;
            let (stmt, wit) = f.make();
            let s = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
            let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
            let verifier = rel::build(&s, None, p.ell).expect("verifier");
            assert_eq!(prover.m(), verifier.m());
            assert_eq!(prover.triples, verifier.triples);
            assert_eq!(rel::rows_of(OP, &stmt, &p), Some(verifier.m()));
            eprintln!("rows c1={c1} {m:?}: {}", verifier.m());
        }
    }
}

/// U-1, the PQZH half: PQZH op 1's big groups and `R_NOTE_IN`'s `(r, e1)` carry `BETA_S`, `BETA_E` of `set.rs` at the
/// same per-value ranges, op 1's `e2` values `BETA_2`'s range; on `R_NOTE_IN`'s leg `e2` at `BETA_2` is accepted
/// (`bounds_at_the_limit`) and one unit over refused
#[test]
fn pqzh_op1_bounds_equal_note_in() {
    let p = Params::proven();
    let g = |b: usize| (range_of(b).0, range_of(b).1, (b * b) as i64);
    let (s, e) = (g(BETA_S), g(BETA_E));
    let op1 = pqzh_ligero::cs::Layout::new(pqz_stmt::Form::Transfer, p.ell);
    let groups: Vec<_> = op1.big.iter().map(|x| (x.bits, x.off, x.b2)).collect();
    assert_eq!(groups, vec![s, e, s, e]);
    assert_eq!((op1.small[0].bits, op1.small[0].off), range_of(BETA_2));
    let (stmt, wit) = Fx::new(true).make();
    let st = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
    let b = rel::build(&st, Some(&wit), p.ell).expect("prover");
    let ni: Vec<_> = b.bigs.iter().map(|x| (x.bits, x.off, x.b2)).collect();
    assert_eq!(ni, vec![s, e]);
    let mut f = Fx::new(true);
    f.e2 = vec![0; 16];
    f.e2[0] = BETA_2 as i64;
    f.e2[1] = 1;
    assert!(refused(&f, None));
}

/// `c` binds `β`: `c = C_11(p, (1, 0^7))` against the leaf's `β = 0`
#[test]
fn cheat_c_beta() {
    let mut f = Fx::new(true);
    f.c_beta = Some(1);
    assert!(refused(&f, None));
}

#[test]
fn cheat_c_p() {
    let mut f = Fx::new(false);
    f.c_p = true;
    assert!(refused(&f, None));
}

/// `C1`: `β = 2` in `c` and `cm` alike, only `β`'s boolean check broken
#[test]
fn cheat_beta_two() {
    let mut f = Fx::new(true);
    f.beta = 2;
    assert!(refused(&f, None));
}

/// the leaf's value one more than the digits' (the mutant's free limbs read the hook)
#[test]
fn cheat_cm_value() {
    let mut f = Fx::new(false);
    f.cm_v = Some(VALUE + 1);
    assert!(refused(&f, Some(Cheat::CmValue)));
}

/// `C0`: `β = 1` in `c` and `cm`
#[test]
fn cheat_beta_c0() {
    let mut f = Fx::new(false);
    f.beta = 1;
    assert!(refused(&f, None));
}

/// `r`'s squared norm `BETA_S^2 + 1`, the extra unit in the last coefficient (L3's sparse remainder where `N mod l
/// != 0`), every value in its range
#[test]
fn cheat_r_norm() {
    let mut f = Fx::new(false);
    f.r = vec![0; N];
    f.r[0] = BETA_S as i64;
    f.r[N - 1] = 1;
    assert!(refused(&f, None));
}

#[test]
fn cheat_e1_norm() {
    let mut f = Fx::new(false);
    f.e1 = vec![0; N];
    f.e1[0] = BETA_E as i64;
    f.e1[N - 1] = 1;
    assert!(refused(&f, None));
}

/// digit 0 holding 16 (digit 1 one less: the same value, the same limbs), encrypted as such
#[test]
fn cheat_ni_digit_16() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.digits[0] += 16;
        f.digits[1] -= 1;
        assert_eq!(value(&f.digits), VALUE);
        assert!(refused(&f, None));
    }
}

/// the sink credit's `v_t` encrypts other digits than the witness's (norms kept): only that row broken (the spike's
/// `DropVRow`, Fable FP-1)
#[test]
fn cheat_ni_enc() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.enc_digits = Some(digits_of(VALUE + 1));
        assert!(refused(&f, None));
    }
}
