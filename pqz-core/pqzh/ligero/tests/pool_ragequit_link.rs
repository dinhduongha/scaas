// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 12, the ragequit (`RAGEQUIT-PUB`, `RAGEQUIT-HID`, core §7.6), and op 14, the link (`LINK`, §7.8) (pqz-pool L0
//! Task 14): positives `PUB` and `HID` at `C0/C1` (`HID` at `U0/U1`), the link; per constraint a cheat the real
//! verifier refuses, every other constraint met at its values (the opened leaf, the nullifier, the key chain under
//! `C0` on `PUB` and `HID`, the public payout, the hidden payout's legs and shared `r`; the link's high digits, its
//! commitment and its ciphertext). Each cheat's mutant (`POOL_TASK=14`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::pool::fixture::ragequit_link::*;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, Wit};
use pqzh_ligero::pool::{self as h, PoolMatrix};
use pqzh_ligero::ring::N;
use pqzh_ligero::Params;

fn prove_ok(op: u8, (stmt, wit): (Vec<u8>, Wit)) -> bool {
    let p = Params::proven();
    let pf = rel::prove(op, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(op, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(op, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check, the hook in force) refused by the real verifier
fn refused(op: u8, (stmt, wit): (Vec<u8>, Wit), cheat: Option<Cheat>) -> bool {
    let p = Params::proven();
    let pf = rel::prove_cheat(op, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    !rel::verify(op, &stmt, &pf, &p)
}

fn rq_refused(f: &Rq) -> bool {
    refused(OP_RQ, f.make(), f.cheat)
}

#[test]
fn ragequit_positives() {
    for c1 in [false, true] {
        assert!(
            prove_ok(OP_RQ, Rq::new(c1, false, false).make()),
            "PUB C{}",
            c1 as u8
        );
        for u1 in [false, true] {
            assert!(
                prove_ok(OP_RQ, Rq::new(c1, true, u1).make()),
                "HID C{} U{}",
                c1 as u8,
                u1 as u8
            );
        }
    }
    let mut f = Rq::new(true, false, false);
    f.beta = 1;
    assert!(prove_ok(OP_RQ, f.make()), "C1 beta 1");
    for hid in [false, true] {
        let mut f = Rq::new(false, hid, hid);
        f.m = PoolMatrix::P2;
        assert!(prove_ok(OP_RQ, f.make()), "p2");
    }
}

#[test]
fn link_positive() {
    assert!(prove_ok(OP_LN, Ln::new().make()));
    let mut f = Ln::new();
    f.m = PoolMatrix::P2;
    assert!(prove_ok(OP_LN, f.make()));
}

/// PFS-0030 (pqz-pool L6 T28-1): a landed link proved again shares its witness with the landed proof, so one random seed under
/// two context words must give unrelated first commitments (the proof's first 32 bytes): the statement is in the hedge.
#[test]
fn link_context_word_moves_the_first_commitment() {
    let (stmt, wit) = Ln::new().make();
    let mut other = pqz_stmt::pool::decode_pool(OP_LN, &stmt).expect("decodes");
    other.header.ctx[31] ^= 1;
    let other = other.encode().expect("a canonical statement");
    let p = Params::proven();
    let root = |stmt: &[u8]| {
        let pf = rel::prove(OP_LN, stmt, &wit, [3; 32], &p).expect("the honest prover");
        assert!(rel::verify(OP_LN, stmt, &pf, &p));
        pf[..32].to_vec()
    };
    let first = root(&stmt);
    assert_eq!(
        first,
        root(&stmt),
        "the control: one statement, one commitment"
    );
    assert_ne!(first, root(&other), "another context word");
}

/// `C0` and `C1` statements of the same lengths (`PUB` 480 B, `HID` `600 + 16N` / `728 + 24N` B), the opTags apart
#[test]
fn ragequit_c0_c1_same_length() {
    for (hid, u1, len) in [
        (false, false, 480),
        (true, false, 600 + 16 * N),
        (true, true, 728 + 24 * N),
    ] {
        let (s0, _) = Rq::new(false, hid, u1).make();
        let (s1, _) = Rq::new(true, hid, u1).make();
        assert_eq!((s0.len(), s1.len()), (len, len));
        assert_ne!(s0[..32], s1[..32]);
    }
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    let mut cases: Vec<(u8, String, (Vec<u8>, Wit))> = vec![];
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        for c1 in [false, true] {
            for (hid, u1) in [(false, false), (true, false), (true, true)] {
                let mut f = Rq::new(c1, hid, u1);
                f.m = m;
                let k = format!("RAGEQUIT hid={hid} c1={c1} u1={u1} {m:?}");
                cases.push((OP_RQ, k, f.make()));
            }
        }
        let mut f = Ln::new();
        f.m = m;
        cases.push((OP_LN, format!("LINK {m:?}"), f.make()));
    }
    for (op, k, (stmt, wit)) in cases {
        let s = pqz_stmt::pool::decode_pool(op, &stmt).expect("decodes");
        let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
        let verifier = rel::build(&s, None, p.ell).expect("verifier");
        assert_eq!(prover.m(), verifier.m(), "{k}");
        assert_eq!(prover.triples, verifier.triples, "{k}");
        assert_eq!(rel::rows_of(op, &stmt, &p), Some(verifier.m()));
        eprintln!("rows {k}: {}", verifier.m());
    }
}

/// the opened leaf is not the statement's `cm` (another `ρ` in it), `PUB` and `HID`
#[test]
fn cheat_rq_leaf() {
    for (c1, hid) in [(false, false), (true, true)] {
        let mut f = Rq::new(c1, hid, false);
        f.cm_other = true;
        assert!(rq_refused(&f));
    }
}

/// the statement's nullifier at another index
#[test]
fn cheat_rq_nf() {
    for c1 in [false, true] {
        let mut f = Rq::new(c1, false, false);
        f.nf_other = true;
        assert!(rq_refused(&f));
    }
}

/// the key chain at `C0`, on `PUB` and `HID` each
fn key_cheat(c: Cheat) {
    for hid in [false, true] {
        let mut f = Rq::new(false, hid, false);
        f.cheat = Some(c);
        assert!(rq_refused(&f), "{c:?} hid={hid}");
    }
}

#[test]
fn cheat_rq_ak() {
    key_cheat(Cheat::Ak);
}

#[test]
fn cheat_rq_ivk() {
    key_cheat(Cheat::Ivk);
}

#[test]
fn cheat_rq_addr() {
    key_cheat(Cheat::Addr);
}

#[test]
fn cheat_rq_nf_nk() {
    key_cheat(Cheat::NfNk);
}

/// `PUB`: the statement's amount one more than the opened value, at `C0` and `C1`
#[test]
fn cheat_rq_payout_value() {
    for c1 in [false, true] {
        let mut f = Rq::new(c1, false, false);
        f.amount = V_NOTE + 1;
        assert!(rq_refused(&f));
    }
}

/// `HID U1`: the auditor copy of other digits
#[test]
fn cheat_rq_va_digits() {
    let mut f = Rq::new(false, true, true);
    f.enc_a = Some(digits_of(V_NOTE + 1));
    assert!(rq_refused(&f));
}

/// `HID U1`: the auditor leg under another `r`
#[test]
fn cheat_rq_shared_r() {
    let mut f = Rq::new(false, true, true);
    f.r_a_bump = true;
    f.cheat = Some(Cheat::SharedR);
    assert!(rq_refused(&f));
}

/// `HID`: the payout's `v_D` encrypts other digits than the witness's (norms kept), at `C0/C1 × U0/U1`
#[test]
fn cheat_rq_enc() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            let mut f = Rq::new(c1, true, u1);
            f.enc_d = Some(digits_of(V_NOTE + 1));
            assert!(rq_refused(&f), "C{} U{}", c1 as u8, u1 as u8);
        }
    }
}

/// digit 8 is 1: the commitment over `n` (the low digits) valid, the ciphertext carrying the digit
#[test]
fn cheat_link_digit8() {
    let mut f = Ln::new();
    f.digits[8] = 1;
    assert!(refused(OP_LN, f.make(), None));
}

/// L0+L1 review Fable C-1: a digit 16 of the same value (`d0 + 16`, `d1 - 1`) at op 12 `HID` and op 14: the digit
/// range alone refuses it
#[test]
fn cheat_rq_digit_16() {
    for u1 in [false, true] {
        let mut f = Rq::new(false, true, u1);
        let mut d = digits_of(V_NOTE);
        d[0] += 16;
        d[1] -= 1;
        f.digits = Some(d);
        assert!(rq_refused(&f), "HID U{}", u1 as u8);
    }
}

#[test]
fn cheat_link_digit_16() {
    let mut f = Ln::new();
    f.digits[0] += 16;
    f.digits[1] -= 1;
    assert!(refused(OP_LN, f.make(), None));
}

#[test]
fn cheat_link_commit() {
    let mut f = Ln::new();
    f.commit_other = true;
    assert!(refused(OP_LN, f.make(), None));
}

/// the ciphertext encrypts other digits than the committed ones (high digits zero, the commitment valid): only the
/// ciphertext ↔ committed-digits binding is broken (Codex AB-5)
#[test]
fn cheat_link_enc() {
    let mut f = Ln::new();
    f.enc = Some(digits_of(u64::from(N_DEP) + 1));
    assert!(refused(OP_LN, f.make(), None));
}
