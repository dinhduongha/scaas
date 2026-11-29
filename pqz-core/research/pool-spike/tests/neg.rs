// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Negative tests of the pool relations, each with its positive control first. A cheating witness reaches the proof
//! system (no honest-prover check), so the verifier is the deciding check. `tests/mutants.rs` shows each one can fail.
use pool_spike::rel::{self, fixture, Amount};
use pool_spike::run::{prove, roundtrip, verify};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::Params;

fn p() -> Params {
    Params::proven()
}

#[test]
fn withdraw_negatives() {
    let ell = p().ell;
    let (s, w) = fixture::withdraw(false, 0);
    let b = rel::withdraw(&s, &w, ell, None);
    assert_eq!(
        b.check(),
        Ok(()),
        "positive control: the honest witness satisfies the circuit"
    );
    assert!(
        roundtrip(&b, s.op(), &s.bytes(None), &p()).is_ok(),
        "positive control: proves and verifies"
    );

    // wrong path bit
    let mut w1 = w.clone();
    w1.idx ^= 1 << 1;
    let b1 = rel::withdraw(&s, &w1, ell, None);
    assert!(b1.check().is_err());
    assert!(
        roundtrip(&b1, s.op(), &s.bytes(None), &p()).is_err(),
        "wrong path bit accepted"
    );

    // wrong sibling
    let mut w2 = w.clone();
    w2.path[7][3] += Fq::ONE;
    let b2 = rel::withdraw(&s, &w2, ell, None);
    assert!(
        roundtrip(&b2, s.op(), &s.bytes(None), &p()).is_err(),
        "wrong sibling accepted"
    );

    // a fresh nullifier for the same note (to dodge the contract's nullifier set)
    let mut s3 = s.clone();
    s3.nf = fixture::d8("other-nf", 0);
    let b3 = rel::withdraw(&s3, &w, ell, None);
    assert!(
        roundtrip(&b3, s3.op(), &s3.bytes(None), &p()).is_err(),
        "unbound nullifier accepted"
    );

    // amount off by one (the statement claims w + 1)
    let mut s4 = s.clone();
    s4.amount = Amount::Public(w.w + 1);
    let b4 = rel::withdraw(&s4, &w, ell, None);
    assert!(
        roundtrip(&b4, s4.op(), &s4.bytes(None), &p()).is_err(),
        "amount + 1 accepted"
    );

    // context word changed after proving (a relayer redirecting the withdraw)
    let pf = prove(&b, s.op(), &s.bytes(None), &p());
    let mut s5 = s.clone();
    s5.ctx[0] ^= 1;
    let b5 = rel::withdraw(&s5, &w, ell, None);
    assert!(
        verify(&b5, s5.op(), &s5.bytes(None), &pf, &p()).is_err(),
        "changed context word accepted"
    );
}

/// the contract model's nullifier set: a valid proof spends once
#[test]
fn reused_nullifier_refused() {
    let ell = p().ell;
    let (s, w) = fixture::withdraw(false, 0);
    let b = rel::withdraw(&s, &w, ell, None);
    let pf = prove(&b, s.op(), &s.bytes(None), &p());
    let mut spent = std::collections::HashSet::new();
    let mut accept = |nf: &[Fq; 8], proof: &[u8]| {
        verify(&b, s.op(), &s.bytes(None), proof, &p()).is_ok() && spent.insert(nf.map(|x| x.0))
    };
    assert!(accept(&s.nf, &pf), "positive control: the first withdraw");
    assert!(!accept(&s.nf, &pf), "the same nullifier twice");
}

#[test]
fn withdraw_asp_negative() {
    let ell = p().ell;
    let (s, w) = fixture::withdraw(true, 0);
    let b = rel::withdraw(&s, &w, ell, None);
    assert!(
        roundtrip(&b, s.op(), &s.bytes(None), &p()).is_ok(),
        "positive control"
    );
    let mut w1 = w.clone();
    w1.asp_path[2][0] += Fq::ONE;
    let b1 = rel::withdraw(&s, &w1, ell, None);
    assert!(
        roundtrip(&b1, s.op(), &s.bytes(None), &p()).is_err(),
        "label outside the association tree accepted"
    );
}

/// R_NOTE_IN: the leaf claims v + 1 while the sink credit encrypts v
#[test]
fn note_in_wrong_opening() {
    let ell = p().ell;
    let (s, w) = fixture::note_in();
    let b = rel::note_in(&s, &w, ell, None);
    assert_eq!(b.check(), Ok(()));
    assert!(
        roundtrip(&b, rel::NoteIn::OP, &s.bytes(None), &p()).is_ok(),
        "positive control"
    );
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.v += 1;
    s1.cm = rel::leaf_of(w1.v, &s1.label, &w1.a, &w1.rho);
    let b1 = rel::note_in(&s1, &w1, ell, None);
    assert!(
        roundtrip(&b1, rel::NoteIn::OP, &s1.bytes(None), &p()).is_err(),
        "wrong sink opening accepted"
    );
}

/// R_NOTE_OUT: c_w commits to w + 1 while the ciphertext encrypts w
#[test]
fn note_out_wrong_opening() {
    let ell = p().ell;
    let (s, w) = fixture::note_out();
    let b = rel::note_out(&s, &w, ell, None);
    assert_eq!(b.check(), Ok(()));
    assert!(
        roundtrip(&b, rel::NoteOut::OP, &s.bytes(None), &p()).is_ok(),
        "positive control"
    );
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.w += 1;
    s1.cw = rel::cw_of(w1.w, &w1.rho_w);
    let b1 = rel::note_out(&s1, &w1, ell, None);
    assert!(
        roundtrip(&b1, rel::NoteOut::OP, &s1.bytes(None), &p()).is_err(),
        "wrong opening accepted"
    );
}

/// the merged hidden withdraw: conservation with w + 1 but the ciphertext of w
#[test]
fn merged_wrong_opening() {
    let ell = p().ell;
    let (s, w) = fixture::withdraw(false, 2);
    let b = rel::withdraw(&s, &w, ell, None);
    assert_eq!(b.check(), Ok(()));
    assert!(
        roundtrip(&b, s.op(), &s.bytes(None), &p()).is_ok(),
        "positive control"
    );
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.w += 1;
    w1.change_v -= 1;
    s1.change = rel::leaf_of(w1.change_v, &w1.note.label, &w1.change_a, &w1.change_rho);
    let b1 = rel::withdraw(&s1, &w1, ell, None);
    assert!(
        roundtrip(&b1, s1.op(), &s1.bytes(None), &p()).is_err(),
        "wrong opening accepted"
    );
}

/// step A (c_w) and the proven insert verify (positive only; their bindings are (a)'s)
#[test]
fn step_a_and_proven_insert_verify() {
    let ell = p().ell;
    for (s, w) in [fixture::withdraw(false, 1), fixture::withdraw_insert()] {
        let b = rel::withdraw(&s, &w, ell, None);
        assert_eq!(b.check(), Ok(()));
        assert!(roundtrip(&b, s.op(), &s.bytes(None), &p()).is_ok());
    }
}

/// the circuit's hash is the reference: a permutation built in the circuit gives hash::permute's output
#[test]
fn circuit_hash_is_the_reference() {
    use pool_spike::cs::B;
    let mut b = B::new(p().ell);
    let x: Vec<Fq> = pool_spike::hash::expand(b"circuit-perm", 16);
    let vs = b.frees(&x);
    let out = b.permute(&vs);
    let mut want: [Fq; 16] = x.clone().try_into().unwrap();
    pool_spike::hash::permute(&mut want);
    assert!(out.iter().zip(&want).all(|(o, w)| o.v == *w));
    assert_eq!(b.check(), Ok(()));
    // one cube changed: the builder's own check fails
    let c = b.vals.len() - 1;
    b.vals[c][0] += Fq::ONE;
    assert!(b.check().is_err());
}
