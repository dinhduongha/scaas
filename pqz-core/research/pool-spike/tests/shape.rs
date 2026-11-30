// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The circuit's shape follows the statement only (F-2), and each circuit has an op and a statement layout of its own
//! under the pool's own transcript label (F-4).
use pool_spike::rel::{self, fixture, Rel};
use pqzh_ligero::Params;

/// F-2: a witness path shorter than the tree's depth is refused when the circuit is built
#[test]
#[should_panic(expected = "a path of 32 siblings")]
fn wrong_depth_path_refused() {
    let (s, mut w) = fixture::withdraw(false, 0);
    w.path.truncate(8);
    rel::withdraw(&s, &w, Params::proven().ell, None);
}

/// F-4: one op per circuit (public / committed / encrypted amount, with or without the association tree, R_NOTE_IN,
/// R_NOTE_OUT), every statement under the pool's own label
#[test]
fn every_form_has_its_own_op() {
    let mut ops = vec![];
    for asp in [false, true] {
        for mode in 0..3 {
            let (s, _) = fixture::withdraw(asp, mode);
            assert!(s.bytes(None).starts_with(rel::POOL_LABEL));
            ops.push(s.op());
        }
    }
    for asp in [false, true] {
        for mode in 0..3 {
            let (s, w) = fixture::withdraw(asp, mode);
            ops.push(fixture::as_creator(s, &w).op());
        }
    }
    for mode in [rel::Mode::Lineage, rel::Mode::Creator] {
        for hidden in [false, true] {
            let (s, _) = fixture::ragequit(1, hidden, mode);
            assert!(s.bytes(None).starts_with(rel::POOL_LABEL));
            ops.push(s.op());
        }
    }
    let (si, _) = fixture::note_in();
    let (so, _) = fixture::note_out();
    assert!(
        si.bytes(None).starts_with(rel::POOL_LABEL) && so.bytes(None).starts_with(rel::POOL_LABEL)
    );
    ops.extend([rel::NoteIn::OP, rel::NoteOut::OP]);
    let mut u = ops.clone();
    u.sort();
    u.dedup();
    assert_eq!(u.len(), ops.len(), "ops {ops:x?}");
}

/// F-2: the verifier's circuit comes from the statement (`Rel::dummy`): a proof made with the honest witness verifies
/// against it in every withdraw form, the dummy witness is not a witness, and that circuit refuses a changed fee
#[test]
fn verifier_circuit_is_the_statements() {
    use pool_spike::run::{prove, verify};
    let p = Params::proven();
    for asp in [false, true] {
        for mode in 0..3 {
            let (s, w) = fixture::withdraw(asp, mode);
            let pf = prove(&s, &w, &p, None);
            assert!(
                s.build(&s.dummy(), p.ell, None).check().is_err(),
                "control: the dummy is not a witness"
            );
            assert_eq!(verify(&s, &pf, &p, None), Ok(()), "asp {asp} mode {mode}");
            let mut s2 = s.clone();
            s2.fee += 1;
            assert!(verify(&s2, &pf, &p, None).is_err());
        }
    }
}
