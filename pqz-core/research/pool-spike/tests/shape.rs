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
    let p = pool_spike::run::params();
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

/// A-1 and the layouts (ARCH-POS-0031 Change 2026-11-30, `cs::Layout`): L0 keeps the encryption's r and e1 in the shared
/// sparse groups (no row in the `beta` / `ones` forms only); L1 in big groups at the preset's columns, the last rows
/// padded where N is no multiple of them; L2 in big groups at the largest column count up to the preset's that divides
/// N (no padding); L3 in big groups of full rows at the preset's columns, the remainder sparse (no padding)
#[test]
fn layouts() {
    use pool_spike::cs::{set_layout, Layout};
    use pqzh_ligero::fq::{Fq, F4};
    use pqzh_ligero::ring::N;
    let pre = Params::proven().ell;
    for l in Layout::ALL {
        set_layout(l);
        let p = pool_spike::run::params();
        for (name, b) in [
            ("R_NOTE_OUT", {
                let (s, w) = fixture::note_out();
                s.build(&w, p.ell, None)
            }),
            ("merged", {
                let (s, w) = fixture::withdraw(false, 2);
                s.build(&w, p.ell, None)
            }),
        ] {
            let c = b.comb(F4([Fq(3), Fq(5), Fq(7), Fq(11)]));
            let cheap = (0..b.m())
                .filter(|&r| c.own[r].is_none() && (c.beta[r] != F4::ZERO || c.ones[r] != F4::ZERO))
                .count();
            let padded = b.bigs.iter().any(|g| g.nr * p.ell > g.n);
            let ok = match l {
                Layout::L0 => cheap == 0 && b.bigs.is_empty() && p.ell == pre,
                Layout::L1 => cheap >= 10 && padded == !N.is_multiple_of(pre) && p.ell == pre,
                Layout::L2 => cheap >= 10 && !padded && N.is_multiple_of(p.ell) && p.ell <= pre,
                Layout::L3 => cheap >= 10 && !padded && p.ell == pre,
            };
            assert!(
                ok,
                "{l:?} {name}: {cheap} rows in the beta / ones form only, padded {padded}, l {}",
                p.ell
            );
        }
    }
}
