// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The generic Ligero copy (`lig`) against the crate: the crate's own R_DS circuit proved by the copy passes the crate's
//! verifier, a crate proof passes the copy's verifier, and the proof grammar's bound is the crate's.
use pool_spike::lig::{self, Circuit};
use pqzh_ligero::cs::{self, Layout};
use pqzh_ligero::{client, ligero, Form, Params, OP_DISCLOSE_SENDER};

fn crate_circuit<'a>(lay: &'a Layout, st: &'a cs::Stmt) -> Circuit<'a> {
    Circuit {
        m: lay.m,
        triples: lay.triples.clone(),
        comb: Box::new(move |rho| cs::comb(lay, st, rho).unwrap()),
    }
}

#[test]
fn copy_proves_crate_layout() {
    let s = client::setup();
    let (stmt, wit) = s.rel(Form::DiscloseSender);
    let p = Params::proven();
    let op = OP_DISCLOSE_SENDER;
    let st = cs::parse(op, stmt).unwrap();
    let lay = Layout::new(Form::DiscloseSender, p.ell);
    let w = cs::witness(Form::DiscloseSender, &st, wit, true).unwrap();
    let rows = cs::rows(&lay, &w);
    let c = crate_circuit(&lay, &st);
    let ours = lig::prove(&c, &rows, op, stmt, &p, [7; 32]);
    assert!(
        ligero::verify(op, stmt, &ours, &p),
        "the crate rejects the copy's proof"
    );
    let theirs = ligero::prove(op, stmt, wit, [9; 32], &p).unwrap();
    assert_eq!(lig::verify(&c, op, stmt, &theirs, &p), Ok(()));
    assert_eq!(
        lig::max_len(lay.m, &p),
        p.max_len_exact(Form::DiscloseSender)
    );
    // positive control above; one bit of the copy's proof flipped: both verifiers reject
    let mut bad = ours.clone();
    let i = bad.len() / 2;
    bad[i] ^= 1;
    assert!(!ligero::verify(op, stmt, &bad, &p));
    assert!(lig::verify(&c, op, stmt, &bad, &p).is_err());
    // the crate's soundness accounting = the copy's at the same rows and weights
    let nw = cs::comb(&lay, &st, pqzh_ligero::fq::F4::ONE)
        .unwrap()
        .nweights;
    let crate_total = ligero::soundness(op, stmt, &p)
        .iter()
        .find(|t| t.0 == "total")
        .unwrap()
        .1;
    assert!(
        (lig::soundness_bits(lay.m, nw, &p) - crate_total).abs() < 1e-9,
        "{crate_total}"
    );
}

/// F-5: the prover's masks and salts come from fresh randomness, so two proofs of one statement differ (a fixed seed
/// would let anyone recompute the masks and read the witness from the opened columns); feature `fixed-seed` only for
/// reproducible measurement runs
#[cfg(not(feature = "fixed-seed"))]
#[test]
fn prover_seed_is_fresh() {
    use pool_spike::rel::{self, fixture};
    let p = Params::proven();
    let (s, w) = fixture::note_out();
    let b = rel::note_out(&s, &w, p.ell, None);
    let a = pool_spike::run::prove(&b, rel::NoteOut::OP, &s.bytes(None), &p);
    let c = pool_spike::run::prove(&b, rel::NoteOut::OP, &s.bytes(None), &p);
    assert_ne!(
        a, c,
        "two proofs of one statement are identical: the prover seed is fixed"
    );
}
