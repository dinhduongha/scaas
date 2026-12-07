// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0038: the commit-and-prove column, one test per condition that a test can fail (1, 2, 3, 5), over an INSECURE
//! seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_serialize::CanonicalSerialize;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};
use zether_pool::plonk::cp::{self, committing_gate, Committed};
use zether_pool::plonk::{
    self, preprocess, prove_committed as prove, transcript::header, verify, CpCheat, Srs,
};

/// Public inputs `a, b, a·b + a`, some work, then one committing gate per value (the builder places them last).
fn circuit(x: u64, values: &[u64]) -> (PlonkCircuit<Fr>, Vec<Fr>, Vec<Committed>) {
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let a = c.create_public_variable(Fr::from(x)).unwrap();
    let b = c.create_public_variable(Fr::from(x + 1)).unwrap();
    let ab = c.mul(a, b).unwrap();
    let s = c.add(ab, a).unwrap();
    let out = c.create_public_variable(c.witness(s).unwrap()).unwrap();
    c.enforce_equal(s, out).unwrap();
    let mut acc = a;
    for _ in 0..30 {
        acc = c.mul(acc, b).unwrap();
    }
    let committed = values
        .iter()
        .enumerate()
        .map(|(k, &v)| {
            let var = c.create_variable(Fr::from(v)).unwrap();
            let row = committing_gate(&mut c, var).unwrap();
            Committed {
                value: Fr::from(v),
                row,
                role: 2 + k as u8,
            }
        })
        .collect();
    c.finalize_for_arithmetization().unwrap();
    let pi = c.public_input().unwrap();
    (c, pi, committed)
}

fn srs(c: &PlonkCircuit<Fr>) -> Srs {
    PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
        c.srs_size().unwrap(),
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .unwrap()
}

fn rows(cm: &[Committed]) -> Vec<u32> {
    cm.iter().map(|c| c.row).collect()
}

/// Condition 1: a proof whose `π_k(ζ)` is not `cCp_k`'s opening (the gate identity carries the true column, the
/// transcript a commitment to another value) is refused; the reference verifier without the `v^10` batch term
/// accepts it, so the fixture is live (`forgedCpNotOpened`).
#[test]
fn cp_eval_must_open_commitment() {
    let (c, pi, cm) = circuit(3, &[600]);
    let (pk, vk) = preprocess(&srs(&c), &c, &rows(&cm)).unwrap();
    let (p, op) = prove(&pk, &c, &cm).unwrap();
    let ccp: Vec<G1Affine> = op.iter().map(|o| o.ccp).collect();
    assert!(verify(&vk, &pi, &ccp, &p), "positive control");
    let (f, fop) = plonk::prove_cheat(
        &pk,
        &c,
        &cm,
        CpCheat::NotOpened(Fr::from(2u64.pow(40))),
        [9u8; 32],
    )
    .unwrap();
    let fccp: Vec<G1Affine> = fop.iter().map(|o| o.ccp).collect();
    assert!(!verify(&vk, &pi, &fccp, &f), "forgedCpNotOpened accepted");
    assert!(
        plonk::verify_without_cp_batch(&vk, &pi, &fccp, &f),
        "the fixture is not live"
    );
}

/// Condition 2: a committed value on a public-input row is refused, by the key and by the prover.
#[test]
fn public_row_not_committable() {
    let (c, _, cm) = circuit(3, &[600]);
    let srs = srs(&c);
    assert!(
        preprocess(&srs, &c, &[0]).is_err(),
        "a key with a public row committed"
    );
    assert!(preprocess(&srs, &c, &[2]).is_err());
    let (pk, _) = preprocess(&srs, &c, &rows(&cm)).unwrap();
    let moved = vec![Committed { row: 1, ..cm[0] }];
    assert!(
        prove(&pk, &c, &moved).is_err(),
        "a committed value placed on a public row"
    );
}

/// Condition 3 (C-6): `cCp` is absorbed after the five wire commitments and immediately before `β`: `β` equals
/// keccak256 of `0^32 ‖ header ‖ [τ]_2 ‖ k ‖ selectors ‖ sigmas ‖ public inputs ‖ wires 0–4 ‖ cCp_k` mod r, for the
/// prover and the verifier; absorbing after `β` gives another `β`.
#[test]
fn cp_absorbed_before_beta() {
    let (c, pi, cm) = circuit(4, &[600, 7]);
    let (pk, vk) = preprocess(&srs(&c), &c, &rows(&cm)).unwrap();
    let (p, op) = prove(&pk, &c, &cm).unwrap();
    let ccp: Vec<G1Affine> = op.iter().map(|o| o.ccp).collect();
    let g1 = |q: &G1Affine| {
        let (x, y) = q.xy().unwrap_or_default();
        [x.into_bigint().to_bytes_be(), y.into_bigint().to_bytes_be()].concat()
    };
    let fr = |f: &Fr| f.into_bigint().to_bytes_be();
    let mut pre = vec![0u8; 32];
    pre.extend(header(255, vk.domain_size() as u64, vk.num_inputs() as u64));
    let mut g2 = Vec::new();
    vk.open_key().powers_of_h[1]
        .serialize_compressed(&mut g2)
        .unwrap();
    pre.extend(g2);
    vk.k().iter().for_each(|k| pre.extend(fr(k)));
    vk.selector_comms()
        .iter()
        .chain(vk.sigma_comms())
        .for_each(|q| pre.extend(g1(q)));
    pi.iter().for_each(|x| pre.extend(fr(x)));
    let before_ccp = pre.clone();
    p.wires.iter().chain(&ccp).for_each(|q| pre.extend(g1(q)));
    let beta = Fr::from_be_bytes_mod_order(&Keccak256::digest(&pre));
    assert_eq!(plonk::verifier_challenges(&vk, &pi, &ccp, &p)[0], beta);
    assert!(verify(&vk, &pi, &ccp, &p));
    // the same proof read with cCp after β: another β
    let mut late = before_ccp;
    p.wires.iter().for_each(|q| late.extend(g1(q)));
    assert_ne!(Fr::from_be_bytes_mod_order(&Keccak256::digest(&late)), beta);
}

/// Condition 5: two blinders; the `B_3` coefficient is non-zero and fresh, so two commitments to one value differ
/// once the `B_1` part is removed; `cCp = v·B_1 + r_0·B_2 + r_1·B_3` on the key's bases.
#[test]
fn b3_coefficient_fresh_nonzero() {
    let (c, _, cm) = circuit(5, &[600]);
    let srs = srs(&c);
    let (pk, vk) = preprocess(&srs, &c, &rows(&cm)).unwrap();
    let (_, a) = prove(&pk, &c, &cm).unwrap();
    let (_, b) = prove(&pk, &c, &cm).unwrap();
    let bases = cp::bases(&srs, vk.domain_size(), cm[0].row).unwrap();
    assert_eq!(vk.cp_bases()[0], bases);
    for o in [&a[0], &b[0]] {
        assert!(!o.r1.is_zero() && !o.r0.is_zero());
        assert_eq!(o.ccp, cp::commit(cm[0].value, o.r0, o.r1, &bases));
    }
    assert_ne!(a[0].r1, b[0].r1);
    let unopened = |q: G1Affine| (q.into_group() - bases.0 * cm[0].value).into_affine();
    assert_ne!(unopened(a[0].ccp), unopened(b[0].ccp));
    assert_ne!(unopened(a[0].ccp), G1Projective::zero().into_affine());
}

/// The hidden withdraw's two columns: `cCpW` (row `j_w`) then `link.cCp` (row `j_l`), absorbed and opened in that
/// order; the swapped order is refused.
#[test]
fn two_columns_order() {
    let (c, pi, cm) = circuit(6, &[600, 9]);
    assert!(cm[0].row < cm[1].row);
    let (pk, vk) = preprocess(&srs(&c), &c, &rows(&cm)).unwrap();
    let (p, op) = prove(&pk, &c, &cm).unwrap();
    let ccp: Vec<G1Affine> = op.iter().map(|o| o.ccp).collect();
    assert!(verify(&vk, &pi, &ccp, &p));
    assert!(!verify(&vk, &pi, &[ccp[1], ccp[0]], &p));
    assert!(prove(&pk, &c, &[cm[1], cm[0]]).is_err());
}

/// ZAP-0070: 1,984 + 32 bytes per committed value.
#[test]
fn proof_lengths() {
    for (vals, len) in [(&[600u64][..], 2_016usize), (&[600, 9][..], 2_048)] {
        let (c, _, cm) = circuit(7, vals);
        let (pk, _) = preprocess(&srs(&c), &c, &rows(&cm)).unwrap();
        assert_eq!(prove(&pk, &c, &cm).unwrap().0.to_bytes().len(), len);
    }
}

/// Review CX4 C-1, Fable R4-1: the quotient's public-input sum (it holds every commit-and-prove column) and both
/// opening batches are made in the one wiped accumulator, never in a clone or a scaled copy of a column. The seeded
/// proofs stay byte-identical: `tests/vectors.rs` `check_regenerates`.
#[test]
fn cp_columns_summed_in_the_wiped_accumulator() {
    let (c, _, cm) = circuit(3, &[600]);
    let (pk, _) = preprocess(&srs(&c), &c, &rows(&cm)).unwrap();
    let before = plonk::accumulated();
    prove(&pk, &c, &cm).unwrap();
    assert_eq!(
        plonk::accumulated() - before,
        3,
        "a sum outside the wiped accumulator"
    );
}
