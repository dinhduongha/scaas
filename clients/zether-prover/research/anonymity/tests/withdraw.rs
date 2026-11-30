// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraw circuit (grade Z-c): the positive control first, then one change per negative.

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::One;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_plonk::transcript::SolidityTranscript;
use jf_relation::Circuit;
use zether_anonymity_spike::circuit::{build, constrain, Poseidon, WithdrawWitness};
use zether_anonymity_spike::poseidon::hash2;
use zether_anonymity_spike::spike::{example_witness, prover_rng, setup};
use zether_anonymity_spike::transcript::PoolTranscript;

type Snark = PlonkKzgSnark<Bls12_381>;

fn prove_verify(wit: &WithdrawWitness, verify_pi: &[Fr]) -> Result<(), jf_plonk::PlonkError> {
    let c = build(wit).expect("satisfiable circuit");
    let (pk, vk) = setup(&c);
    let proof = Snark::prove::<_, _, PoolTranscript>(&mut prover_rng(), &c, &pk, None)?;
    Snark::verify::<PoolTranscript>(&vk, verify_pi, &proof, None)
}

#[test]
fn hash2_gadget_equals_native() {
    let mut c = jf_relation::PlonkCircuit::<Fr>::new_turbo_plonk();
    let (x, y) = (Fr::from(11u64), Fr::from(12u64));
    let (xv, yv) = (c.create_variable(x).unwrap(), c.create_variable(y).unwrap());
    let out = Poseidon::new(&mut c)
        .unwrap()
        .hash2(&mut c, 5, xv, yv)
        .unwrap();
    assert_eq!(c.witness(out).unwrap(), hash2(5, x, y));
    c.check_circuit_satisfiability(&[]).unwrap();
}

#[test]
fn positive_proves_and_verifies() {
    let wit = example_witness();
    let c = build(&wit).unwrap();
    c.check_circuit_satisfiability(&wit.public_inputs())
        .unwrap();
    prove_verify(&wit, &wit.public_inputs()).unwrap();
}

#[test]
fn wrong_path_unsatisfiable() {
    let mut wit = example_witness();
    wit.path[7] += Fr::one();
    let c = build(&wit).unwrap();
    assert!(c
        .check_circuit_satisfiability(&wit.public_inputs())
        .is_err());
}

/// The witness unchanged, one public input changed: the circuit must refuse it (each constraint on its own).
fn public_input_changed_unsatisfiable(slot: usize) -> bool {
    let wit = example_witness();
    let mut pi = wit.public_inputs();
    pi[slot] += Fr::one();
    let c = constrain(&wit, pi).unwrap();
    c.check_circuit_satisfiability(&pi).is_err()
}

#[test]
fn nullifier_changed_unsatisfiable() {
    assert!(public_input_changed_unsatisfiable(1));
}

#[test]
fn change_leaf_changed_unsatisfiable() {
    assert!(public_input_changed_unsatisfiable(2));
}

#[test]
fn amount_changed_unsatisfiable() {
    assert!(public_input_changed_unsatisfiable(3));
}

#[test]
fn overspend_unsatisfiable() {
    let mut wit = example_witness();
    wit.w = wit.v - wit.fee + 1;
    let c = build(&wit).unwrap();
    assert!(c
        .check_circuit_satisfiability(&wit.public_inputs())
        .is_err());
}

#[test]
fn amount_changed_fails() {
    let wit = example_witness();
    let mut pi = wit.public_inputs();
    pi[3] += Fr::one();
    assert!(prove_verify(&wit, &pi).is_err());
}

#[test]
fn fee_changed_fails() {
    let wit = example_witness();
    let mut pi = wit.public_inputs();
    pi[4] += Fr::one();
    assert!(prove_verify(&wit, &pi).is_err());
}

#[test]
fn context_changed_fails() {
    let wit = example_witness();
    let mut pi = wit.public_inputs();
    pi[5] += Fr::one();
    assert!(prove_verify(&wit, &pi).is_err());
}

/// E-5: the prover's blinding comes from fresh randomness, so two proofs of one statement differ (a fixed seed gives
/// equal blinders across proofs, and zero knowledge is gone); feature `fixed-seed` only for the committed fixtures.
#[cfg(not(feature = "fixed-seed"))]
#[test]
fn prover_seed_is_fresh() {
    let wit = example_witness();
    let c = build(&wit).unwrap();
    let (pk, _) = setup(&c);
    let a = Snark::prove::<_, _, PoolTranscript>(&mut prover_rng(), &c, &pk, None).unwrap();
    let b = Snark::prove::<_, _, PoolTranscript>(&mut prover_rng(), &c, &pk, None).unwrap();
    assert_ne!(
        a.wires_poly_comms[0], b.wires_poly_comms[0],
        "two proofs of one statement are identical: the prover seed is fixed"
    );
}

/// A-1: the pool transcript pins the header widths (`u64`), so a 32-bit prover hashes what the verifier hashes; on this
/// 64-bit host it equals Jellyfish's own `SolidityTranscript`, both ways.
#[test]
fn pool_transcript_pins_widths_and_equals_jellyfish() {
    use zether_anonymity_spike::transcript::header;
    let h = header(255, 8192, 6);
    assert_eq!(h.len(), 4 + 8 + 8 + 12);
    assert_eq!(
        &h[..20],
        &[0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 6]
    );
    let wit = example_witness();
    let c = build(&wit).unwrap();
    let (pk, vk) = setup(&c);
    let pi = wit.public_inputs();
    let p = Snark::prove::<_, _, PoolTranscript>(&mut prover_rng(), &c, &pk, None).unwrap();
    Snark::verify::<SolidityTranscript>(&vk, &pi, &p, None).unwrap();
    let q = Snark::prove::<_, _, SolidityTranscript>(&mut prover_rng(), &c, &pk, None).unwrap();
    Snark::verify::<PoolTranscript>(&vk, &pi, &q, None).unwrap();
}

/// F-2 (faerie gold): two leaves with one opening `(v, label, a, rho)` at positions 2 and 3. The nullifier carries the
/// position, so the two notes have two nullifiers and the circuit for the note at 3 refuses the nullifier of the one
/// at 2 (without the position, spending one would make the other unspendable).
#[test]
fn nullifier_bound_to_position() {
    use zether_anonymity_spike::circuit::{leaf, owner};
    use zether_anonymity_spike::tree::Tree;
    let mut w2 = example_witness();
    let note = leaf(Fr::from(w2.v), w2.label, owner(w2.nk), w2.rho);
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 || i == 3 {
            note
        } else {
            Fr::from(100 + i)
        });
    }
    (w2.path, w2.bits) = t.path(2);
    w2.root = t.root();
    let mut w3 = w2.clone();
    (w3.path, w3.bits) = t.path(3);
    let (nf2, nf3) = (w2.public_inputs()[1], w3.public_inputs()[1]);
    assert_ne!(nf2, nf3, "two notes with one opening share a nullifier");
    build(&w3)
        .unwrap()
        .check_circuit_satisfiability(&w3.public_inputs())
        .unwrap();
    let mut pi = w3.public_inputs();
    pi[1] = nf2;
    assert!(constrain(&w3, pi)
        .unwrap()
        .check_circuit_satisfiability(&pi)
        .is_err());
}

/// E-2, the default ruled 2026-11-30: a withdraw's change note belongs to the spender (`owner2 = a`), so a note
/// never changes owner inside the pool and the depositor's ragequit (signature + opening + the same nullifier) is
/// safe. A change note for another owner is refused.
#[test]
fn change_note_for_another_owner_refused() {
    use zether_anonymity_spike::circuit::{leaf, owner};
    let mut wit = example_witness();
    let other = owner(Fr::from(0xbeefu64));
    wit.cheat.owner2 = Some(other);
    let mut pi = wit.public_inputs();
    pi[2] = leaf(wit.change(), wit.label, other, wit.rho2);
    assert!(constrain(&wit, pi)
        .unwrap()
        .check_circuit_satisfiability(&pi)
        .is_err());
}
