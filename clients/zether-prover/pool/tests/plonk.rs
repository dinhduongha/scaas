// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0035: the copied TurboPlonk (`src/plonk/`). The proving tests run over an INSECURE seeded test SRS (feature
//! `test-hooks`).
//!
//! Recorded (ZAP-0035, "the build records"): `jf-plonk` 0.8.0 masks the quotient pieces itself
//! (`Prover::split_quotient_polynomial`: a fresh `b_i·X^(n+2)` on every piece but the last, `− b_i` on the constant of
//! the next, the last included), so the copy keeps that step unchanged and equals upstream with it on.

use zether_pool::plonk::transcript::header;

/// A-1: `u32` field bits, `u64` domain size, `u64` input count, 12 zero bytes (the spike's KAT).
#[test]
fn header_widths_kat() {
    let h = header(255, 8192, 6);
    assert_eq!(h.len(), 32);
    assert_eq!(
        h[..20],
        [0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 6]
    );
    assert_eq!(h[20..], [0u8; 12]);
}

#[cfg(feature = "test-hooks")]
mod proving {
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_ff::Zero;
    use ark_poly::univariate::DensePolynomial;
    use ark_poly::{DenseUVPolynomial, Polynomial};
    use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
    use jf_plonk::transcript::SolidityTranscript;
    use jf_relation::constants::GATE_WIDTH;
    use jf_relation::gates::Gate;
    use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use zether_pool::plonk::{self, preprocess, prove, verify, Srs};

    /// `q_hash` and `q_ecc` on five zero wires, so every selector of the test circuit is live.
    #[derive(Clone)]
    struct Exercise;

    impl Gate<Fr> for Exercise {
        fn name(&self) -> &'static str {
            "Exercise"
        }
        fn q_hash(&self) -> [Fr; GATE_WIDTH] {
            [Fr::from(1u64); GATE_WIDTH]
        }
        fn q_ecc(&self) -> Fr {
            Fr::from(1u64)
        }
    }

    /// Three public inputs, multiplication, addition and equality gates, the exercise gate.
    fn circuit(x: u64) -> (PlonkCircuit<Fr>, Vec<Fr>) {
        let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
        let a = c.create_public_variable(Fr::from(x)).unwrap();
        let b = c.create_public_variable(Fr::from(x + 1)).unwrap();
        let ab = c.mul(a, b).unwrap();
        let s = c.add(ab, a).unwrap();
        let out = c.create_public_variable(c.witness(s).unwrap()).unwrap();
        c.enforce_equal(s, out).unwrap();
        let mut acc = a;
        for _ in 0..40 {
            acc = c.mul(acc, b).unwrap();
        }
        let z = c.zero();
        c.insert_gate(&[z, z, z, z, z], Box::new(Exercise)).unwrap();
        c.finalize_for_arithmetization().unwrap();
        let pi = c.public_input().unwrap();
        (c, pi)
    }

    fn srs(c: &PlonkCircuit<Fr>) -> Srs {
        PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
            c.srs_size().unwrap(),
            &mut ChaCha20Rng::seed_from_u64(1),
        )
        .unwrap()
    }

    /// The copy proves exactly what upstream proves from one seed (keys, commitments, evaluations), and each verifier
    /// accepts the other's proof.
    #[test]
    fn copy_equals_upstream() {
        let (c, pi) = circuit(3);
        let srs = srs(&c);
        let (pk, vk) = preprocess(&srs, &c, &[]).unwrap();
        let (upk, uvk) = PlonkKzgSnark::<Bls12_381>::preprocess(&srs, &c).unwrap();
        assert_eq!(
            vk.selector_comms(),
            uvk.selector_comms.iter().map(|x| x.0).collect::<Vec<_>>()
        );
        assert_eq!(
            vk.sigma_comms(),
            uvk.sigma_comms.iter().map(|x| x.0).collect::<Vec<_>>()
        );
        let seed = [7u8; 32];
        let (p, _) = plonk::prove_seeded(&pk, &c, &[], seed).unwrap();
        let up = PlonkKzgSnark::<Bls12_381>::prove::<_, _, SolidityTranscript>(
            &mut ChaCha20Rng::from_seed(seed),
            &c,
            &upk,
            None,
        )
        .unwrap();
        assert_eq!(
            p.wires,
            up.wires_poly_comms.iter().map(|x| x.0).collect::<Vec<_>>()
        );
        assert_eq!(p.prod_perm, up.prod_perm_poly_comm.0);
        assert_eq!(
            p.quot,
            up.split_quot_poly_comms
                .iter()
                .map(|x| x.0)
                .collect::<Vec<_>>()
        );
        assert_eq!(p.open, up.opening_proof.0);
        assert_eq!(p.shifted_open, up.shifted_opening_proof.0);
        assert_eq!(p.evals.wires, up.poly_evals.wires_evals);
        assert_eq!(p.evals.sigmas, up.poly_evals.wire_sigma_evals);
        assert_eq!(p.evals.perm_next, up.poly_evals.perm_next_eval);
        assert!(verify(&vk, &pi, &[], &p));
        PlonkKzgSnark::<Bls12_381>::verify::<SolidityTranscript>(&uvk, &pi, &up, None).unwrap();
        // a changed public input is refused
        let mut bad = pi.clone();
        bad[0] += Fr::from(1u64);
        assert!(!verify(&vk, &bad, &[], &p));
    }

    /// ZAP-0035 prover-level check: the `X^m` coefficient (`m = n + 2`) of every piece `t_0 … t_{k−2}` is non-zero and
    /// differs between two splits whose other draws are fixed, and the pieces recombine to `t`.
    #[test]
    fn masking_check() {
        let (n, k) = (64usize, 5usize);
        let m = n + 2;
        let t = DensePolynomial::<Fr>::rand(k * (n + 1) + 2, &mut ChaCha20Rng::seed_from_u64(3));
        let a =
            plonk::split_quotient_for_test(&t, n, k, &mut ChaCha20Rng::seed_from_u64(4)).unwrap();
        let b =
            plonk::split_quotient_for_test(&t, n, k, &mut ChaCha20Rng::seed_from_u64(5)).unwrap();
        assert_eq!(a.len(), k);
        for i in 0..k - 1 {
            assert_eq!(a[i].coeffs.len(), m + 1, "piece {i}");
            assert!(!a[i].coeffs[m].is_zero(), "piece {i} unmasked");
            assert_ne!(
                a[i].coeffs[m], b[i].coeffs[m],
                "piece {i}: the mask is not fresh"
            );
        }
        let z = Fr::from(0x1234_5678u64);
        let zm = z.pow_m(m);
        let mut acc = Fr::zero();
        let mut zi = Fr::from(1u64);
        for p in &a {
            acc += zi * p.evaluate(&z);
            zi *= zm;
        }
        assert_eq!(acc, t.evaluate(&z));
    }

    trait PowM {
        fn pow_m(&self, m: usize) -> Fr;
    }
    impl PowM for Fr {
        fn pow_m(&self, m: usize) -> Fr {
            use ark_ff::Field;
            self.pow([m as u64])
        }
    }

    /// Two fresh proofs of one statement differ in every commitment and every evaluation (E-5).
    #[test]
    fn two_fresh_proofs_differ() {
        let (c, pi) = circuit(5);
        let (pk, vk) = preprocess(&srs(&c), &c, &[]).unwrap();
        let (a, b) = (prove(&pk, &c).unwrap(), prove(&pk, &c).unwrap());
        assert!(verify(&vk, &pi, &[], &a) && verify(&vk, &pi, &[], &b));
        let pts = |p: &plonk::Proof| {
            let mut v = p.wires.clone();
            v.push(p.prod_perm);
            v.extend(&p.quot);
            v.extend([p.open, p.shifted_open]);
            v
        };
        for (x, y) in pts(&a).iter().zip(pts(&b).iter()) {
            assert_ne!(x, y);
        }
        let evs = |p: &plonk::Proof| {
            let mut v = p.evals.wires.clone();
            v.extend(&p.evals.sigmas);
            v.push(p.evals.perm_next);
            v
        };
        for (x, y) in evs(&a).iter().zip(evs(&b).iter()) {
            assert_ne!(x, y);
        }
    }

    /// ZAP-0070: 13 G1 (128 B each) then 10 `Fr32be`.
    #[test]
    fn proof_length_1984() {
        let (c, _) = circuit(9);
        let (pk, _) = preprocess(&srs(&c), &c, &[]).unwrap();
        assert_eq!(prove(&pk, &c).unwrap().to_bytes().len(), 1_984);
    }
}

/// Review Z-4 (Fable R2-5): `plonk::wipe` zeroes every variable of the circuit's assignment and every committed value.
#[test]
fn wipe_zeroes_the_assignment() {
    use ark_bls12_381::Fr;
    use ark_ff::Zero;
    use jf_relation::{Circuit, PlonkCircuit};
    use zether_pool::plonk::{self, cp::Committed};
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let a = c.create_variable(Fr::from(5u64)).unwrap();
    let b = c.create_public_variable(Fr::from(6u64)).unwrap();
    c.mul(a, b).unwrap();
    let mut cm = vec![Committed {
        value: Fr::from(7u64),
        row: 1,
        role: 1,
    }];
    plonk::wipe(&mut c, &mut cm);
    for i in 0..c.num_vars() {
        assert!(c.witness(i).unwrap().is_zero(), "variable {i} kept");
    }
    assert!(cm[0].value.is_zero(), "a committed value kept");
}
