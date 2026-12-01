// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Forged-proof fixtures (F-1, A-7): a cheating prover's transcript that absorbs a scalar as its value plus `r` (a
//! second 32-byte encoding of the same residue), while the proof is otherwise honest. A verifier that hashes the raw
//! bytes but computes with the reduced value accepts such a proof unless it refuses every scalar `>= r`:
//! - `PlusR<NULLIFIER>`: the public input `nf` absorbed as `nf + r`. Without the `< r` check on the public inputs the
//!   pool reads `spent[nf + r]`, a fresh slot: the note is spent twice (a soundness guard, not canonical form only).
//! - `PlusR<PERM_NEXT>`: the evaluation `permNext` absorbed as `permNext + r`: a second encoding of a valid proof
//!   (canonical form; no forgery).
//!
//! Test fixtures only, never a prover.

use crate::transcript::PoolTranscript;
use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::{BigInteger, PrimeField};
use jf_pcs::prelude::Commitment;
use jf_plonk::errors::PlonkError;
use jf_plonk::proof_system::structs::{ProofEvaluations, VerifyingKey};
use jf_plonk::transcript::PlonkTranscript;

/// The public input slot of `nf` (`root, nf, changeLeaf, w, fee, ctx`).
pub const NULLIFIER: u8 = 1;
/// The last evaluation of the proof.
pub const PERM_NEXT: u8 = 10;

/// `x + r` as 32 bytes big-endian (`r < 2^255`, so it fits).
pub fn plus_r<S: PrimeField>(x: &S) -> Vec<u8> {
    let mut b = x.into_bigint();
    assert!(!b.add_with_carry(&S::MODULUS));
    let v = b.to_bytes_be();
    assert_eq!(v.len(), 32);
    v
}

pub struct PlusR<const WHAT: u8>(PoolTranscript);

impl<F: PrimeField, const WHAT: u8> PlonkTranscript<F> for PlusR<WHAT> {
    fn new(label: &'static [u8]) -> Self {
        PlusR(<PoolTranscript as PlonkTranscript<F>>::new(label))
    }

    fn append_vk_and_pub_input<E, P>(
        &mut self,
        vk: &VerifyingKey<E>,
        pub_input: &[E::ScalarField],
    ) -> Result<(), PlonkError>
    where
        E: Pairing<BaseField = F, G1Affine = Affine<P>>,
        P: SWCurveConfig<BaseField = F>,
    {
        if WHAT != NULLIFIER {
            return <PoolTranscript as PlonkTranscript<F>>::append_vk_and_pub_input(
                &mut self.0,
                vk,
                pub_input,
            );
        }
        let s = NULLIFIER as usize;
        <PoolTranscript as PlonkTranscript<F>>::append_vk_and_pub_input(
            &mut self.0,
            vk,
            &pub_input[..s],
        )?;
        <Self as PlonkTranscript<F>>::append_message(self, b"", &plus_r(&pub_input[s]))?;
        self.append_field_elems::<E>(b"", &pub_input[s + 1..])
    }

    fn append_proof_evaluations<E: Pairing<BaseField = F>>(
        &mut self,
        evals: &ProofEvaluations<E::ScalarField>,
    ) -> Result<(), PlonkError> {
        if WHAT != PERM_NEXT {
            return <PoolTranscript as PlonkTranscript<F>>::append_proof_evaluations::<E>(
                &mut self.0,
                evals,
            );
        }
        self.append_field_elems::<E>(b"", &evals.wires_evals)?;
        self.append_field_elems::<E>(b"", &evals.wire_sigma_evals)?;
        <Self as PlonkTranscript<F>>::append_message(self, b"", &plus_r(&evals.perm_next_eval))
    }

    fn append_message(&mut self, label: &'static [u8], msg: &[u8]) -> Result<(), PlonkError> {
        <PoolTranscript as PlonkTranscript<F>>::append_message(&mut self.0, label, msg)
    }

    fn append_commitment<E, P>(
        &mut self,
        label: &'static [u8],
        comm: &Commitment<E>,
    ) -> Result<(), PlonkError>
    where
        E: Pairing<BaseField = F, G1Affine = Affine<P>>,
        P: SWCurveConfig<BaseField = F>,
    {
        <PoolTranscript as PlonkTranscript<F>>::append_commitment(&mut self.0, label, comm)
    }

    fn append_field_elem<E>(
        &mut self,
        label: &'static [u8],
        field: &E::ScalarField,
    ) -> Result<(), PlonkError>
    where
        E: Pairing<BaseField = F>,
    {
        <PoolTranscript as PlonkTranscript<F>>::append_field_elem::<E>(&mut self.0, label, field)
    }

    fn get_challenge<E>(&mut self, label: &'static [u8]) -> Result<E::ScalarField, PlonkError>
    where
        E: Pairing<BaseField = F>,
        E::ScalarField: PrimeField,
    {
        <PoolTranscript as PlonkTranscript<F>>::get_challenge::<E>(&mut self.0, label)
    }
}
