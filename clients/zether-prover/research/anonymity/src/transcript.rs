// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's Fiat-Shamir transcript: Jellyfish's `SolidityTranscript` with the widths of the verifying-key header
//! pinned (A-1). Jellyfish appends `domain_size` and `num_inputs` as `usize`, 8 bytes on a 64-bit host and 4 on wasm32
//! or armv7, so a 32-bit prover would hash another header and every proof would fail on chain. Here both are `u64`
//! (4 + 8 + 8 + 12 bytes), the form `PlonkVerifierBls.sol` hashes; on a 64-bit host the two transcripts are equal
//! (`tests/withdraw.rs`). Everything else is delegated.

use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use jf_pcs::prelude::Commitment;
use jf_plonk::errors::PlonkError;
use jf_plonk::proof_system::structs::VerifyingKey;
use jf_plonk::transcript::{PlonkTranscript, SolidityTranscript};

/// The header the verifier hashes first: the scalar field's bit size (`u32`), `domain_size` and `num_inputs` (`u64`),
/// 12 zero bytes; big-endian.
pub fn header(field_bits: u32, domain_size: u64, num_inputs: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..4].copy_from_slice(&field_bits.to_be_bytes());
    h[4..12].copy_from_slice(&domain_size.to_be_bytes());
    h[12..20].copy_from_slice(&num_inputs.to_be_bytes());
    h
}

pub struct PoolTranscript(SolidityTranscript);

impl<F: PrimeField> PlonkTranscript<F> for PoolTranscript {
    fn new(label: &'static [u8]) -> Self {
        PoolTranscript(<SolidityTranscript as PlonkTranscript<F>>::new(label))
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
        let h = header(
            E::ScalarField::MODULUS_BIT_SIZE,
            vk.domain_size as u64,
            vk.num_inputs as u64,
        );
        <Self as PlonkTranscript<F>>::append_message(self, b"", &h)?;
        let mut g2 = Vec::new();
        vk.open_key.powers_of_h[1]
            .serialize_compressed(&mut g2)
            .map_err(PlonkError::SerializationError)?;
        <Self as PlonkTranscript<F>>::append_message(self, b"", &g2)?;
        self.append_field_elems::<E>(b"", &vk.k)?;
        self.append_commitments(b"", &vk.selector_comms)?;
        self.append_commitments(b"", &vk.sigma_comms)?;
        self.append_field_elems::<E>(b"", pub_input)
    }

    fn append_message(&mut self, label: &'static [u8], msg: &[u8]) -> Result<(), PlonkError> {
        <SolidityTranscript as PlonkTranscript<F>>::append_message(&mut self.0, label, msg)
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
        <SolidityTranscript as PlonkTranscript<F>>::append_commitment(&mut self.0, label, comm)
    }

    fn append_field_elem<E>(
        &mut self,
        label: &'static [u8],
        field: &E::ScalarField,
    ) -> Result<(), PlonkError>
    where
        E: Pairing<BaseField = F>,
    {
        <SolidityTranscript as PlonkTranscript<F>>::append_field_elem::<E>(
            &mut self.0,
            label,
            field,
        )
    }

    fn get_challenge<E>(&mut self, label: &'static [u8]) -> Result<E::ScalarField, PlonkError>
    where
        E: Pairing<BaseField = F>,
        E::ScalarField: PrimeField,
    {
        <SolidityTranscript as PlonkTranscript<F>>::get_challenge::<E>(&mut self.0, label)
    }
}
