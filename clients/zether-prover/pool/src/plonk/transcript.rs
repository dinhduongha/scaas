// SPDX-License-Identifier: MIT AND LicenseRef-Vegan-Community-1.0
// Copied and modified from Jellyfish `jf-plonk` 0.8.0 (tag jf-plonk-v0.8.0, commit b33995b6),
// `plonk/src/transcript/solidity.rs` and `plonk/src/transcript/mod.rs`: Copyright (c) 2022 Espresso Systems
// (espressosys.com), MIT (the notice in `mod.rs`).
//! The PLONK transcript (ZAP-0035): Jellyfish's `SolidityTranscript` (a byte buffer; each challenge is
//! `keccak256(state ‖ buffer)`, which becomes the state, reduced mod `r`; labels ignored) with the verifying-key header
//! widths pinned (A-1, the spike's `PoolTranscript`): `u32` field bits, `u64` domain size, `u64` input count, 12 zero
//! bytes. Upstream writes the two counts as `usize`, 4 bytes on wasm32, so a 32-bit prover would hash another header.
//! A G1 point is absorbed as upstream absorbs a commitment, `x ‖ y` (48 bytes each, big-endian; `O` as zeros).
//! UNAUDITED.

use super::VerifyingKey;
use ark_bls12_381::{Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalSerialize;
use sha3::{Digest, Keccak256};

/// The header the verifier hashes first: the scalar field's bit size (`u32`), the domain size and the input count
/// (`u64`), 12 zero bytes; big-endian.
pub fn header(field_bits: u32, domain: u64, inputs: u64) -> [u8; 32] {
    let w = [
        &field_bits.to_be_bytes()[..],
        &domain.to_be_bytes(),
        &inputs.to_be_bytes(),
    ]
    .concat();
    let mut h = [0u8; 32];
    h[..w.len()].copy_from_slice(&w);
    h
}

/// `x + r` as 32 bytes big-endian: a second encoding of `x`'s residue (`r < 2^255`, so it fits; ZAP-0036's alias
/// fixtures).
pub fn plus_r(x: &Fr) -> [u8; 32] {
    let mut b = x.into_bigint();
    b.add_with_carry(&Fr::MODULUS);
    b.to_bytes_be().try_into().expect("32 bytes")
}

pub(crate) struct Transcript {
    state: [u8; 32],
    buf: Vec<u8>,
}

impl Transcript {
    pub(crate) fn new() -> Transcript {
        Transcript {
            state: [0u8; 32],
            buf: Vec::new(),
        }
    }

    pub(crate) fn msg(&mut self, m: &[u8]) {
        self.buf.extend_from_slice(m);
    }

    pub(crate) fn g1(&mut self, p: &G1Affine) {
        let (x, y) = p.xy().unwrap_or_default();
        self.msg(&x.into_bigint().to_bytes_be());
        self.msg(&y.into_bigint().to_bytes_be());
    }

    pub(crate) fn fr(&mut self, f: &Fr) {
        self.msg(&f.into_bigint().to_bytes_be());
    }

    /// Test only: the state and the bytes absorbed since the last challenge (the next challenge's preimage).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn pending(&self) -> Vec<u8> {
        [&self.state[..], &self.buf].concat()
    }

    pub(crate) fn challenge(&mut self) -> Fr {
        let h: [u8; 32] = Keccak256::new()
            .chain_update(self.state)
            .chain_update(&self.buf)
            .finalize()
            .into();
        self.state = h;
        self.buf.clear();
        Fr::from_be_bytes_mod_order(&h)
    }

    /// Upstream's `append_vk_and_pub_input` with the pinned header; the public inputs as the 32-byte words given (a
    /// verifier hashes the words it received, ZAP-0036).
    pub(crate) fn vk_and_pub(&mut self, vk: &VerifyingKey, public: &[[u8; 32]]) {
        self.msg(&header(
            Fr::MODULUS_BIT_SIZE,
            vk.domain_size as u64,
            vk.num_inputs as u64,
        ));
        // `[τ]_2` as the key's `beta_h`, the field ZAP-0009's digest binds (never `powers_of_h[1]`, which it does not;
        // review Z-19); arkworks' compressed form, 96 bytes (ZAP-0070)
        let mut g2 = Vec::new();
        vk.open_key
            .beta_h
            .serialize_compressed(&mut g2)
            .expect("G2 serialises");
        self.msg(&g2);
        vk.k.iter().for_each(|k| self.fr(k));
        vk.selector_comms.iter().for_each(|c| self.g1(c));
        vk.sigma_comms.iter().for_each(|c| self.g1(c));
        public.iter().for_each(|p| self.msg(p));
    }
}
