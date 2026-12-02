// SPDX-License-Identifier: MIT AND LicenseRef-Vegan-Community-1.0
//! TurboPlonk with KZG over BLS12-381 (ZAP-35): a copy of Jellyfish's prover and verifier (plan
//! 2026-12-02-zether-anonymity-l0, controller call 2), the audit unit of the pool's PLONK changes (ZAP-38 condition 6).
//! UNAUDITED.
//!
//! **Origin.** Jellyfish `jf-plonk` 0.8.0, tag `jf-plonk-v0.8.0`, commit `b33995b6`, files `plonk/src/proof_system/
//! {prover.rs, verifier.rs, snark.rs, structs.rs}`, `plonk/src/transcript/{solidity.rs, mod.rs}`,
//! `plonk/src/lagrange.rs`, `plonk/src/constants.rs`. `jf-relation` (circuits, wire / selector / permutation
//! polynomials) and `jf-pcs` (KZG) stay dependencies.
//!
//! **Differences from upstream.**
//! - TurboPlonk only, one proof, BLS12-381 only: no Plookup, no batch or merged proofs, no extra transcript message.
//! - The transcript's verifying-key header widths are pinned (`u32`, `u64`, `u64`, 12 zero bytes; A-1): upstream writes
//!   `usize`, so its wasm32 prover hashes another header (`transcript.rs`).
//! - The prover's blinding comes from fresh operating-system randomness ([`prove`]); a fixed seed only under the
//!   test-only feature `test-hooks` ([`prove_seeded`]).
//! - The quotient masking is upstream's, unchanged: `jf-plonk` 0.8.0 masks every piece (`prover::split_quotient`;
//!   recorded by the build, ZAP-35).
//! - The proof's byte form is ZAP-70's ([`Proof::to_bytes`]).
//!
//! The copied parts are under Jellyfish's licence:
//!
//! The MIT License (MIT)
//!
//! Copyright (c) 2022 Espresso Systems (espressosys.com)
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
//! documentation files (the "Software"), to deal in the Software without restriction, including without limitation
//! the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
//! permit persons to whom the Software is furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all copies or substantial portions of
//! the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
//! WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
//! COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
//! OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

mod prover;
pub mod transcript;
mod verifier;

use ark_bls12_381::{Bls12_381, Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_poly::univariate::DensePolynomial;
use jf_pcs::prelude::{UnivariateProverParam, UnivariateUniversalParams, UnivariateVerifierParam};
pub use jf_plonk::errors::PlonkError;
use jf_relation::PlonkCircuit;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// Jellyfish's TurboPlonk wire count, `k`.
pub const NUM_WIRE_TYPES: usize = 5;

/// The universal reference string (powers of `τ` in G1, `[1]_2`, `[τ]_2`).
pub type Srs = UnivariateUniversalParams<Bls12_381>;

pub struct ProvingKey {
    sigmas: Vec<DensePolynomial<Fr>>,
    selectors: Vec<DensePolynomial<Fr>>,
    commit_key: UnivariateProverParam<Bls12_381>,
    pub vk: VerifyingKey,
}

#[derive(Clone, Debug)]
pub struct VerifyingKey {
    pub domain_size: usize,
    pub num_inputs: usize,
    /// `q_lc[4], q_mul[2], q_hash[4], q_o, q_c, q_ecc`.
    pub selector_comms: Vec<G1Affine>,
    pub sigma_comms: Vec<G1Affine>,
    /// The coset representatives of the wire subsets.
    pub k: Vec<Fr>,
    pub open_key: UnivariateVerifierParam<Bls12_381>,
}

/// The ten evaluations at `ζ` and `ζ·g`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evals {
    pub wires: Vec<Fr>,
    pub sigmas: Vec<Fr>,
    pub perm_next: Fr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub wires: Vec<G1Affine>,
    pub prod_perm: G1Affine,
    pub quot: Vec<G1Affine>,
    pub open: G1Affine,
    pub shifted_open: G1Affine,
    pub evals: Evals,
}

/// ZAP-36's G1 encoding: `pad16 ‖ x ‖ pad16 ‖ y` (48-byte coordinates), `O` as 128 zero bytes.
pub fn g1_bytes(p: &G1Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if let Some((x, y)) = p.xy() {
        out[16..64].copy_from_slice(&x.into_bigint().to_bytes_be());
        out[80..128].copy_from_slice(&y.into_bigint().to_bytes_be());
    }
    out
}

/// `Fr32be`.
pub fn fr_bytes(f: &Fr) -> [u8; 32] {
    f.into_bigint().to_bytes_be().try_into().expect("32 bytes")
}

impl Proof {
    /// ZAP-70: `wires[5], prodPerm, quot[5], open, shiftedOpen` (13 G1), then `w0 … w4, sigma0 … sigma3, permNext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1_984);
        for p in self
            .wires
            .iter()
            .chain([&self.prod_perm])
            .chain(&self.quot)
            .chain([&self.open, &self.shifted_open])
        {
            b.extend(g1_bytes(p));
        }
        for e in self
            .evals
            .wires
            .iter()
            .chain(&self.evals.sigmas)
            .chain([&self.evals.perm_next])
        {
            b.extend(fr_bytes(e));
        }
        b
    }
}

/// The proving and verifying keys of a finalized circuit.
pub fn preprocess(
    srs: &Srs,
    c: &PlonkCircuit<Fr>,
) -> Result<(ProvingKey, VerifyingKey), PlonkError> {
    prover::preprocess(srs, c)
}

/// A proof; its blinding from 32 fresh bytes of the operating system's generator.
pub fn prove(pk: &ProvingKey, c: &PlonkCircuit<Fr>) -> Result<Proof, PlonkError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| PlonkError::InvalidParameters(e.to_string()))?;
    prover::prove(&mut ChaCha20Rng::from_seed(seed), pk, c)
}

/// Test only: a proof from a fixed seed (not zero knowledge across two proofs).
#[cfg(feature = "test-hooks")]
pub fn prove_seeded(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    seed: [u8; 32],
) -> Result<Proof, PlonkError> {
    prover::prove(&mut ChaCha20Rng::from_seed(seed), pk, c)
}

/// The reference verifier: `true` iff the proof verifies for these public inputs.
pub fn verify(vk: &VerifyingKey, public: &[Fr], proof: &Proof) -> bool {
    verifier::verify(vk, public, proof)
}

/// Test only: the prover's quotient split and masking, on its own.
#[cfg(feature = "test-hooks")]
pub fn split_quotient_for_test<R: ark_std::rand::CryptoRng + ark_std::rand::RngCore>(
    quot: &DensePolynomial<Fr>,
    n: usize,
    k: usize,
    rng: &mut R,
) -> Result<Vec<DensePolynomial<Fr>>, PlonkError> {
    prover::split_quotient(rng, quot, n, k)
}
