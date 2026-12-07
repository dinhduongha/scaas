// SPDX-License-Identifier: MIT AND LicenseRef-Vegan-Community-1.0
//! TurboPlonk with KZG over BLS12-381 (ZAP-0035): a copy of Jellyfish's prover and verifier (plan
//! 2026-12-02-zether-anonymity-l0, controller call 2), the audit unit of the pool's PLONK changes (ZAP-0038 condition 6).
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
//!   recorded by the build, ZAP-0035).
//! - The proof's byte form is ZAP-0070's ([`Proof::to_bytes`]).
//! - A challenge `ζ` in the evaluation domain (`ζ^n = 1`, probability `n / r`) is refused by the prover (no proof; the
//!   caller retries with fresh randomness) and the verifier (`false`), one check ([`zeta_in_domain`]); upstream's
//!   Lagrange routines take that case apart instead (review Z-32, Codex A-19).
//! - The commit-and-prove column (`cp.rs`, ZAP-0038; ours, not upstream's): the committed rows and their bases in the
//!   keys, the columns in the gate identity, `cCp_k` before `β`, `π_k(ζ)` after the ten evaluations, the opening batch
//!   under `v^10`, `v^11`.
//!
//! **Circuit separation** (review Z-24). The transcript absorbs the key's selector and sigma commitments, not a
//! `circuitId` or ZAP-0009's digest (upstream's header, unchanged): a proof is bound to the key it was made with, and no
//! two of the 19 built keys share those commitments (a committing gate sets `q_o` on its row; `selector_commitments_live`).
//! Which key a statement is checked under is the caller's choice; the pool's entries bind it: a key from
//! [`crate::keys::preprocess_id`] carries its `circuitId` and digest, and the strict, deposit and withdraw entries
//! refuse a key of another `circuitId` (`KeyMismatch`, review Z-1). Absorbing the digest as well would not stop a
//! crossed key (the transcript absorbs the key it is given).
//!
//! **No bare verifier in a product build** (review Z-2). The PLONK verifier alone checks neither a commit-and-prove
//! column's Σ link and opening PoK (ZAP-0038 condition 4, ZAP-0067) nor the strict byte checks (ZAP-0036): a product build
//! verifies only through the entries that do (`sigma::verify_deposit`, `sigma::verify_withdraw`,
//! `strict::verify_strict`); `verify` is public under `test-hooks` only. `plonk_verify_not_public`: without
//! `test-hooks` these lines do not compile; with it they do (the control).
//!
#![cfg_attr(not(feature = "test-hooks"), doc = "```compile_fail")]
#![cfg_attr(feature = "test-hooks", doc = "```")]
#![doc = "use zether_pool::plonk::verify;"]
#![doc = "let _ = verify;"]
#![doc = "```"]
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

pub mod cp;
mod prover;
pub mod transcript;
mod verifier;

use ark_bls12_381::{Bls12_381, Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_poly::univariate::DensePolynomial;
use cp::{Committed, CpOpening};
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
    pub(crate) vk: VerifyingKey,
}

impl ProvingKey {
    /// The verifying key made with this key (read only: review CX2 C-1).
    pub fn vk(&self) -> &VerifyingKey {
        &self.vk
    }
}

/// A verifying key. Its fields are set by preprocessing only and read through the accessors below: nothing outside
/// the crate changes a key after its `circuitId` and digest were attached (review CX2 C-1, Fable R2-3).
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    pub(crate) domain_size: usize,
    pub(crate) num_inputs: usize,
    /// `q_lc[4], q_mul[2], q_hash[4], q_o, q_c, q_ecc`.
    pub(crate) selector_comms: Vec<G1Affine>,
    pub(crate) sigma_comms: Vec<G1Affine>,
    /// The coset representatives of the wire subsets.
    pub(crate) k: Vec<Fr>,
    pub(crate) open_key: UnivariateVerifierParam<Bls12_381>,
    /// The committed rows `j_k`, in ZAP-0064's order (ZAP-0038: fixed by the circuit, pinned with the key).
    pub(crate) cp_rows: Vec<u32>,
    /// `(B_1, B_2, B_3)` of each committed row.
    pub(crate) cp_bases: Vec<cp::Bases>,
    /// ZAP-0009's `circuitId`, key digest and the committed values' roles, set by [`crate::keys::preprocess_id`] only
    /// (`None` for a key of any other circuit): the entries that verify a pool statement refuse a key of another
    /// `circuitId` (review Z-1).
    pub(crate) id: Option<(u8, [u8; 32], Vec<u8>)>,
}

/// Test only: one change to a key's fields, for the tests that show a changed key refused (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
pub enum KeyEdit {
    Selector(usize, G1Affine),
    CpRow(usize, u32),
    CpB2(usize, G1Affine),
    CpB3(usize, G1Affine),
    ExtraColumn,
    TruncateH,
}

impl VerifyingKey {
    pub fn domain_size(&self) -> usize {
        self.domain_size
    }

    pub fn num_inputs(&self) -> usize {
        self.num_inputs
    }

    pub fn selector_comms(&self) -> &[G1Affine] {
        &self.selector_comms
    }

    pub fn sigma_comms(&self) -> &[G1Affine] {
        &self.sigma_comms
    }

    pub fn k(&self) -> &[Fr] {
        &self.k
    }

    pub fn open_key(&self) -> &UnivariateVerifierParam<Bls12_381> {
        &self.open_key
    }

    pub fn cp_rows(&self) -> &[u32] {
        &self.cp_rows
    }

    pub fn cp_bases(&self) -> &[cp::Bases] {
        &self.cp_bases
    }

    /// Test only: a copy of this key with one field changed (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    pub fn edited(&self, e: KeyEdit) -> VerifyingKey {
        let mut k = self.clone();
        match e {
            KeyEdit::Selector(i, p) => k.selector_comms[i] = p,
            KeyEdit::CpRow(i, r) => k.cp_rows[i] = r,
            KeyEdit::CpB2(i, p) => k.cp_bases[i].1 = p,
            KeyEdit::CpB3(i, p) => k.cp_bases[i].2 = p,
            KeyEdit::ExtraColumn => k.cp_bases.push(self.cp_bases[0]),
            KeyEdit::TruncateH => k.open_key.powers_of_h.truncate(1),
        }
        k
    }

    /// The `circuitId` this key was made for by [`crate::keys::preprocess_id`], while its fields still hash to its
    /// digest.
    pub fn circuit_id(&self) -> Option<u8> {
        self.pinned().map(|(i, _)| i)
    }

    /// ZAP-0009's digest of this key, to compare with a release's `POOL_KEY_DIGESTS[circuitId]`, while its fields still
    /// hash to it.
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.pinned().map(|(_, d)| d)
    }

    /// The id and digest made at generation, only if ZAP-0009's preimage of the key's fields as they are now hashes to
    /// that digest: the fields are public, and a key changed after generation is no key of any circuit (review R2-3).
    fn pinned(&self) -> Option<(u8, [u8; 32])> {
        use sha2::{Digest, Sha256};
        let (id, digest, roles) = self.id.as_ref()?;
        if roles.len() != self.cp_rows.len() || self.cp_bases.len() != self.cp_rows.len() {
            return None;
        }
        // ZAP-0009 encodes the shared `B_2`, `B_3` once: every column's must be the first's (review CX3 C-3)
        if let Some(b) = self.cp_bases.first() {
            if self.cp_bases.iter().any(|c| c.1 != b.1 || c.2 != b.2) {
                return None;
            }
        }
        let cm: Vec<Committed> = self
            .cp_rows
            .iter()
            .zip(roles)
            .map(|(&row, &role)| Committed {
                value: Fr::zero(),
                row,
                role,
            })
            .collect();
        let got: [u8; 32] = Sha256::digest(crate::keys::preimage_plonk(*id, self, &cm)).into();
        (got == *digest).then_some((*id, *digest))
    }
}

/// The ten evaluations at `ζ` and `ζ·g`, then `π_k(ζ)` per committed value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evals {
    pub wires: Vec<Fr>,
    pub sigmas: Vec<Fr>,
    pub perm_next: Fr,
    pub cp: Vec<Fr>,
}

/// Test only (through [`prove_cheat`], feature `test-hooks`): a forged commit-and-prove column.
#[derive(Clone, Copy, Debug)]
pub enum CpCheat {
    /// The gate identity and `π_k(ζ)` carry the circuit's value; the transcript and the returned `cCp_k` commit to
    /// this other value; the column is left out of the opening batch (condition 1's `forgedCpNotOpened`).
    NotOpened(Fr),
    /// The first column also carries `delta` on public input `input`'s row and the transcript and the public-input
    /// polynomial take that input shifted by `−delta`: an out-of-span `cCp` the PLONK verifier accepts alone
    /// (`forgedCpOnPublicRow`, ZAP-0038 conditions 2 and 4).
    OnPublicRow { input: usize, delta: Fr },
    /// The transcript absorbs one scalar as its value plus `r` (ZAP-0036's alias fixtures, `forged.rs`).
    Alias(Alias),
}

/// The scalar an alias fixture writes as its value plus `r`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alias {
    /// Public input `k` (`aliasNullifier` on `nf`).
    Public(usize),
    /// The evaluation `permNext` (`aliasPermNext`).
    PermNext,
    /// The commit-and-prove evaluation `π_k(ζ)` (`aliasCpEval`).
    CpEval(usize),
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

/// ZAP-0036's G1 encoding: `pad16 ‖ x ‖ pad16 ‖ y` (48-byte coordinates), `O` as 128 zero bytes.
pub fn g1_bytes(p: &G1Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if let Some((x, y)) = p.xy() {
        out[16..64].copy_from_slice(&x.into_bigint().to_bytes_be());
        out[80..128].copy_from_slice(&y.into_bigint().to_bytes_be());
    }
    out
}

/// The byte check of ZAP-0036's G1 encoding that refused a point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointCheck {
    /// Non-zero padding, or a coordinate `≥ p`.
    Encoding,
    /// Not on the curve.
    Curve,
    /// On the curve, off the prime-order subgroup.
    Subgroup,
    /// The identity `O` (128 zero bytes), refused where the spec names no `O`.
    Identity,
}

/// ZAP-0036's G1 decoding: the padding zero, `x, y < p`, on the curve, in the subgroup, not `O`; the first failed check
/// named.
pub fn g1_from_bytes(b: &[u8; 128]) -> Result<G1Affine, PointCheck> {
    use ark_bls12_381::Fq;
    if b.iter().all(|x| *x == 0) {
        return Err(PointCheck::Identity);
    }
    let coord = |w: &[u8]| -> Result<Fq, PointCheck> {
        if w[..16].iter().any(|x| *x != 0) {
            return Err(PointCheck::Encoding);
        }
        let f = Fq::from_be_bytes_mod_order(&w[16..]);
        (f.into_bigint().to_bytes_be() == w[16..])
            .then_some(f)
            .ok_or(PointCheck::Encoding)
    };
    let p = G1Affine::new_unchecked(coord(&b[..64])?, coord(&b[64..])?);
    if !p.is_on_curve() {
        return Err(PointCheck::Curve);
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(PointCheck::Subgroup);
    }
    Ok(p)
}

/// `Fr32be`.
pub fn fr_bytes(f: &Fr) -> [u8; 32] {
    f.into_bigint().to_bytes_be().try_into().expect("32 bytes")
}

impl Proof {
    /// ZAP-0070: `wires[5], prodPerm, quot[5], open, shiftedOpen` (13 G1), then `w0 … w4, sigma0 … sigma3, permNext`,
    /// then `π_k(ζ)` per committed value: 1,984 + 32 bytes per committed value.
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
            .chain(&self.evals.cp)
        {
            b.extend(fr_bytes(e));
        }
        b
    }
}

/// The proving and verifying keys of a finalized circuit whose committing gates sit on `cp_rows` (ZAP-0064's order).
pub fn preprocess(
    srs: &Srs,
    c: &PlonkCircuit<Fr>,
    cp_rows: &[u32],
) -> Result<(ProvingKey, VerifyingKey), PlonkError> {
    prover::preprocess(srs, c, cp_rows)
}

/// P4's plain prover: a circuit without a committed value (the ragequits, the unlinked public-amount withdraws). A
/// key with a commit-and-prove column is refused: a committed value is proved by P1's consuming entry, which keeps
/// its opening (ZAP-0038 condition 5, P1, P3). Every blinder from 32 fresh bytes of the operating system's generator
/// (ZAP-0068: no API takes one).
pub fn prove(pk: &ProvingKey, c: &PlonkCircuit<Fr>) -> Result<Proof, PlonkError> {
    if !pk.vk.cp_rows.is_empty() {
        return Err(PlonkError::InvalidParameters(
            "the key has a commit-and-prove column: its value is proved by the consuming entry"
                .into(),
        ));
    }
    Ok(prove_committed_os(pk, c, &[])?.0)
}

/// `ζ^n = 1`: `ζ` in the evaluation domain of size `n`, where `L_1(ζ)`'s denominator vanishes.
pub(crate) fn zeta_in_domain(n: usize, zeta: Fr) -> bool {
    use ark_ff::{Field, One};
    zeta.pow([n as u64]).is_one()
}

/// Wipe a proved circuit's assignment (every wire value: the witness's secrets among them) and the committed values
/// (review Z-4). The crate's entries call it after proving; a caller of [`prove`] owns its circuit and calls it.
pub fn wipe(c: &mut PlonkCircuit<Fr>, committed: &mut [Committed]) {
    use jf_relation::Circuit;
    use zeroize::Zeroize;
    for i in 0..c.num_vars() {
        c.witness_mut(i).zeroize();
    }
    committed.iter_mut().for_each(|x| x.value.zeroize());
}

/// The committing prover: a proof and the commit-and-prove commitments with their blinders, which stay inside the
/// crate (Task 12's consuming entries hand them to the Σ link and the opening PoK; ZAP-0068); every blinder from 32
/// fresh bytes of the operating system's generator.
pub(crate) fn prove_committed_os(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    // drawn into storage wiped on drop, so an entropy error leaves nothing behind either (review CX4 C-2)
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..])
        .map_err(|e| PlonkError::InvalidParameters(e.to_string()))?;
    let mut rng = ChaCha20Rng::from_seed(*seed);
    zeroize::Zeroize::zeroize(&mut *seed);
    prover::prove(&mut rng, pk, c, committed, None, None)
}

/// Test only: the committing prover, its openings returned (never in a product build: P1, P3).
#[cfg(feature = "test-hooks")]
pub fn prove_committed(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    prove_committed_os(pk, c, committed)
}

/// Test only: the sums the prover made in its wiped accumulator on this thread (review CX4 C-1, Fable R4-1).
#[cfg(feature = "test-hooks")]
pub fn accumulated() -> usize {
    prover::ACCUMULATED.with(|c| c.get())
}

/// Test only: a proof from a fixed seed (not zero knowledge across two proofs).
#[cfg(feature = "test-hooks")]
pub fn prove_seeded(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
    seed: [u8; 32],
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    prover::prove(
        &mut ChaCha20Rng::from_seed(seed),
        pk,
        c,
        committed,
        None,
        None,
    )
}

/// The committing prover for P1's entries (Task 12): the blinders `(r_0, r_1)` of each committed value drawn by the
/// entry before the proof (a withdraw's digest hashes `cCp`, and `ctx` is a public input), the PLONK blinding from
/// `rng`; a forged column only under `test-hooks`.
pub(crate) fn prove_blinded<R: ark_std::rand::CryptoRng + ark_std::rand::RngCore>(
    rng: &mut R,
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
    blinders: &[(Fr, Fr)],
    cheat: Option<CpCheat>,
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    prover::prove(rng, pk, c, committed, Some(blinders), cheat)
}

/// `[δ·L_j(τ)]_1` from the commit key: the forged column's extra term (`forgedCpOnPublicRow`).
#[cfg(feature = "test-hooks")]
pub(crate) fn lagrange_commit(pk: &ProvingKey, j: u32, delta: Fr) -> Result<G1Affine, PlonkError> {
    let l = cp::lagrange_poly(pk.vk.domain_size, j);
    let p = <DensePolynomial<Fr> as ark_poly::DenseUVPolynomial<Fr>>::from_coefficients_vec(
        l.coeffs.iter().map(|x| *x * delta).collect(),
    );
    Ok(<jf_pcs::prelude::UnivariateKzgPCS<Bls12_381> as jf_pcs::PolynomialCommitmentScheme>::commit(
        &pk.commit_key,
        &p,
    )?
    .0)
}

/// Test only: a forged proof ([`CpCheat`]).
#[cfg(feature = "test-hooks")]
pub fn prove_cheat(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
    cheat: CpCheat,
    seed: [u8; 32],
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    prover::prove(
        &mut ChaCha20Rng::from_seed(seed),
        pk,
        c,
        committed,
        None,
        Some(cheat),
    )
}

/// The reference PLONK verifier alone: `true` iff the proof verifies for these public inputs and commitments `cCp_k`
/// (ZAP-0064's order). The crate's entries call it inside their full checks (review Z-2).
pub(crate) fn verify_any(
    vk: &VerifyingKey,
    public: &[Fr],
    ccp: &[G1Affine],
    proof: &Proof,
) -> bool {
    verifier::verify(vk, &verifier::Words::of(public, proof), ccp, proof, true)
}

/// Test only: [`verify_any`], the PLONK verifier without the Σ link, the PoK or the strict byte checks.
#[cfg(feature = "test-hooks")]
pub fn verify(vk: &VerifyingKey, public: &[Fr], ccp: &[G1Affine], proof: &Proof) -> bool {
    verify_any(vk, public, ccp, proof)
}

/// The reference verifier over the words received: the transcript hashes `public` and `evals` (the proof's ten
/// evaluations, then `π_k(ζ)`) as given, the arithmetic reduces them mod `r` (`proof`'s evaluations are those words
/// reduced). The strict entry checks `< r` first (ZAP-0036; `strict.rs`).
pub(crate) fn verify_words(
    vk: &VerifyingKey,
    public: &[[u8; 32]],
    ccp: &[G1Affine],
    proof: &Proof,
    evals: &[[u8; 32]],
) -> bool {
    let words = verifier::Words {
        public: public.to_vec(),
        evals: evals.to_vec(),
    };
    verifier::verify(vk, &words, ccp, proof, true)
}

/// Test only: the reference verifier without the `v^10`, `v^11` batch terms (condition 1's fixture shown live).
#[cfg(feature = "test-hooks")]
pub fn verify_without_cp_batch(
    vk: &VerifyingKey,
    public: &[Fr],
    ccp: &[G1Affine],
    proof: &Proof,
) -> bool {
    verifier::verify(vk, &verifier::Words::of(public, proof), ccp, proof, false)
}

/// Test only: the verifier's challenges `[β, γ, α, ζ, v, u]`.
#[cfg(feature = "test-hooks")]
pub fn verifier_challenges(
    vk: &VerifyingKey,
    public: &[Fr],
    ccp: &[G1Affine],
    proof: &Proof,
) -> Vec<Fr> {
    verifier::challenges_for_test(vk, &verifier::Words::of(public, proof), ccp, proof)
}

/// Test only: the bytes `β` is the keccak256 of: the zero state, then everything absorbed before it (ZAP-0070's `β`
/// preimage).
#[cfg(feature = "test-hooks")]
pub fn beta_preimage(vk: &VerifyingKey, public: &[Fr], ccp: &[G1Affine], proof: &Proof) -> Vec<u8> {
    verifier::beta_preimage(&verifier::Words::of(public, proof), vk, ccp, proof)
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

#[cfg(test)]
mod zeta_test {
    use ark_bls12_381::Fr;
    use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};

    /// Every element of the domain is refused, an element off it is not (review Z-32, Codex A-19).
    #[test]
    fn zeta_in_domain_exact() {
        let w = Radix2EvaluationDomain::<Fr>::new(1024).unwrap().group_gen;
        for i in [0u64, 1, 3, 1023] {
            assert!(
                super::zeta_in_domain(1024, ark_ff::Field::pow(&w, [i])),
                "ω^{i} not refused"
            );
        }
        assert!(!super::zeta_in_domain(1024, Fr::from(2u64)), "2 refused");
    }
}
