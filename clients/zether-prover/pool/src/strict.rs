// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0073's strict local verify for the ragequit circuits 16 and 17 (ZAP-0036, ZAP-0077; its one consumer `ua-rs`'s
//! `poolVerifyRagequit`, ZAP-0074): bytes in; the length, every scalar `< r` (the public inputs and the evaluations), every
//! point's encoding, curve, subgroup and identity, each failure returned at that check as `BadProof(check)`; then the
//! reference verifier, which hashes the raw words and computes with the reduced values (`BadProof(Verify)`). Another
//! `circuitId` is `UnsupportedCircuit`: a ragequit carries no external `cCp`, and the `cCp` and Σ / PoK point fixtures
//! go to the verifiers that consume those fields (L2; Codex V-4). UNAUDITED.

use crate::plonk::{self, g1_from_bytes, Evals, PointCheck, Proof, VerifyingKey};
use crate::poseidon::fr_from_be32;
use ark_bls12_381::{Fr, G1Affine};
use ark_ff::PrimeField;

/// The byte check that refused a proof, or the reference verifier's refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Length,
    Scalar,
    Encoding,
    Curve,
    Subgroup,
    Identity,
    Verify,
}

impl From<PointCheck> for Check {
    fn from(c: PointCheck) -> Check {
        match c {
            PointCheck::Encoding => Check::Encoding,
            PointCheck::Curve => Check::Curve,
            PointCheck::Subgroup => Check::Subgroup,
            PointCheck::Identity => Check::Identity,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    UnsupportedCircuit,
    /// The key was not made for the `circuitId` named (`keys::preprocess_id`; review Z-1).
    KeyMismatch,
    BadProof(Check),
}

/// ZAP-0070: 1,984 bytes plus 32 per committed value.
pub fn proof_len(committed: usize) -> usize {
    1_984 + 32 * committed
}

fn words(b: &[u8]) -> Vec<[u8; 32]> {
    b.chunks(32)
        .map(|w| w.try_into().expect("32 bytes"))
        .collect()
}

/// The byte checks in order, then the reference verifier over the raw words (`canonical = false`: no `< r` check, the
/// reference that reduces mod `r`, for the alias fixtures).
fn check_bytes(
    vk: &VerifyingKey,
    stmt: &[u8],
    ccp: &[G1Affine],
    proof: &[u8],
    canonical: bool,
) -> Result<(), Check> {
    let n = vk.cp_rows.len();
    if proof.len() != proof_len(n) || stmt.len() != 32 * vk.num_inputs || ccp.len() != n {
        return Err(Check::Length);
    }
    let (public, evals) = (words(stmt), words(&proof[13 * 128..]));
    if canonical
        && public
            .iter()
            .chain(&evals)
            .any(|w| fr_from_be32(w).is_none())
    {
        return Err(Check::Scalar);
    }
    let p = proof_from(proof)?;
    plonk::verify_words(vk, &public, ccp, &p, &evals)
        .then_some(())
        .ok_or(Check::Verify)
}

/// [`proof_from`] after ZAP-0036's `< r` check of the evaluation words, before any point (review F-5): the decoding of
/// the bytes entries (`verify_deposit_bytes`, `verify_withdraw_bytes`). A word `>= r` is `Scalar`.
pub(crate) fn proof_canonical(proof: &[u8]) -> Result<Proof, Check> {
    if words(&proof[13 * 128..])
        .iter()
        .any(|w| fr_from_be32(w).is_none())
    {
        return Err(Check::Scalar);
    }
    proof_from(proof)
}

/// ZAP-0070's proof of a length the caller checked (`proof_len`, at least one evaluation word past the ten): the 13
/// points by ZAP-0036's decoding (the first failed check), the evaluation words reduced mod `r`.
pub(crate) fn proof_from(proof: &[u8]) -> Result<Proof, Check> {
    let pts = proof[..13 * 128]
        .chunks(128)
        .map(|c| g1_from_bytes(c.try_into().expect("128 bytes")))
        .collect::<Result<Vec<G1Affine>, _>>()?;
    let e: Vec<Fr> = words(&proof[13 * 128..])
        .iter()
        .map(|w| Fr::from_be_bytes_mod_order(w))
        .collect();
    Ok(Proof {
        wires: pts[..5].to_vec(),
        prod_perm: pts[5],
        quot: pts[6..11].to_vec(),
        open: pts[11],
        shifted_open: pts[12],
        evals: Evals {
            wires: e[..5].to_vec(),
            sigmas: e[5..9].to_vec(),
            perm_next: e[9],
            cp: e[10..].to_vec(),
        },
    })
}

/// ZAP-0073's strict entry: circuits 16 and 17 only, under the ragequit key `vk` of that `circuitId` (a key made by
/// `keys::preprocess_id` for it; any other key is `KeyMismatch`).
pub fn verify_strict(
    vk: &VerifyingKey,
    circuit_id: u8,
    stmt: &[u8],
    proof: &[u8],
) -> Result<(), VerifyError> {
    if !matches!(circuit_id, 16 | 17) {
        return Err(VerifyError::UnsupportedCircuit);
    }
    if vk.circuit_id() != Some(circuit_id) {
        return Err(VerifyError::KeyMismatch);
    }
    check_bytes(vk, stmt, &[], proof, true).map_err(VerifyError::BadProof)
}

/// Test only: the byte checks and the reference over any circuit, the `< r` check on or off.
#[cfg(feature = "test-hooks")]
pub fn verify_bytes(
    vk: &VerifyingKey,
    stmt: &[u8],
    ccp: &[G1Affine],
    proof: &[u8],
    canonical: bool,
) -> Result<(), Check> {
    check_bytes(vk, stmt, ccp, proof, canonical)
}
