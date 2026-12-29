// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0036's fixtures (test only, feature `test-hooks`; promoted from the spike's `forged.rs`): a cheating prover whose
//! transcript absorbs one scalar as its value plus `r` (a second 32-byte encoding of the same residue) while the proof
//! is otherwise honest, so a verifier that hashes the raw bytes and computes with the reduced value accepts it unless it
//! refuses every scalar `≥ r`:
//! - `aliasNullifier` ([`Alias::Public`] on `nf`): without the `< r` check a pool reads `nullifiers[nf + r]`, a fresh
//!   slot, and the note is spent twice (a soundness guard; review F-1);
//! - `aliasPermNext` ([`Alias::PermNext`]) and `aliasCpEval` ([`Alias::CpEval`], `π_k(ζ) + r`): a second encoding of
//!   a valid proof (canonical form);
//!
//! and the per-element G1 fixtures (a valid point and, apart, one off the curve, one on the curve off the subgroup, one
//! with a coordinate `≥ p`, the identity). Never a prover. UNAUDITED.

use crate::plonk::{self, cp::Committed, fr_bytes, g1_bytes, CpCheat, PlonkError, ProvingKey};
pub use crate::plonk::{transcript::plus_r, Alias};
use ark_bls12_381::{g1, Fq, Fr, G1Affine};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, Field, One, PrimeField};
use jf_relation::{Circuit, PlonkCircuit};

/// A fixture in the verifier's bytes: the public inputs (`Fr32be` words), the external commitments, the proof.
#[derive(Clone, Debug)]
pub struct Fixture {
    pub stmt: Vec<u8>,
    pub ccp: Vec<G1Affine>,
    pub proof: Vec<u8>,
}

/// The proof's byte offset of the evaluation `permNext` (after 13 G1 and nine evaluations).
const PERM_NEXT_AT: usize = 13 * 128 + 9 * 32;

/// A proof of `c` whose transcript absorbed the scalar `a` names as its value plus `r`, written with that word.
pub fn alias(
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
    a: Alias,
    seed: [u8; 32],
) -> Result<Fixture, PlonkError> {
    let (p, op) = plonk::prove_cheat(pk, c, committed, CpCheat::Alias(a), seed)?;
    let public = c.public_input()?;
    let mut stmt: Vec<u8> = public.iter().flat_map(fr_bytes).collect();
    let mut proof = p.to_bytes();
    match a {
        Alias::Public(k) => stmt[32 * k..32 * k + 32].copy_from_slice(&plus_r(&public[k])),
        Alias::PermNext => {
            proof[PERM_NEXT_AT..PERM_NEXT_AT + 32].copy_from_slice(&plus_r(&p.evals.perm_next))
        }
        Alias::CpEval(k) => {
            let at = PERM_NEXT_AT + 32 * (1 + k);
            proof[at..at + 32].copy_from_slice(&plus_r(&p.evals.cp[k]))
        }
    }
    Ok(Fixture {
        stmt,
        ccp: op.iter().map(|o| o.ccp).collect(),
        proof,
    })
}

/// The per-element G1 fixtures of one valid point.
#[derive(Clone, Copy, Debug)]
pub struct Points {
    pub valid: [u8; 128],
    pub off_curve: [u8; 128],
    pub off_subgroup: [u8; 128],
    pub coord_ge_p: [u8; 128],
    pub identity: [u8; 128],
}

fn fq48(x: &[u8]) -> [u8; 48] {
    x.try_into().expect("48 bytes")
}

/// `valid`'s encoding; `y + 1` (off the curve); the first `(x, y)` from `valid.x + 1` up on the curve and off the
/// prime-order subgroup; `x + p` in place of `x` (a coordinate `≥ p`); 128 zero bytes.
pub fn points(valid: &G1Affine) -> Points {
    let (x, y) = valid.xy().expect("not the identity");
    let enc = |x: &Fq, y: &[u8; 48]| {
        let mut b = [0u8; 128];
        b[16..64].copy_from_slice(&x.into_bigint().to_bytes_be());
        b[80..128].copy_from_slice(y);
        b
    };
    let y_of = |y: &Fq| fq48(&y.into_bigint().to_bytes_be());
    let off_curve = enc(&x, &y_of(&(y + Fq::one())));
    let mut xs = x;
    let off_subgroup = loop {
        xs += Fq::one();
        let Some(ys) = (xs.square() * xs + g1::Config::COEFF_B).sqrt() else {
            continue;
        };
        let p = G1Affine::new_unchecked(xs, ys);
        if p.is_on_curve() && !p.is_in_correct_subgroup_assuming_on_curve() {
            break enc(&xs, &y_of(&ys));
        }
    };
    let mut coord_ge_p = g1_bytes(valid);
    let mut big = x.into_bigint();
    assert!(!big.add_with_carry(&Fq::MODULUS));
    coord_ge_p[16..64].copy_from_slice(&big.to_bytes_be());
    Points {
        valid: g1_bytes(valid),
        off_curve,
        off_subgroup,
        coord_ge_p,
        identity: [0; 128],
    }
}
