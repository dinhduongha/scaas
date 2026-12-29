// SPDX-License-Identifier: MIT AND LicenseRef-Vegan-Community-1.0
// Copied and modified from Jellyfish `jf-plonk` 0.8.0 (tag jf-plonk-v0.8.0, commit b33995b6),
// `plonk/src/proof_system/verifier.rs` and `plonk/src/lagrange.rs`: Copyright (c) 2022 Espresso Systems
// (espressosys.com), MIT (the notice in `mod.rs`).
//! The reference TurboPlonk verifier for one proof over BLS12-381 (the differences from upstream: `mod.rs`); the
//! chain's verifier is the contract layer's (L2). The commit-and-prove column (ZAP-0038, ours): each `cCp_k` absorbed
//! after the wires and before `β`, `π_k(ζ)` after `permNext` and before `v`, `Σ_k π_k(ζ)` added to `PI(ζ)`, `cCp_k`
//! batched into the opening at `ζ` under `v^10`, `v^11`. UNAUDITED.

use super::transcript::Transcript;
use super::{fr_bytes, Proof, VerifyingKey, NUM_WIRE_TYPES};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{Field, One, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use jf_relation::constants::GATE_WIDTH;

struct Challenges {
    alpha: Fr,
    beta: Fr,
    gamma: Fr,
    zeta: Fr,
    v: Fr,
    u: Fr,
}

/// The words the transcript hashes: the public inputs, then the evaluations (wires, sigmas, `permNext`, `π_k(ζ)`).
pub(crate) struct Words {
    pub(crate) public: Vec<[u8; 32]>,
    pub(crate) evals: Vec<[u8; 32]>,
}

impl Words {
    /// The canonical words of field elements.
    pub(crate) fn of(public: &[Fr], p: &Proof) -> Words {
        let e = &p.evals;
        Words {
            public: public.iter().map(fr_bytes).collect(),
            evals: e
                .wires
                .iter()
                .chain(&e.sigmas)
                .chain([&e.perm_next])
                .chain(&e.cp)
                .map(fr_bytes)
                .collect(),
        }
    }
}

fn challenges(vk: &VerifyingKey, words: &Words, ccp: &[G1Affine], p: &Proof) -> Challenges {
    let mut t = Transcript::new();
    t.vk_and_pub(vk, &words.public);
    p.wires.iter().for_each(|w| t.g1(w));
    ccp.iter().for_each(|c| t.g1(c));
    let beta = t.challenge();
    let gamma = t.challenge();
    t.g1(&p.prod_perm);
    let alpha = t.challenge();
    p.quot.iter().for_each(|q| t.g1(q));
    let zeta = t.challenge();
    words.evals.iter().for_each(|e| t.msg(e));
    let v = t.challenge();
    t.g1(&p.open);
    t.g1(&p.shifted_open);
    let u = t.challenge();
    Challenges {
        alpha,
        beta,
        gamma,
        zeta,
        v,
        u,
    }
}

/// `L_i(ζ) = Z_H(ζ)·g^i / (n·(ζ − g^i))` for `i < len` (upstream `lagrange_coeffs_for_range`, a domain without offset;
/// `ζ` in the domain is refused by the caller).
fn lagrange(domain: &Radix2EvaluationDomain<Fr>, len: usize, zeta: Fr) -> Vec<Fr> {
    let z_h = domain.evaluate_vanishing_polynomial(zeta);
    let n = Fr::from(domain.size() as u64);
    let mut gi = Fr::one();
    (0..len)
        .map(|_| {
            let l = z_h * gi / (n * (zeta - gi));
            gi *= domain.group_gen;
            l
        })
        .collect()
}

/// Test only: the zero state and the bytes absorbed before `β`.
#[cfg(feature = "test-hooks")]
pub(crate) fn beta_preimage(
    words: &Words,
    vk: &VerifyingKey,
    ccp: &[G1Affine],
    p: &Proof,
) -> Vec<u8> {
    let mut t = Transcript::new();
    t.vk_and_pub(vk, &words.public);
    p.wires.iter().for_each(|w| t.g1(w));
    ccp.iter().for_each(|c| t.g1(c));
    t.pending()
}

/// Test only: the transcript's challenges `[β, γ, α, ζ, v, u]`.
#[cfg(feature = "test-hooks")]
pub(crate) fn challenges_for_test(
    vk: &VerifyingKey,
    words: &Words,
    ccp: &[G1Affine],
    p: &Proof,
) -> Vec<Fr> {
    let c = challenges(vk, words, ccp, p);
    vec![c.beta, c.gamma, c.alpha, c.zeta, c.v, c.u]
}

/// Upstream `prepare_pcs_info` and `batch_verify_opening_proofs` for one proof, with the commit-and-prove columns
/// (`batch_cp = false` only for the test reference that shows condition 1's forged fixture live).
pub(crate) fn verify(
    vk: &VerifyingKey,
    words: &Words,
    ccp: &[G1Affine],
    p: &Proof,
    batch_cp: bool,
) -> bool {
    let k = NUM_WIRE_TYPES;
    if ccp.len() != vk.cp_rows.len()
        || p.evals.cp.len() != ccp.len()
        || words.evals.len() != 2 * k + ccp.len()
    {
        return false;
    }
    // the arithmetic reduces the words mod r; the transcript hashed them as given
    let public: Vec<Fr> = words
        .public
        .iter()
        .map(|w| Fr::from_be_bytes_mod_order(w))
        .collect();
    let public = &public[..];
    if public.len() != vk.num_inputs
        || p.wires.len() != k
        || p.quot.len() != k
        || p.evals.wires.len() != k
        || p.evals.sigmas.len() != k - 1
        || vk.sigma_comms.len() != k
        || vk.selector_comms.len() != 2 * GATE_WIDTH + 5
    {
        return false;
    }
    let Some(domain) = Radix2EvaluationDomain::<Fr>::new(vk.domain_size) else {
        return false;
    };
    let ch = challenges(vk, words, ccp, p);
    let vanish = domain.evaluate_vanishing_polynomial(ch.zeta);
    if super::zeta_in_domain(vk.domain_size, ch.zeta) {
        return false;
    }
    let n = Fr::from(vk.domain_size as u64);
    let l1 = vanish / (n * (ch.zeta - Fr::one()));
    let (w, s) = (&p.evals.wires, &p.evals.sigmas);
    let alpha2 = ch.alpha.square();

    // the linearisation polynomial's constant term
    let pi: Fr = lagrange(&domain, public.len(), ch.zeta)
        .iter()
        .zip(public)
        .map(|(l, x)| *l * x)
        .sum::<Fr>()
        + p.evals.cp.iter().sum::<Fr>();
    let lin_const = pi
        - alpha2 * l1
        - w.iter().take(k - 1).zip(s.iter()).fold(
            ch.alpha * p.evals.perm_next * (ch.gamma + w[k - 1]),
            |acc, (w, s)| acc * (ch.gamma + w + ch.beta * s),
        );

    // [D]_1, then the commitments opened at ζ (v^1 … v^9) and ζ·g (u)
    let mut sb: Vec<(Fr, G1Affine)> = Vec::new();
    let coeff = alpha2 * l1
        + w.iter().zip(vk.k.iter()).fold(ch.alpha, |acc, (w, kk)| {
            acc * (ch.beta * kk * ch.zeta + ch.gamma + w)
        });
    sb.push((coeff, p.prod_perm));
    let coeff = w
        .iter()
        .take(k - 1)
        .zip(s.iter())
        .fold(ch.alpha * ch.beta * p.evals.perm_next, |acc, (w, s)| {
            acc * (ch.beta * s + ch.gamma + w)
        });
    sb.push((-coeff, vk.sigma_comms[k - 1]));
    let q_scalars = [
        w[0],
        w[1],
        w[2],
        w[3],
        w[0] * w[1],
        w[2] * w[3],
        w[0].pow([5]),
        w[1].pow([5]),
        w[2].pow([5]),
        w[3].pow([5]),
        -w[4],
        Fr::one(),
        w[0] * w[1] * w[2] * w[3] * w[4],
    ];
    sb.extend(
        q_scalars
            .iter()
            .copied()
            .zip(vk.selector_comms.iter().copied()),
    );
    let zeta_to_n_plus_2 = (Fr::one() + vanish) * ch.zeta * ch.zeta;
    let mut coeff = -vanish;
    for (i, q) in p.quot.iter().enumerate() {
        if i > 0 {
            coeff *= zeta_to_n_plus_2;
        }
        sb.push((coeff, *q));
    }
    let mut v_base = ch.v;
    let mut eval = -lin_const;
    for (c, e) in p
        .wires
        .iter()
        .zip(w)
        .chain(vk.sigma_comms.iter().take(k - 1).zip(s))
    {
        sb.push((v_base, *c));
        eval += v_base * e;
        v_base *= ch.v;
    }
    if batch_cp {
        for (c, e) in ccp.iter().zip(&p.evals.cp) {
            sb.push((v_base, *c));
            eval += v_base * e;
            v_base *= ch.v;
        }
    }
    sb.push((ch.u, p.prod_perm));
    eval += ch.u * p.evals.perm_next;

    // e(open + u·shifted, [τ]_2) = e(ζ·open + u·ζg·shifted + [F]_1 − eval·[1]_1, [1]_2)
    let g = domain.group_gen;
    let left = (p.open + p.shifted_open * ch.u).into_affine();
    sb.push((ch.zeta, p.open));
    sb.push((ch.u * ch.zeta * g, p.shifted_open));
    sb.push((-eval, vk.open_key.g));
    let (scalars, bases): (Vec<Fr>, Vec<G1Affine>) = sb.into_iter().unzip();
    let right = G1Projective::msm(&bases, &scalars)
        .expect("equal lengths")
        .into_affine();
    Bls12_381::multi_pairing([left, -right], [vk.open_key.beta_h, vk.open_key.h])
        .0
        .is_one()
}
