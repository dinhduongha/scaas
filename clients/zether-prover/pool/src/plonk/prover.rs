// SPDX-License-Identifier: MIT AND LicenseRef-Vegan-Community-1.0
// Copied and modified from Jellyfish `jf-plonk` 0.8.0 (tag jf-plonk-v0.8.0, commit b33995b6),
// `plonk/src/proof_system/prover.rs` and `plonk/src/proof_system/snark.rs` (`batch_prove_internal`, `preprocess`):
// Copyright (c) 2022 Espresso Systems (espressosys.com), MIT (the notice in `mod.rs`).
//! The TurboPlonk prover for one circuit over BLS12-381 (the differences from upstream: `mod.rs`), with the
//! commit-and-prove column (`cp.rs`, ours). UNAUDITED.

use super::cp::{self, Committed, CpOpening};
use super::transcript::{plus_r, Transcript};
use super::{fr_bytes, Alias, CpCheat, Evals, Proof, ProvingKey, VerifyingKey, NUM_WIRE_TYPES};
use ark_bls12_381::{Bls12_381, Fr, G1Affine};
use ark_ff::{FftField, Field, One, UniformRand, Zero};
use ark_poly::univariate::DensePolynomial;
use ark_poly::{
    DenseUVPolynomial, EvaluationDomain, GeneralEvaluationDomain, Polynomial,
    Radix2EvaluationDomain,
};
use ark_std::rand::{CryptoRng, RngCore};
use jf_pcs::prelude::{UnivariateKzgPCS, UnivariateUniversalParams};
use jf_pcs::{PolynomialCommitmentScheme, StructuredReferenceString};
use jf_plonk::errors::{PlonkError, SnarkError};
use jf_relation::constants::{compute_coset_representatives, GATE_WIDTH};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};

type Poly = DensePolynomial<Fr>;
type Kzg = UnivariateKzgPCS<Bls12_381>;

/// `(k·(n + 1) + 2) / n + 1`: the quotient domain over the evaluation domain (upstream `constants.rs`).
fn domain_size_ratio(n: usize, k: usize) -> usize {
    (k * (n + 1) + 2) / n + 1
}

/// The degree of the quotient polynomial, `k·(n + 1) + 2`.
pub(crate) fn quotient_degree(n: usize, k: usize) -> usize {
    k * (n + 1) + 2
}

pub(crate) struct Challenges {
    pub alpha: Fr,
    pub beta: Fr,
    pub gamma: Fr,
    pub zeta: Fr,
    pub v: Fr,
}

struct Oracles {
    wire_polys: Vec<Poly>,
    pub_inp_poly: Poly,
    prod_perm_poly: Poly,
    /// The commit-and-prove columns `π_k`, in ZAP-0064's order.
    cp_polys: CpPolys,
}

/// The commit-and-prove columns: their coefficients hold the committed values and the blinders `r_0`, `r_1`, and are
/// wiped when the prover drops them, on every path (review CX3 C-1).
struct CpPolys(Vec<Poly>);

impl Drop for CpPolys {
    fn drop(&mut self) {
        self.0
            .iter_mut()
            .for_each(|p| zeroize::Zeroize::zeroize(&mut p.coeffs));
    }
}

impl std::ops::Deref for CpPolys {
    type Target = Vec<Poly>;
    fn deref(&self) -> &Vec<Poly> {
        &self.0
    }
}

/// Condition 2 (ZAP-0038): a committed row is no public-input row, inside the domain, and the rows are distinct.
fn check_rows(rows: &[u32], num_inputs: usize, n: usize) -> Result<(), PlonkError> {
    let bad = rows
        .iter()
        .enumerate()
        .any(|(k, &j)| (j as usize) < num_inputs || j as usize >= n || rows[..k].contains(&j));
    if bad {
        return Err(SnarkError::ParameterError(
            "a committed row is a public-input row or repeated".into(),
        )
        .into());
    }
    Ok(())
}

/// Upstream `PlonkKzgSnark::preprocess`, TurboPlonk only, with the committed rows `j_k` and their bases pinned in the
/// key (ZAP-0038).
pub(crate) fn preprocess(
    srs: &UnivariateUniversalParams<Bls12_381>,
    c: &PlonkCircuit<Fr>,
    cp_rows: &[u32],
) -> Result<(ProvingKey, VerifyingKey), PlonkError> {
    if c.num_wire_types() != NUM_WIRE_TYPES || c.support_lookup() {
        return Err(SnarkError::ParameterError("TurboPlonk circuits only".into()).into());
    }
    let domain_size = c.eval_domain_size()?;
    check_rows(cp_rows, c.num_inputs(), domain_size)?;
    // a raw string's groups checked here, as `Powers::srs` does: `trim` reads `[τ]_2` (review CX2 A-3)
    if srs.powers_of_g.len() < 2 || srs.powers_of_h.len() < 2 {
        return Err(SnarkError::ParameterError(
            "the string needs two powers in G1 and in G2".into(),
        )
        .into());
    }
    if srs.max_degree() < c.srs_size()? {
        return Err(PlonkError::IndexTooLarge);
    }
    let selectors = c.compute_selector_polynomials()?;
    let sigmas = c.compute_extended_permutation_polynomials()?;
    let (commit_key, open_key) = srs.trim(c.srs_size()?)?;
    let commit = |p: &Poly| Kzg::commit(&commit_key, p).map(|x| x.0);
    let vk = VerifyingKey {
        domain_size,
        num_inputs: c.num_inputs(),
        selector_comms: selectors.iter().map(commit).collect::<Result<_, _>>()?,
        sigma_comms: sigmas.iter().map(commit).collect::<Result<_, _>>()?,
        k: compute_coset_representatives(NUM_WIRE_TYPES, Some(domain_size)),
        open_key,
        cp_rows: cp_rows.to_vec(),
        cp_bases: cp_rows
            .iter()
            .map(|&j| {
                cp::bases(srs, domain_size, j).ok_or_else(|| {
                    PlonkError::from(SnarkError::ParameterError(
                        "the string is too short for the committed rows".into(),
                    ))
                })
            })
            .collect::<Result<_, _>>()?,
        id: None,
    };
    let pk = ProvingKey {
        sigmas,
        selectors,
        commit_key,
        vk: vk.clone(),
    };
    Ok((pk, vk))
}

/// Upstream `batch_prove_internal` for one TurboPlonk instance.
pub(crate) fn prove<R: CryptoRng + RngCore>(
    rng: &mut R,
    pk: &ProvingKey,
    c: &PlonkCircuit<Fr>,
    committed: &[Committed],
    blinders: Option<&[(Fr, Fr)]>,
    cheat: Option<CpCheat>,
) -> Result<(Proof, zeroize::Zeroizing<Vec<CpOpening>>), PlonkError> {
    let n = c.eval_domain_size()?;
    if blinders.is_some_and(|b| b.len() != committed.len()) {
        return Err(
            SnarkError::ParameterError("one blinder pair per committed value".into()).into(),
        );
    }
    if n != pk.vk.domain_size
        || c.num_inputs() != pk.vk.num_inputs
        || c.num_wire_types() != NUM_WIRE_TYPES
    {
        return Err(SnarkError::ParameterError("circuit and proving key differ".into()).into());
    }
    let rows: Vec<u32> = committed.iter().map(|x| x.row).collect();
    check_rows(&rows, pk.vk.num_inputs, n)?;
    if rows != pk.vk.cp_rows {
        return Err(
            SnarkError::ParameterError("committed rows differ from the key's".into()).into(),
        );
    }
    // `forgedCpOnPublicRow` (test only): the public input `input` shifted by `−δ`, the first column carrying `δ` on its
    // row, so `PI + π` is the honest polynomial (conditions 2 and 4)
    let mut public = c.public_input()?;
    let mut pub_inp_poly = c.compute_pub_input_polynomial()?;
    let shift = match cheat {
        Some(CpCheat::OnPublicRow { input, delta })
            if input < public.len() && !committed.is_empty() =>
        {
            public[input] -= delta;
            let l = mul_poly(&cp::lagrange_poly(n, input as u32), &delta);
            pub_inp_poly = &pub_inp_poly - &l;
            Some(l)
        }
        Some(CpCheat::OnPublicRow { .. }) => {
            return Err(SnarkError::ParameterError("no such public input or column".into()).into())
        }
        _ => None,
    };
    let alias = match cheat {
        Some(CpCheat::Alias(a)) => Some(a),
        _ => None,
    };
    let mut words: Vec<[u8; 32]> = public.iter().map(fr_bytes).collect();
    if let Some(Alias::Public(k)) = alias {
        words[k] = plus_r(&public[k]);
    }
    let mut t = Transcript::new();
    t.vk_and_pub(&pk.vk, &words);
    let prover = Prover::new(n)?;
    let ck = &pk.commit_key;

    // Round 1: the wire polynomials, each masked with a degree-1 multiple of Z_H.
    let wire_polys: Vec<Poly> = c
        .compute_wire_polynomials()?
        .into_iter()
        .map(|p| prover.mask_polynomial(rng, p, 1))
        .collect();
    let wires: Vec<G1Affine> = Kzg::batch_commit(ck, &wire_polys)?
        .into_iter()
        .map(|x| x.0)
        .collect();
    wires.iter().for_each(|w| t.g1(w));

    // The commit-and-prove columns (ZAP-0038): two fresh blinders each; `cCp_k` absorbed after the wires, before β (C-6).
    let mut cp_polys = CpPolys(Vec::with_capacity(committed.len()));
    let mut openings = zeroize::Zeroizing::new(Vec::with_capacity(committed.len()));
    for (k, x) in committed.iter().enumerate() {
        let (r0, r1) = match blinders {
            Some(b) => b[k],
            None => (Fr::rand(rng), Fr::rand(rng)),
        };
        let mut poly = cp::column_poly(n, x.row, x.value, r0, r1);
        if let (0, Some(l)) = (k, &shift) {
            let shifted = &poly + l;
            zeroize::Zeroize::zeroize(&mut poly.coeffs);
            poly = shifted;
        }
        // held by the wiping vector before anything below can return
        cp_polys.0.push(poly);
        let poly = cp_polys.last().expect("pushed");
        let ccp = match cheat {
            Some(CpCheat::NotOpened(other)) => cp::commit(
                other,
                Fr::rand(rng),
                Fr::rand(rng),
                &pk.vk.cp_bases[openings.len()],
            ),
            _ => Kzg::commit(ck, poly)?.0,
        };
        openings.push(CpOpening { ccp, r0, r1 });
    }
    openings.iter().for_each(|o| t.g1(&o.ccp));
    let beta = t.challenge();
    let gamma = t.challenge();

    // Round 2: the permutation product, masked with a degree-2 multiple of Z_H.
    let prod_perm_poly = prover.mask_polynomial(
        rng,
        c.compute_prod_permutation_polynomial(&beta, &gamma)?,
        2,
    );
    let prod_perm = Kzg::commit(ck, &prod_perm_poly)?.0;
    t.g1(&prod_perm);
    let alpha = t.challenge();
    let mut ch = Challenges {
        alpha,
        beta,
        gamma,
        zeta: Fr::zero(),
        v: Fr::zero(),
    };
    let oracles = Oracles {
        wire_polys,
        pub_inp_poly,
        prod_perm_poly,
        cp_polys,
    };

    // Round 3: the quotient, split into k masked pieces.
    let quot_poly = prover.compute_quotient_polynomial(&ch, pk, &oracles)?;
    let split = split_quotient(rng, &quot_poly, n, NUM_WIRE_TYPES)?;
    let quot: Vec<G1Affine> = Kzg::batch_commit(ck, &split)?
        .into_iter()
        .map(|x| x.0)
        .collect();
    quot.iter().for_each(|q| t.g1(q));
    ch.zeta = t.challenge();
    // ζ in the evaluation domain: `L_1(ζ)` divides by zero; refused here as the verifier refuses it (review Z-32)
    zeta_checked(n, ch.zeta)?;

    // Round 4: the evaluations and the linearisation polynomial.
    let evals = prover.compute_evaluations(pk, &ch, &oracles);
    evals
        .wires
        .iter()
        .chain(&evals.sigmas)
        .for_each(|e| t.fr(e));
    match alias {
        Some(Alias::PermNext) => t.msg(&plus_r(&evals.perm_next)),
        _ => t.fr(&evals.perm_next),
    }
    for (k, e) in evals.cp.iter().enumerate() {
        match alias {
            Some(Alias::CpEval(j)) if j == k => t.msg(&plus_r(e)),
            _ => t.fr(e),
        }
    }
    let lin_poly = quotient_component_for_lin_poly(n, ch.zeta, &split)?
        + prover.non_quotient_component_for_lin_poly(pk, &ch, &oracles, &evals);

    // Round 5: the opening proofs at zeta and zeta·g.
    ch.v = t.challenge();
    // a forgery whose cCp is not its column's commitment leaves the column out of the batch (condition 1's fixture)
    let batch_cp = !matches!(cheat, Some(CpCheat::NotOpened(_)));
    let (open, shifted_open) = prover.opening_proofs(pk, &ch, &oracles, &lin_poly, batch_cp)?;
    let proof = Proof {
        wires,
        prod_perm,
        quot,
        open,
        shifted_open,
        evals,
    };
    Ok((proof, openings))
}

/// Split the quotient `t` into `k` pieces `t = Σ_i X^{i·(n+2)}·t_i` and mask them (upstream
/// `split_quotient_polynomial`, unchanged; ZAP-0035): every piece but the last gets a fresh `b_i·X^(n+2)`, and every
/// piece but the first, the last included, subtracts the preceding `b_i` from its constant coefficient.
pub(crate) fn split_quotient<R: CryptoRng + RngCore>(
    rng: &mut R,
    quot_poly: &Poly,
    n: usize,
    k: usize,
) -> Result<Vec<Poly>, PlonkError> {
    let expected = quotient_degree(n, k);
    if quot_poly.degree() != expected {
        return Err(SnarkError::WrongQuotientPolyDegree(quot_poly.degree(), expected).into());
    }
    let mut split: Vec<Poly> = (0..k)
        .map(|i| {
            let end = if i < k - 1 {
                (i + 1) * (n + 2)
            } else {
                quot_poly.degree() + 1
            };
            Poly::from_coefficients_slice(&quot_poly.coeffs[i * (n + 2)..end])
        })
        .collect();
    let mut last_randomizer = Fr::zero();
    for poly in split.iter_mut().take(k - 1) {
        let now_randomizer = Fr::rand(rng);
        poly.coeffs[0] -= last_randomizer;
        assert_eq!(poly.degree(), n + 1);
        poly.coeffs.push(now_randomizer);
        last_randomizer = now_randomizer;
    }
    split[k - 1].coeffs[0] -= last_randomizer;
    Ok(split)
}

/// `−Z_H(ζ)·[t_0(X) + ζ^{n+2}·t_1(X) + … ]`.
fn quotient_component_for_lin_poly(n: usize, zeta: Fr, split: &[Poly]) -> Result<Poly, PlonkError> {
    let vanish_eval = zeta.pow([n as u64]) - Fr::one();
    let zeta_to_n_plus_2 = (vanish_eval + Fr::one()) * zeta * zeta;
    let mut r = split.first().ok_or(PlonkError::IndexError)?.clone();
    let mut coeff = Fr::one();
    for poly in split.iter().skip(1) {
        coeff *= zeta_to_n_plus_2;
        r = r + mul_poly(poly, &coeff);
    }
    Ok(mul_poly(&r, &-vanish_eval))
}

fn mul_poly(poly: &Poly, coeff: &Fr) -> Poly {
    Poly::from_coefficients_vec(poly.coeffs.iter().map(|c| *coeff * c).collect())
}

struct Prover {
    domain: Radix2EvaluationDomain<Fr>,
    quot_domain: GeneralEvaluationDomain<Fr>,
}

impl Prover {
    fn new(n: usize) -> Result<Prover, PlonkError> {
        Ok(Prover {
            domain: Radix2EvaluationDomain::new(n).ok_or(PlonkError::DomainCreationError)?,
            quot_domain: GeneralEvaluationDomain::new(n * domain_size_ratio(n, NUM_WIRE_TYPES))
                .ok_or(PlonkError::DomainCreationError)?,
        })
    }

    /// `poly + r(X)·Z_H(X)`, `r` random of degree `hiding_bound`.
    fn mask_polynomial<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        poly: Poly,
        hiding_bound: usize,
    ) -> Poly {
        Poly::rand(hiding_bound, rng).mul_by_vanishing_poly(self.domain) + poly
    }

    fn compute_evaluations(&self, pk: &ProvingKey, ch: &Challenges, o: &Oracles) -> Evals {
        Evals {
            wires: o.wire_polys.iter().map(|p| p.evaluate(&ch.zeta)).collect(),
            sigmas: pk
                .sigmas
                .iter()
                .take(NUM_WIRE_TYPES - 1)
                .map(|p| p.evaluate(&ch.zeta))
                .collect(),
            perm_next: o
                .prod_perm_poly
                .evaluate(&(ch.zeta * self.domain.group_gen)),
            cp: o.cp_polys.iter().map(|p| p.evaluate(&ch.zeta)).collect(),
        }
    }

    /// The quotient by (i)FFTs on a coset of the quotient domain.
    fn compute_quotient_polynomial(
        &self,
        ch: &Challenges,
        pk: &ProvingKey,
        o: &Oracles,
    ) -> Result<Poly, PlonkError> {
        let n = self.domain.size();
        let m = self.quot_domain.size();
        let ratio = m / n;
        let z_h_inv: Vec<Fr> = (0..ratio)
            .map(|i| {
                ((Fr::GENERATOR * self.quot_domain.element(i)).pow([n as u64]) - Fr::one())
                    .inverse()
                    .unwrap()
            })
            .collect();
        let coset = self
            .quot_domain
            .get_coset(Fr::GENERATOR)
            .ok_or(PlonkError::DomainCreationError)?;
        let fft = |p: &Poly| coset.fft(p.coeffs());
        let selectors: Vec<Vec<Fr>> = pk.selectors.iter().map(fft).collect();
        let sigmas: Vec<Vec<Fr>> = pk.sigmas.iter().map(fft).collect();
        let wires: Vec<Vec<Fr>> = o.wire_polys.iter().map(fft).collect();
        let z = fft(&o.prod_perm_poly);
        // the public-input polynomial plus every commit-and-prove column (ZAP-0038 condition 1), summed into one
        // buffer sized once and wiped on drop: no copy of a column (its r_0, r_1) outlives it (review CX4 C-1)
        let pi = sum_wiped(
            std::iter::once((&o.pub_inp_poly, Fr::one()))
                .chain(o.cp_polys.iter().map(|p| (p, Fr::one()))),
        );
        let pi = coset.fft(&pi[..]);
        let evals: Vec<Fr> = (0..m)
            .map(|i| {
                let w: Vec<Fr> = (0..NUM_WIRE_TYPES).map(|j| wires[j][i]).collect();
                let t_circ = quotient_circuit_contribution(i, &w, &pi[i], &selectors);
                let (t_perm_1, t_perm_2) = quotient_copy_constraint_contribution(
                    i,
                    self.quot_domain.element(i) * Fr::GENERATOR,
                    pk,
                    &w,
                    &z[i],
                    &z[(i + ratio) % m],
                    ch,
                    &sigmas,
                );
                (t_circ + t_perm_1) * z_h_inv[i % ratio] + t_perm_2
            })
            .collect();
        Ok(Poly::from_coefficients_vec(coset.ifft(&evals)))
    }

    /// The linearisation polynomial without its quotient part (upstream, `alpha_base = 1`).
    fn non_quotient_component_for_lin_poly(
        &self,
        pk: &ProvingKey,
        ch: &Challenges,
        o: &Oracles,
        e: &Evals,
    ) -> Poly {
        lin_poly_circuit_contribution(pk, &e.wires)
            + self.lin_poly_copy_constraint_contribution(pk, ch, e, o)
    }

    fn lin_poly_copy_constraint_contribution(
        &self,
        pk: &ProvingKey,
        ch: &Challenges,
        e: &Evals,
        o: &Oracles,
    ) -> Poly {
        let n = self.domain.size();
        let l1 =
            (ch.zeta.pow([n as u64]) - Fr::one()) / (Fr::from(n as u64) * (ch.zeta - Fr::one()));
        let coeff = e.wires.iter().enumerate().fold(ch.alpha, |acc, (j, &w)| {
            acc * (w + ch.beta * pk.vk.k[j] * ch.zeta + ch.gamma)
        }) + ch.alpha.square() * l1;
        let mut r = mul_poly(&o.prod_perm_poly, &coeff);
        let coeff = -e
            .wires
            .iter()
            .take(NUM_WIRE_TYPES - 1)
            .zip(e.sigmas.iter())
            .fold(ch.alpha * ch.beta * e.perm_next, |acc, (&w, &s)| {
                acc * (w + ch.beta * s + ch.gamma)
            });
        r = r + mul_poly(&pk.sigmas[NUM_WIRE_TYPES - 1], &coeff);
        r
    }

    /// The batched opening proofs at `ζ` (`lin, w_0..w_4, σ_0..σ_3` under `1, v, …, v^9`) and at `ζ·g` (`z`).
    fn opening_proofs(
        &self,
        pk: &ProvingKey,
        ch: &Challenges,
        o: &Oracles,
        lin_poly: &Poly,
        batch_cp: bool,
    ) -> Result<(G1Affine, G1Affine), PlonkError> {
        let mut polys = vec![lin_poly];
        polys.extend(o.wire_polys.iter());
        polys.extend(pk.sigmas.iter().take(pk.sigmas.len() - 1));
        // each π_k under v^10, v^11 (ZAP-0038)
        if batch_cp {
            polys.extend(o.cp_polys.iter());
        }
        let open = batched_witness_commitment(pk, &polys, &ch.v, &ch.zeta)?;
        let shifted = batched_witness_commitment(
            pk,
            &[&o.prod_perm_poly],
            &ch.v,
            &(self.domain.group_gen * ch.zeta),
        )?;
        Ok((open, shifted))
    }
}

/// `[(Σ_i r^i·p_i(X)) / (X − point)]_1`.
fn batched_witness_commitment(
    pk: &ProvingKey,
    polys: &[&Poly],
    r: &Fr,
    point: &Fr,
) -> Result<G1Affine, PlonkError> {
    // Σ r^i·p_i into one buffer sized once, wiped when done: the commit-and-prove columns are among the p_i, and no
    // scaled copy of one is made (review CX4 C-1)
    let mut c = Fr::one();
    let terms: Vec<(&Poly, Fr)> = polys
        .iter()
        .map(|&p| {
            let t = (p, c);
            c *= r;
            t
        })
        .collect();
    let mut batch = Poly::from_coefficients_vec(std::mem::take(&mut *sum_wiped(terms.into_iter())));
    let witness = &batch / &Poly::from_coefficients_vec(vec![-*point, Fr::one()]);
    zeroize::Zeroize::zeroize(&mut batch.coeffs);
    Ok(Kzg::commit(&pk.commit_key, &witness)?.0)
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// Test only: the calls of [`sum_wiped`] on this thread.
    pub(crate) static ACCUMULATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `Σ c_i·p_i` into one coefficient buffer, allocated once at the longest length and wiped on drop (review CX4 C-1).
fn sum_wiped<'a>(
    terms: impl Iterator<Item = (&'a Poly, Fr)> + Clone,
) -> zeroize::Zeroizing<Vec<Fr>> {
    let len = terms
        .clone()
        .map(|(p, _)| p.coeffs.len())
        .max()
        .unwrap_or(0);
    let mut acc = zeroize::Zeroizing::new(vec![Fr::zero(); len]);
    #[cfg(feature = "test-hooks")]
    ACCUMULATED.with(|c| c.set(c.get() + 1));
    for (p, c) in terms {
        for (a, x) in acc.iter_mut().zip(&p.coeffs) {
            *a += c * x;
        }
    }
    acc
}

/// The selectors' order: `q_lc[4], q_mul[2], q_hash[4], q_o, q_c, q_ecc`.
fn quotient_circuit_contribution(i: usize, w: &[Fr], pi: &Fr, s: &[Vec<Fr>]) -> Fr {
    let q = |j: usize| s[j][i];
    let g = GATE_WIDTH;
    q(2 * g + 3)
        + pi
        + q(0) * w[0]
        + q(1) * w[1]
        + q(2) * w[2]
        + q(3) * w[3]
        + q(g) * w[0] * w[1]
        + q(g + 1) * w[2] * w[3]
        + q(2 * g + 4) * w[0] * w[1] * w[2] * w[3] * w[4]
        + q(g + 2) * w[0].pow([5])
        + q(g + 3) * w[1].pow([5])
        + q(g + 4) * w[2].pow([5])
        + q(g + 5) * w[3].pow([5])
        - q(2 * g + 2) * w[4]
}

#[allow(clippy::too_many_arguments)]
fn quotient_copy_constraint_contribution(
    i: usize,
    x: Fr,
    pk: &ProvingKey,
    w: &[Fr],
    z_x: &Fr,
    z_xw: &Fr,
    ch: &Challenges,
    sigmas: &[Vec<Fr>],
) -> (Fr, Fr) {
    let n = pk.vk.domain_size;
    let mut r1 = ch.alpha
        * w.iter().enumerate().fold(*z_x, |acc, (j, &w)| {
            acc * (w + pk.vk.k[j] * x * ch.beta + ch.gamma)
        });
    r1 -= ch.alpha
        * w.iter().enumerate().fold(*z_xw, |acc, (j, &w)| {
            acc * (w + sigmas[j][i] * ch.beta + ch.gamma)
        });
    let r2 = ch.alpha.square() * (*z_x - Fr::one()) / (Fr::from(n as u64) * (x - Fr::one()));
    (r1, r2)
}

fn lin_poly_circuit_contribution(pk: &ProvingKey, w: &[Fr]) -> Poly {
    let s = &pk.selectors;
    let g = GATE_WIDTH;
    mul_poly(&s[0], &w[0])
        + mul_poly(&s[1], &w[1])
        + mul_poly(&s[2], &w[2])
        + mul_poly(&s[3], &w[3])
        + mul_poly(&s[g], &(w[0] * w[1]))
        + mul_poly(&s[g + 1], &(w[2] * w[3]))
        + mul_poly(&s[g + 2], &w[0].pow([5]))
        + mul_poly(&s[g + 3], &w[1].pow([5]))
        + mul_poly(&s[g + 4], &w[2].pow([5]))
        + mul_poly(&s[g + 5], &w[3].pow([5]))
        + mul_poly(&s[2 * g + 4], &(w[0] * w[1] * w[2] * w[3] * w[4]))
        + mul_poly(&s[2 * g + 2], &(-w[4]))
        + s[2 * g + 3].clone()
}

/// `ζ` in the evaluation domain: `L_1(ζ)` divides by zero; refused as the verifier refuses it (reviews Z-32, R2-7), a
/// `ParameterError` naming the cause.
fn zeta_checked(n: usize, zeta: Fr) -> Result<(), PlonkError> {
    if super::zeta_in_domain(n, zeta) {
        return Err(PlonkError::from(SnarkError::ParameterError(
            "zeta in the evaluation domain (probability n/r): prove again with another seed".into(),
        )));
    }
    Ok(())
}

#[cfg(test)]
mod zeta_error_test {
    use super::*;
    use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};

    /// Review CX3 A-3: the prover's check gives a `ParameterError` with its reason for a domain element, nothing for
    /// an element off the domain.
    #[test]
    fn prover_names_zeta_in_domain() {
        let w = Radix2EvaluationDomain::<Fr>::new(1024).unwrap().group_gen;
        let e = zeta_checked(1024, w).expect_err("ω accepted");
        assert!(
            matches!(&e, PlonkError::SnarkError(SnarkError::ParameterError(m)) if m.contains("zeta in the evaluation domain")),
            "another error: {e:?}"
        );
        assert!(zeta_checked(1024, Fr::from(2u64)).is_ok(), "2 refused");
    }
}
