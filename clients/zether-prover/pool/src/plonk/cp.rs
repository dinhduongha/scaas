// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0038: the commit-and-prove column (CP-PLONK; not in Jellyfish, ZAP-0038 condition 6). For a committed value `v` on
//! row `j`: `π(X) = v·L_j(X) + (r_0 + r_1·X)·Z_H(X)`, `cCp = [π(τ)]_1 = v·B_1 + r_0·B_2 + r_1·B_3` with `B_1 =
//! [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ·Z_H(τ)]_1` (two blinders: `π` is opened once, condition 5). The prover
//! adds `π` to the gate identity as the public-input polynomial is added, absorbs `cCp` after the wire commitments and
//! before `β`, gives `π(ζ)` after the ten evaluations and opens `cCp` at `ζ` in the batch under `v^10`, `v^11`; the
//! verifier adds `Σ_k π_k(ζ)` to `PI(ζ)`. Row `j` holds a committing gate: its output wire equals the column there
//! (`q_o = 1`, every other selector 0), the wire copy-constrained to the circuit's value; `j` is never a public-input
//! row (condition 2). UNAUDITED.
//!
//! The opening (`CpOpening`, the blinders) and `commit` are the crate's own: no public item of a build without
//! `test-hooks` takes or returns `r_0`, `r_1` or an opening (ZAP-0038 condition 5, P1, P3). `cp_opening_not_public`:
//! without `test-hooks` these lines do not compile; with it they do (the control: the paths are right, so the first
//! fails for visibility alone).
//!
#![cfg_attr(not(feature = "test-hooks"), doc = "```compile_fail")]
#![cfg_attr(feature = "test-hooks", doc = "```")]
#![doc = "use zether_pool::plonk::cp::{commit, CpOpening};"]
#![doc = "let _ = commit;"]
#![doc = "let _: Option<CpOpening> = None;"]
#![doc = "```"]

use super::Srs;
use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{One, Zero};
use ark_poly::univariate::DensePolynomial;
use ark_poly::{DenseUVPolynomial, EvaluationDomain, Radix2EvaluationDomain};
use jf_relation::gates::Gate;
use jf_relation::{Circuit, CircuitError, PlonkCircuit, Variable};

/// One committed value of a circuit: its value, its row `j_k` (fixed by the circuit, pinned with the key) and its
/// role (`1` v, `2` w, `3` label; ZAP-0067's opening PoK).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Committed {
    pub value: Fr,
    pub row: u32,
    pub role: u8,
}

/// Prints its place, never the value.
impl core::fmt::Debug for Committed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Committed")
            .field("row", &self.row)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

mod opening {
    use super::Bases;
    use ark_bls12_381::{Fr, G1Affine};
    use ark_ec::CurveGroup;

    /// The commitment and its blinders, which the Σ link and the opening PoK of the same call take (ZAP-0039, ZAP-0067).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct CpOpening {
        pub ccp: G1Affine,
        pub r0: Fr,
        pub r1: Fr,
    }

    /// Prints the commitment, never a blinder.
    impl core::fmt::Debug for CpOpening {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("CpOpening")
                .field("ccp", &self.ccp)
                .finish_non_exhaustive()
        }
    }

    /// The blinders only: the commitment is public.
    impl zeroize::Zeroize for CpOpening {
        fn zeroize(&mut self) {
            self.r0.zeroize();
            self.r1.zeroize();
        }
    }

    /// `cCp = v·B_1 + r_0·B_2 + r_1·B_3`.
    pub fn commit(value: Fr, r0: Fr, r1: Fr, b: &Bases) -> G1Affine {
        (b.0 * value + b.1 * r0 + b.2 * r1).into_affine()
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) use opening::{commit, CpOpening};
#[cfg(feature = "test-hooks")]
pub use opening::{commit, CpOpening};

/// `(B_1, B_2, B_3)` of one row.
pub type Bases = (G1Affine, G1Affine, G1Affine);

/// `L_j(X)` over the domain of size `n`, by an inverse FFT of the unit vector `e_j`.
pub(crate) fn lagrange_poly(n: usize, j: u32) -> DensePolynomial<Fr> {
    let domain = Radix2EvaluationDomain::<Fr>::new(n).expect("a power-of-two domain");
    let mut e = vec![Fr::zero(); n];
    e[j as usize] = Fr::one();
    DensePolynomial::from_coefficients_vec(domain.ifft(&e))
}

/// The bases of row `j` from the reference string: `B_1` by one MSM of the powers with `L_j`'s coefficients, `B_2 =
/// [τ^n] − [1]`, `B_3 = [τ^{n+1}] − [τ]`.
pub fn bases(srs: &Srs, n: usize, j: u32) -> Option<Bases> {
    let g = &srs.powers_of_g;
    // `[τ^{n+1}]` and `L_j`'s `n` coefficients from the string, `j` a row of the domain (review Z-25)
    // checked: `n + 2` of a caller's `n` never wraps (review CX2 A-3)
    if n.checked_add(2).is_none_or(|m| g.len() < m) || j as usize >= n || !n.is_power_of_two() {
        return None;
    }
    let l = lagrange_poly(n, j);
    let b1 = G1Projective::msm(&g[..l.coeffs.len()], &l.coeffs).expect("equal lengths");
    let b2 = G1Projective::from(g[n]) - g[0];
    let b3 = G1Projective::from(g[n + 1]) - g[1];
    Some((b1.into_affine(), b2.into_affine(), b3.into_affine()))
}

/// `π(X) = v·L_j(X) + (r_0 + r_1·X)·(X^n − 1)`.
pub(crate) fn column_poly(n: usize, j: u32, value: Fr, r0: Fr, r1: Fr) -> DensePolynomial<Fr> {
    // allocated once at its final size: no growth leaves a copy of `value·L_j` behind (review CX3 C-1)
    let mut c = Vec::with_capacity(n + 2);
    c.extend(lagrange_poly(n, j).coeffs.iter().map(|x| *x * value));
    c.resize(n + 2, Fr::zero());
    c[0] -= r0;
    c[1] -= r1;
    c[n] += r0;
    c[n + 1] += r1;
    DensePolynomial::from_coefficients_vec(c)
}

/// The committing gate: `q_o = 1`, every other selector 0, so the gate identity reads `π(ω^j) = w_out`.
#[derive(Clone)]
struct CommittingGate;

impl Gate<Fr> for CommittingGate {
    fn name(&self) -> &'static str {
        "Committing"
    }
    fn q_o(&self) -> Fr {
        Fr::one()
    }
}

/// Place a committing gate on `v` and return its row. Placed after every public input (the builder puts committing
/// gates last), so finalizing never moves it.
pub fn committing_gate(c: &mut PlonkCircuit<Fr>, v: Variable) -> Result<u32, CircuitError> {
    let row = c.num_gates() as u32;
    let z = c.zero();
    c.insert_gate(&[z, z, z, z, v], Box::new(CommittingGate))?;
    Ok(row)
}

#[cfg(test)]
mod column_test {
    use super::*;

    /// A log line of an opening or a committed value holds neither the blinders nor the value.
    #[test]
    fn opening_prints_no_blinder() {
        let [value, r0, r1] = [987_654_321u64; 3].map(Fr::from);
        let ccp = G1Affine::default();
        let o = CpOpening { ccp, r0, r1 };
        let c = Committed {
            value,
            row: 3,
            role: 1,
        };
        let s = format!("{o:?} {c:?}");
        assert!(!s.contains("987654321"), "{s}");
        assert!(format!("{r0:?}").contains("987654321"), "the control");
    }

    /// Review CX3 C-1: the column's coefficients sit in one allocation of `n + 2`, never regrown.
    #[test]
    fn column_allocated_once() {
        let n = 64;
        let p = column_poly(n, 3, Fr::from(5u64), Fr::from(7u64), Fr::from(9u64));
        assert_eq!(p.coeffs.capacity(), n + 2, "the column regrew");
    }
}
