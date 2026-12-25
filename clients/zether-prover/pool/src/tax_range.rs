// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZPX-0005: the range proofs of a taxed credit on the link's transcript after `e`, and the one MSM that checks the link with
//! them. The list is part 1's without the balance proof (the circuit ranges the change), the Bulletproofs and the fold
//! `zether-prover`'s, called by bytes (`zether_prover::tax_pool`; arkworks 0.6 there). UNAUDITED.

use crate::plonk::{fr_bytes, g1_bytes};
use crate::sigma::{SigmaError, Trace};
use crate::tax_sigma::{
    equations, Equations, LinkSecrets, Parties, TaxCredit, TaxEq, TaxForge, TaxSigma, TaxSkip,
};
use ark_bls12_381::Fr;
use ark_ff::One;
use rand_chacha::ChaCha20Rng;
use zeroize::Zeroizing;
use zether_prover::nonce::Nonces;
use zether_prover::tax::Block;
use zether_prover::tax_pool::{self, LinkFold};
use zether_prover::ZError;

/// The proofs in ZPX-0005's order. Their blinds are hedged over every `v_j`, every `γ_j`, `s` and the statement digest, beside
/// fresh randomness: a source that repeats gives the same blinds only for the same witness and statement.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_ranges(
    state: [u8; 32],
    digest: &[u8; 32],
    block: &Block,
    x: &LinkSecrets,
    rng: &mut ChaCha20Rng,
    tr: &mut Trace,
    forge: &TaxForge,
) -> Result<Vec<u8>, SigmaError> {
    let words = |f: &[Fr]| -> Zeroizing<Vec<[u8; 32]>> {
        let mut o = Zeroizing::new(Vec::with_capacity(f.len()));
        o.extend(f.iter().map(fr_bytes));
        o
    };
    // a leg whose commitment a fixture made for `v_j + 1` is ranged at that value
    let mut v = Zeroizing::new(x.v.to_vec());
    if let Some((TaxEq::L6, j)) = forge.bump {
        v[j] += Fr::one();
    }
    let (v, gamma) = (words(&v), words(&x.gamma));
    let mut secrets = Zeroizing::new(Vec::with_capacity(32 * (2 * v.len() + 2)));
    for w in v
        .iter()
        .chain(gamma.iter())
        .chain([&fr_bytes(&x.s), digest])
    {
        secrets.extend_from_slice(w);
    }
    let mut n = Nonces::new(&secrets, rng).map_err(range_err)?;
    #[cfg(feature = "test-hooks")]
    let out = if forge.unchecked || forge.v.is_some() || forge.words.is_some() {
        tax_pool::hooks::prove_low_bits(state, block, &v, &gamma, &mut n, forge.words)
    } else {
        tax_pool::prove_ranges(state, block, &v, &gamma, &mut n)
    };
    #[cfg(not(feature = "test-hooks"))]
    let out = tax_pool::prove_ranges(state, block, &v, &gamma, &mut n);
    #[cfg(feature = "test-hooks")]
    for wide in &n.log {
        use ark_ff::PrimeField;
        tr.log(
            "range proof",
            2,
            &["blind"],
            &[Fr::from_be_bytes_mod_order(wide)],
        );
    }
    let _ = tr;
    out.map_err(range_err)
}

/// A refusal of the call's own values, never a verdict: the witness check runs before.
fn range_err(e: ZError) -> SigmaError {
    match e {
        ZError::Tax(name) => SigmaError::Tax(name),
        ZError::Rng => SigmaError::Input("the random source"),
        ZError::BadStatement(what) => SigmaError::Input(what),
        _ => SigmaError::Input("the range proofs"),
    }
}

/// The link and its range proofs, one check: the refusals of [`equations`], the word ranges, the proofs' length, the MSM.
pub(crate) fn verify_merged(
    p: &Parties,
    digest: &[u8; 32],
    block: &Block,
    credit: &TaxCredit,
    sigma: &TaxSigma,
    ranges: &[u8],
    skip: &TaxSkip,
) -> Result<(), SigmaError> {
    // the words before any scalar (ZPX-0005)
    if skip.check.is_none() {
        block.pool_ranges().map_err(|_| SigmaError::BadTaxSigma)?;
    }
    let e = equations(p, digest, credit, sigma, skip)?;
    folded(&e, block, sigma, ranges, |f| {
        #[cfg(feature = "test-hooks")]
        return tax_pool::hooks::verify_link_without(f, skip.check);
        #[cfg(not(feature = "test-hooks"))]
        tax_pool::verify_link(f)
    })
    .map_err(|_| SigmaError::BadTaxSigma)
}

fn folded<T>(
    e: &Equations,
    block: &Block,
    sigma: &TaxSigma,
    proofs: &[u8],
    f: impl FnOnce(&LinkFold) -> Result<T, ZError>,
) -> Result<T, ZError> {
    let points: Vec<[u8; 128]> = e.points.iter().map(g1_bytes).collect();
    let equations: Vec<Vec<(usize, [u8; 32])>> = e
        .eqs
        .iter()
        .map(|(_, t)| t.iter().map(|(i, k)| (*i, fr_bytes(k))).collect())
        .collect();
    f(&LinkFold {
        state: e.state,
        responses: &sigma.responses(),
        block,
        proofs,
        points: &points,
        equations: &equations,
        legs: &e.legs,
    })
}

/// Test only: the link with its range proofs, without the PLONK proof, the opening proof or the witness check.
#[cfg(feature = "test-hooks")]
pub mod ranged {
    use super::*;
    use crate::tax_sigma::prove_link;
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;

    pub struct Proof {
        pub credit: TaxCredit,
        pub sigma: TaxSigma,
        pub ranges: Vec<u8>,
        pub trace: Trace,
    }

    /// The legs `v` under `block`, `w` in `cCpW`, from a seed; `forge.v` is not read here.
    pub fn prove(
        p: &Parties,
        digest: &[u8; 32],
        block: &Block,
        v: &[Fr],
        w: Fr,
        seed: u64,
        forge: &TaxForge,
    ) -> Result<Proof, SigmaError> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut tr = Trace::default();
        let r = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        let ccp = crate::plonk::cp::commit(w, r.0, r.1, &p.bases);
        let v = Zeroizing::new(v.to_vec());
        let x = LinkSecrets::draw(v, p.y_a.is_some(), &mut rng, &mut tr, forge);
        let credit = x.credit(p, ccp, forge);
        let (sigma, state) = prove_link(p, digest, &credit, &x, r, &mut rng, &mut tr, forge)?;
        let ranges = prove_ranges(state, digest, block, &x, &mut rng, &mut tr, forge)?;
        Ok(Proof {
            credit,
            sigma,
            ranges,
            trace: tr,
        })
    }

    pub fn verify(
        p: &Parties,
        digest: &[u8; 32],
        block: &Block,
        out: &Proof,
        skip: &TaxSkip,
    ) -> Result<(), SigmaError> {
        verify_merged(p, digest, block, &out.credit, &out.sigma, &out.ranges, skip)
    }

    /// The fold's weight `ρ` of a valid link.
    pub fn fold_rho(
        p: &Parties,
        digest: &[u8; 32],
        block: &Block,
        (credit, sigma, ranges): (&TaxCredit, &TaxSigma, &[u8]),
    ) -> Result<[u8; 32], SigmaError> {
        let e = equations(p, digest, credit, sigma, &TaxSkip::default())?;
        folded(&e, block, sigma, ranges, tax_pool::hooks::fold_rho)
            .map_err(|_| SigmaError::BadTaxSigma)
    }
}
