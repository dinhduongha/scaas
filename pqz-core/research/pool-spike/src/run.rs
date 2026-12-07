// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Prove and verify a built circuit at given Ligero parameters (tests and `pool_measure`).
use crate::lig::{self, Why};
use crate::rel::{Mutant, Rel};
use pqzh_ligero::Params;

/// the prover seed: 32 fresh bytes from the operating system (F-5: a fixed or public seed lets anyone recompute the
/// masks and read the witness from the opened columns); feature `fixed-seed` (reproducible measurement runs only) fixes
/// it. A product prover takes the crate's SHAKE256 generator hedged with the witness (CTR-PQZ-0019).
pub fn seed() -> [u8; 32] {
    let mut s = [0x5a; 32];
    if !cfg!(feature = "fixed-seed") {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut s))
            .expect("fresh randomness");
    }
    s
}

/// the Ligero parameters of the build's layout (`cs::layout`): the set's preset, at L2 with l the largest divisor of N
/// up to the preset's l (n, k, t unchanged: the query term is the preset's, zero knowledge holds with t < k - l)
pub fn params() -> Params {
    let p = Params::proven();
    match crate::cs::layout() {
        crate::cs::Layout::L2 => Params {
            ell: (1..=p.ell)
                .rev()
                .find(|&l| pqzh_ligero::ring::N.is_multiple_of(l))
                .unwrap(),
            ..p
        },
        _ => p,
    }
}

/// the proof for the witness `w` (no honest-prover check: a cheating witness reaches the proof system)
pub fn prove<R: Rel>(s: &R, w: &R::W, p: &Params, m: Option<Mutant>) -> Vec<u8> {
    let b = s.build(w, p.ell, m);
    let c = b.circuit();
    lig::prove(&c, &b.vals, s.op(), &s.bytes(m), p, seed())
}

/// the verifier's verdict: its circuit is built from the statement alone (`Rel::dummy`, F-2)
pub fn verify<R: Rel>(s: &R, proof: &[u8], p: &Params, m: Option<Mutant>) -> Result<(), Why> {
    let b = s.build(&s.dummy(), p.ell, m);
    let c = b.circuit();
    lig::verify(&c, s.op(), &s.bytes(m), proof, p)
}

/// prove and verify the same claimed statement
pub fn roundtrip<R: Rel>(s: &R, w: &R::W, p: &Params, m: Option<Mutant>) -> Result<usize, Why> {
    let pf = prove(s, w, p, m);
    verify(s, &pf, p, m).map(|_| pf.len())
}
