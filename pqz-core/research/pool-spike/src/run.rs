// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Prove and verify a built circuit at given Ligero parameters (tests and `pool_measure`).
use crate::cs::B;
use crate::lig::{self, Why};
use pqzh_ligero::Params;

/// the prover seed: 32 fresh bytes from the operating system (F-5: a fixed or public seed lets anyone recompute the
/// masks and read the witness from the opened columns); feature `fixed-seed` (reproducible measurement runs only) fixes
/// it. A product prover takes the crate's SHAKE256 generator hedged with the witness (CTR-PQZ-19).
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

/// the proof for `b`'s witness (no honest-prover check: a cheating witness reaches the proof system)
pub fn prove(b: &B, op: u8, stmt: &[u8], p: &Params) -> Vec<u8> {
    lig::prove(&b.circuit(), &b.vals, op, stmt, p, seed())
}

/// the verifier's verdict with the circuit `b` built from the statement it checks
pub fn verify(b: &B, op: u8, stmt: &[u8], proof: &[u8], p: &Params) -> Result<(), Why> {
    lig::verify(&b.circuit(), op, stmt, proof, p)
}

/// prove and verify the same claimed statement
pub fn roundtrip(b: &B, op: u8, stmt: &[u8], p: &Params) -> Result<usize, Why> {
    let pf = prove(b, op, stmt, p);
    verify(b, op, stmt, &pf, p).map(|_| pf.len())
}
