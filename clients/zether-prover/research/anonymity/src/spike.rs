// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Shared by the tests and the generator: an example note in a small tree, and the INSECURE test SRS (a seeded RNG,
//! `universal_setup_for_testing`): no ceremony, measurement only.

use crate::circuit::{leaf, owner, WithdrawWitness};
use crate::tree::Tree;
use ark_bls12_381::{Bls12_381, Fr};
use jf_plonk::proof_system::structs::{ProvingKey, VerifyingKey};
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, PlonkCircuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// A note of 1,000 units at index 2 of a tree of 5 leaves; withdraw 600 with a fee of 15 (change 385).
pub fn example_witness() -> WithdrawWitness {
    let (nk, rho, label) = (
        Fr::from(0x5eed_0001u64),
        Fr::from(0x5eed_0002u64),
        Fr::from(0x1abe1u64),
    );
    let v = 1_000u64;
    let mut t = Tree::new();
    for i in 0..5u64 {
        let l = if i == 2 {
            leaf(Fr::from(v), label, owner(nk), rho)
        } else {
            Fr::from(100 + i)
        };
        t.insert(l);
    }
    let (path, bits) = t.path(2);
    WithdrawWitness {
        v,
        label,
        nk,
        rho,
        rho2: Fr::from(0x5eed_0003u64),
        cheat: Default::default(),
        path,
        bits,
        root: t.root(),
        w: 600,
        fee: 15,
        ctx: Fr::from(0xc0_7e47u64),
    }
}

/// The prover's blinding randomness: 32 fresh bytes from the operating system (E-5: a fixed seed gives equal blinders
/// across proofs, so the proofs are not zero knowledge). Feature `fixed-seed` fixes it, for the committed fixtures only.
pub fn prover_rng() -> ChaCha20Rng {
    if cfg!(feature = "fixed-seed") {
        return ChaCha20Rng::seed_from_u64(7);
    }
    let mut s = [0u8; 32];
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut s))
        .expect("fresh randomness");
    ChaCha20Rng::from_seed(s)
}

pub fn setup(c: &PlonkCircuit<Fr>) -> (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let srs =
        PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(c.srs_size().unwrap(), &mut rng)
            .unwrap();
    PlonkKzgSnark::<Bls12_381>::preprocess(&srs, c).unwrap()
}
