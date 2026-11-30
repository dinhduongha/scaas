// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Writes PoseidonBls.sol, PoolWithdrawVk.sol and fixtures.json into the forge harness directory (argument, default
//! smartcontracts/evm/test/research/zether-anonymity from the repository root) and prints the circuit's figures.

use ark_bls12_381::{Bls12_381, Fq, Fr, G1Affine};
use ark_ff::One;
use ark_serialize::CanonicalSerialize;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
use serde_json::json;
use std::path::PathBuf;
use zether_anonymity_spike::circuit::{
    build, constrain, ctx, leaf, owner, Poseidon, WithdrawWitness,
};
use zether_anonymity_spike::forged::{plus_r, PlusR, NULLIFIER, PERM_NEXT};
use zether_anonymity_spike::soliditygen::{fr_hex, g1_128, poseidon_sol, proof_bytes, vk_sol};
use zether_anonymity_spike::spike::{example_witness, prover_rng, setup};
use zether_anonymity_spike::transcript::PoolTranscript;

type Snark = PlonkKzgSnark<Bls12_381>;

const RECIPIENT: [u8; 20] = [0x11; 20];
const RELAYER: [u8; 20] = [0x22; 20];

fn with_amounts(mut wit: WithdrawWitness, w: u64, fee: u64) -> WithdrawWitness {
    wit.w = w;
    wit.fee = fee;
    wit.ctx = ctx(RECIPIENT, w, RELAYER, fee);
    wit
}

fn main() {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or("../../../../smartcontracts/evm/test/research/zether-anonymity".into()),
    );
    let pos = with_amounts(example_witness(), 600, 15);
    let full = with_amounts(example_witness(), 985, 15);

    let gates = constrain(&pos, pos.public_inputs()).unwrap().num_gates();
    let mut one = PlonkCircuit::<Fr>::new_turbo_plonk();
    let (x, y) = (
        one.create_variable(Fr::from(1u64)).unwrap(),
        one.create_variable(Fr::from(2u64)).unwrap(),
    );
    let ph = Poseidon::new(&mut one).unwrap();
    let before = one.num_gates();
    ph.hash2(&mut one, 5, x, y).unwrap();
    let hash_gates = one.num_gates() - before;

    let c = build(&pos).unwrap();
    let (pk, vk) = setup(&c);
    if !cfg!(feature = "fixed-seed") {
        eprintln!("bin/gen writes reproducible fixtures: run it with --features fixed-seed");
        std::process::exit(2);
    }
    let mut rng = prover_rng();
    let mut fx = json!({});
    for (name, wit) in [("positive", &pos), ("full", &full)] {
        let ci = build(wit).unwrap();
        let proof = Snark::prove::<_, _, PoolTranscript>(&mut rng, &ci, &pk, None).unwrap();
        let pi = wit.public_inputs();
        Snark::verify::<PoolTranscript>(&vk, &pi, &proof, None).unwrap();
        let mut comp = Vec::new();
        proof.serialize_compressed(&mut comp).unwrap();
        println!(
            "{name}: proof {} B (wire format, EIP-2537 points), {} B (arkworks compressed)",
            proof_bytes(&proof).len(),
            comp.len()
        );
        fx[name] = json!({
            "root": fr_hex(&pi[0]), "nullifier": fr_hex(&pi[1]), "changeLeaf": fr_hex(&pi[2]),
            "w": wit.w, "fee": wit.fee,
            "recipient": format!("0x{}", hex::encode(RECIPIENT)), "relayer": format!("0x{}", hex::encode(RELAYER)),
            "proof": format!("0x{}", hex::encode(proof_bytes(&proof))),
        });
    }
    // F-1 / A-7: forged fixtures, the positive witness proved by a cheating transcript (src/forged.rs)
    let pi = pos.public_inputs();
    let ci = build(&pos).unwrap();
    let alias = Snark::prove::<_, _, PlusR<NULLIFIER>>(&mut rng, &ci, &pk, None).unwrap();
    Snark::verify::<PlusR<NULLIFIER>>(&vk, &pi, &alias, None).unwrap();
    assert!(Snark::verify::<PoolTranscript>(&vk, &pi, &alias, None).is_err());
    fx["aliasNullifier"] = json!({
        "nullifierPlusR": format!("0x{}", hex::encode(plus_r(&pi[1]))),
        "proof": format!("0x{}", hex::encode(proof_bytes(&alias))),
    });
    let alias = Snark::prove::<_, _, PlusR<PERM_NEXT>>(&mut rng, &ci, &pk, None).unwrap();
    Snark::verify::<PlusR<PERM_NEXT>>(&vk, &pi, &alias, None).unwrap();
    assert!(Snark::verify::<PoolTranscript>(&vk, &pi, &alias, None).is_err());
    let mut b = proof_bytes(&alias);
    b[1952..].copy_from_slice(&plus_r(&alias.poly_evals.perm_next_eval));
    fx["aliasPermNext"] = json!({ "proof": format!("0x{}", hex::encode(b)) });
    // A-7: a point on the curve outside the order-r subgroup (EIP-2537's G1MSM must refuse it)
    let mut x = Fq::one();
    let p = loop {
        if let Some(p) = G1Affine::get_point_from_x_unchecked(x, false) {
            if !p.is_in_correct_subgroup_assuming_on_curve() {
                break p;
            }
        }
        x += Fq::one();
    };
    assert!(p.is_on_curve());
    fx["notInSubgroup"] = json!(format!("0x{}", hex::encode(g1_128(&p))));

    let (nk, rho, label) = (pos.nk, pos.rho, pos.label);
    let leaves: Vec<String> = (0..5u64)
        .map(|i| {
            if i == 2 {
                fr_hex(&leaf(Fr::from(pos.v), label, owner(nk), rho))
            } else {
                fr_hex(&Fr::from(100 + i))
            }
        })
        .collect();
    fx["leaves"] = json!(leaves);
    // A-14: the file most likely copied into a client test says what its proofs are
    fx["srs"] = json!("INSECURE: a seeded test SRS (universal_setup_for_testing), no ceremony; the prover's blinding seed is fixed (feature fixed-seed), so these proofs are not zero knowledge. Test fixtures only.");
    fx["poseidonKat"] = json!([
        "0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a",
        "0x51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4"
    ]);

    std::fs::write(dir.join("PoolWithdrawVk.sol"), vk_sol(&vk)).unwrap();
    std::fs::write(dir.join("PoseidonBls.sol"), poseidon_sol()).unwrap();
    std::fs::write(
        dir.join("fixtures.json"),
        serde_json::to_string_pretty(&fx).unwrap() + "\n",
    )
    .unwrap();
    println!("gates {gates} (hash2 {hash_gates}), domain {}, srs_size {} (G1 powers {}), G2 powers 2, public inputs {}",
        c.eval_domain_size().unwrap(), c.srs_size().unwrap(), c.srs_size().unwrap() + 1, c.num_inputs());
}
