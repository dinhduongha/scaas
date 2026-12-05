// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-29: the CP-PLONK deposit circuit (circuit 18) over an INSECURE seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::Zero;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zether_pool::circuit::deposit::{self, Cheat, DepositPublic, DepositWit};
use zether_pool::circuit::CircuitId;
use zether_pool::note::{leaf, owner, pair_right};
use zether_pool::plonk::cp::Committed;
use zether_pool::plonk::{preprocess, prove, verify, ProvingKey, VerifyingKey};

fn example() -> (DepositPublic, DepositWit) {
    let (v, label) = (1_000u64, Fr::from(0x1abe1u64));
    let p = pair_right(
        false,
        owner(Fr::from(0x5eed_0001u64), Fr::zero()),
        Fr::from(0x5eed_0002u64),
    );
    let pub_ = DepositPublic {
        leaf: leaf(v, label, p),
        label,
        ctx: Fr::from(0xc0_7e47u64),
    };
    (pub_, DepositWit { v, p })
}

/// The keys from the witness-free circuit (the key generator's), over the insecure test SRS.
fn keys() -> (ProvingKey, VerifyingKey) {
    let (pub_, _) = example();
    let (c, cm) = deposit::build(&pub_, None).unwrap();
    let srs = PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
        c.srs_size().unwrap(),
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .unwrap();
    preprocess(&srs, &c, &[cm.row]).unwrap()
}

/// `true` iff the circuit proves under the honest key and the proof verifies.
fn proves(c: &PlonkCircuit<Fr>, cm: Committed, pk: &ProvingKey, vk: &VerifyingKey) -> bool {
    match prove(pk, c, &[cm]) {
        Ok((p, o)) => verify(vk, &c.public_input().unwrap(), &[o[0].ccp], &p),
        Err(_) => false,
    }
}

#[test]
fn deposit_roundtrip() {
    let (pk, vk) = keys();
    let (pub_, wit) = example();
    let (c, cm) = deposit::build(&pub_, Some(wit)).unwrap();
    assert_eq!(
        cm,
        Committed {
            value: Fr::from(1_000u64),
            row: vk.cp_rows[0],
            role: 1
        }
    );
    let (p, o) = prove(&pk, &c, &[cm]).unwrap();
    assert!(verify(&vk, &c.public_input().unwrap(), &[o[0].ccp], &p));
    assert_eq!(p.to_bytes().len(), 2_016);
}

/// ZAP-29's public inputs, in this order: `leaf, label, ctx`.
#[test]
fn public_input_order() {
    let (pub_, wit) = example();
    let (c, _) = deposit::build(&pub_, Some(wit)).unwrap();
    assert_eq!(
        c.public_input().unwrap(),
        vec![pub_.leaf, pub_.label, pub_.ctx]
    );
}

/// The leaf of another right pair `p` is refused.
#[test]
fn cheat_leaf() {
    let (pk, vk) = keys();
    let (pub_, wit) = example();
    let (c, cm) = deposit::build_cheat(&pub_, wit, Cheat::OtherP(Fr::from(77u64))).unwrap();
    assert!(!proves(&c, cm, &pk, &vk));
}

/// The committed value differs from the `v` the leaf uses: the committing gate's wire is copy-constrained to `v`.
#[test]
fn cheat_committed_v_wire() {
    let (pk, vk) = keys();
    let (pub_, wit) = example();
    let (c, cm) =
        deposit::build_cheat(&pub_, wit, Cheat::CommittedValue(Fr::from(1u64 << 40))).unwrap();
    assert_eq!(cm.value, Fr::from(1u64 << 40));
    assert!(!proves(&c, cm, &pk, &vk));
}

/// A-12: one gate on zero wires keeps every selector commitment live.
#[test]
fn every_selector_live() {
    let (_, vk) = keys();
    for (i, q) in vk.selector_comms.iter().enumerate() {
        assert_ne!(*q, G1Affine::zero(), "selector {i} is the identity");
    }
}

/// ZAP-34 / ZAP-9: the deposit's gate count, pinned; domain 2^9.
#[test]
fn gate_count_deposit() {
    // ≈ 390 [estimate]; measured: 2 hash2 (2 + 193 each), 3 public, Jellyfish's zero and one, 2 tag constants, the
    // equality, the selector exercise, the committing gate
    assert_eq!(deposit::num_gates(), 400);
    let (pub_, _) = example();
    assert_eq!(
        deposit::build(&pub_, None)
            .unwrap()
            .0
            .eval_domain_size()
            .unwrap(),
        512
    );
}

/// ZAP-9's circuit ids.
#[test]
fn circuit_ids() {
    assert_eq!(CircuitId::Deposit.id(), 18);
    assert_eq!(CircuitId::Ragequit { creator: true }.id(), 17);
    let w = |hidden, creator, association, link| {
        CircuitId::Withdraw {
            hidden,
            creator,
            association,
            link,
        }
        .id()
    };
    assert_eq!(w(false, false, false, false), 0);
    assert_eq!(w(false, false, true, false), 2);
    assert_eq!(w(true, true, true, true), 15);
}
