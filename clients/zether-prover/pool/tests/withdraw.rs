// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0030: the `LINEAGE` public-amount withdraw (circuits 0 and 2), the positive control first, then one cheat per
//! binding, each refused (and each freed by a mutant). Proofs over an INSECURE seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{One, Zero};
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zether_pool::circuit::withdraw::{self, Cheat, Variant, WithdrawPublic, WithdrawWit};
use zether_pool::note::{ak, assoc_leaf, ivk, nf_lineage, owner, pair_right};
use zether_pool::plonk::{preprocess, prove, verify};
use zether_pool::poseidon::{hash2, tag};
use zether_pool::tree::Tree;

const C0: Variant = Variant {
    hidden: false,
    creator: false,
    association: false,
    link: false,
};
const C2: Variant = Variant {
    hidden: false,
    creator: false,
    association: true,
    link: false,
};

/// `hash2(LEAF, hash2(PAIR, v, label), p)` over a field `v` (a cheat's change may be `≥ 2^64`).
fn leaf_f(v: Fr, label: Fr, p: Fr) -> Fr {
    hash2(tag::LEAF, hash2(tag::PAIR, v, label), p)
}

/// ZAP-0028's address `hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)`.
fn addr(ask: Fr, nk: Fr, d: Fr) -> Fr {
    owner(ivk(ak(ask), nk), d)
}

const ASK: u64 = 0xa5c;
const D: u64 = 0xd1;

/// The example's address (`ASK`, `nk = 0x5eed`, `D`).
fn a0() -> Fr {
    addr(Fr::from(ASK), Fr::from(0x5eedu64), Fr::from(D))
}

/// A note of 1,000 at index 2 of a 5-leaf tree, owned through the key chain `(ask, nk, d)`; withdraw 600, fee 15
/// (change 385); its label's association leaf at index 1 of the association tree.
fn example() -> (WithdrawPublic, WithdrawWit) {
    let (v, label, nk, rho, rho2) = (
        1_000u64,
        Fr::from(0x1abe1u64),
        Fr::from(0x5eedu64),
        Fr::from(7u64),
        Fr::from(8u64),
    );
    let (w, fee, pool_id) = (600u64, 15u64, Fr::from(0x9001u64));
    let a = a0();
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            leaf_f(Fr::from(v), label, pair_right(false, a, rho))
        } else {
            Fr::from(100 + i)
        })
        .unwrap();
    }
    let mut at = Tree::new();
    for i in 0..3u64 {
        at.insert(if i == 1 {
            assoc_leaf(label)
        } else {
            Fr::from(200 + i)
        })
        .unwrap();
    }
    let wit = WithdrawWit {
        v,
        label,
        ask: Fr::from(ASK),
        d: Fr::from(D),
        nk,
        rho,
        rho2,
        path: t.path(2).unwrap().0,
        index: 2,
        asp_path: at.path(1).unwrap().0,
        asp_index: 1,
        ..WithdrawWit::default()
    };
    let pub_ = WithdrawPublic {
        root: t.root(),
        nf: nf_lineage(nk, 2, pool_id),
        change_leaf: leaf_f(Fr::from(v - w - fee), label, pair_right(false, a, rho2)),
        w: Fr::from(w),
        fee: Fr::from(fee),
        ctx: Fr::from(0xc0_7e47u64),
        pool_id,
        asp_root: at.root(),
        ..WithdrawPublic::default()
    };
    (pub_, wit)
}

fn sat(v: Variant, pub_: &WithdrawPublic, c: &PlonkCircuit<Fr>) -> bool {
    c.check_circuit_satisfiability(&pub_.inputs(v)).is_ok()
}

fn refused(v: Variant, pub_: &WithdrawPublic, wit: WithdrawWit, cheat: Cheat) -> bool {
    let (c, _) = withdraw::build_cheat(v, pub_, wit, cheat).unwrap();
    !sat(v, pub_, &c)
}

fn prove_verify(v: Variant) {
    let (pub_, wit) = example();
    let (c0, cm0) = withdraw::build(v, &pub_, None).unwrap();
    assert!(cm0.is_empty());
    let srs = PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
        c0.srs_size().unwrap(),
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .unwrap();
    let (pk, vk) = preprocess(&srs, &c0, &[]).unwrap();
    let (c, _) = withdraw::build(v, &pub_, Some(wit)).unwrap();
    assert!(sat(v, &pub_, &c));
    let p = prove(&pk, &c).unwrap();
    assert!(verify(&vk, &pub_.inputs(v), &[], &p));
    let mut bad = pub_;
    bad.w += Fr::one();
    assert!(!verify(&vk, &bad.inputs(v), &[], &p));
}

#[test]
fn positive_c0() {
    prove_verify(C0);
}

#[test]
fn positive_c2_association() {
    prove_verify(C2);
}

/// ZAP-0030's public order: `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` with association.
#[test]
fn public_input_order() {
    let (pub_, wit) = example();
    let p = &pub_;
    let base = vec![p.root, p.nf, p.change_leaf, p.w, p.fee, p.ctx, p.pool_id];
    assert_eq!(
        withdraw::build(C0, p, Some(wit.clone()))
            .unwrap()
            .0
            .public_input()
            .unwrap(),
        base
    );
    let mut with = base;
    with.push(p.asp_root);
    assert_eq!(
        withdraw::build(C2, p, Some(wit))
            .unwrap()
            .0
            .public_input()
            .unwrap(),
        with
    );
}

/// Refused at circuits 0 and 2 (the cheat meets every other constraint at both).
fn refused_both(pub_: &WithdrawPublic, wit: WithdrawWit, cheat: Cheat) -> bool {
    refused(C0, pub_, wit.clone(), cheat) && refused(C2, pub_, wit, cheat)
}

/// The payer knows the note's opening, not its keys: with `a` free (`a ≠ hash2(OWNER, o, d)`) he would spend the
/// payee's note with his own `ask`, `nk` and `d`, under a nullifier of his own.
#[test]
fn cheat_owner() {
    let (mut pub_, mut wit) = example();
    let victim = a0();
    wit.ask = Fr::from(0xa77ac4u64);
    wit.nk = Fr::from(0xa77ac5u64);
    wit.d = Fr::from(0xa77ac6u64);
    pub_.nf = nf_lineage(wit.nk, 2, pub_.pool_id);
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            owner: Some(victim),
            ..Cheat::default()
        }
    ));
}

/// ZAP-0028 G1, Codex L0 C-7: a complete witness with a wrong `ask` and the correct `ak` supplied on its own. The intact
/// circuit computes `ak` from `ask` and refuses; the single-edge mutant (`ak` a witness) accepts.
#[test]
fn cheat_ak() {
    let (pub_, mut wit) = example();
    let real = ak(wit.ask);
    wit.ask = Fr::from(0xbadu64);
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            ak: Some(real),
            ..Cheat::default()
        }
    ));
}

/// `o` a witness, not `hash2(IVK, ak, nk)`: a holder of the incoming key `o` (a watch-only key) would spend the note
/// with his own `ask` and `nk`, under a fresh nullifier.
#[test]
fn cheat_ivk() {
    let (mut pub_, mut wit) = example();
    let victim_o = ivk(ak(wit.ask), wit.nk);
    wit.ask = Fr::from(0x1c0u64);
    wit.nk = Fr::from(0x1c1u64);
    pub_.nf = nf_lineage(wit.nk, 2, pub_.pool_id);
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            ivk: Some(victim_o),
            ..Cheat::default()
        }
    ));
}

/// The nullifier's `nk` another than the chain's: one note would have a fresh nullifier per chosen `nk`.
#[test]
fn cheat_nf_nk() {
    let (mut pub_, wit) = example();
    let other = Fr::from(0x0f0u64);
    pub_.nf = nf_lineage(other, 2, pub_.pool_id);
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            nf_nk: Some(other),
            ..Cheat::default()
        }
    ));
}

#[test]
fn cheat_root() {
    let (mut pub_, wit) = example();
    pub_.root += Fr::one();
    assert!(refused(C0, &pub_, wit, Cheat::default()));
}

/// A level-0 path bit that is not a bit: `left = cur + b·(sib − cur)`, `right = cur + sib − left` give any pair with the
/// sum `cur + sib`, so a fake leaf `F` with `sib = L2 + L3 − F` reaches the real node: a note of any value under the
/// real root.
#[test]
fn cheat_path_bit_two() {
    let (mut pub_, mut wit) = example();
    let l2 = leaf_f(Fr::from(wit.v), wit.label, pair_right(false, a0(), wit.rho));
    let l3 = wit.path[0];
    wit.v = 1_000_000;
    let fake = leaf_f(Fr::from(wit.v), wit.label, pair_right(false, a0(), wit.rho));
    let sib = l2 + l3 - fake;
    let b = (l2 - fake) / (sib - fake);
    wit.path[0] = sib;
    pub_.nf = hash2(
        tag::NF,
        wit.nk,
        b + Fr::from(2u64) + pub_.pool_id * Fr::from(1u64 << 32),
    );
    pub_.change_leaf = leaf_f(
        Fr::from(1_000_000u64 - 615),
        wit.label,
        pair_right(false, a0(), wit.rho2),
    );
    assert!(refused(
        C0,
        &pub_,
        wit,
        Cheat {
            bit0: Some(b),
            ..Cheat::default()
        }
    ));
}

/// A nullifier from an index not packed from the path bits: one note would have a fresh nullifier per chosen index.
#[test]
fn cheat_index_free() {
    let (mut pub_, wit) = example();
    let i2 = Fr::from(3u64);
    pub_.nf = hash2(tag::NF, wit.nk, i2 + pub_.pool_id * Fr::from(1u64 << 32));
    assert!(refused(
        C0,
        &pub_,
        wit,
        Cheat {
            index_nf: Some(i2),
            ..Cheat::default()
        }
    ));
}

/// A nullifier without `poolId`: one `(nk, index)` would share a nullifier across pools.
#[test]
fn cheat_nf_no_pool_id() {
    let (mut pub_, wit) = example();
    pub_.nf = hash2(tag::NF, wit.nk, Fr::from(2u64));
    assert!(refused(C0, &pub_, wit, Cheat::default()));
}

/// `w = v + 1`, `fee = 0`: change `r − 1 ≥ 2^64`, the recipient paid more than the note.
#[test]
fn cheat_change_range() {
    let (mut pub_, wit) = example();
    pub_.w = Fr::from(wit.v + 1);
    pub_.fee = Fr::zero();
    pub_.change_leaf = leaf_f(-Fr::one(), wit.label, pair_right(false, a0(), wit.rho2));
    assert!(refused(C0, &pub_, wit, Cheat::default()));
}

/// The change computed without the fee: the fee would be paid twice.
#[test]
fn cheat_fee_not_in_change() {
    let (mut pub_, wit) = example();
    pub_.change_leaf = leaf_f(
        Fr::from(400u64),
        wit.label,
        pair_right(false, a0(), wit.rho2),
    );
    assert!(refused(C0, &pub_, wit, Cheat::default()));
}

/// E-2: the change note keeps the spender's `a`; a change note for another owner is refused.
#[test]
fn cheat_change_owner() {
    let (mut pub_, wit) = example();
    let other = owner(Fr::from(0xbeefu64), Fr::zero());
    pub_.change_leaf = leaf_f(
        Fr::from(385u64),
        wit.label,
        pair_right(false, other, wit.rho2),
    );
    assert!(refused(
        C0,
        &pub_,
        wit,
        Cheat {
            owner2: Some(other),
            ..Cheat::default()
        }
    ));
}

/// The association path proves another label's leaf than the note's.
#[test]
fn cheat_assoc_label() {
    let (mut pub_, mut wit) = example();
    let other = wit.label + Fr::one();
    let mut at = Tree::new();
    at.insert(Fr::from(200u64)).unwrap();
    at.insert(assoc_leaf(other)).unwrap();
    wit.asp_path = at.path(1).unwrap().0;
    pub_.asp_root = at.root();
    assert!(refused(
        C2,
        &pub_,
        wit,
        Cheat {
            assoc_label: Some(other),
            ..Cheat::default()
        }
    ));
}

/// The association path reaches another root than the public `aspRoot`.
#[test]
fn cheat_assoc_root() {
    let (mut pub_, wit) = example();
    pub_.asp_root += Fr::one();
    assert!(refused(C2, &pub_, wit, Cheat::default()));
}

/// The change leaf's value a free wire, not the range-checked `change = v − w − fee`: a change worth 1,000 more.
#[test]
fn cheat_change_value() {
    let (mut pub_, wit) = example();
    let more = Fr::from(1_385u64);
    pub_.change_leaf = leaf_f(more, wit.label, pair_right(false, a0(), wit.rho2));
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            change_value: Some(more),
            ..Cheat::default()
        }
    ));
}

/// The change leaf's `label` another than the note's: the change would leave the note's association set.
#[test]
fn cheat_change_label() {
    let (mut pub_, wit) = example();
    let other = wit.label + Fr::one();
    pub_.change_leaf = leaf_f(Fr::from(385u64), other, pair_right(false, a0(), wit.rho2));
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            change_label: Some(other),
            ..Cheat::default()
        }
    ));
}

/// The equation's `v` another than the leaf's: a note of 1,000 spent as one of 2,000 (change 1,385).
#[test]
fn cheat_note_v() {
    let (mut pub_, wit) = example();
    pub_.change_leaf = leaf_f(
        Fr::from(1_385u64),
        wit.label,
        pair_right(false, a0(), wit.rho2),
    );
    assert!(refused_both(
        &pub_,
        wit,
        Cheat {
            note_v: Some(Fr::from(2_000u64)),
            ..Cheat::default()
        }
    ));
}

/// `fee = −5` (a field element outside `[0, 2^64)`), `change = 405` in range: the change grows by a negative fee.
#[test]
fn cheat_fee_range() {
    let (mut pub_, wit) = example();
    pub_.fee = -Fr::from(5u64);
    pub_.change_leaf = leaf_f(
        Fr::from(405u64),
        wit.label,
        pair_right(false, a0(), wit.rho2),
    );
    assert!(refused_both(&pub_, wit, Cheat::default()));
}

/// ZAP-0034 / ZAP-0009: the base variant's gate count, pinned (the spike's 8,185 with `poolId`, 8,186, plus ZAP-0028's key
/// chain, two more `hash2`: +392); it crosses 2^13, so its domain is 2^14 (a recorded cost, not a stop).
#[test]
fn gate_count_c0() {
    assert_eq!(withdraw::num_gates(C0).unwrap(), 8_578);
    // with association (≈ 15.1 k [estimate]): 15,112 measured, domain 2^14 (ZAP-0034 stops above it)
    assert_eq!(withdraw::num_gates(C2).unwrap(), 15_112);
    let (pub_, _) = example();
    assert_eq!(
        withdraw::build(C0, &pub_, None)
            .unwrap()
            .0
            .eval_domain_size()
            .unwrap(),
        16_384
    );
}
