// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-64, ZAP-40, ZAP-34: the hidden-amount and linked withdraws. One positive per `circuitId` 0–15 (prove + verify,
//! the proof's length by its committed values), the cheats on the committed wires, `wMemo` and `w`'s range (each refused
//! by the honest key, and each freed by a mutant), and the 16 gate counts pinned with ZAP-34's stop above 2^14. Proofs
//! over an INSECURE seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::One;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::sync::OnceLock;
use zether_pool::circuit::withdraw::{self, Cheat, Variant, WithdrawPublic, WithdrawWit};
use zether_pool::note::{
    ak, assoc_leaf, ivk, leaf, nf_creator, nf_lineage, owner, pair_right, wmemo, wmemo_recover,
};
use zether_pool::plonk::{preprocess, prove, verify, ProvingKey, Srs, VerifyingKey};
use zether_pool::tree::Tree;

const W: u64 = 600;
const FEE: u64 = 15;
const V: u64 = 1_000;

fn var(id: u8) -> Variant {
    Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    }
}

const ASK: u64 = 0xa5c;
const D: u64 = 0xd1;

/// ZAP-28's address of the example's keys (`ASK`, `nk`, `D`).
fn addr(nk: Fr) -> Fr {
    owner(ivk(ak(Fr::from(ASK)), nk), Fr::from(D))
}

/// A note of 1,000 at index 2 of a 5-leaf tree, withdraw 600, fee 15 (change 385), its label's association leaf at
/// index 1; `CREATOR` notes not passed on, kept (`passed = x = 0`). `wMemo` keyed by the nullifier's secret.
fn example(v: Variant) -> (WithdrawPublic, WithdrawWit) {
    let (label, nk, rho, rho2) = (
        Fr::from(0x1abe1u64),
        Fr::from(0x5eedu64),
        Fr::from(7u64),
        Fr::from(8u64),
    );
    let pool_id = Fr::from(0x9001u64);
    let a = addr(nk);
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            leaf(V, label, pair_right(false, a, rho))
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
    let change_leaf = leaf(V - W - FEE, label, pair_right(false, a, rho2));
    let nsec = if v.creator { rho } else { nk };
    let wit = WithdrawWit {
        v: V,
        label,
        ask: Fr::from(ASK),
        d: Fr::from(D),
        nk,
        rho,
        rho2,
        path: t.path(2).0,
        index: 2,
        asp_path: at.path(1).0,
        asp_index: 1,
        rho2_free: rho2,
        w: W,
        ..WithdrawWit::default()
    };
    let pub_ = WithdrawPublic {
        root: t.root(),
        nf: if v.creator {
            nf_creator(rho, 2, pool_id)
        } else {
            nf_lineage(nk, 2, pool_id)
        },
        change_leaf,
        w: Fr::from(W),
        wmemo: wmemo(W, nsec, change_leaf),
        fee: Fr::from(FEE),
        ctx: Fr::from(0xc0_7e47u64),
        pool_id,
        asp_root: at.root(),
    };
    (pub_, wit)
}

/// The insecure test SRS, large enough for a 2^14 domain.
fn srs() -> &'static Srs {
    static S: OnceLock<Srs> = OnceLock::new();
    S.get_or_init(|| {
        PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
            16_384 + 3,
            &mut ChaCha20Rng::seed_from_u64(1),
        )
        .unwrap()
    })
}

/// The keys of variant `v` from its witness-free circuit (the key generator's).
fn keys(v: Variant) -> (ProvingKey, VerifyingKey) {
    let (pub_, _) = example(v);
    let (c, cm) = withdraw::build(v, &pub_, None).unwrap();
    let rows: Vec<u32> = cm.iter().map(|k| k.row).collect();
    preprocess(srs(), &c, &rows).unwrap()
}

/// Prove under the honest key and verify; `Some(proof length)` iff it verifies.
fn proves(
    v: Variant,
    pub_: &WithdrawPublic,
    wit: WithdrawWit,
    cheat: Option<Cheat>,
) -> Option<usize> {
    let (pk, vk) = keys(v);
    let (c, cm) = match cheat {
        Some(ch) => withdraw::build_cheat(v, pub_, wit, ch).unwrap(),
        None => withdraw::build(v, pub_, Some(wit)).unwrap(),
    };
    assert_eq!(c.public_input().unwrap(), pub_.inputs(v));
    let (p, o) = prove(&pk, &c, &cm).ok()?;
    let ccp: Vec<_> = o.iter().map(|k| k.ccp).collect();
    verify(&vk, &pub_.inputs(v), &ccp, &p).then(|| p.to_bytes().len())
}

/// Every `circuitId` 0–15 proves and verifies; its committed values are `w` (role 2) when hidden, then `label` (role
/// 3) with the link, so the proof is 1,984 B + 32 B per committed value (ZAP-70).
#[test]
fn positive_every_variant() {
    for id in 0..16u8 {
        let v = var(id);
        let (pub_, wit) = example(v);
        let (_, cm) = withdraw::build(v, &pub_, Some(wit)).unwrap();
        let mut roles = Vec::new();
        if v.hidden {
            roles.push((Fr::from(W), 2));
        }
        if v.link {
            roles.push((wit.label, 3));
        }
        assert_eq!(
            cm.iter().map(|k| (k.value, k.role)).collect::<Vec<_>>(),
            roles,
            "variant {id}"
        );
        assert_eq!(
            proves(v, &pub_, wit, None),
            Some(1_984 + 32 * roles.len()),
            "variant {id}"
        );
    }
}

/// ZAP-64's public order: `root, nf, changeLeaf, wMemo, fee, ctx, poolId`, then `aspRoot`; `wMemo` gives back `w` to
/// the nullifier's secret and the public change leaf.
#[test]
fn hidden_public_order_and_wmemo() {
    let v = var(10);
    let (p, wit) = example(v);
    assert_eq!(
        p.inputs(v),
        vec![
            p.root,
            p.nf,
            p.change_leaf,
            p.wmemo,
            p.fee,
            p.ctx,
            p.pool_id,
            p.asp_root
        ]
    );
    assert_eq!(wmemo_recover(p.wmemo, wit.nk, p.change_leaf), Some(W));
}

/// The committed `w` is not the `w` the circuit uses (the committing gate's wire is copy-constrained to it).
#[test]
fn cheat_committed_w_wire() {
    let v = var(8);
    let (pub_, wit) = example(v);
    let cheat = Cheat {
        committed_w: Some(Fr::from(1u64 << 40)),
        ..Cheat::default()
    };
    assert_eq!(proves(v, &pub_, wit, Some(cheat)), None);
}

/// The committed `label` (the auditor link's) is not the note's label.
#[test]
fn cheat_committed_label_wire() {
    let v = var(1);
    let (pub_, wit) = example(v);
    let cheat = Cheat {
        committed_label: Some(wit.label + Fr::one()),
        ..Cheat::default()
    };
    assert_eq!(proves(v, &pub_, wit, Some(cheat)), None);
}

/// `wMemo` masked with another secret than the nullifier's (here `ρ` under `LINEAGE`): the owner could not recover
/// `w`, and a payee could cut the creator's ragequit of the change.
#[test]
fn cheat_wmemo_nsec() {
    let v = var(8);
    let (mut pub_, wit) = example(v);
    pub_.wmemo = wmemo(W, wit.rho, pub_.change_leaf);
    let cheat = Cheat {
        wmemo_nsec: Some(wit.rho),
        ..Cheat::default()
    };
    assert_eq!(proves(v, &pub_, wit, Some(cheat)), None);
}

/// `wMemo` masked with another change leaf than the public one.
#[test]
fn cheat_wmemo_change_leaf() {
    let v = var(8);
    let (mut pub_, wit) = example(v);
    let other = pub_.change_leaf + Fr::one();
    pub_.wmemo = wmemo(W, wit.nk, other);
    let cheat = Cheat {
        wmemo_leaf: Some(other),
        ..Cheat::default()
    };
    assert_eq!(proves(v, &pub_, wit, Some(cheat)), None);
}

/// `w = −1` (`≥ 2^64`): `change = v + 1 − fee` in range, a change worth more than the note.
#[test]
fn cheat_w_range() {
    let v = var(8);
    let (mut pub_, wit) = example(v);
    let w = -Fr::one();
    let (label, a, rho2) = (wit.label, addr(wit.nk), wit.rho2);
    pub_.change_leaf = leaf(V + 1 - FEE, label, pair_right(false, a, rho2));
    pub_.wmemo = w + (wmemo(0, wit.nk, pub_.change_leaf));
    let cheat = Cheat {
        w: Some(w),
        ..Cheat::default()
    };
    assert_eq!(proves(v, &pub_, wit, Some(cheat)), None);
}

/// ZAP-34: the 16 withdraw counts and domains, pinned; a domain over 2^14 stops the build for the owner. Measured: the
/// base (0) 8,578 with ZAP-28's key chain (+392 over the 8,186 before it); the auditor link's committing gate +1;
/// association +6,534 (a second depth-32 path); `CREATOR` +206 (a `hash2` and the flags); hidden +199 (the mask's
/// `hash2`, the sum and the committing gate). Largest (15) 15,518 (estimate ≈ 15.5 k), 866 under 2^14; every circuit
/// on 2^14.
#[test]
fn gate_counts_pinned() {
    #[rustfmt::skip]
    const COUNTS: [usize; 16] = [
        8_578, 8_579, 15_112, 15_113, 8_784, 8_785, 15_318, 15_319,
        8_777, 8_778, 15_311, 15_312, 8_983, 8_984, 15_517, 15_518,
    ];
    let mut got = [(0usize, 0usize); 16];
    for id in 0..16u8 {
        let v = var(id);
        let (pub_, _) = example(v);
        let (c, _) = withdraw::build(v, &pub_, None).unwrap();
        let n = c.eval_domain_size().unwrap();
        assert!(
            n <= 16_384,
            "variant {id} over 2^14: stop, owner ({} gates)",
            c.num_gates()
        );
        got[id as usize] = (withdraw::num_gates(v).unwrap(), n);
    }
    let domain = |g: usize| if g <= 8_192 { 8_192 } else { 16_384 };
    assert_eq!(got, COUNTS.map(|g| (g, domain(g))));
}
