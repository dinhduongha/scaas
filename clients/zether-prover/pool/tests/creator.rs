// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-33: the `CREATOR` public-amount withdraw (circuits 4 and 6), the positive controls first (kept, passed, a
//! `passed = 1` note's change), then the cheats (Z-3, F-4), each refused (and each freed by a mutant). Every case is
//! computed as the relation computes it from its flags as field words, so a cheat differs from a positive only in the
//! value it sets. Proofs over an INSECURE seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{One, Zero};
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit, PlonkCircuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zether_pool::circuit::withdraw::{self, Cheat, Variant, WithdrawPublic, WithdrawWit};
use zether_pool::note::{ak, assoc_leaf, ivk, nf_creator, nf_lineage, owner, rho_next};
use zether_pool::plonk::{preprocess, prove, verify};
use zether_pool::poseidon::{hash2, perm, tag};
use zether_pool::tree::Tree;

const C4: Variant = Variant {
    hidden: false,
    creator: true,
    association: false,
    link: false,
};
const C6: Variant = Variant {
    hidden: false,
    creator: true,
    association: true,
    link: false,
};

fn f(x: i64) -> Fr {
    if x < 0 {
        -Fr::from(x.unsigned_abs())
    } else {
        Fr::from(x as u64)
    }
}

/// `x0 + b·(x1 − x0)`: the select gadget over any `b`.
fn sel(b: Fr, x0: Fr, x1: Fr) -> Fr {
    x0 + b * (x1 - x0)
}

/// `hash2(T(b), x, y)` with `T(b)` the select of `PAIR` and `PASSED` (for a bit `b`, `pair_right`).
fn pair_t(b: Fr, x: Fr, y: Fr) -> Fr {
    let t = sel(b, Fr::from(tag::PAIR), Fr::from(tag::PASSED));
    perm([t, x, y])[1]
}

fn leaf_f(v: Fr, label: Fr, p: Fr) -> Fr {
    hash2(tag::LEAF, hash2(tag::PAIR, v, label), p)
}

/// The secrets of the example: a note of 1,000 at index 2 of a 5-leaf tree, withdraw 600, fee 15 (change 385); the
/// payee's owner `o2` and the change's free `ρ′`.
struct Secrets {
    ask: Fr,
    d: Fr,
    nk: Fr,
    rho: Fr,
    o2: Fr,
    rho2_free: Fr,
    label: Fr,
}

impl Secrets {
    /// ZAP-28's address `hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)`.
    fn a(&self) -> Fr {
        owner(ivk(ak(self.ask), self.nk), self.d)
    }
}

fn secrets() -> Secrets {
    Secrets {
        ask: Fr::from(0xa5cu64),
        d: Fr::from(0xd1u64),
        nk: Fr::from(0x5eedu64),
        rho: Fr::from(7u64),
        o2: owner(Fr::from(0x9a7eeu64), Fr::zero()),
        rho2_free: Fr::from(8u64),
        label: Fr::from(0x1abe1u64),
    }
}

/// The case of flags `passed`, `x` (field words: a cheat sets a non-bit) whose note's leaf carries the tag of
/// `leaf_passed`, every public value as ZAP-33 computes it: `owner2 = x ? o2 : a`, `passed2 = passed + x`, `ρ′ = passed ?
/// hash2(RHO, ρ, 0) : ρ′_free`, `changeLeaf = leaf(change, label, hash2(T(passed2), owner2, ρ′))`.
fn case(passed: Fr, x: Fr, leaf_passed: Fr) -> (WithdrawPublic, WithdrawWit, Cheat) {
    let s = secrets();
    let (v, w, fee, pool_id) = (1_000u64, 600u64, 15u64, Fr::from(0x9001u64));
    let a = s.a();
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            leaf_f(Fr::from(v), s.label, pair_t(leaf_passed, a, s.rho))
        } else {
            Fr::from(100 + i)
        })
        .unwrap();
    }
    let mut at = Tree::new();
    for i in 0..3u64 {
        at.insert(if i == 1 {
            assoc_leaf(s.label)
        } else {
            Fr::from(200 + i)
        })
        .unwrap();
    }
    let owner2 = sel(x, a, s.o2);
    let rho2 = sel(passed, s.rho2_free, rho_next(s.rho));
    let wit = WithdrawWit {
        v,
        label: s.label,
        ask: s.ask,
        d: s.d,
        nk: s.nk,
        rho: s.rho,
        path: t.path(2).0,
        index: 2,
        asp_path: at.path(1).0,
        asp_index: 1,
        passed: passed == Fr::one(),
        x: x == Fr::one(),
        o2: s.o2,
        rho2_free: s.rho2_free,
        ..WithdrawWit::default()
    };
    let pub_ = WithdrawPublic {
        root: t.root(),
        nf: nf_creator(s.rho, 2, pool_id),
        change_leaf: leaf_f(
            Fr::from(v - w - fee),
            s.label,
            pair_t(passed + x, owner2, rho2),
        ),
        w: Fr::from(w),
        fee: Fr::from(fee),
        ctx: Fr::from(0xc0_7e47u64),
        pool_id,
        asp_root: at.root(),
        ..WithdrawPublic::default()
    };
    let cheat = Cheat {
        passed: Some(passed),
        x: Some(x),
        tag_passed: Some(leaf_passed),
        ..Cheat::default()
    };
    (pub_, wit, cheat)
}

fn sat(v: Variant, pub_: &WithdrawPublic, c: &PlonkCircuit<Fr>) -> bool {
    c.check_circuit_satisfiability(&pub_.inputs(v)).is_ok()
}

fn refused(v: Variant, (pub_, wit, cheat): (WithdrawPublic, WithdrawWit, Cheat)) -> bool {
    let (c, _) = withdraw::build_cheat(v, &pub_, wit, cheat).unwrap();
    !sat(v, &pub_, &c)
}

/// Kept (`passed = x = 0`), passed on (`x = 1`) and a passed-on note's change (`passed = 1`): each proves and verifies;
/// a changed `w` does not.
fn prove_verify(v: Variant) {
    let (pub0, _, _) = case(f(0), f(0), f(0));
    let (c0, cm0) = withdraw::build(v, &pub0, None).unwrap();
    assert!(cm0.is_empty());
    let srs = PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
        c0.srs_size().unwrap(),
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .unwrap();
    let (pk, vk) = preprocess(&srs, &c0, &[]).unwrap();
    for (passed, x) in [(0, 0), (0, 1), (1, 0)] {
        let (pub_, wit, _) = case(f(passed), f(x), f(passed));
        let (c, _) = withdraw::build(v, &pub_, Some(wit)).unwrap();
        assert!(sat(v, &pub_, &c), "passed {passed}, x {x}");
        let (p, _) = prove(&pk, &c, &[]).unwrap();
        assert!(verify(&vk, &pub_.inputs(v), &[], &p));
        let mut bad = pub_;
        bad.w += Fr::one();
        assert!(!verify(&vk, &bad.inputs(v), &[], &p));
    }
}

#[test]
fn positive_c4() {
    prove_verify(C4);
}

#[test]
fn positive_c6_association() {
    prove_verify(C6);
}

/// Z-3: a passed-on note passed again (`x = passed = 1`, `passed2 = 2`), and `x·passed = −1` (`passed = 1`, `x = −1`,
/// `passed2 = 0`, a bit).
#[test]
fn cheat_x_times_passed() {
    assert!(refused(C4, case(f(1), f(1), f(1))));
    assert!(refused(C4, case(f(1), f(-1), f(1))));
}

/// A passed-on note's change with a free `ρ′`: its depositor could no longer derive it (ruling 11).
#[test]
fn cheat_rho_next() {
    let (mut pub_, wit, cheat) = case(f(1), f(0), f(1));
    let s = secrets();
    pub_.change_leaf = leaf_f(Fr::from(385u64), s.label, pair_t(f(1), s.a(), s.rho2_free));
    assert!(refused(C4, (pub_, wit, cheat)));
}

/// At `x = 0` the change keeps the spender's `a`: a change note for `o2` is refused.
#[test]
fn cheat_owner2_at_x0() {
    let (mut pub_, wit, cheat) = case(f(0), f(0), f(0));
    let s = secrets();
    pub_.change_leaf = leaf_f(Fr::from(385u64), s.label, pair_t(f(0), s.o2, s.rho2_free));
    assert!(refused(C4, (pub_, wit, cheat)));
}

/// F-4: `T(passed)` is a select on the `passed` wire. A passed-on note (its leaf `PASSED`-tagged) spent with `passed =
/// 0` would be passed again (`x = 1`) with a free `ρ′`; a tag computed as `PAIR + 4·t` from a value `t` the circuit does
/// not tie to the wire lets it through.
#[test]
fn cheat_tag_select() {
    assert!(refused(C4, case(f(0), f(1), f(1))));
}

/// Under `CREATOR` the nullifier is from `ρ`; one from `nk` is refused.
#[test]
fn cheat_nf_from_nk() {
    let (mut pub_, wit, cheat) = case(f(0), f(0), f(0));
    pub_.nf = nf_lineage(wit.nk, 2, pub_.pool_id);
    assert!(refused(C4, (pub_, wit, cheat)));
}

/// F-4: `passed = 2` (`x = 0`, `passed2 = 2`).
#[test]
fn cheat_passed_two() {
    assert!(refused(C4, case(f(2), f(0), f(2))));
}

/// F-4: `x = 2` (`passed = 0`, `passed2 = 2`).
#[test]
fn cheat_x_two() {
    assert!(refused(C4, case(f(0), f(2), f(0))));
}

/// F-4: `passed2 = 2` from two bits (`passed = x = 1`).
#[test]
fn cheat_passed2_two() {
    assert!(refused(C4, case(f(1), f(1), f(1))));
}

/// ZAP-34: the `CREATOR` counts with ZAP-28's key chain, pinned (estimates ≈ 8.8 k and ≈ 15.3 k); both on the 2^14
/// domain (circuit 4 crosses 2^13: a recorded cost, not a stop).
#[test]
fn gate_count_creator() {
    assert_eq!(withdraw::num_gates(C4).unwrap(), 8_784);
    assert_eq!(withdraw::num_gates(C6).unwrap(), 15_318);
    let (pub_, _, _) = case(f(0), f(0), f(0));
    for v in [C4, C6] {
        assert_eq!(
            withdraw::build(v, &pub_, None)
                .unwrap()
                .0
                .eval_domain_size()
                .unwrap(),
            16_384
        );
    }
}
