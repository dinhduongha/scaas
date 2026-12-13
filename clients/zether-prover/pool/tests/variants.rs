// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0064, ZAP-0040, ZAP-0034, ZAP-0073: the 16 withdraw variants. One positive per `circuitId` 0–15 (prove + verify, the
//! proof's length by its committed values); every cheat parameterized over the `circuitId`s it applies to
//! (`circuitId = 8·hidden + 4·ragequitMode + 2·association + auditorLink`, ZAP-0009; Codex S-15, Fable FZ-6), each
//! meeting every other constraint and refused at every one of its circuits (a failure names the circuits that
//! accepted it); the 16 gate counts pinned with ZAP-0034's stop above 2^14. The committed-wire cheats prove under the
//! honest key and verify; the others are refused by the circuit's satisfiability. Proofs over an INSECURE seeded test
//! SRS (feature `test-hooks`).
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
    ak, assoc_leaf, ivk, nf_creator, nf_lineage, owner, rho_next, wmemo, wmemo_recover,
};
use zether_pool::plonk::{preprocess, prove_committed, verify, ProvingKey, Srs, VerifyingKey};
use zether_pool::poseidon::{hash2, perm, tag};
use zether_pool::tree::Tree;

const W: u64 = 600;
const FEE: u64 = 15;
const V: u64 = 1_000;
const POOL_ID: u64 = 0x9001;

fn var(id: u8) -> Variant {
    Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    }
}

/// The `circuitId`s 0–15 a cheat applies to.
fn ids(keep: impl Fn(Variant) -> bool) -> Vec<u8> {
    (0..16).filter(|&id| keep(var(id))).collect()
}

const ALL: fn(Variant) -> bool = |_| true;
const HIDDEN: fn(Variant) -> bool = |v| v.hidden;
const LINKED: fn(Variant) -> bool = |v| v.link;
const LINEAGE: fn(Variant) -> bool = |v| !v.creator;
const HIDDEN_LINEAGE: fn(Variant) -> bool = |v| v.hidden && !v.creator;
const CREATOR: fn(Variant) -> bool = |v| v.creator;
const ASSOCIATION: fn(Variant) -> bool = |v| v.association;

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
    perm([sel(b, Fr::from(tag::PAIR), Fr::from(tag::PASSED)), x, y])[1]
}

/// `hash2(LEAF, hash2(PAIR, v, label), p)` over a field `v` (a cheat's change may be `≥ 2^64`).
fn leaf_f(v: Fr, label: Fr, p: Fr) -> Fr {
    hash2(tag::LEAF, hash2(tag::PAIR, v, label), p)
}

/// ZAP-0028's address `hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)`.
fn addr(ask: Fr, nk: Fr, d: Fr) -> Fr {
    owner(ivk(ak(ask), nk), d)
}

/// One assignment of variant `v`: its public inputs, witness and cheat, the note's right pair `p` and the change
/// leaf's `p2`.
#[derive(Clone)]
struct Case {
    v: Variant,
    pub_: WithdrawPublic,
    wit: WithdrawWit,
    cheat: Cheat,
    p: Fr,
    p2: Fr,
}

/// A note of 1,000 at index 2 of a 5-leaf tree, owned through the key chain `(ask, nk, d)`, withdraw 600, fee 15
/// (change 385), its label's association leaf at index 1. Under `CREATOR` the flags `passed`, `x` (field words: a
/// cheat sets a non-bit) and the tag flag of the note's leaf, every public value as ZAP-0033 computes it: `owner2 = x ?
/// a2 : a`, `passed2 = passed + x`, `ρ′ = passed ? hash2(RHO, ρ, 0) : ρ′_free`; under `LINEAGE` the flags are
/// ignored. `wMemo` keyed by the nullifier's secret and the change leaf.
fn case_flags(id: u8, passed: Fr, x: Fr, leaf_passed: Fr) -> Case {
    let v = var(id);
    let (ask, d, nk, rho, rho2, rho2_free, label) =
        (f(0xa5c), f(0xd1), f(0x5eed), f(7), f(8), f(9), f(0x1abe1));
    let a = addr(ask, nk, d);
    let a2 = addr(f(0x9a7ee), f(0x9a7ef), f(0xd2));
    let p = if v.creator {
        pair_t(leaf_passed, a, rho)
    } else {
        pair_t(f(0), a, rho)
    };
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            leaf_f(Fr::from(V), label, p)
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
    let p2 = if v.creator {
        pair_t(
            passed + x,
            sel(x, a, a2),
            sel(passed, rho2_free, rho_next(rho)),
        )
    } else {
        pair_t(f(0), a, rho2)
    };
    let pool_id = Fr::from(POOL_ID);
    let wit = WithdrawWit {
        v: V,
        w: W,
        label,
        ask,
        d,
        nk,
        rho,
        rho2,
        path: t.path(2).unwrap().0,
        index: 2,
        asp_path: at.path(1).unwrap().0,
        asp_index: 1,
        passed: passed == Fr::one(),
        x: x == Fr::one(),
        a2,
        rho2_free,
    };
    let cheat = if v.creator {
        Cheat {
            passed: Some(passed),
            x: Some(x),
            tag_passed: Some(leaf_passed),
            ..Cheat::default()
        }
    } else {
        Cheat::default()
    };
    let mut c = Case {
        v,
        pub_: WithdrawPublic {
            root: t.root(),
            nf: if v.creator {
                nf_creator(rho, 2, pool_id)
            } else {
                nf_lineage(nk, 2, pool_id)
            },
            change_leaf: leaf_f(Fr::from(V - W - FEE), label, p2),
            w: Fr::from(W),
            wmemo: Fr::from(0u64),
            fee: Fr::from(FEE),
            ctx: Fr::from(0xc0_7e47u64),
            pool_id,
            asp_root: at.root(),
        },
        wit,
        cheat,
        p,
        p2,
    };
    c.remask();
    c
}

/// The honest case: `CREATOR` notes not passed on, kept (`passed = x = 0`).
fn case(id: u8) -> Case {
    case_flags(id, f(0), f(0), f(0))
}

impl Case {
    /// The nullifier's secret: `nk` (`LINEAGE`) or `ρ` (`CREATOR`).
    fn nsec(&self) -> Fr {
        if self.v.creator {
            self.wit.rho
        } else {
            self.wit.nk
        }
    }

    /// The amount `w` the relation uses: the public input, or the hidden witness (a cheat's value first).
    fn w(&self) -> Fr {
        if self.v.hidden {
            self.cheat.w.unwrap_or(Fr::from(self.wit.w))
        } else {
            self.pub_.w
        }
    }

    /// Set `w` in its place: the public input, or the hidden witness (a field word, through the cheat).
    fn set_w(&mut self, w: Fr) {
        if self.v.hidden {
            self.cheat.w = Some(w);
        } else {
            self.pub_.w = w;
        }
        self.remask();
    }

    /// `wMemo = w + hash2(WMEMO, nsec, changeLeaf)` over the current values.
    fn remask(&mut self) {
        self.pub_.wmemo = self.w() + hash2(tag::WMEMO, self.nsec(), self.pub_.change_leaf);
    }

    /// The nullifier over the current secret, position and pool.
    fn renf(&mut self) {
        self.pub_.nf = hash2(
            tag::NF,
            self.nsec(),
            f(2) + self.pub_.pool_id * Fr::from(1u64 << 32),
        );
        self.remask();
    }

    /// A change leaf of another value (the case's change pair kept), `wMemo` re-masked.
    fn set_change(&mut self, change: Fr) {
        self.pub_.change_leaf = leaf_f(change, self.wit.label, self.p2);
        self.remask();
    }

    /// `true` iff this assignment satisfies the relation (its committing gates left out).
    fn satisfied(&self) -> bool {
        withdraw::relation_satisfied(self.v, &self.pub_, self.wit.clone(), self.cheat)
    }
}

/// The cheat `name` is refused at every `circuitId` of `at` (`make` builds its assignment per id); a failure names
/// every circuit that accepted it.
fn refused_at(
    name: &str,
    at: fn(Variant) -> bool,
    make: impl Fn(u8) -> Case,
    accepts: impl Fn(&Case) -> bool,
) {
    let accepted: Vec<u8> = ids(at)
        .into_iter()
        .filter(|&id| accepts(&make(id)))
        .collect();
    assert!(accepted.is_empty(), "{name} accepted at {accepted:?}");
}

/// The relation's cheat `name`, refused by the circuit's satisfiability at every `circuitId` of `at`.
fn sat_refused(name: &str, at: fn(Variant) -> bool, make: impl Fn(u8) -> Case) {
    refused_at(name, at, make, Case::satisfied);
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

/// The keys of `circuitId` `id` from its witness-free circuit (the key generator's), made once.
fn keys(id: u8) -> &'static (ProvingKey, VerifyingKey) {
    static K: [OnceLock<(ProvingKey, VerifyingKey)>; 16] = [const { OnceLock::new() }; 16];
    K[id as usize].get_or_init(|| {
        let v = var(id);
        let (c, cm) = withdraw::build(v, &case(id).pub_, None).unwrap();
        let rows: Vec<u32> = cm.iter().map(|k| k.row).collect();
        preprocess(srs(), &c, &rows).unwrap()
    })
}

/// Prove under the honest key and verify; `Some(proof length)` iff it verifies.
fn proves(c: &Case) -> Option<usize> {
    let id = c.v.id().id();
    let (pk, vk) = keys(id);
    let (circ, cm) = withdraw::build_cheat(c.v, &c.pub_, c.wit.clone(), c.cheat).unwrap();
    assert_eq!(circ.public_input().unwrap(), c.pub_.inputs(c.v));
    let (p, o) = prove_committed(pk, &circ, &cm).ok()?;
    let ccp: Vec<_> = o.iter().map(|k| k.ccp).collect();
    verify(vk, &c.pub_.inputs(c.v), &ccp, &p).then(|| p.to_bytes().len())
}

/// Every `circuitId` 0–15 proves and verifies; its committed values are `w` (role 2) when hidden, then `label` (role
/// 3) with the link, so the proof is 1,984 B + 32 B per committed value (ZAP-0070).
#[test]
fn positive_every_variant() {
    for id in 0..16u8 {
        let c = case(id);
        let (_, cm) = withdraw::build(c.v, &c.pub_, Some(c.wit.clone())).unwrap();
        let mut roles = Vec::new();
        if c.v.hidden {
            roles.push((Fr::from(W), 2));
        }
        if c.v.link {
            roles.push((c.wit.label, 3));
        }
        assert_eq!(
            cm.iter().map(|k| (k.value, k.role)).collect::<Vec<_>>(),
            roles,
            "variant {id}"
        );
        assert!(c.satisfied(), "variant {id}");
        assert_eq!(proves(&c), Some(1_984 + 32 * roles.len()), "variant {id}");
    }
}

/// ZAP-0064's public order: `root, nf, changeLeaf, wMemo, fee, ctx, poolId`, then `aspRoot`; `wMemo` gives back `w` to
/// the nullifier's secret and the public change leaf.
#[test]
fn hidden_public_order_and_wmemo() {
    let c = case(10);
    let p = c.pub_;
    assert_eq!(
        p.inputs(c.v),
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
    assert_eq!(wmemo_recover(p.wmemo, c.wit.nk, p.change_leaf), Some(W));
    assert_eq!(p.wmemo, wmemo(W, c.wit.nk, p.change_leaf));
    let c = case(14);
    assert_eq!(
        wmemo_recover(c.pub_.wmemo, c.wit.rho, c.pub_.change_leaf),
        Some(W)
    );
}

// ---- the hidden circuits 8–15 ----

/// The committed `w` is not the `w` the circuit uses (the committing gate's wire is copy-constrained to it).
#[test]
fn cheat_committed_w_wire() {
    refused_at(
        "cheat_committed_w_wire",
        HIDDEN,
        |id| {
            let mut c = case(id);
            c.cheat.committed_w = Some(Fr::from(1u64 << 40));
            c
        },
        |c| proves(c).is_some(),
    );
}

/// `wMemo` masked with another secret than the nullifier's: the owner could not recover `w`, and a payee could cut
/// the creator's ragequit of the change.
#[test]
fn cheat_wmemo_nsec() {
    sat_refused("cheat_wmemo_nsec", HIDDEN, |id| {
        let mut c = case(id);
        let other = c.nsec() + Fr::one();
        c.pub_.wmemo = wmemo(W, other, c.pub_.change_leaf);
        c.cheat.wmemo_nsec = Some(other);
        c
    });
}

/// `wMemo` masked with another change leaf than the public one.
#[test]
fn cheat_wmemo_change_leaf() {
    sat_refused("cheat_wmemo_change_leaf", HIDDEN, |id| {
        let mut c = case(id);
        let other = c.pub_.change_leaf + Fr::one();
        c.pub_.wmemo = wmemo(W, c.nsec(), other);
        c.cheat.wmemo_leaf = Some(other);
        c
    });
}

/// `wMemo`'s `w` another than the relation's `w` (the committed wire kept; Fable FZ-4): the recipient would read a
/// payout other than the one committed and paid.
#[test]
fn cheat_wmemo_w() {
    sat_refused("cheat_wmemo_w", HIDDEN, |id| {
        let mut c = case(id);
        let shown = Fr::from(W + 100);
        c.pub_.wmemo = shown + hash2(tag::WMEMO, c.nsec(), c.pub_.change_leaf);
        c.cheat.wmemo_w = Some(shown);
        c
    });
}

/// At the hidden `LINEAGE` circuits: `wMemo`'s `nsec` another than the chain's `nk`.
#[test]
fn cheat_wmemo_nk() {
    sat_refused("cheat_wmemo_nk", HIDDEN_LINEAGE, |id| {
        let mut c = case(id);
        let other = f(0x0f1);
        c.pub_.wmemo = wmemo(W, other, c.pub_.change_leaf);
        c.cheat.wmemo_nsec = Some(other);
        c
    });
}

// ---- all 16 ----

/// `w = −1` (`≥ 2^64`; at 0–7 the public input given as a field element, not the contract's `uint64`; Codex T-10,
/// Fable F9-9): `change = v + 1 − fee` in range, a change worth more than the note.
#[test]
fn cheat_w_range() {
    sat_refused("cheat_w_range", ALL, |id| {
        let mut c = case(id);
        c.set_change(Fr::from(V + 1 - FEE));
        c.set_w(-Fr::one());
        c
    });
}

/// ZAP-0028 G1 (Codex L0 C-7, R-8): a complete witness with a wrong `ask` and the correct `ak` supplied on its own.
#[test]
fn cheat_h_ak() {
    sat_refused("cheat_h_ak", ALL, |id| {
        let mut c = case(id);
        c.cheat.ak = Some(ak(c.wit.ask));
        c.wit.ask = f(0xbad);
        c
    });
}

/// `o` a witness, not `hash2(IVK, ak, nk)`: a holder of the incoming key spends with his own `ask`, `nk`.
#[test]
fn cheat_h_ivk() {
    sat_refused("cheat_h_ivk", ALL, |id| {
        let mut c = case(id);
        c.cheat.ivk = Some(ivk(ak(c.wit.ask), c.wit.nk));
        c.wit.ask = f(0x1c0);
        c.wit.nk = f(0x1c1);
        c.renf();
        c
    });
}

/// `a ≠ hash2(OWNER, o, d)`: the victim's address over the payer's own `ask`, `nk`, `d`.
#[test]
fn cheat_h_owner() {
    sat_refused("cheat_h_owner", ALL, |id| {
        let mut c = case(id);
        c.cheat.owner = Some(addr(c.wit.ask, c.wit.nk, c.wit.d));
        c.wit.ask = f(0xa77ac4);
        c.wit.nk = f(0xa77ac5);
        c.wit.d = f(0xa77ac6);
        c.renf();
        c
    });
}

/// The Merkle membership: another root.
#[test]
fn cheat_root() {
    sat_refused("cheat_root", ALL, |id| {
        let mut c = case(id);
        c.pub_.root += Fr::one();
        c
    });
}

/// A level-0 path bit that is not a bit: a fake leaf `F` with `sib = L2 + L3 − F` reaches the real node, a note of
/// any value under the real root.
#[test]
fn cheat_path_bit_two() {
    sat_refused("cheat_path_bit_two", ALL, |id| {
        let mut c = case(id);
        let l2 = leaf_f(Fr::from(V), c.wit.label, c.p);
        let l3 = c.wit.path[0];
        c.wit.v = 1_000_000;
        let fake = leaf_f(Fr::from(c.wit.v), c.wit.label, c.p);
        let sib = l2 + l3 - fake;
        let b = (l2 - fake) / (sib - fake);
        c.wit.path[0] = sib;
        c.cheat.bit0 = Some(b);
        c.pub_.nf = hash2(
            tag::NF,
            c.nsec(),
            b + f(2) + c.pub_.pool_id * Fr::from(1u64 << 32),
        );
        c.set_change(Fr::from(1_000_000 - W - FEE));
        c
    });
}

/// A nullifier from an index not packed from the path bits.
#[test]
fn cheat_index_free() {
    sat_refused("cheat_index_free", ALL, |id| {
        let mut c = case(id);
        let i2 = f(3);
        c.pub_.nf = hash2(
            tag::NF,
            c.nsec(),
            i2 + c.pub_.pool_id * Fr::from(1u64 << 32),
        );
        c.cheat.index_nf = Some(i2);
        c
    });
}

/// A nullifier without `poolId`.
#[test]
fn cheat_nf_no_pool_id() {
    sat_refused("cheat_nf_no_pool_id", ALL, |id| {
        let mut c = case(id);
        c.pub_.nf = hash2(tag::NF, c.nsec(), f(2));
        c
    });
}

/// `w = v + 1`, `fee = 0`: change `r − 1 ≥ 2^64`.
#[test]
fn cheat_change_range() {
    sat_refused("cheat_change_range", ALL, |id| {
        let mut c = case(id);
        c.pub_.fee = f(0);
        c.set_change(-Fr::one());
        c.set_w(Fr::from(V + 1));
        c
    });
}

/// The change computed without the fee.
#[test]
fn cheat_fee_not_in_change() {
    sat_refused("cheat_fee_not_in_change", ALL, |id| {
        let mut c = case(id);
        c.set_change(Fr::from(V - W));
        c
    });
}

/// The change leaf's value a free wire, not the range-checked `change`.
#[test]
fn cheat_change_value() {
    sat_refused("cheat_change_value", ALL, |id| {
        let mut c = case(id);
        let more = Fr::from(V - W - FEE + 1_000);
        c.set_change(more);
        c.cheat.change_value = Some(more);
        c
    });
}

/// The change leaf's `label` another than the note's.
#[test]
fn cheat_change_label() {
    sat_refused("cheat_change_label", ALL, |id| {
        let mut c = case(id);
        let other = c.wit.label + Fr::one();
        c.pub_.change_leaf = leaf_f(Fr::from(V - W - FEE), other, c.p2);
        c.remask();
        c.cheat.change_label = Some(other);
        c
    });
}

/// The equation's `v` another than the leaf's: a note of 1,000 spent as one of 2,000.
#[test]
fn cheat_note_v() {
    sat_refused("cheat_note_v", ALL, |id| {
        let mut c = case(id);
        c.set_change(Fr::from(2_000 - W - FEE));
        c.cheat.note_v = Some(Fr::from(2_000u64));
        c
    });
}

/// `fee = −5` outside `[0, 2^64)`, `change = 405` in range.
#[test]
fn cheat_fee_range() {
    sat_refused("cheat_fee_range", ALL, |id| {
        let mut c = case(id);
        c.pub_.fee = f(-5);
        c.set_change(Fr::from(V - W + 5));
        c
    });
}

// ---- the linked circuits (odd `circuitId`) ----

/// The committed `label` (the auditor link's) is not the note's label.
#[test]
fn cheat_committed_label_wire() {
    refused_at(
        "cheat_committed_label_wire",
        LINKED,
        |id| {
            let mut c = case(id);
            c.cheat.committed_label = Some(c.wit.label + Fr::one());
            c
        },
        |c| proves(c).is_some(),
    );
}

// ---- the `LINEAGE` circuits 0–3, 8–11 ----

/// The nullifier's `nk` another than the chain's (at the hidden ones `wMemo` keyed by the same `nk`, one wire).
#[test]
fn cheat_h_nf_nk() {
    sat_refused("cheat_h_nf_nk", LINEAGE, |id| {
        let mut c = case(id);
        let other = f(0x0f0);
        c.pub_.nf = nf_lineage(other, 2, c.pub_.pool_id);
        c.pub_.wmemo = wmemo(W, other, c.pub_.change_leaf);
        c.cheat.nf_nk = Some(other);
        c
    });
}

/// E-2: the change note keeps the spender's `a`.
#[test]
fn cheat_change_owner() {
    sat_refused("cheat_change_owner", LINEAGE, |id| {
        let mut c = case(id);
        let other = addr(f(0xbeef), f(0xbef0), f(0xbef1));
        c.pub_.change_leaf = leaf_f(
            Fr::from(V - W - FEE),
            c.wit.label,
            pair_t(f(0), other, c.wit.rho2),
        );
        c.remask();
        c.cheat.owner2 = Some(other);
        c
    });
}

// ---- the association circuits ----

/// The association path proves another label's leaf than the note's.
#[test]
fn cheat_assoc_label() {
    sat_refused("cheat_assoc_label", ASSOCIATION, |id| {
        let mut c = case(id);
        let other = c.wit.label + Fr::one();
        let mut at = Tree::new();
        at.insert(Fr::from(200u64)).unwrap();
        at.insert(assoc_leaf(other)).unwrap();
        c.wit.asp_path = at.path(1).unwrap().0;
        c.pub_.asp_root = at.root();
        c.cheat.assoc_label = Some(other);
        c
    });
}

/// The association path reaches another root than the public `aspRoot`.
#[test]
fn cheat_assoc_root() {
    sat_refused("cheat_assoc_root", ASSOCIATION, |id| {
        let mut c = case(id);
        c.pub_.asp_root += Fr::one();
        c
    });
}

// ---- the `CREATOR` circuits 4–7, 12–15 (ZAP-0033) ----

/// Z-3: a passed-on note passed again (`x = passed = 1`, `passed2 = 2`).
#[test]
fn cheat_x_times_passed() {
    sat_refused("x = passed = 1", CREATOR, |id| {
        case_flags(id, f(1), f(1), f(1))
    });
    sat_refused("passed = 1, x = -1", CREATOR, |id| {
        case_flags(id, f(1), f(-1), f(1))
    });
}

/// A passed-on note's change with a free `ρ′`.
#[test]
fn cheat_rho_next() {
    sat_refused("cheat_rho_next", CREATOR, |id| {
        let mut c = case_flags(id, f(1), f(0), f(1));
        let a = addr(c.wit.ask, c.wit.nk, c.wit.d);
        c.pub_.change_leaf = leaf_f(
            Fr::from(V - W - FEE),
            c.wit.label,
            pair_t(f(1), a, c.wit.rho2_free),
        );
        c.remask();
        c
    });
}

/// At `x = 0` the change keeps the spender's `a`: a change note for `a2` is refused.
#[test]
fn cheat_owner2_at_x0() {
    sat_refused("cheat_owner2_at_x0", CREATOR, |id| {
        let mut c = case(id);
        c.pub_.change_leaf = leaf_f(
            Fr::from(V - W - FEE),
            c.wit.label,
            pair_t(f(0), c.wit.a2, c.wit.rho2_free),
        );
        c.remask();
        c
    });
}

/// F-4: the spent note's `T(passed)` is a select on the `passed` wire (controller call 21).
#[test]
fn cheat_tag_select() {
    sat_refused("cheat_tag_select", CREATOR, |id| {
        case_flags(id, f(0), f(1), f(1))
    });
}

/// Codex W-13: the change leaf's `T(passed2)` is a select on the `passed2` wire.
#[test]
fn cheat_tag_flag_detached() {
    sat_refused("cheat_tag_flag_detached", CREATOR, |id| {
        let mut c = case_flags(id, f(0), f(1), f(0));
        c.pub_.change_leaf = leaf_f(
            Fr::from(V - W - FEE),
            c.wit.label,
            pair_t(f(0), c.wit.a2, c.wit.rho2_free),
        );
        c.remask();
        c.cheat.tag_passed2 = Some(f(0));
        c
    });
}

/// Under `CREATOR` the nullifier is from `ρ`: one from `nk` is refused (at the hidden ones `wMemo` keyed by the same
/// `nk`, the nullifier's secret being one wire).
#[test]
fn cheat_nf_from_nk() {
    sat_refused("cheat_nf_from_nk", CREATOR, |id| {
        let mut c = case(id);
        c.pub_.nf = nf_lineage(c.wit.nk, 2, c.pub_.pool_id);
        c.pub_.wmemo = wmemo(W, c.wit.nk, c.pub_.change_leaf);
        c
    });
}

/// F-4: `passed = 2` (`x = 0`, `passed2 = 2`).
#[test]
fn cheat_passed_two() {
    sat_refused("cheat_passed_two", CREATOR, |id| {
        case_flags(id, f(2), f(0), f(2))
    });
}

/// F-4: `x = 2` (`passed = 0`, `passed2 = 2`).
#[test]
fn cheat_x_two() {
    sat_refused("cheat_x_two", CREATOR, |id| {
        case_flags(id, f(0), f(2), f(0))
    });
}

/// F-4: `passed2 = 2` from two bits (`passed = x = 1`).
#[test]
fn cheat_passed2_two() {
    sat_refused("cheat_passed2_two", CREATOR, |id| {
        case_flags(id, f(1), f(1), f(1))
    });
}

/// ZAP-0034: the 16 withdraw counts and domains, pinned; a domain over 2^14 stops the build for the owner. Measured: the
/// base (0) 8,578 with ZAP-0028's key chain (+392 over the 8,186 before it); the auditor link's committing gate +1;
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
        let (c, _) = withdraw::build(v, &case(id).pub_, None).unwrap();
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
