// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0031, ZAP-0033: the ragequit circuits 16 (`LINEAGE`) and 17 (`CREATOR`): the positives (P4's plain prover, the
//! verifier), the nullifier equal to the note's withdraw `nf`, one cheat per binding, each meeting every other
//! constraint and refused by the relation (and freed by its mutant), and the counts pinned. Proofs over an INSECURE
//! seeded test SRS (feature `test-hooks`).
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::One;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use jf_relation::{Arithmetization, Circuit};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zether_pool::circuit::ragequit::{self, Cheat, RagequitPublic, RagequitWit};
use zether_pool::circuit::CircuitId;
use zether_pool::note::{ak, ivk, leaf, nf_creator, nf_lineage, owner, pair_right};
use zether_pool::plonk::{preprocess, prove, verify};
use zether_pool::poseidon::{hash2, perm, tag};

const V: u64 = 1_000;
const INDEX: u32 = 2;
const POOL_ID: u64 = 0x9001;

fn f(x: i64) -> Fr {
    if x < 0 {
        -Fr::from(x.unsigned_abs())
    } else {
        Fr::from(x as u64)
    }
}

/// `hash2(T(b), x, y)` with `T(b)` the select of `PAIR` and `PASSED` over any `b`.
fn pair_t(b: Fr, x: Fr, y: Fr) -> Fr {
    let (t0, t1) = (Fr::from(tag::PAIR), Fr::from(tag::PASSED));
    perm([t0 + b * (t1 - t0), x, y])[1]
}

fn leaf_f(v: Fr, label: Fr, p: Fr) -> Fr {
    hash2(tag::LEAF, hash2(tag::PAIR, v, label), p)
}

/// One note of 1,000 at index 2 under a pool id ≠ 0: `LINEAGE` owned through the key chain, `CREATOR` passed on
/// (`passed`).
fn example(creator: bool, passed: i64) -> (RagequitPublic, RagequitWit, Cheat) {
    let (ask, nk, d, rho, label) = (f(0xa5c), f(0x5eed), f(0xd1), f(7), f(0x1abe1));
    let a = owner(ivk(ak(ask), nk), d);
    let pool_id = Fr::from(POOL_ID);
    let (p, nf) = if creator {
        (pair_t(f(passed), a, rho), nf_creator(rho, INDEX, pool_id))
    } else {
        (pair_right(false, a, rho), nf_lineage(nk, INDEX, pool_id))
    };
    let pub_ = RagequitPublic {
        leaf: leaf_f(Fr::from(V), label, p),
        index: Fr::from(INDEX),
        label,
        v: Fr::from(V),
        nf,
        pool_id,
        ctx: f(0xc0_7e47),
    };
    let wit = RagequitWit {
        ask,
        nk,
        d,
        rho,
        a,
        passed: passed == 1,
    };
    let cheat = Cheat {
        passed: creator.then_some(f(passed)),
        ..Cheat::default()
    };
    (pub_, wit, cheat)
}

fn sat(creator: bool, (pub_, wit, cheat): (RagequitPublic, RagequitWit, Cheat)) -> bool {
    ragequit::satisfied_cheat(creator, &pub_, wit, cheat)
}

/// Refused at circuit 16 and at 17.
fn refused_both(make: impl Fn(bool) -> (RagequitPublic, RagequitWit, Cheat)) -> bool {
    !sat(false, make(false)) && !sat(true, make(true))
}

fn prove_verify(creator: bool, passed: i64) {
    let (pub_, wit, _) = example(creator, passed);
    let c0 = ragequit::build(creator, &pub_, None).unwrap();
    let srs = PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
        c0.srs_size().unwrap(),
        &mut ChaCha20Rng::seed_from_u64(1),
    )
    .unwrap();
    let (pk, vk) = preprocess(&srs, &c0, &[]).unwrap();
    let c = ragequit::build(creator, &pub_, Some(wit)).unwrap();
    assert_eq!(c.public_input().unwrap(), pub_.inputs());
    let p = prove(&pk, &c).unwrap();
    assert!(verify(&vk, &pub_.inputs(), &[], &p));
    assert_eq!(p.to_bytes().len(), 1_984);
    let mut bad = pub_;
    bad.v += Fr::one();
    assert!(!verify(&vk, &bad.inputs(), &[], &p));
}

#[test]
fn positive_16() {
    prove_verify(false, 0);
}

/// Both values of `passed`.
#[test]
fn positive_17() {
    prove_verify(true, 0);
    prove_verify(true, 1);
}

/// ZAP-0031: the public order `leaf, index, label, v, nf, poolId, ctx`; ZAP-0009's ids 16 and 17.
#[test]
fn public_input_order() {
    let (p, _, _) = example(false, 0);
    assert_eq!(
        p.inputs(),
        vec![p.leaf, p.index, p.label, p.v, p.nf, p.pool_id, p.ctx]
    );
    assert_eq!(CircuitId::Ragequit { creator: false }.id(), 16);
    assert_eq!(CircuitId::Ragequit { creator: true }.id(), 17);
}

/// The ragequit's `nf` is the note's withdraw `nf` (one note, one nullifier: whichever lands first wins), under both
/// modes.
#[test]
fn same_nf_as_withdraw() {
    let (p, w, _) = example(false, 0);
    assert_eq!(p.nf, nf_lineage(w.nk, INDEX, p.pool_id));
    assert_eq!(p.leaf, leaf(V, p.label, pair_right(false, w.a, w.rho)));
    let (p, w, _) = example(true, 1);
    assert_eq!(p.nf, nf_creator(w.rho, INDEX, p.pool_id));
    assert_eq!(p.leaf, leaf(V, p.label, pair_right(true, w.a, w.rho)));
}

/// Another note's leaf than the one opened.
#[test]
fn cheat_rq_leaf() {
    assert!(refused_both(|cr| {
        let (mut p, w, c) = example(cr, 1);
        p.leaf += Fr::one();
        (p, w, c)
    }));
}

/// The public `v` above the leaf's (2,000 out of a note of 1,000).
#[test]
fn cheat_rq_v() {
    assert!(refused_both(|cr| {
        let (mut p, w, mut c) = example(cr, 1);
        c.leaf_v = Some(p.v);
        p.v = Fr::from(2 * V);
        (p, w, c)
    }));
}

/// The nullifier from another index than the public one: one note would have a fresh nullifier per index.
#[test]
fn cheat_rq_index() {
    assert!(refused_both(|cr| {
        let (mut p, w, mut c) = example(cr, 1);
        let i2 = f(3);
        let nsec = if cr { w.rho } else { w.nk };
        p.nf = hash2(tag::NF, nsec, i2 + p.pool_id * Fr::from(1u64 << 32));
        c.index_nf = Some(i2);
        (p, w, c)
    }));
}

/// The leaf's `label` another than the public `label` (Fable FZ-4).
#[test]
fn cheat_rq_label() {
    assert!(refused_both(|cr| {
        let (mut p, w, mut c) = example(cr, 1);
        c.leaf_label = Some(p.label);
        p.label += Fr::one();
        (p, w, c)
    }));
}

/// The nullifier without `poolId`, at a `poolId ≠ 0`.
#[test]
fn cheat_rq_pool_id() {
    assert!(refused_both(|cr| {
        let (mut p, w, c) = example(cr, 1);
        let nsec = if cr { w.rho } else { w.nk };
        p.nf = hash2(tag::NF, nsec, Fr::from(INDEX));
        (p, w, c)
    }));
}

/// ZAP-0031's key chain at 16 (controller call 124): a complete witness with a wrong `ask` and the correct `ak`.
#[test]
fn cheat_rq_ak() {
    let (p, mut w, mut c) = example(false, 0);
    c.ak = Some(ak(w.ask));
    w.ask = f(0xbad);
    assert!(!sat(false, (p, w, c)));
}

/// `o` a witness: a holder of the incoming key ragequits with his own `ask`, `nk` (another nullifier).
#[test]
fn cheat_rq_ivk() {
    let (mut p, mut w, mut c) = example(false, 0);
    c.ivk = Some(ivk(ak(w.ask), w.nk));
    w.ask = f(0x1c0);
    w.nk = f(0x1c1);
    p.nf = nf_lineage(w.nk, INDEX, p.pool_id);
    assert!(!sat(false, (p, w, c)));
}

/// `a ≠ hash2(OWNER, o, d)`: the victim's address over the payer's own keys.
#[test]
fn cheat_rq_owner() {
    let (mut p, mut w, mut c) = example(false, 0);
    c.owner = Some(w.a);
    w.ask = f(0xa77ac4);
    w.nk = f(0xa77ac5);
    w.d = f(0xa77ac6);
    p.nf = nf_lineage(w.nk, INDEX, p.pool_id);
    assert!(!sat(false, (p, w, c)));
}

/// The nullifier's `nk` another than the chain's.
#[test]
fn cheat_rq_nf_nk() {
    let (mut p, w, mut c) = example(false, 0);
    let other = f(0x0f0);
    p.nf = nf_lineage(other, INDEX, p.pool_id);
    c.nf_nk = Some(other);
    assert!(!sat(false, (p, w, c)));
}

/// At 17 (the one ragequit with the `passed` witness; Codex AC-10): `passed = 2`, its leaf in the tree.
#[test]
fn cheat_rq_passed_two() {
    assert!(!sat(true, example(true, 2)));
}

/// At 17: the nullifier's secret another than the leaf's `ρ`.
#[test]
fn cheat_rq_nf_rho() {
    let (mut p, w, mut c) = example(true, 1);
    let other = f(0x0f2);
    p.nf = nf_creator(other, INDEX, p.pool_id);
    c.nf_rho = Some(other);
    assert!(!sat(true, (p, w, c)));
}

/// The honest assignments satisfy the relation (the cheats' control).
#[test]
fn honest_satisfied() {
    assert!(sat(false, example(false, 0)));
    assert!(sat(true, example(true, 0)));
    assert!(sat(true, example(true, 1)));
}

/// ZAP-0034: the ragequit counts, pinned. 16: 1,384 measured (7 `hash2` with the key chain; estimate ≈ 1.4 k), domain
/// 2^11; 17: 799 measured (4 `hash2`, the select and the flag), domain 2^10.
#[test]
fn gate_counts_ragequit() {
    assert_eq!(ragequit::num_gates(false), 1_384);
    assert_eq!(ragequit::num_gates(true), 799);
    let (p, _, _) = example(false, 0);
    assert_eq!(
        ragequit::build(false, &p, None)
            .unwrap()
            .eval_domain_size()
            .unwrap(),
        2_048
    );
    assert_eq!(
        ragequit::build(true, &p, None)
            .unwrap()
            .eval_domain_size()
            .unwrap(),
        1_024
    );
}

/// zether-pool L3 Task 18: the ragequits' byte entry (ZAP-0074: `ua-rs` and this crate exchange bytes only). At a seed it
/// gives the circuit's own seeded proof byte for byte (circuits 16 and 17, both values of `passed`); the product entry's
/// proof passes the strict entry (ZAP-0073). Refused, each beside that control: a `circuitId` that is no ragequit (a
/// withdraw's, under its own key), the key of the other ragequit, a key of this circuit pinned to no `circuitId`, the
/// public words one short, a word `≥ r`, a witness the relation refuses.
#[test]
fn byte_entry() {
    use zether_pool::plonk::{fr_bytes, prove_seeded};
    use zether_pool::sigma::{prove_ragequit_bytes, prove_ragequit_bytes_seeded, RagequitWitBytes};
    use zether_pool::strict::verify_strict;
    let srs = zether_pool::setup::Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED)
        .srs()
        .unwrap();
    let key = |id| zether_pool::keys::preprocess_id(&srs, id).unwrap();
    let (w0, _, _) = key(0);
    for (creator, passed) in [(false, 0), (true, 0), (true, 1)] {
        let id = 16 + u8::from(creator);
        let (pk, vk, _) = key(id);
        let (p, w, _) = example(creator, passed);
        let public: Vec<u8> = p.inputs().iter().flat_map(fr_bytes).collect();
        let wb = RagequitWitBytes {
            ask: fr_bytes(&w.ask),
            nk: fr_bytes(&w.nk),
            d: fr_bytes(&w.d),
            rho: fr_bytes(&w.rho),
            a: fr_bytes(&w.a),
            passed: w.passed,
        };
        let c = ragequit::build(creator, &p, Some(w)).unwrap();
        let want = prove_seeded(&pk, &c, &[], [7; 32]).unwrap().0.to_bytes();
        assert_eq!(
            prove_ragequit_bytes_seeded(&pk, id, &public, &wb, [7; 32]).unwrap(),
            want,
            "circuit {id}, passed {passed}: the seeded proof"
        );
        // two product proofs of one key, statement and witness share no commitment and no evaluation of a blinded polynomial
        let [proof, other] = [(); 2].map(|()| prove_ragequit_bytes(&pk, id, &public, &wb).unwrap());
        for (i, (a, b)) in proof.chunks(128).zip(other.chunks(128)).enumerate() {
            assert_ne!(
                a, b,
                "circuit {id}, passed {passed}: the product proof draws its own seed: part {i}"
            );
        }
        for p in [&proof, &other] {
            assert_eq!(verify_strict(&vk, id, &public, p), Ok(()));
        }
        assert!(
            prove_ragequit_bytes(&w0, 0, &public, &wb).is_err(),
            "circuit 0 under its own key"
        );
        let (other, _, _) = key(33 - id);
        assert!(
            prove_ragequit_bytes(&other, id, &public, &wb).is_err(),
            "the key of circuit {}",
            33 - id
        );
        let c0 = ragequit::build(creator, &p, None).unwrap();
        let (unpinned, _) = preprocess(&srs, &c0, &[]).unwrap();
        assert!(
            prove_ragequit_bytes(&unpinned, id, &public, &wb).is_err(),
            "a key of this circuit pinned to no circuitId"
        );
        assert!(
            prove_ragequit_bytes(&pk, id, &public[..6 * 32], &wb).is_err(),
            "six words"
        );
        let mut big = public.clone();
        big[6 * 32..].fill(0xff);
        assert!(prove_ragequit_bytes(&pk, id, &big, &wb).is_err(), "ctx ≥ r");
        let mut off = public.clone();
        off[3 * 32 + 31] ^= 1;
        assert!(
            prove_ragequit_bytes(&pk, id, &off, &wb).is_err(),
            "a value the witness does not open"
        );
    }
}
