// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0036's fixtures and ZAP-0073's strict entry: the `+ r` aliases (`aliasNullifier`, `aliasPermNext`,
//! `aliasCpEval`), each shown live (the reference that reduces mod `r` accepts it, the canonical check refuses it); the
//! per-element G1 fixtures; the proof lengths; `verify_strict` on the ragequit circuits, each refusal at its own named
//! check. Proofs over an INSECURE seeded test SRS (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::sync::OnceLock;
use zether_pool::circuit::deposit::{self, DepositPublic, DepositWit};
use zether_pool::circuit::ragequit::{self, RagequitPublic, RagequitWit};
use zether_pool::circuit::withdraw::{self, Variant, WithdrawPublic};
use zether_pool::forged::{self, Alias};
use zether_pool::keys::preprocess_id;
use zether_pool::note::{ak, ivk, leaf, nf_creator, nf_lineage, owner, pair_right};
use zether_pool::plonk::{
    self, g1_from_bytes, preprocess, PointCheck, ProvingKey, Srs, VerifyingKey,
};
use zether_pool::strict::{proof_len, verify_bytes, verify_strict, Check, VerifyError};

const V: u64 = 1_000;
const POOL_ID: u64 = 0x9001;

fn f(x: u64) -> Fr {
    Fr::from(x)
}

fn srs() -> &'static Srs {
    static S: OnceLock<Srs> = OnceLock::new();
    S.get_or_init(|| {
        PlonkKzgSnark::<Bls12_381>::universal_setup_for_testing(
            4_096 + 3,
            &mut ChaCha20Rng::seed_from_u64(1),
        )
        .unwrap()
    })
}

/// The ragequit keys (16, 17) and the deposit's (18), made once by the key generator (each bound to its `circuitId`).
fn keys(id: u8) -> &'static (ProvingKey, VerifyingKey) {
    static K: [OnceLock<(ProvingKey, VerifyingKey)>; 3] = [const { OnceLock::new() }; 3];
    K[id as usize - 16].get_or_init(|| {
        let (pk, vk, _) = preprocess_id(srs(), id).unwrap();
        (pk, vk)
    })
}

/// An honest ragequit of circuit 16 (`LINEAGE`) or 17 (`CREATOR`): its public inputs and witness.
fn ragequit_case(creator: bool) -> (RagequitPublic, RagequitWit) {
    let (ask, nk, d, rho, label) = (f(0xa5c), f(0x5eed), f(0xd1), f(7), f(0x1abe1));
    let a = owner(ivk(ak(ask), nk), d);
    let pool_id = f(POOL_ID);
    let nf = if creator {
        nf_creator(rho, 2, pool_id)
    } else {
        nf_lineage(nk, 2, pool_id)
    };
    let p = RagequitPublic {
        leaf: leaf(V, label, pair_right(false, a, rho)),
        index: f(2),
        label,
        v: f(V),
        nf,
        pool_id,
        ctx: f(0xc0_7e47),
    };
    (
        p,
        RagequitWit {
            ask,
            nk,
            d,
            rho,
            a,
            passed: false,
        },
    )
}

fn words(x: &[Fr]) -> Vec<u8> {
    x.iter().flat_map(plonk::fr_bytes).collect()
}

/// An honest ragequit proof of `id` in bytes, with its statement's bytes.
fn honest(id: u8) -> (Vec<u8>, Vec<u8>) {
    let (p, w) = ragequit_case(id == 17);
    let c = ragequit::build(id == 17, &p, Some(w)).unwrap();
    let proof = plonk::prove(&keys(id).0, &c).unwrap();
    (words(&p.inputs()), proof.to_bytes())
}

/// An alias fixture on the ragequit 16.
fn alias16(a: Alias) -> forged::Fixture {
    let (p, w) = ragequit_case(false);
    let c = ragequit::build(false, &p, Some(w)).unwrap();
    forged::alias(&keys(16).0, &c, &[], a, [5; 32]).unwrap()
}

/// `aliasCpEval` on the deposit (its one column).
fn alias_cp_eval() -> forged::Fixture {
    let (label, p) = (f(0x1abe1), f(0x9a1));
    let pub_ = DepositPublic {
        leaf: leaf(V, label, p),
        label,
        ctx: f(0xc0_7e47),
    };
    let (c, cm) = deposit::build(&pub_, Some(DepositWit { v: V, p })).unwrap();
    forged::alias(&keys(18).0, &c, &[cm], Alias::CpEval(0), [6; 32]).unwrap()
}

/// Each alias is accepted by the reference verifier, which reduces mod `r`, and refused with the canonical check on;
/// the word at its place is the value plus `r`.
#[test]
fn alias_fixtures_live() {
    let nf = ragequit_case(false).0.nf;
    for (name, x, id) in [
        ("aliasNullifier", alias16(Alias::Public(4)), 16),
        ("aliasPermNext", alias16(Alias::PermNext), 16),
        ("aliasCpEval", alias_cp_eval(), 18),
    ] {
        let vk = &keys(id).1;
        assert_eq!(
            verify_bytes(vk, &x.stmt, &x.ccp, &x.proof, false),
            Ok(()),
            "{name}: not live"
        );
        assert_eq!(
            verify_bytes(vk, &x.stmt, &x.ccp, &x.proof, true),
            Err(Check::Scalar),
            "{name}: canonical"
        );
    }
    let x = alias16(Alias::Public(4));
    assert_eq!(
        x.stmt[4 * 32..5 * 32],
        forged::plus_r(&nf),
        "aliasNullifier: nf + r"
    );
    // the same residue, another encoding
    assert_eq!(Fr::from_be_bytes_mod_order(&x.stmt[4 * 32..5 * 32]), nf);
    assert_ne!(x.stmt[4 * 32..5 * 32], plonk::fr_bytes(&nf));
}

/// Each point fixture decodes to its stated defect; the valid one decodes.
#[test]
fn point_fixtures_shapes() {
    let (_, proof) = honest(16);
    let valid: [u8; 128] = proof[..128].try_into().unwrap();
    let p = forged::points(&g1_from_bytes(&valid).unwrap());
    assert_eq!(p.valid, valid);
    assert!(g1_from_bytes(&p.valid).is_ok());
    assert_eq!(g1_from_bytes(&p.off_curve), Err(PointCheck::Curve));
    assert_eq!(g1_from_bytes(&p.off_subgroup), Err(PointCheck::Subgroup));
    assert_eq!(g1_from_bytes(&p.coord_ge_p), Err(PointCheck::Encoding));
    assert_eq!(g1_from_bytes(&p.identity), Err(PointCheck::Identity));
}

/// ZAP-0070's lengths per circuit (1,984 + 32 per committed value) and a ragequit proof's own; another length refused.
#[test]
fn lengths() {
    let var = |id: u8| Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    };
    for id in 0..16u8 {
        let (_, cm) = withdraw::build(var(id), &WithdrawPublic::default(), None).unwrap();
        let want = [1_984, 2_016, 2_048][(id & 8 != 0) as usize + (id & 1) as usize];
        assert_eq!(proof_len(cm.len()), want, "circuit {id}");
    }
    assert_eq!(proof_len(1), 2_016, "the deposit");
    let (stmt, proof) = honest(16);
    assert_eq!(proof.len(), 1_984);
    let vk = &keys(16).1;
    for len in [proof.len() - 32, proof.len() + 32, proof.len() - 1] {
        let mut b = proof.clone();
        b.resize(len, 0);
        assert_eq!(
            verify_bytes(vk, &stmt, &[], &b, true),
            Err(Check::Length),
            "{len} bytes"
        );
    }
    // a statement of the wrong length (review Z-31, Fable A-10 (a))
    for len in [stmt.len() - 32, stmt.len() + 32, stmt.len() - 1] {
        let mut s = stmt.clone();
        s.resize(len, 0);
        assert_eq!(
            verify_bytes(vk, &s, &[], &proof, true),
            Err(Check::Length),
            "a {len}-byte statement"
        );
    }
}

fn strict(id: u8, stmt: &[u8], proof: &[u8]) -> Result<(), VerifyError> {
    verify_strict(&keys(id).1, id, stmt, proof)
}

/// `verify_strict` on 16 and 17: the controls accepted; each byte check refuses at its own name, never downstream.
#[test]
fn strict_refuses_fixtures() {
    for id in [16u8, 17] {
        let (stmt, proof) = honest(id);
        assert_eq!(
            strict(id, &stmt, &proof),
            Ok(()),
            "{id}: the honest ragequit"
        );
        assert_eq!(
            strict(id, &stmt, &proof[..1_952]),
            Err(VerifyError::BadProof(Check::Length)),
            "{id}: length"
        );
        // every commitment and opening proof, each defect in its place
        for k in 0..13 {
            let at = k * 128..(k + 1) * 128;
            let p = forged::points(&g1_from_bytes(proof[at.clone()].try_into().unwrap()).unwrap());
            for (pt, check) in [
                (p.valid, None),
                (p.off_curve, Some(Check::Curve)),
                (p.off_subgroup, Some(Check::Subgroup)),
                (p.coord_ge_p, Some(Check::Encoding)),
                (p.identity, Some(Check::Identity)),
            ] {
                let mut b = proof.clone();
                b[at.clone()].copy_from_slice(&pt);
                let want = check.map_or(Ok(()), |c| Err(VerifyError::BadProof(c)));
                assert_eq!(strict(id, &stmt, &b), want, "{id}: point {k}, {check:?}");
            }
        }
        // the reference's own refusal: a public input changed
        let mut s2 = stmt.clone();
        s2[31] ^= 1;
        assert_eq!(
            strict(id, &s2, &proof),
            Err(VerifyError::BadProof(Check::Verify)),
            "{id}: verify"
        );
    }
    for a in [Alias::Public(4), Alias::PermNext] {
        let x = alias16(a);
        assert_eq!(
            strict(16, &x.stmt, &x.proof),
            Err(VerifyError::BadProof(Check::Scalar)),
            "{a:?}"
        );
    }
    let (stmt, proof) = honest(16);
    for other in [0u8, 1, 9, 15, 18, 19] {
        assert_eq!(
            verify_strict(&keys(16).1, other, &stmt, &proof),
            Err(VerifyError::UnsupportedCircuit),
            "circuit {other}"
        );
    }
}

/// Review Z-1: the strict entry binds the `circuitId` it is asked for to the key it is given: the honest 16 and 17
/// pairs accepted, each crossed (an honest proof with the other ragequit's key, the same key made outside the key
/// generator) refused before any byte check.
#[test]
fn strict_binds_circuit_to_key() {
    for (id, other) in [(16u8, 17u8), (17, 16)] {
        let (stmt, proof) = honest(other);
        assert_eq!(
            strict(other, &stmt, &proof),
            Ok(()),
            "{other}: the matching key"
        );
        assert_eq!(
            verify_strict(&keys(other).1, id, &stmt, &proof),
            Err(VerifyError::KeyMismatch),
            "key {other} accepted as circuit {id}"
        );
    }
    // the same key made outside the key generator: no circuitId
    let c = ragequit::build(true, &RagequitPublic::default(), None).unwrap();
    let (_, bare) = preprocess(srs(), &c, &[]).unwrap();
    let (stmt, proof) = honest(17);
    assert_eq!(
        verify_strict(&bare, 17, &stmt, &proof),
        Err(VerifyError::KeyMismatch),
        "a key of no circuitId accepted as circuit 17"
    );
}
