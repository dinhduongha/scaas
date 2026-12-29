// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0068, ZAP-0070, ZAP-0038 conditions 4 and 5: the Σ links, the opening PoKs, their
//! transcripts and P1's consuming entries (the deposit, the committing withdraws). Every digest a test compares is
//! encoded here from the contract spec's type strings (ZAP-0085) and the domain of §5, never through the crate's encoder
//! (decision 6). Proofs over an INSECURE seeded test SRS (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, One, PrimeField, UniformRand, Zero};
use jf_plonk::proof_system::{PlonkKzgSnark, UniversalSNARK};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::sync::OnceLock;
use zether_pool::circuit::deposit::{self, DepositPublic, DepositWit};
use zether_pool::circuit::ragequit::{self, RagequitPublic, RagequitWit};
use zether_pool::circuit::withdraw::{self, Variant, WithdrawPublic, WithdrawWit};
use zether_pool::keys::preprocess_id;
use zether_pool::note::{ak, ivk, leaf, nf_lineage, owner, pair_right};
use zether_pool::plonk::{
    self, fr_bytes, g1_bytes, preprocess, KeyEdit, ProvingKey, Srs, VerifyingKey,
};
use zether_pool::sigma::{
    self, challenge_nonzero, prove_deposit, prove_deposit_traced, prove_withdraw,
    prove_withdraw_traced, verify_deposit, verify_deposit_skipping, verify_pok, verify_withdraw,
    verify_withdraw_skipping, DepositProof, DepositStmt, Domain, Forge, Link, OpeningPok,
    SigmaError, Skip, Trace, WithdrawProof, WithdrawStmt,
};
use zether_pool::tree::Tree;

const V: u64 = 1_000;
const W: u64 = 600;
const FEE: u64 = 15;
const POOL_ID: u64 = 0x9001;

fn f(x: u64) -> Fr {
    Fr::from(x)
}

fn g() -> G1Affine {
    G1Affine::generator()
}

fn mul(p: G1Affine, x: Fr) -> G1Affine {
    (p * x).into_affine()
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn u256(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// `x ≥ r` as a 32-byte big-endian word.
fn ge_r(x: &[u8; 32]) -> bool {
    fr_bytes(&Fr::from_be_bytes_mod_order(x)) != *x
}

fn reduce(x: &[u8; 32]) -> Fr {
    Fr::from_be_bytes_mod_order(x)
}

fn var(id: u8) -> Variant {
    Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    }
}

fn domain() -> Domain {
    Domain {
        chain_uid: [0x24; 32],
        chain_id: 22_779,
        token: [0x5f; 20],
    }
}

fn h_pool() -> G1Affine {
    mul(g(), f(0x4a11))
}

fn y_rcpt() -> G1Affine {
    mul(g(), f(0x7ecf))
}

fn y_a() -> G1Affine {
    mul(g(), f(0xa0d1))
}

// ---- the test's own encoders (ZAP-0070, ZAP-0085, §5's domain; decision 6) ----

fn domain_separator(d: &Domain) -> [u8; 32] {
    let mut token = [0u8; 32];
    token[12..].copy_from_slice(&d.token);
    keccak(
        &[
            keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
            keccak(b"SCaaS ZetherToken"),
            keccak(b"1"),
            u256(d.chain_id),
            token,
            d.chain_uid,
        ]
        .concat(),
    )
}

fn typed(d: &Domain, struct_hash: [u8; 32]) -> [u8; 32] {
    keccak(&[&[0x19u8, 0x01][..], &domain_separator(d), &struct_hash].concat())
}

/// `keccak256(abi.encode(cA, dA, cCp))`, zero when the link is off.
fn link_hash(out: &WithdrawProof) -> [u8; 32] {
    out.link.as_ref().map_or([0; 32], |l| {
        keccak(&[g1_bytes(&l.c_a), g1_bytes(&l.d_a), g1_bytes(&l.ccp)].concat())
    })
}

/// ZAP-0019 (public amount) or ZAP-0061 (hidden) over the statement's fields and the call's final points.
fn digest_of(v: Variant, s: &WithdrawStmt, out: &WithdrawProof) -> [u8; 32] {
    let p = &out.public;
    let (root, asp, nf, cl) = (
        fr_bytes(&p.root),
        fr_bytes(&if v.association {
            p.asp_root
        } else {
            Fr::zero()
        }),
        fr_bytes(&p.nf),
        fr_bytes(&p.change_leaf),
    );
    if v.hidden {
        let tw = keccak(b"ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)");
        let th = keccak(
            &[
                tw,
                s.domain.chain_uid,
                root,
                asp,
                nf,
                cl,
                s.recipient,
                fr_bytes(&p.wmemo),
                s.relayer,
                u256(s.fee),
                u256(s.valid_until),
            ]
            .concat(),
        );
        let c = out.credit.as_ref().expect("a hidden withdraw's credit");
        let credit_hash = keccak(
            &[c.0.c_w, c.0.d_w, c.0.c_wa, c.0.d_wa, c.0.ccp_w]
                .iter()
                .flat_map(g1_bytes)
                .collect::<Vec<_>>(),
        );
        let tc = keccak(b"ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)");
        typed(
            &s.domain,
            keccak(&[tc, th, credit_hash, s.delivery_hash, link_hash(out)].concat()),
        )
    } else {
        let tw = keccak(b"ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)");
        let amount = p.w.into_bigint().0[0];
        let th = keccak(
            &[
                tw,
                s.domain.chain_uid,
                root,
                asp,
                nf,
                cl,
                u256(s.leg as u64),
                s.recipient,
                u256(amount),
                s.relayer,
                u256(s.fee),
                u256(s.valid_until),
            ]
            .concat(),
        );
        let tc = keccak(b"ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)");
        typed(
            &s.domain,
            keccak(&[tc, th, s.delivery_hash, link_hash(out)].concat()),
        )
    }
}

// ---- keys, notes, statements ----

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

/// The keys of `circuitId` `id` (withdraw 0–15, ragequit 16, deposit 18), made once by the key generator (each bound
/// to its `circuitId`).
fn keys(id: u8) -> &'static (ProvingKey, VerifyingKey) {
    static K: [OnceLock<(ProvingKey, VerifyingKey)>; 19] = [const { OnceLock::new() }; 19];
    K[id as usize].get_or_init(|| {
        let (pk, vk, _) = preprocess_id(srs(), id).unwrap();
        (pk, vk)
    })
}

/// A `LINEAGE` note of 1,000 with `label`, at index 2 of a 5-leaf tree; withdraw `w` (field `w` of the witness).
fn note(label: Fr, w: u64) -> WithdrawWit {
    let (ask, d, nk, rho, rho2) = (f(0xa5c), f(0xd1), f(0x5eed), f(7), f(8));
    let a = owner(ivk(ak(ask), nk), d);
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            leaf(V, label, pair_right(false, a, rho))
        } else {
            f(100 + i)
        })
        .unwrap();
    }
    WithdrawWit {
        v: V,
        w,
        label,
        ask,
        d,
        nk,
        rho,
        rho2,
        path: t.path(2).unwrap().0,
        index: 2,
        ..WithdrawWit::default()
    }
}

fn label0() -> Fr {
    f(0x1abe1)
}

fn wstmt(valid_until: u64) -> WithdrawStmt {
    WithdrawStmt {
        domain: domain(),
        pool_id: f(POOL_ID),
        leg: 2,
        recipient: ua_of(&y_rcpt()),
        relayer: [0x22; 32],
        fee: FEE,
        valid_until,
        delivery_hash: [0; 32],
        y_rcpt: y_rcpt(),
        y_a: Some(y_a()),
        key_epoch: 3,
        credit_copy: true,
    }
}

fn withdraw_seeded(
    id: u8,
    s: &WithdrawStmt,
    wit: WithdrawWit,
    seed: u8,
    forge: Forge,
) -> (WithdrawProof, Trace) {
    prove_withdraw_traced(&keys(id).0, var(id), s, wit, Some([seed; 32]), forge).unwrap()
}

/// A seeded withdraw call whose digest is `≥ r` (the first seed from 0 that gives one).
fn withdraw_digest_ge_r(id: u8) -> (WithdrawStmt, WithdrawProof, Trace) {
    let s = wstmt(1_000_000);
    (0u8..)
        .map(|seed| withdraw_seeded(id, &s, note(label0(), W), seed, Forge::default()))
        .find(|(o, _)| ge_r(&o.digest))
        .map(|(o, t)| (s, o, t))
        .unwrap()
}

const X_S: u64 = 0x5_0005;

fn dstmt(digest: [u8; 32], v: u64) -> DepositStmt {
    let s = f(X_S);
    DepositStmt {
        domain: domain(),
        digest,
        h_pool: h_pool(),
        c_out: (g() * f(v) + h_pool() * s).into_affine(),
        d_out: mul(g(), s),
        label: label0(),
        depositor: [0x33; 32],
        entry_ref: [0x44; 32],
    }
}

fn dwit(v: u64) -> DepositWit {
    DepositWit { v, p: f(0x9a1) }
}

fn deposit_seeded(st: &DepositStmt, v: u64, seed: u8, forge: Forge) -> (DepositProof, Trace) {
    prove_deposit_traced(&keys(18).0, st, dwit(v), f(X_S), Some([seed; 32]), forge).unwrap()
}

/// The deposit digest `D ≥ r` of the tests (a fixed test word at L0, decision 6).
const D: [u8; 32] = [0xd5; 32];

// ---- transcripts ----

/// zether.md §5's transcript, written here: `init = keccak(<init string>)`, `absorb` = `keccak(st ‖ 0x00 ‖
/// u8(len label) ‖ label ‖ u32be(len data) ‖ data)`, `challenge("e")` = `keccak(st ‖ 0x01 ‖ 0x01 ‖ "e")`.
fn replay(init: &str, absorbs: &[(&'static str, Vec<u8>)]) -> Vec<[u8; 32]> {
    let mut st = keccak(init.as_bytes());
    let mut out = vec![];
    for (label, data) in absorbs {
        let mut b = st.to_vec();
        b.push(0);
        b.push(label.len() as u8);
        b.extend(label.as_bytes());
        b.extend((data.len() as u32).to_be_bytes());
        b.extend(data);
        st = keccak(&b);
        out.push(st);
    }
    st = keccak(&[&st[..], &[1, 1], b"e"].concat());
    out.push(st);
    out
}

/// ZAP-0070's absorb order per transcript.
const ORDER: [(&str, &[&str]); 4] = [
    (
        "SCAAS-ZETHER-POOL-SIGMA-V1",
        &[
            "chainUid",
            "chainid",
            "token",
            "stmt",
            "G",
            "H_pool",
            "B1",
            "B2",
            "B3",
            "C_out",
            "D_out",
            "cCp",
            "leaf",
            "label",
            "depositor",
            "entryRef",
            "a1",
            "a2",
        ],
    ),
    (
        "SCAAS-ZETHER-POOL-AUDIT-V1",
        &[
            "chainUid", "chainid", "token", "stmt", "G", "Y_a", "keyEpoch", "B1", "B2", "B3", "cA",
            "dA", "cCp", "a1", "a2", "a3",
        ],
    ),
    (
        "SCAAS-ZETHER-POOL-CREDIT-V1",
        &[
            "chainUid",
            "chainid",
            "token",
            "stmt",
            "G",
            "Y_rcpt",
            "recipient",
            "Y_a",
            "keyEpoch",
            "B1",
            "B2",
            "B3",
            "cW",
            "dW",
            "cWa",
            "dWa",
            "cCpW",
            "a1",
            "a2",
            "a3",
            "a4",
            "a5",
        ],
    ),
    (
        "SCAAS-ZETHER-POOL-OPENING-V1",
        &[
            "chainUid", "chainid", "token", "stmt", "role", "proof", "B1", "B2", "B3", "cCp", "a",
        ],
    ),
];

/// The pinned state after the four header absorbs (`chainUid`, `chainid`, `token`, `stmt = D`) per init string
/// (a KAT: the init strings and the header encodings).
const HEADER_STATES: [&str; 4] = [
    "cc2595b582859e7b04c25bef5f3cbb66bf78a4c743117a30b4c0868e0a8ba383",
    "ce645468e1def5edd171d637b2e5b38c189c234429233b5a12a39b08cb9140b8",
    "6753e124d673841cedc267790e4b34dc0197e59290027548b94c237e9e0c941f",
    "4a66e7087ed960174462c53d768a050e1df863963d15eb7635b48b8e07a8de53",
];

fn absorbed<'a>(t: &'a Trace, init: &str, label: &str) -> Vec<&'a [u8]> {
    t.transcripts
        .iter()
        .filter(|r| r.init == init)
        .map(|r| {
            r.absorbs
                .iter()
                .find(|(l, _)| *l == label)
                .unwrap()
                .1
                .as_slice()
        })
        .collect()
}

/// Every state of every transcript, replayed by this file's own implementation; the labels in ZAP-0070's order; the
/// header state pinned.
#[test]
fn st_after_every_absorb() {
    let (dp, dt) = deposit_seeded(&dstmt(D, V), V, 1, Forge::default());
    let (_, _, wt) = withdraw_digest_ge_r(9);
    let mut seen = HashMap::new();
    for r in dt.transcripts.iter().chain(&wt.transcripts) {
        assert_eq!(replay(r.init, &r.absorbs), r.states, "{} states", r.init);
        let (_, order) = ORDER.iter().find(|(i, _)| *i == r.init).unwrap();
        let labels: Vec<&str> = r.absorbs.iter().map(|(l, _)| *l).collect();
        assert_eq!(&labels, order, "{} order", r.init);
        *seen.entry(r.init).or_insert(0) += 1;
    }
    assert_eq!(seen.len(), 4, "every transcript: {seen:?}");
    // the header encodings: bytes32, u256be, addr20, the digest's 32 bytes
    let d = domain();
    let r = &dt.transcripts[0];
    assert_eq!(r.absorbs[0].1, d.chain_uid);
    assert_eq!(r.absorbs[1].1, u256(d.chain_id));
    assert_eq!(r.absorbs[2].1, d.token);
    assert_eq!(r.absorbs[3].1, D);
    let pok = dt
        .transcripts
        .iter()
        .find(|r| r.init == ORDER[3].0)
        .unwrap();
    assert_eq!(pok.absorbs[4].1, [1u8], "role byte");
    assert_eq!(
        pok.absorbs[5].1,
        keccak(&dp.proof.to_bytes()),
        "proof digest"
    );
    assert_eq!(
        sigma::header_states(&d, &D).map(hex::encode),
        HEADER_STATES,
        "the crate's header states"
    );
    let header: Vec<_> = r.absorbs[..4].to_vec();
    for ((init, _), pin) in ORDER.iter().zip(HEADER_STATES) {
        assert_eq!(
            hex::encode(replay(init, &header)[3]),
            pin,
            "{init} header state"
        );
    }
}

// ---- per-equation negatives (Fable FZ-5) and condition 4 (Codex AA-1, AB-1) ----

fn skip_eq(link: Link, n: u8) -> Skip {
    Skip {
        eq: Some((link, n)),
        ..Skip::default()
    }
}

fn skip_sigma() -> Skip {
    Skip {
        sigma: true,
        ..Skip::default()
    }
}

/// Deposit equation 1 (`C_out`): `C_out` of `v′`, the circuit and `cCp` on `v`.
#[test]
fn deposit_wrong_v() {
    let st = dstmt(D, V + 1);
    let (o, _) = deposit_seeded(&st, V, 2, Forge::default());
    let vk = &keys(18).1;
    assert_eq!(verify_deposit(vk, &st, &o), Err(SigmaError::BadSigma));
    assert_eq!(
        verify_deposit_skipping(vk, &st, &o, skip_eq(Link::Deposit, 1)),
        Ok(())
    );
}

fn wneg(id: u8, forge: Forge, link: Link, n: u8, err: SigmaError) {
    let s = wstmt(77);
    let (o, _) = withdraw_seeded(id, &s, note(label0(), W), 3, forge);
    assert_eq!(
        digest_of(var(id), &s, &o),
        o.digest,
        "the digest of the final points"
    );
    let vk = &keys(id).1;
    assert_eq!(verify_withdraw(vk, var(id), &s, &o), Err(err));
    assert_eq!(
        verify_withdraw_skipping(vk, var(id), &s, &o, skip_eq(link, n)),
        Ok(())
    );
}

/// Credit equation 1 (`cW`): `cW` of `w′`.
#[test]
fn credit_wrong_w() {
    let forge = Forge {
        c_w: Some(f(W + 1)),
        ..Forge::default()
    };
    wneg(8, forge, Link::Credit, 1, SigmaError::BadCreditSigma);
}

/// Credit equation 2 (`dW`): `dW = s′·G`.
#[test]
fn credit_wrong_s() {
    let forge = Forge {
        d_w: Some(f(5)),
        ..Forge::default()
    };
    wneg(8, forge, Link::Credit, 2, SigmaError::BadCreditSigma);
}

/// Credit equation 3 (`cWa`): the auditor copy of `w′`.
#[test]
fn credit_copy_wrong_w() {
    let forge = Forge {
        c_wa: Some(f(W + 1)),
        ..Forge::default()
    };
    wneg(8, forge, Link::Credit, 3, SigmaError::BadCreditSigma);
}

/// Credit equation 4 (`dWa`): `dWa = t_w′·G`.
#[test]
fn credit_copy_wrong_t() {
    let forge = Forge {
        d_wa: Some(f(5)),
        ..Forge::default()
    };
    wneg(8, forge, Link::Credit, 4, SigmaError::BadCreditSigma);
}

/// Auditor equation 1 (`cA`): the ciphertext of `label′`.
#[test]
fn audit_wrong_label() {
    let forge = Forge {
        c_a: Some(f(0xbad)),
        ..Forge::default()
    };
    wneg(1, forge, Link::Auditor, 1, SigmaError::BadAuditorLink);
}

/// Auditor equation 2 (`dA`): `dA = t′·G`.
#[test]
fn audit_wrong_t() {
    let forge = Forge {
        d_a: Some(f(5)),
        ..Forge::default()
    };
    wneg(1, forge, Link::Auditor, 2, SigmaError::BadAuditorLink);
}

/// Condition 4, the deposit: the circuit, `cCp` and its PoK on `v′`, `C_out` and the Σ on `v`.
#[test]
fn cp_value_mismatch_deposit() {
    let st = dstmt(D, V);
    let forge = Forge {
        sigma_value: Some(f(V)),
        ..Forge::default()
    };
    let (o, _) = deposit_seeded(&st, V + 7, 4, forge);
    let vk = &keys(18).1;
    assert_eq!(verify_deposit(vk, &st, &o), Err(SigmaError::BadSigma));
    assert_eq!(
        verify_deposit_skipping(vk, &st, &o, skip_eq(Link::Deposit, 2)),
        Ok(())
    );
    assert_eq!(verify_deposit_skipping(vk, &st, &o, skip_sigma()), Ok(()));
}

/// Condition 4, the credit (circuit 8): the circuit, `cCpW` and its PoK on `w′`, the credit and its Σ on `w`; the
/// digest recomputed here from the final row before the verdicts.
#[test]
fn cp_value_mismatch_credit() {
    let s = wstmt(78);
    let forge = Forge {
        sigma_value: Some(f(W)),
        ..Forge::default()
    };
    let (o, _) = withdraw_seeded(8, &s, note(label0(), W - 9), 5, forge);
    assert_eq!(
        digest_of(var(8), &s, &o),
        o.digest,
        "the digest of the final row"
    );
    let vk = &keys(8).1;
    assert_eq!(
        verify_withdraw(vk, var(8), &s, &o),
        Err(SigmaError::BadCreditSigma)
    );
    assert_eq!(
        verify_withdraw_skipping(vk, var(8), &s, &o, skip_eq(Link::Credit, 5)),
        Ok(())
    );
    assert_eq!(
        verify_withdraw_skipping(vk, var(8), &s, &o, skip_sigma()),
        Ok(())
    );
}

/// Condition 4, the auditor link (circuit 1): the note, `cCp` and its PoK on `label′`, `cA` and the Σ on `label`.
#[test]
fn cp_value_mismatch_auditor() {
    let s = wstmt(79);
    let forge = Forge {
        sigma_value: Some(label0()),
        ..Forge::default()
    };
    let (o, _) = withdraw_seeded(1, &s, note(f(0x1abe2), W), 6, forge);
    assert_eq!(
        digest_of(var(1), &s, &o),
        o.digest,
        "the digest of the final row"
    );
    let vk = &keys(1).1;
    assert_eq!(
        verify_withdraw(vk, var(1), &s, &o),
        Err(SigmaError::BadAuditorLink)
    );
    assert_eq!(
        verify_withdraw_skipping(vk, var(1), &s, &o, skip_eq(Link::Auditor, 3)),
        Ok(())
    );
    assert_eq!(
        verify_withdraw_skipping(vk, var(1), &s, &o, skip_sigma()),
        Ok(())
    );
}

/// Conditions 2 and 4, the span restriction (circuit 1, `forgedCpOnPublicRow`): the committed column also carries `δ`
/// on `nf`'s public row and the public `nf` is shifted by `−δ`: the PLONK reference alone accepts, the full reference
/// with the PoK and the Σ both dropped accepts, the full reference refuses. Its `ctx` is the digest of its own final
/// row (the shifted `nf`, the link points), recomputed here before the verdicts.
#[test]
fn cp_out_of_span() {
    let s = wstmt(80);
    let delta = f(0xde17a);
    let forge = Forge {
        cp_on_nf: Some(delta),
        ..Forge::default()
    };
    let (o, _) = withdraw_seeded(1, &s, note(label0(), W), 7, forge);
    let honest = nf_lineage(f(0x5eed), 2, f(POOL_ID));
    assert_eq!(o.public.nf, honest - delta, "the public nf shifted");
    assert_eq!(
        digest_of(var(1), &s, &o),
        o.digest,
        "the digest of the final row"
    );
    let vk = &keys(1).1;
    let link = o.link.as_ref().unwrap();
    let mut public = o.public;
    public.ctx = reduce(&o.digest);
    assert!(
        plonk::verify(vk, &public.inputs(var(1)), &[link.ccp], &o.proof),
        "PLONK alone"
    );
    let both = Skip {
        sigma: true,
        pok: true,
        ..Skip::default()
    };
    assert_eq!(
        verify_withdraw_skipping(vk, var(1), &s, &o, both),
        Ok(()),
        "PoK and Σ dropped"
    );
    assert!(
        verify_withdraw(vk, var(1), &s, &o).is_err(),
        "forgedCpOnPublicRow accepted"
    );
}

// ---- the opening PoK (ZAP-0067) ----

/// A PoK for another `cCp`, role byte, proof's bytes or entry's digest, a scalar `≥ r` and a garbage PoK: refused;
/// the honest one accepted.
#[test]
fn pok_negatives() {
    let st = dstmt(D, V);
    let (o, _) = deposit_seeded(&st, V, 8, Forge::default());
    let (o2, _) = deposit_seeded(&st, V, 9, Forge::default());
    let b = &keys(18).1.cp_bases()[0];
    let pb = o.proof.to_bytes();
    let pok = &o.sigma.pok;
    let ok = |dg: &[u8; 32], role: u8, proof: &[u8], ccp: G1Affine, p: &OpeningPok| {
        verify_pok(&st.domain, dg, role, proof, b, ccp, p).is_ok()
    };
    assert!(ok(&D, 1, &pb, o.ccp, pok), "the honest PoK");
    assert!(!ok(&D, 1, &pb, o2.ccp, pok), "another cCp accepted");
    assert!(!ok(&D, 2, &pb, o.ccp, pok), "another role accepted");
    assert!(
        !ok(&D, 1, &o2.proof.to_bytes(), o.ccp, pok),
        "another proof accepted"
    );
    assert!(
        !ok(&[0xd6; 32], 1, &pb, o.ccp, pok),
        "another entry's digest accepted"
    );
    // a scalar ≥ r: zV + r, a 32-byte word
    let mut bytes = pok.to_bytes();
    let mut z = pok.z_v.into_bigint();
    z.add_with_carry(&Fr::MODULUS);
    bytes[128..160].copy_from_slice(&z.to_bytes_be());
    assert_eq!(
        OpeningPok::from_bytes(&bytes),
        Err(SigmaError::BadOpeningPok),
        "a scalar ≥ r"
    );
    assert_eq!(OpeningPok::from_bytes(&pok.to_bytes()).as_ref(), Ok(pok));
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let garbage = OpeningPok {
        a: mul(g(), Fr::rand(&mut rng)),
        z_v: Fr::rand(&mut rng),
        z_r0: Fr::rand(&mut rng),
        z_r1: Fr::rand(&mut rng),
    };
    assert!(!ok(&D, 1, &pb, o.ccp, &garbage), "a garbage PoK accepted");
}

// ---- P1's entries ----

/// ZAP-0068 by role and coordinate: two fresh calls per entry with the same inputs (a withdraw's own digest from its
/// own points), the draws of both: no value twice; each PoK's `a` ≠ its link's commitment-side point.
#[test]
fn nonce_log_no_repeat() {
    let st = dstmt(D, V);
    let s = wstmt(81);
    let mut draws = vec![];
    for _ in 0..2 {
        let (o, t) =
            prove_deposit_traced(&keys(18).0, &st, dwit(V), f(X_S), None, Forge::default())
                .unwrap();
        assert_ne!(o.sigma.pok.a, o.sigma.a2, "deposit pok.a = a2");
        draws.extend(t.draws);
        let (o, t) = prove_withdraw_traced(
            &keys(9).0,
            var(9),
            &s,
            note(label0(), W),
            None,
            Forge::default(),
        )
        .unwrap();
        let (c, l) = (o.credit.as_ref().unwrap(), o.link.as_ref().unwrap());
        assert_ne!(c.1.pok.a, c.1.a[4], "credit pok.a = a5");
        assert_ne!(l.pok.a, l.a3, "auditor pok.a = a3");
        draws.extend(t.draws);
    }
    let coords = [
        "k_v", "k_u", "k_s", "k_t", "k_w", "k_l", "k_0", "k_1", "r_0", "r_1", "s", "t_w", "t",
    ];
    let mut by_value: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for d in &draws {
        assert!(
            coords.contains(&d.coord),
            "an unnamed coordinate {}",
            d.coord
        );
        by_value
            .entry(fr_bytes(&d.value))
            .or_default()
            .push(format!("{} role {} {}", d.link, d.role, d.coord));
    }
    let repeats: Vec<_> = by_value.values().filter(|v| v.len() > 1).collect();
    assert!(repeats.is_empty(), "a nonce repeated: {repeats:?}");
    for c in coords {
        assert!(draws.iter().any(|d| d.coord == c), "no draw of {c}");
    }
}

fn check_stmt_absorbs(t: &Trace, digest: &[u8; 32], inits: &[&str]) {
    for init in inits {
        let a = absorbed(t, init, "stmt");
        assert!(!a.is_empty(), "{init}: no transcript");
        for x in a {
            assert_eq!(x, digest, "{init}: the digest not absorbed unreduced");
        }
    }
}

/// P1's entry on a hidden withdraw with the auditor link (circuit 9), its digest `≥ r`: the ZAP-0061 digest from the
/// returned points equals the call's; both Σ transcripts and each opening PoK absorbed those 32 bytes; the PLONK
/// public input `ctx` is `digest mod r`; the full reference accepts.
#[test]
fn hidden_withdraw_linked() {
    let (s, o, t) = withdraw_digest_ge_r(9);
    assert!(ge_r(&o.digest));
    assert_eq!(digest_of(var(9), &s, &o), o.digest, "ZAP-61 digest");
    check_stmt_absorbs(&t, &o.digest, &[ORDER[1].0, ORDER[2].0, ORDER[3].0]);
    assert_eq!(absorbed(&t, ORDER[3].0, "role"), [&[2u8][..], &[3u8][..]]);
    assert_eq!(o.public.ctx, reduce(&o.digest), "ctx = digest mod r");
    assert_eq!(o.public.inputs(var(9))[5], o.public.ctx);
    assert_eq!(verify_withdraw(&keys(9).1, var(9), &s, &o), Ok(()));
}

/// The same on circuit 1 (a public-amount withdraw with the link), its digest ZAP-0019's.
#[test]
fn public_withdraw_linked() {
    let (s, o, t) = withdraw_digest_ge_r(1);
    assert_eq!(digest_of(var(1), &s, &o), o.digest, "ZAP-19 digest");
    assert!(o.credit.is_none());
    check_stmt_absorbs(&t, &o.digest, &[ORDER[1].0, ORDER[3].0]);
    assert_eq!(o.public.ctx, reduce(&o.digest));
    assert_eq!(o.public.w, f(W));
    assert_eq!(verify_withdraw(&keys(1).1, var(1), &s, &o), Ok(()));
}

/// P1's deposit entry with the transfer's own `C_out` opening and `D ≥ r`: the Σ verifies against that `C_out`; the
/// Σ and the PoK absorbed `D`'s 32 bytes; the PLONK public input `ctx` is `D mod r`.
#[test]
fn deposit_linked() {
    assert!(ge_r(&D));
    let st = dstmt(D, V);
    let (o, t) = deposit_seeded(&st, V, 10, Forge::default());
    check_stmt_absorbs(&t, &D, &[ORDER[0].0, ORDER[3].0]);
    assert_eq!(o.leaf, leaf(V, label0(), f(0x9a1)));
    let vk = &keys(18).1;
    assert!(plonk::verify(
        vk,
        &[o.leaf, label0(), reduce(&D)],
        &[o.ccp],
        &o.proof
    ));
    assert!(!plonk::verify(
        vk,
        &[o.leaf, label0(), reduce(&[0xd6; 32])],
        &[o.ccp],
        &o.proof
    ));
    assert_eq!(verify_deposit(vk, &st, &o), Ok(()));
}

/// Two PLONK proofs with no commitment in common: every wire, the permutation product, the quotient and the openings
/// blinded anew.
fn plonk_fresh(what: &str, a: &plonk::Proof, b: &plonk::Proof) {
    let (a, b) = (a.to_bytes(), b.to_bytes());
    for (i, (x, y)) in a[..13 * 128]
        .chunks(128)
        .zip(b[..13 * 128].chunks(128))
        .enumerate()
    {
        assert_ne!(x, y, "{what}: PLONK commitment {i} repeated");
    }
}

/// Two production calls with one input: every CP point differs by role (the deposit's `cCp`, `cCpW`, the label's
/// `cCp`), and so do the credit's and the link's points, every Σ and PoK nonce point and every PLONK commitment.
#[test]
fn calls_fresh_per_role() {
    let st = dstmt(D, V);
    let d: Vec<DepositProof> = (0..2)
        .map(|_| prove_deposit(&keys(18).0, &st, dwit(V), f(X_S)).unwrap())
        .collect();
    assert_ne!(d[0].ccp, d[1].ccp, "role 1 (v): cCp repeated");
    let (s0, s1) = (&d[0].sigma, &d[1].sigma);
    for (a, b, name) in [
        (s0.a1, s1.a1, "deposit a1"),
        (s0.a2, s1.a2, "deposit a2"),
        (s0.pok.a, s1.pok.a, "deposit pok.a"),
    ] {
        assert_ne!(a, b, "{name} repeated");
    }
    plonk_fresh("deposit", &d[0].proof, &d[1].proof);
    let s = wstmt(82);
    let w: Vec<WithdrawProof> = (0..2)
        .map(|_| prove_withdraw(&keys(9).0, var(9), &s, note(label0(), W)).unwrap())
        .collect();
    let (c0, c1) = (
        &w[0].credit.as_ref().unwrap().0,
        &w[1].credit.as_ref().unwrap().0,
    );
    let (l0, l1) = (w[0].link.as_ref().unwrap(), w[1].link.as_ref().unwrap());
    assert_ne!(c0.ccp_w, c1.ccp_w, "role 2 (w): cCpW repeated");
    assert_ne!(l0.ccp, l1.ccp, "role 3 (label): cCp repeated");
    for (a, b, name) in [
        (c0.c_w, c1.c_w, "cW"),
        (c0.d_w, c1.d_w, "dW"),
        (c0.c_wa, c1.c_wa, "cWa"),
        (c0.d_wa, c1.d_wa, "dWa"),
        (l0.c_a, l1.c_a, "cA"),
        (l0.d_a, l1.d_a, "dA"),
        (l0.a1, l1.a1, "link a1"),
        (l0.a2, l1.a2, "link a2"),
        (l0.a3, l1.a3, "link a3"),
        (l0.pok.a, l1.pok.a, "link pok.a"),
    ] {
        assert_ne!(a, b, "{name} repeated");
    }
    let sigma = |i: usize| w[i].credit.as_ref().unwrap().1;
    for (i, (a, b)) in sigma(0).a.iter().zip(&sigma(1).a).enumerate() {
        assert_ne!(a, b, "credit a{} repeated", i + 1);
    }
    assert_ne!(sigma(0).pok.a, sigma(1).pok.a, "credit pok.a repeated");
    plonk_fresh("circuit 9", &w[0].proof, &w[1].proof);
}

/// A withdraw without a committed value (circuit 0): its context is one digest for both calls, so its PLONK blinding is all
/// that is drawn, and two production proofs of it share no commitment.
#[test]
fn plain_withdraw_blinded_anew() {
    let s = wstmt(83);
    let [a, b] =
        [(); 2].map(|()| prove_withdraw(&keys(0).0, var(0), &s, note(label0(), W)).unwrap());
    assert_eq!((a.public, a.digest), (b.public, b.digest), "one statement");
    plonk_fresh("circuit 0", &a.proof, &b.proof);
}

/// A6's exercise: an honest proof of each spend kind accepted under its own statement and refused under that
/// statement with one field changed (a withdraw's recipient, fee, relayer, the digest encoded here; the ragequit's
/// `ctx`; the deposit's `D`).
#[test]
fn retarget_refused() {
    for id in [1u8, 8] {
        let s = wstmt(83);
        let o = prove_withdraw(&keys(id).0, var(id), &s, note(label0(), W)).unwrap();
        assert_eq!(
            digest_of(var(id), &s, &o),
            o.digest,
            "circuit {id}: the call's digest"
        );
        let vk = &keys(id).1;
        assert_eq!(
            verify_withdraw(vk, var(id), &s, &o),
            Ok(()),
            "circuit {id}: honest"
        );
        let changed = [
            WithdrawStmt {
                recipient: [0x12; 32],
                ..s
            },
            WithdrawStmt { fee: FEE + 1, ..s },
            WithdrawStmt {
                relayer: [0x23; 32],
                ..s
            },
        ];
        for (k, s2) in changed.iter().enumerate() {
            assert_ne!(digest_of(var(id), s2, &o), o.digest);
            assert!(
                verify_withdraw(vk, var(id), s2, &o).is_err(),
                "circuit {id}: field {k} retargeted"
            );
        }
    }
    // the ragequit (P4's plain prover), its ctx a test word
    let (ask, nk, d, rho) = (f(0xa5c), f(0x5eed), f(0xd1), f(7));
    let a = owner(ivk(ak(ask), nk), d);
    let rq = RagequitPublic {
        leaf: leaf(V, label0(), pair_right(false, a, rho)),
        index: f(2),
        label: label0(),
        v: f(V),
        nf: nf_lineage(nk, 2, f(POOL_ID)),
        pool_id: f(POOL_ID),
        ctx: f(0xc0_7e47),
    };
    let c = ragequit::build(
        false,
        &rq,
        Some(RagequitWit {
            ask,
            nk,
            d,
            rho,
            ..RagequitWit::default()
        }),
    )
    .unwrap();
    let (pk, vk) = keys(16);
    let p = plonk::prove(pk, &c).unwrap();
    assert!(plonk::verify(vk, &rq.inputs(), &[], &p), "ragequit honest");
    let rq2 = RagequitPublic {
        ctx: f(0xc0_7e48),
        ..rq
    };
    assert!(
        !plonk::verify(vk, &rq2.inputs(), &[], &p),
        "ragequit ctx retargeted"
    );
    // the deposit, D a test word
    let st = dstmt(D, V);
    let o = prove_deposit(&keys(18).0, &st, dwit(V), f(X_S)).unwrap();
    assert_eq!(verify_deposit(&keys(18).1, &st, &o), Ok(()));
    let st2 = DepositStmt {
        digest: [0xd6; 32],
        ..st
    };
    assert!(
        verify_deposit(&keys(18).1, &st2, &o).is_err(),
        "deposit D retargeted"
    );
}

fn bytes_of(o: &WithdrawProof) -> Vec<u8> {
    let (c, l) = (o.credit.as_ref().unwrap(), o.link.as_ref().unwrap());
    let mut b = o.proof.to_bytes();
    b.extend(o.digest);
    for p in [
        c.0.c_w, c.0.d_w, c.0.c_wa, c.0.d_wa, c.0.ccp_w, l.c_a, l.d_a, l.ccp, l.a1, l.a2, l.a3,
        l.pok.a,
    ]
    .iter()
    .chain(&c.1.a)
    .chain([&c.1.pok.a])
    {
        b.extend(g1_bytes(p));
    }
    for z in [
        c.1.z_w, c.1.z_s, c.1.z_t, c.1.z_r0, c.1.z_r1, l.z_l, l.z_t, l.z_r0, l.z_r1,
    ] {
        b.extend(fr_bytes(&z));
    }
    b.extend(c.1.pok.to_bytes());
    b.extend(l.pok.to_bytes());
    b
}

/// P6: two calls with one seed give byte-identical complete outputs; another seed differs.
#[test]
fn seeded_call_reproducible() {
    let s = wstmt(84);
    let a = withdraw_seeded(9, &s, note(label0(), W), 11, Forge::default()).0;
    let b = withdraw_seeded(9, &s, note(label0(), W), 11, Forge::default()).0;
    let c = withdraw_seeded(9, &s, note(label0(), W), 12, Forge::default()).0;
    assert_eq!(bytes_of(&a), bytes_of(&b), "one seed, two outputs");
    assert_ne!(bytes_of(&a), bytes_of(&c), "two seeds, one output");
    let d = || deposit_seeded(&dstmt(D, V), V, 11, Forge::default()).0;
    let (x, y) = (d(), d());
    assert_eq!(
        (x.ccp, x.sigma.pok.to_bytes(), x.proof.to_bytes()),
        (y.ccp, y.sigma.pok.to_bytes(), y.proof.to_bytes())
    );
}

/// The shared challenge check refuses a derived scalar of 0; a nonzero control passes.
#[test]
fn zero_challenge_refused() {
    assert_eq!(
        challenge_nonzero(Fr::zero()),
        Err(SigmaError::ZeroChallenge)
    );
    assert_eq!(challenge_nonzero(Fr::one()), Ok(Fr::one()));
    let _ = (sigma::INIT_SIGMA, G1Projective::zero());
}

/// Review Z-1 (Codex C-4): the committing entries bind the `circuitId` to the key: an honest hidden `LINEAGE` withdraw
/// (9) verified as the `CREATOR` variant (13, the same input and commitment counts) under its own key, and a key made
/// outside the key generator, are refused; the matching pairs accepted.
#[test]
fn entries_bind_circuit_to_key() {
    let s = wstmt(90);
    let (o, _) = withdraw_seeded(9, &s, note(label0(), W), 11, Forge::default());
    assert_eq!(
        verify_withdraw(&keys(9).1, var(9), &s, &o),
        Ok(()),
        "the matching key"
    );
    assert_eq!(
        verify_withdraw(&keys(9).1, var(13), &s, &o),
        Err(SigmaError::KeyMismatch),
        "key 9 accepted as circuit 13"
    );
    let (c, cm) = withdraw::build(var(9), &WithdrawPublic::default(), None).unwrap();
    let rows: Vec<u32> = cm.iter().map(|k| k.row).collect();
    let (_, bare) = preprocess(srs(), &c, &rows).unwrap();
    assert_eq!(
        verify_withdraw(&bare, var(9), &s, &o),
        Err(SigmaError::KeyMismatch),
        "a key of no circuitId accepted as circuit 9"
    );
    let st = dstmt(D, V);
    let (d, _) = deposit_seeded(&st, V, 12, Forge::default());
    let (c, cm) = deposit::build(&DepositPublic::default(), None).unwrap();
    let (_, bare18) = preprocess(srs(), &c, &[cm.row]).unwrap();
    assert_eq!(
        verify_deposit(&keys(18).1, &st, &d),
        Ok(()),
        "the deposit's key"
    );
    assert_eq!(
        verify_deposit(&bare18, &st, &d),
        Err(SigmaError::KeyMismatch),
        "a key of no circuitId accepted as the deposit's"
    );
    assert_eq!(
        prove_withdraw(&keys(13).0, var(9), &s, note(label0(), W)).err(),
        Some(SigmaError::KeyMismatch),
        "the prover took key 13 for circuit 9"
    );
}

/// Review Z-21 (Fable X-1, E-2): the unlinked public-amount withdraws (0, 2, 4, 6) through P1's entry: `ctx` is the
/// ZAP-0019 digest with no credit and no link (recomputed here by the test's own encoder), the call verifies, and a
/// relayer that re-prices or redirects the statement is refused.
#[test]
fn plain_withdraw_by_the_entry() {
    for id in [0u8, 2, 4, 6] {
        let mut wit = note(label0(), W);
        if var(id).association {
            let mut at = Tree::new();
            for i in 0..3u64 {
                at.insert(if i == 1 {
                    zether_pool::note::assoc_leaf(label0())
                } else {
                    f(200 + i)
                })
                .unwrap();
            }
            wit.asp_path = at.path(1).unwrap().0;
            wit.asp_index = 1;
        }
        let s = wstmt(91);
        let (o, _) = withdraw_seeded(id, &s, wit, 13, Forge::default());
        assert!(
            o.credit.is_none() && o.link.is_none(),
            "{id}: no committed value"
        );
        assert_eq!(
            digest_of(var(id), &s, &o),
            o.digest,
            "{id}: the call's digest"
        );
        assert_eq!(o.public.ctx, reduce(&o.digest), "{id}: ctx = digest mod r");
        assert_eq!(
            verify_withdraw(&keys(id).1, var(id), &s, &o),
            Ok(()),
            "{id}"
        );
        let fee = WithdrawStmt { fee: FEE + 1, ..s };
        let to = WithdrawStmt {
            recipient: [0x12; 32],
            ..s
        };
        for (name, st) in [("fee", fee), ("recipient", to)] {
            assert_eq!(
                verify_withdraw(&keys(id).1, var(id), &st, &o),
                Err(SigmaError::BadProof),
                "{id}: {name} retargeted"
            );
        }
    }
}

/// Review Z-3 (Codex A-1, C-5; Fable A-3): an encryption key the call uses must be a non-identity point of the
/// subgroup, refused before any output (with `Y_rcpt = O` the credit is `cW = w·G`; with `Y_a = O` the link is
/// `cA = label·G`): the recipient key of a hidden withdraw, the auditor key of a copy or a link, the deposit's `H_pool`,
/// `C_out`, `D_out`; the honest calls accepted.
#[test]
fn identity_keys_refused() {
    let o = G1Affine::zero();
    let off = {
        let b = zether_pool::forged::points(&y_rcpt()).off_subgroup;
        use ark_bls12_381::Fq;
        G1Affine::new_unchecked(
            Fq::from_be_bytes_mod_order(&b[16..64]),
            Fq::from_be_bytes_mod_order(&b[80..128]),
        )
    };
    assert!(off.is_on_curve() && !off.is_in_correct_subgroup_assuming_on_curve());
    let bad = |id: u8, s: WithdrawStmt| {
        prove_withdraw_traced(
            &keys(id).0,
            var(id),
            &s,
            note(label0(), W),
            Some([14; 32]),
            Forge::default(),
        )
        .map(|_| ())
    };
    assert_eq!(
        bad(9, wstmt(92)),
        Ok(()),
        "the honest hidden linked withdraw"
    );
    for (name, id, s) in [
        (
            "Y_rcpt = O",
            8,
            WithdrawStmt {
                y_rcpt: o,
                ..wstmt(92)
            },
        ),
        (
            "Y_rcpt off the subgroup",
            8,
            WithdrawStmt {
                y_rcpt: off,
                ..wstmt(92)
            },
        ),
        (
            "Y_a = O (the credit's copy)",
            8,
            WithdrawStmt {
                y_a: Some(o),
                ..wstmt(92)
            },
        ),
        (
            "Y_a = O (the link)",
            1,
            WithdrawStmt {
                y_a: Some(o),
                ..wstmt(92)
            },
        ),
    ] {
        assert!(
            matches!(bad(id, s), Err(SigmaError::Input(_))),
            "{name} accepted"
        );
    }
    let st = dstmt(D, V);
    // each refused by its own check, not by the opening check after it (review R2-5)
    for (name, s, why) in [
        (
            "H_pool = O",
            DepositStmt { h_pool: o, ..st },
            "H_pool: O or off the subgroup",
        ),
        (
            "C_out = O",
            DepositStmt { c_out: o, ..st },
            "C_out: O or off the subgroup",
        ),
        (
            "D_out = O",
            DepositStmt { d_out: o, ..st },
            "D_out: O or off the subgroup",
        ),
    ] {
        assert_eq!(
            prove_deposit_traced(
                &keys(18).0,
                &s,
                dwit(V),
                f(X_S),
                Some([15; 32]),
                Forge::default()
            )
            .map(|_| ()),
            Err(SigmaError::Input(why)),
            "{name} accepted"
        );
    }
}

/// `UA = keccak256(keccak256("scaas.ua.zether-bls12381.v1") ‖ Y)` (CTR-UA-0022), written out here.
fn ua_of(y: &G1Affine) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let tag = Keccak256::digest(b"scaas.ua.zether-bls12381.v1");
    Keccak256::new()
        .chain_update(tag)
        .chain_update(zether_pool::plonk::g1_bytes(y))
        .finalize()
        .into()
}

/// Review Z-7 (Codex E-4): a hidden withdraw's `recipient` is the Zether UA of `Y_rcpt` (the contract reads the key by
/// `keyOf(recipient)`, ZAP-0062 (2)). The product prover refuses another pair before encrypting to the key; the reference
/// verifier refuses a proof (made by the test path, which skips the prover's check) whose pair differs.
#[test]
fn recipient_is_the_keys_ua() {
    let s = WithdrawStmt {
        recipient: [0x11; 32],
        ..wstmt(93)
    };
    assert_ne!(s.recipient, ua_of(&s.y_rcpt));
    assert_eq!(
        prove_withdraw(&keys(9).0, var(9), &s, note(label0(), W)).map(|_| ()),
        Err(SigmaError::Input("recipient: not the UA of Y_rcpt")),
        "the prover encrypted to a key other than the recipient's"
    );
    let (o, _) = prove_withdraw_traced(
        &keys(9).0,
        var(9),
        &s,
        note(label0(), W),
        Some([16; 32]),
        Forge::default(),
    )
    .unwrap();
    assert_eq!(
        verify_withdraw(&keys(9).1, var(9), &s, &o),
        Err(SigmaError::Input("recipient: not the UA of Y_rcpt")),
        "a credit to a key other than the recipient's verified"
    );
    let ok = WithdrawStmt {
        recipient: ua_of(&s.y_rcpt),
        ..s
    };
    let o = prove_withdraw(&keys(9).0, var(9), &ok, note(label0(), W)).unwrap();
    assert_eq!(verify_withdraw(&keys(9).1, var(9), &ok, &o), Ok(()));
}

/// Review Z-9 (Codex C-7; Fable A-5): the credit's auditor copy is the one the statement asks for (`credit_copy`); a
/// proof with the copy and one without, each checked against both expectations.
#[test]
fn credit_copy_is_the_statements() {
    for copy in [true, false] {
        let s = WithdrawStmt {
            credit_copy: copy,
            ..wstmt(94)
        };
        let o = prove_withdraw(&keys(8).0, var(8), &s, note(label0(), W)).unwrap();
        let c = o.credit.unwrap().0;
        assert_eq!(!c.c_wa.is_zero(), copy);
        assert_eq!(verify_withdraw(&keys(8).1, var(8), &s, &o), Ok(()));
        let flipped = WithdrawStmt {
            credit_copy: !copy,
            ..s
        };
        assert_eq!(
            verify_withdraw(&keys(8).1, var(8), &flipped, &o),
            Err(SigmaError::AuditorCopy),
            "a credit {} the copy verified against credit_copy = {}",
            if copy { "with" } else { "without" },
            !copy
        );
    }
}

/// Review Z-10 (Codex A-11, C-8): a verified result carries the digest, `fee`, `poolId` and `ctx` the verifier
/// computed; another value in any of them is refused.
#[test]
fn result_fields_are_the_verified() {
    for id in [1u8, 9] {
        let s = wstmt(95);
        let o = prove_withdraw(&keys(id).0, var(id), &s, note(label0(), W)).unwrap();
        let vk = &keys(id).1;
        assert_eq!(verify_withdraw(vk, var(id), &s, &o), Ok(()));
        let one = Fr::from(1u64);
        let mut changed: Vec<(&str, WithdrawProof)> = Vec::new();
        let mut x = o.clone();
        x.digest[31] ^= 1;
        changed.push(("digest", x));
        for (name, edit) in [
            (
                "fee",
                (|p: &mut WithdrawProof, d: Fr| p.public.fee += d) as fn(&mut WithdrawProof, Fr),
            ),
            ("poolId", |p, d| p.public.pool_id += d),
            ("ctx", |p, d| p.public.ctx += d),
        ] {
            let mut x = o.clone();
            edit(&mut x, one);
            changed.push((name, x));
        }
        for (name, x) in changed {
            assert_eq!(
                verify_withdraw(vk, var(id), &s, &x),
                Err(SigmaError::BadProof),
                "circuit {id}: a result with another {name} verified"
            );
        }
    }
}

/// Review CX2 C-4 (Codex round 2): a verified result carries zero in the fields its variant does not prove (`wMemo`
/// in a public-amount withdraw, `w` in a hidden one, `aspRoot` without association); each changed alone is refused.
#[test]
fn inactive_result_fields_are_zero() {
    let one = Fr::from(1u64);
    for (id, fields) in [(1u8, &["wMemo", "aspRoot"][..]), (9, &["w", "aspRoot"][..])] {
        let s = wstmt(96);
        let o = prove_withdraw(&keys(id).0, var(id), &s, note(label0(), W)).unwrap();
        let vk = &keys(id).1;
        assert_eq!(verify_withdraw(vk, var(id), &s, &o), Ok(()));
        for name in fields {
            let mut x = o.clone();
            match *name {
                "w" => x.public.w += one,
                "wMemo" => x.public.wmemo += one,
                _ => x.public.asp_root += one,
            }
            assert_eq!(
                verify_withdraw(vk, var(id), &s, &x),
                Err(SigmaError::BadProof),
                "circuit {id}: a result with another {name} verified"
            );
        }
    }
}

/// Review CX2 C-2 (Codex round 2): the product deposit entry refuses an identity point before either opening
/// equation, with the same error for the honest opening and for another.
#[test]
fn deposit_points_checked_first() {
    let st = dstmt(D, V);
    let o = G1Affine::zero();
    for (name, bad, why) in [
        (
            "H_pool = O",
            DepositStmt { h_pool: o, ..st },
            "H_pool: O or off the subgroup",
        ),
        (
            "C_out = O",
            DepositStmt { c_out: o, ..st },
            "C_out: O or off the subgroup",
        ),
        (
            "D_out = O",
            DepositStmt { d_out: o, ..st },
            "D_out: O or off the subgroup",
        ),
    ] {
        for (v, x) in [(V, X_S), (V + 1, X_S), (V, X_S + 1)] {
            assert_eq!(
                prove_deposit(&keys(18).0, &bad, dwit(v), f(x)).map(|_| ()),
                Err(SigmaError::Input(why)),
                "{name}, opening ({v}, {x}): not refused by the point check"
            );
        }
    }
}

/// Review Z-11 (Codex A-10): the product deposit prover proves only an opening of the transfer's `C_out`, `D_out`
/// (`C_out = v·G + s·H_pool`, `D_out = s·G`); another `v` or `s` is refused before PLONK runs (the test path keeps
/// such inputs for the published negatives).
#[test]
fn deposit_opening_checked() {
    let st = dstmt(D, V);
    let ok = prove_deposit(&keys(18).0, &st, dwit(V), f(X_S)).unwrap();
    assert_eq!(verify_deposit(&keys(18).1, &st, &ok), Ok(()));
    for (name, v, s) in [("v", V + 1, X_S), ("s", V, X_S + 1)] {
        assert_eq!(
            prove_deposit(&keys(18).0, &st, dwit(v), f(s)).map(|_| ()),
            Err(SigmaError::Input("C_out, D_out: not opened by (v, s)")),
            "a deposit with another {name} than the transfer's was proved"
        );
    }
}

/// Review Z-22 (Fable A-9): ZAP-0019's `amount` is a `uint64`; a public `w ≥ 2^64` is refused, never digested by its low
/// 64 bits.
#[test]
fn public_w_is_a_uint64() {
    let s = wstmt(96);
    let o = prove_withdraw(&keys(1).0, var(1), &s, note(label0(), W)).unwrap();
    let mut big = o.clone();
    big.public.w += Fr::from(u64::MAX) + Fr::one();
    assert_ne!(
        format!("{:?}", sigma::withdraw_digest(var(1), &s, &big)),
        format!("{:?}", sigma::withdraw_digest(var(1), &s, &o)),
        "a w ≥ 2^64 digested as its low 64 bits"
    );
    assert_eq!(
        verify_withdraw(&keys(1).1, var(1), &s, &big),
        Err(SigmaError::BadProof)
    );
}

/// Review Z-19 (Codex C-6): every verifier input is a field of the key's pinned bytes (ZAP-0009). The transcript's
/// `[τ]_2` is `beta_h`, the digest's; a key without the redundant `powers_of_h[1]` verifies the same proof, and a
/// key whose second column names other shared bases (`B2`, `B3`, absent from the digest) is refused.
#[test]
fn verifier_reads_only_the_pinned_key() {
    let s = wstmt(1_000_000);
    let (o, _) = withdraw_seeded(11, &s, note(label0(), W), 7, Forge::default());
    let vk = &keys(11).1;
    assert_eq!(verify_withdraw(vk, var(11), &s, &o), Ok(()));
    let short = vk.edited(KeyEdit::TruncateH);
    let r = std::panic::catch_unwind(|| verify_withdraw(&short, var(11), &s, &o));
    assert_eq!(
        r.ok(),
        Some(Ok(())),
        "the transcript read a power the digest does not bind"
    );
    assert_eq!(vk.cp_bases().len(), 2);
    // reviews CX3 C-3, CX4 X-2: a second column whose B2 or B3 differs from the first's is no key of any circuit,
    // through both accessors; each base on its own, the unedited key the control
    assert_eq!(vk.circuit_id(), Some(11), "control: the unedited key's id");
    assert!(vk.digest().is_some(), "control: the unedited key's digest");
    for (base, other) in [
        ("B2", vk.edited(KeyEdit::CpB2(1, mul(g(), f(5))))),
        ("B3", vk.edited(KeyEdit::CpB3(1, mul(g(), f(5))))),
    ] {
        assert_eq!(
            other.circuit_id(),
            None,
            "a column's own {base}: the id kept"
        );
        assert_eq!(
            other.digest(),
            None,
            "a column's own {base}: the digest kept"
        );
        assert_eq!(
            verify_withdraw(&other, var(11), &s, &o),
            Err(SigmaError::KeyMismatch),
            "a column's own {base} accepted"
        );
    }
}

/// Review R2-3 (Fable): a key whose pinned fields were changed after generation no longer reports its `circuitId` or
/// digest, so every entry refuses it as another circuit's key.
#[test]
fn changed_key_loses_its_id() {
    let s = wstmt(1_000_000);
    let (o, _) = withdraw_seeded(11, &s, note(label0(), W), 7, Forge::default());
    let vk = &keys(11).1;
    assert_eq!(vk.circuit_id(), Some(11));
    let sel = vk.edited(KeyEdit::Selector(0, mul(g(), f(5))));
    let rows = vk.edited(KeyEdit::CpRow(0, vk.cp_rows()[0] + 1));
    let more = vk.edited(KeyEdit::ExtraColumn);
    // the proving key's copy is the same, read only
    assert_eq!(keys(11).0.vk().digest(), vk.digest());
    for (name, k) in [
        ("a selector", sel),
        ("a committed row", rows),
        ("an extra column", more),
    ] {
        assert_eq!(k.circuit_id(), None, "{name} changed, the id kept");
        assert_eq!(k.digest(), None, "{name} changed, the digest kept");
        assert_eq!(
            verify_withdraw(&k, var(11), &s, &o),
            Err(SigmaError::KeyMismatch),
            "{name} changed, the key accepted"
        );
    }
}

/// Review Z-23 (Codex C-14, Fable X-2 (3)): every transcript row of `transcripts.json` pins the product's challenge `e`
/// beside `stAfterChallenge`; `e` recomputed here from the state alone (`keccak(st ‖ 0x02) ‖ keccak(st ‖ 0x03)`, 64
/// bytes big-endian, reduced mod r) equals it, for every domain (deposit, auditor, credit, opening PoK).
#[test]
fn transcript_rows_pin_e() {
    fn rows<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a serde_json::Value>) {
        match v {
            serde_json::Value::Object(m) if m.contains_key("stAfterChallenge") => out.push(v),
            serde_json::Value::Object(m) => m.values().for_each(|x| rows(x, out)),
            serde_json::Value::Array(a) => a.iter().for_each(|x| rows(x, out)),
            _ => {}
        }
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/zether-pool/transcripts.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut found = vec![];
    rows(&v, &mut found);
    let hexb = |x: &serde_json::Value| hex::decode(&x.as_str().unwrap()[2..]).unwrap();
    let mut inits = std::collections::BTreeSet::new();
    for r in &found {
        let st = hexb(&r["stAfterChallenge"]);
        let wide = [
            keccak(&[&st[..], &[2]].concat()),
            keccak(&[&st[..], &[3]].concat()),
        ]
        .concat();
        let e = Fr::from_be_bytes_mod_order(&wide);
        assert_eq!(hexb(&r["e"]), fr_bytes(&e).to_vec(), "{}: e", r["init"]);
        inits.insert(r["init"].as_str().unwrap().to_string());
    }
    assert_eq!(inits.len(), 4, "every domain: {inits:?}");
}

/// Review Z-32 (Codex A-17): the hidden credit without the auditor's copy verifies (cWa = dWa = a3 = a4 = O, zT = 0);
/// each of its required zero fields set alone is refused.
#[test]
fn credit_without_copy() {
    let s = WithdrawStmt {
        credit_copy: false,
        ..wstmt(1_000_000)
    };
    let (o, _) = withdraw_seeded(8, &s, note(label0(), W), 12, Forge::default());
    let vk = &keys(8).1;
    assert_eq!(verify_withdraw(vk, var(8), &s, &o), Ok(()));
    let (c, cs) = o.credit.unwrap();
    assert!(
        c.c_wa.is_zero()
            && c.d_wa.is_zero()
            && cs.a[2].is_zero()
            && cs.a[3].is_zero()
            && cs.z_t.is_zero()
    );
    for (name, edit) in [
        (
            "a3",
            Box::new(|x: &mut sigma::CreditSigma| x.a[2] = g())
                as Box<dyn Fn(&mut sigma::CreditSigma)>,
        ),
        ("a4", Box::new(|x: &mut sigma::CreditSigma| x.a[3] = g())),
        ("zT", Box::new(|x: &mut sigma::CreditSigma| x.z_t = f(1))),
    ] {
        let mut bad = o.clone();
        edit(&mut bad.credit.as_mut().unwrap().1);
        assert!(
            verify_withdraw(vk, var(8), &s, &bad).is_err(),
            "{name} ≠ 0 accepted without the copy"
        );
    }
}

/// Review Z-32 (Codex C-13): in an otherwise valid operation, each role's PoK alone changed (its `zV` + 1) is refused by
/// the public entry with `BadOpeningPok`: the deposit (role 1), the credit (2) and the auditor link (3).
#[test]
fn each_role_checks_its_pok() {
    let st = dstmt(D, V);
    let (mut o, _) = deposit_seeded(&st, V, 13, Forge::default());
    let vk = &keys(18).1;
    assert_eq!(verify_deposit(vk, &st, &o), Ok(()));
    o.sigma.pok.z_v += f(1);
    assert_eq!(
        verify_deposit(vk, &st, &o),
        Err(SigmaError::BadOpeningPok),
        "deposit"
    );
    let s = wstmt(1_000_000);
    let (w, _) = withdraw_seeded(11, &s, note(label0(), W), 14, Forge::default());
    let vk = &keys(11).1;
    assert_eq!(verify_withdraw(vk, var(11), &s, &w), Ok(()));
    let mut credit = w.clone();
    credit.credit.as_mut().unwrap().1.pok.z_v += f(1);
    assert_eq!(
        verify_withdraw(vk, var(11), &s, &credit),
        Err(SigmaError::BadOpeningPok),
        "credit"
    );
    let mut link = w.clone();
    link.link.as_mut().unwrap().pok.z_v += f(1);
    assert_eq!(
        verify_withdraw(vk, var(11), &s, &link),
        Err(SigmaError::BadOpeningPok),
        "auditor link"
    );
}
