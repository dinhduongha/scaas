// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZPX-0001 to ZPX-0004 and ZPX-0009 through the consuming entry: the context word by the test's own EIP-712 encoder (decision
//! 6), the hidden withdraw's unchanged circuit, the builder's refusals, the split memo, the envelopes' seed and the payer's
//! recovery from the pool's pages. Proofs over an INSECURE seeded test string (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use ark_bls12_381::{Fr, G1Affine};
use ark_ff::PrimeField;
use serde_json::Value;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::sync::OnceLock;
use tax_common::*;
use zether_pool::circuit::withdraw::WithdrawWit;
use zether_pool::kat::{self, var, FEE, V};
use zether_pool::keys::{preimage_plonk, preprocess_id};
use zether_pool::note;
use zether_pool::plonk::{fr_bytes, g1_bytes, ProvingKey, Srs, VerifyingKey};
use zether_pool::setup::Powers;
use zether_pool::sigma::{zether_ua, Domain, SigmaError, Trace};
use zether_pool::tax_ctx::*;
use zether_pool::tax_sigma::link;
use zether_pool::tax_sigma::{TaxCredit, TaxEq, TaxForge, TaxSkip};
use zether_prover::tax::Block;
use zether_prover::tax_build::{
    env_hash, kem_public_key, open_envelope, reopen_envelope, seal_envelopes, Envelope,
    EnvelopeContext, EnvelopeTo, PayRef, Role, FAMILY_ZETHER_POOL,
};

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn b32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

/// The test string of `keys.json`.
fn srs() -> &'static Srs {
    static S: OnceLock<Srs> = OnceLock::new();
    S.get_or_init(|| {
        let p = Powers::test_insecure(16_384 + 3, 2, kat::SRS_SEED);
        p.srs().unwrap()
    })
}

type Keys = (ProvingKey, VerifyingKey, [u8; 32]);

/// A hidden withdraw's keys as its key generator makes them, with the ZAP-0009 digest.
fn keys(id: u8) -> &'static Keys {
    static K: [OnceLock<Keys>; 16] = [const { OnceLock::new() }; 16];
    K[id as usize].get_or_init(|| {
        let (pk, vk, cm) = preprocess_id(srs(), id).unwrap();
        let digest = Sha256::digest(preimage_plonk(id, &vk, &cm)).into();
        (pk, vk, digest)
    })
}

// ---- the payment ----

const SPLIT: [u64; 3] = [400, 40, 4];
const VERSIONS: [u64; 2] = [3, 8];

fn reference() -> PayRef {
    PayRef {
        salt: [0x51; 32],
        pay_no: [0x4e; 32],
    }
}

/// The KEM key of role `i`, `g` a generation of it.
fn kem(i: u8, g: u8) -> ([u8; 96], Vec<u8>) {
    let seed: Vec<u8> = (0..3).flat_map(|j| keccak(&[i, g, j])).collect();
    let seed: [u8; 96] = seed.try_into().unwrap();
    (seed, kem_public_key(&seed))
}

fn both() -> Vec<EnvelopeTo> {
    let to = |role, i: u8| EnvelopeTo {
        role,
        kem_version: VERSIONS[i as usize],
        kem_pk: kem(i, 0).1,
    };
    vec![to(Role::Payee, 0), to(Role::TaxAccount, 1)]
}

fn stmt(fee_leg: bool, copies: bool) -> TaxWithdrawStmt {
    TaxWithdrawStmt {
        domain: domain(),
        pool_id: f(0x9001),
        relayer: [0x22; 32],
        fee: FEE,
        valid_until: 500_000,
        delivery_hash: [0xde; 32],
        block: Block {
            pay_id: reference().pay_id(),
            ..t1(fee_leg)
        },
        tax_class: 1,
        keys: (0..2 + u64::from(fee_leg)).map(key).collect(),
        y_a: Some(key(9)),
        key_epoch: 3,
        credit_copies: copies,
        second: None,
    }
}

fn split_of(st: &TaxWithdrawStmt) -> [u64; 3] {
    [
        SPLIT[0],
        SPLIT[1],
        if st.block.fee_leg() { SPLIT[2] } else { 0 },
    ]
}

fn wit(split: [u64; 3]) -> WithdrawWit {
    WithdrawWit {
        w: split.iter().sum(),
        ..kat::withdraw_wit()
    }
}

/// One payment of `split` with both envelopes, from `seed` or fresh.
fn pay(
    id: u8,
    st: &TaxWithdrawStmt,
    split: [u64; 3],
    seed: Option<u8>,
    forge: &TaxForge,
) -> Result<(TaxWithdrawProof, Trace), SigmaError> {
    pay_to(id, st, split, &both(), seed, forge)
}

fn pay_to(
    id: u8,
    st: &TaxWithdrawStmt,
    split: [u64; 3],
    envelopes: &[EnvelopeTo],
    seed: Option<u8>,
    forge: &TaxForge,
) -> Result<(TaxWithdrawProof, Trace), SigmaError> {
    let r = reference();
    let p = Payment {
        split,
        reference: Some(&r),
        envelopes,
    };
    let seed = seed.map(|b| [b; 32]);
    prove_tax_withdraw_traced(&keys(id).0, var(id), st, wit(split), &p, seed, forge)
}

fn verify(id: u8, st: &TaxWithdrawStmt, out: &TaxWithdrawProof) -> Result<(), SigmaError> {
    verify_tax_withdraw(&keys(id).1, var(id), st, out)
}

fn refused(r: Result<(TaxWithdrawProof, Trace), SigmaError>) -> SigmaError {
    r.map(|_| ()).unwrap_err()
}

// ---- the test's own encoder ----

const CTX: &str = "ZetherPoolPayWithTaxCtx(ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)";
const PAY: &str = "ZetherPoolPayWithTax(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass)";

fn word(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The 23 words of `p`, then `envHash creditHash memoHash deliveryHash auditorLinkHash`.
fn typed_digest(d: &Domain, p: &[[u8; 32]; 23], rest: &[[u8; 32]; 5]) -> [u8; 32] {
    let mut token = [0u8; 32];
    token[12..].copy_from_slice(&d.token);
    let separator = keccak(
        &[
            keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
            keccak(b"SCaaS ZetherToken"),
            keccak(b"1"),
            word(d.chain_id as u128),
            token,
            d.chain_uid,
        ]
        .concat(),
    );
    let ph = keccak(&[&keccak(PAY.as_bytes())[..], &p.concat()].concat());
    let th = keccak([CTX, PAY].concat().as_bytes());
    let sh = keccak(&[&th[..], &ph, &rest.concat()].concat());
    keccak(&[&[0x19u8, 0x01][..], &separator, &sh].concat())
}

fn points(p: &[G1Affine]) -> Vec<u8> {
    p.iter().flat_map(g1_bytes).collect()
}

/// The statement digest of a call, from its fields and points.
fn digest_of(id: u8, st: &TaxWithdrawStmt, out: &TaxWithdrawProof) -> [u8; 32] {
    let (p, b, c) = (&out.public, &st.block, &out.credit);
    let version = |r| {
        let e = out.envelopes.iter().find(|e| e.role == r);
        word(e.map_or(0, |e| e.kem_version.into()))
    };
    let mut credit = vec![c.d_w, c.ccp_w];
    credit.extend(c.legs.iter().flat_map(|l| [l.c, l.c_a, l.d_a, l.v]));
    credit.resize(14, G1Affine::identity());
    typed_digest(
        &st.domain,
        &[
            st.domain.chain_uid,
            fr_bytes(&p.root),
            if id & 2 != 0 {
                fr_bytes(&p.asp_root)
            } else {
                [0; 32]
            },
            fr_bytes(&p.nf),
            fr_bytes(&p.change_leaf),
            fr_bytes(&p.wmemo),
            st.relayer,
            word(st.fee.into()),
            word(st.valid_until.into()),
            b.payee,
            b.tax_account,
            b.fee_payee,
            word(b.tax_rate_lo),
            word(b.tax_floor),
            word(b.tax_rate_hi),
            word(b.tax_cap),
            word(b.min_amt),
            word(b.fee_rate_lo),
            word(b.fee_floor),
            b.pay_id,
            version(Role::Payee),
            version(Role::TaxAccount),
            word(st.tax_class.into()),
        ],
        &[
            env_hash(&out.envelopes),
            keccak(&points(&credit)),
            keccak(&out.split_memo),
            st.delivery_hash,
            out.link
                .as_ref()
                .map_or([0; 32], |l| keccak(&points(&[l.c_a, l.d_a, l.ccp]))),
        ],
    )
}

/// The two rows of `typed_ops.json`: the literal encoder and the crate's give each row's digest.
#[test]
fn tax_ctx_typed_rows() {
    let file = load("typed/typed_ops.json");
    let op = &file["ops"]["ZetherPoolPayWithTaxCtx"];
    assert_eq!(op["typeString"], [CTX, PAY].concat());
    let row = &op["domains"]["zether"];
    let dom = &row["domain"];
    let d = Domain {
        chain_uid: b32(&dom["salt"]),
        chain_id: dom["chainId"]
            .as_u64()
            .unwrap_or_else(|| num(&dom["chainId"]) as u64),
        token: hx(&dom["verifyingContract"]).try_into().unwrap(),
    };
    let int = |v: &Value| v.as_u64().map_or_else(|| num(v), u128::from);
    for (m, digest) in [
        (&op["message"], &row["digest"]),
        (
            &row["withoutEnvelopes"]["message"],
            &row["withoutEnvelopes"]["digest"],
        ),
    ] {
        let p = &m["p"];
        let any = |k: &&str| {
            let v = &p[*k];
            match v.as_str() {
                Some(s) if s.starts_with("0x") => b32(v),
                _ => word(int(v)),
            }
        };
        let names = PAY[PAY.find('(').unwrap() + 1..PAY.len() - 1].split(',');
        let names: Vec<&str> = names.map(|x| x.split(' ').nth(1).unwrap()).collect();
        let words: Vec<[u8; 32]> = names.iter().map(any).collect();
        let rest = [
            "envHash",
            "creditHash",
            "memoHash",
            "deliveryHash",
            "auditorLinkHash",
        ];
        let rest = rest.map(|k| b32(&m[k]));
        let want = b32(digest);
        assert_eq!(typed_digest(&d, &words.try_into().unwrap(), &rest), want);
        let n = |k: &str| int(&p[k]);
        let w = |k: &str| b32(&p[k]);
        let ctx = PayWithTaxCtx {
            root: w("root"),
            asp_root: w("aspRoot"),
            nullifier: w("nullifier"),
            change_leaf: w("changeLeaf"),
            w_memo: w("wMemo"),
            relayer: w("relayer"),
            fee: n("fee") as u64,
            valid_until: n("validUntilBlock") as u64,
            block: &Block {
                payee: w("payee"),
                tax_account: w("taxAccount"),
                fee_payee: w("feePayee"),
                tax_rate_lo: n("taxRateLo"),
                tax_floor: n("taxFloor"),
                tax_rate_hi: n("taxRateHi"),
                tax_cap: n("taxCap"),
                min_amt: n("minAmt"),
                fee_rate_lo: n("feeRateLo"),
                fee_floor: n("feeFloor"),
                pay_id: w("payId"),
                env_hash: rest[0],
            },
            kem_versions: [n("kemVersionPayee") as u64, n("kemVersionTax") as u64],
            tax_class: n("taxClass") as u8,
            second: None,
            credit_hash: rest[1],
            memo_hash: rest[2],
            delivery_hash: rest[3],
            auditor_link_hash: rest[4],
        };
        assert_eq!(ctx.digest(&d), want);
    }
}

/// ZPX-0002: each hidden circuit (8 to 15) proves and verifies the taxed entry under the key the pool already has
/// (`keys.json`'s digest), across the forms; the digest is the test's own; a changed word of the context is refused. A
/// public-amount circuit is no taxed withdraw's.
#[test]
fn tax_uses_hidden_circuit() {
    let file = load("zether-pool/keys.json");
    for id in 8..16u8 {
        let mut row = file["rows"].as_array().unwrap().iter();
        let row = row.find(|r| r["circuitId"] == u64::from(id)).unwrap();
        assert_eq!(keys(id).2, b32(&row["digest"]), "circuit {id}");
        let st = stmt(id & 1 == 0, id & 2 == 0);
        let (out, t) = pay(id, &st, split_of(&st), None, &TaxForge::default()).unwrap();
        assert_eq!(verify(id, &st, &out), Ok(()), "circuit {id}");
        let digest = digest_of(id, &st, &out);
        assert_eq!(out.digest, digest);
        assert_eq!(out.public.ctx, Fr::from_be_bytes_mod_order(&digest));
        // the link and every opening proof take the digest unreduced
        let mut inits = 0;
        for r in &t.transcripts {
            for (_, d) in r.absorbs.iter().filter(|(l, _)| *l == "stmt") {
                assert_eq!(*d, digest, "{}", r.init);
                inits += 1;
            }
        }
        assert_eq!(inits, if id & 1 == 1 { 4 } else { 2 }, "circuit {id}");
    }
    let st = stmt(true, true);
    let split = split_of(&st);
    let (good, _) = pay(8, &st, split, Some(1), &TaxForge::default()).unwrap();
    let r = verify_tax_withdraw(&keys(8).1, var(0), &st, &good);
    assert!(matches!(r, Err(SigmaError::Input(_))));
    assert_eq!(verify(10, &st, &good), Err(SigmaError::BadProof));
    let words: [fn(&mut TaxWithdrawStmt); 14] = [
        |s| s.relayer[0] ^= 1,
        |s| s.valid_until += 1,
        |s| s.delivery_hash[0] ^= 1,
        |s| s.block.tax_rate_lo -= 1,
        |s| s.block.tax_floor += 1,
        |s| s.block.tax_rate_hi += 1,
        |s| s.block.tax_cap += 1,
        |s| s.block.min_amt += 1,
        |s| s.block.fee_rate_lo -= 1,
        |s| s.block.fee_floor += 1,
        |s| s.block.pay_id[0] ^= 1,
        |s| s.tax_class = 2,
        |s| s.domain.chain_uid[0] ^= 1,
        |s| s.fee += 1,
    ];
    for (i, edit) in words.into_iter().enumerate() {
        let mut s = st.clone();
        edit(&mut s);
        assert_eq!(verify(8, &s, &good), Err(SigmaError::BadProof), "word {i}");
    }
    let parts: [fn(&mut TaxWithdrawProof); 5] = [
        |o| o.split_memo[7] ^= 1,
        |o| o.envelopes[0].bytes[0] ^= 1,
        |o| o.envelopes[1].kem_version += 1,
        |o| drop(o.envelopes.pop()),
        |o| o.credit.legs.swap(0, 1),
    ];
    for (i, edit) in parts.into_iter().enumerate() {
        let mut o = good.clone();
        edit(&mut o);
        assert_eq!(verify(8, &st, &o), Err(SigmaError::BadProof), "part {i}");
        // with the context made again over the changed part, the PLONK proof is another statement's
        o.digest = digest_of(8, &st, &o);
        o.public.ctx = Fr::from_be_bytes_mod_order(&o.digest);
        assert_eq!(verify(8, &st, &o), Err(SigmaError::BadProof), "part {i}");
    }
}

/// ZPX-0004's binding through the whole entry: legs that do not sum to the circuit's `w` pass the PLONK proof, the opening
/// proof and every other equation, and L5 alone refuses them.
#[test]
fn tax_entry_sum_binding() {
    let mut st = stmt(false, true);
    // terms every split below meets
    st.block = Block {
        pay_id: st.block.pay_id,
        ..t3(false)
    };
    let split = split_of(&st);
    for v in [[401, 40], [399, 40], [400, 41]] {
        let forge = TaxForge {
            v: Some(v.map(f).to_vec()),
            ..TaxForge::default()
        };
        let (out, _) = pay(9, &st, split, Some(2), &forge).unwrap();
        assert_eq!(verify(9, &st, &out), Err(SigmaError::BadTaxSigma));
        let l5 = TaxSkip {
            eq: Some(TaxEq::L5),
            ..TaxSkip::default()
        };
        let r = verify_tax_withdraw_skipping(&keys(9).1, var(9), &st, &out, &l5);
        assert_eq!(r, Ok(()));
    }
}

/// Every refusal of the builder, by name, with nothing out; a key of another account in each leg's place, with and without
/// its envelope; the auditor's key as a party.
#[test]
fn tax_entry_refusals() {
    let st = stmt(true, false);
    let split = split_of(&st);
    let honest = TaxForge::default();
    let run = |s: &TaxWithdrawStmt, split| refused(pay(8, s, split, None, &honest));
    assert!(pay(8, &st, split, None, &honest).is_ok());
    for j in 0..3 {
        let mut s = st.clone();
        s.keys[j] = key(3);
        let want = SigmaError::Tax("RECIPIENT_KEY_MISMATCH");
        assert_eq!(run(&s, split), want, "leg {j}");
        assert_eq!(refused(pay_to(8, &s, split, &[], None, &honest)), want);
        for to in [key(9), key((j as u64 + 1) % 3)] {
            let mut s = st.clone();
            s.keys[j] = to;
            let ua = zether_ua(&to);
            match j {
                0 => s.block.payee = ua,
                1 => s.block.tax_account = ua,
                _ => s.block.fee_payee = ua,
            }
            assert_eq!(run(&s, split), SigmaError::Tax("EQUAL_KEYS"), "leg {j}");
        }
    }
    for class in [0, 17] {
        let s = TaxWithdrawStmt {
            tax_class: class,
            ..st.clone()
        };
        assert!(matches!(run(&s, split), SigmaError::Input(_)));
    }
    for (split, name) in [
        ([400, 39, 4], "TAX_BELOW_FLOOR"),
        ([400, 41, 4], "TAX_ABOVE_CAP"),
        ([400, 40, 3], "FEE_BELOW_FLOOR"),
        ([900, 90, 9], "BALANCE_BELOW_TOTAL"),
    ] {
        assert_eq!(run(&st, split), SigmaError::Tax(name));
    }
    let mut s = st.clone();
    s.block.pay_id[0] ^= 1;
    assert!(matches!(run(&s, split), SigmaError::Input(_)));
    // w is not the split's sum
    let r = reference();
    let p = Payment {
        split,
        reference: Some(&r),
        envelopes: &[],
    };
    let mut w = wit(split);
    w.w += 1;
    let r = prove_tax_withdraw(&keys(8).0, var(8), &st, w, &p).map(|_| ());
    assert!(matches!(r, Err(SigmaError::Input(_))));
}

/// A split above `v − fee`: the builder's name, and no witness for the prover that does not check. Of the payment that takes all
/// of `v − fee`, the entry refuses one more to a leg, one more fee, and legs whose sum is `w` only modulo `2^64`.
#[test]
fn tax_overspend() {
    let mut st = stmt(false, false);
    st.block = Block {
        pay_id: st.block.pay_id,
        ..t3(false)
    };
    let all = V - FEE;
    let honest = TaxForge::default();
    let split = [all - 1, 1, 0];
    let (good, _) = pay(8, &st, split, None, &honest).unwrap();
    assert_eq!(verify(8, &st, &good), Ok(()));
    let (mut more, mut o) = (st.clone(), good);
    more.fee += 1;
    o.public.fee = f(more.fee);
    o.digest = digest_of(8, &more, &o);
    o.public.ctx = Fr::from_be_bytes_mod_order(&o.digest);
    assert_eq!(verify(8, &more, &o), Err(SigmaError::BadProof));
    let l5 = TaxSkip {
        eq: Some(TaxEq::L5),
        ..TaxSkip::default()
    };
    for v in [[all, 1], [u64::MAX, all + 1]] {
        let forge = TaxForge {
            v: Some(v.map(f).to_vec()),
            ..TaxForge::default()
        };
        let (o, _) = pay(8, &st, split, None, &forge).unwrap();
        assert_eq!(verify(8, &st, &o), Err(SigmaError::BadTaxSigma), "{v:?}");
        let but = verify_tax_withdraw_skipping(&keys(8).1, var(8), &st, &o, &l5);
        assert_eq!(but, Ok(()), "{v:?}: the sum alone");
    }
    let unchecked = TaxForge {
        unchecked: true,
        ..TaxForge::default()
    };
    for split in [[all, 1, 0], [V, 0, 0]] {
        let r = refused(pay(8, &st, split, None, &honest));
        assert_eq!(r, SigmaError::Tax("BALANCE_BELOW_TOTAL"));
        let r = refused(pay(8, &st, split, None, &unchecked));
        assert_eq!(r, SigmaError::Input("v < w + fee"));
    }
}

/// ZAP-0068 through the entry: two fresh calls with the same inputs share no draw, and no draw repeats within one.
#[test]
fn tax_draws_recorded() {
    let st = stmt(true, true);
    let mut seen = HashMap::new();
    for call in 0..2 {
        let (_, t) = pay(9, &st, split_of(&st), None, &TaxForge::default()).unwrap();
        for d in t.draws {
            let was = seen.insert(d.value, (call, d.link, d.role, d.coord));
            assert!(was.is_none(), "{} {} {}: {was:?}", d.link, d.role, d.coord);
        }
    }
    let of = |link: &str| seen.values().filter(|x| x.1 == link).count();
    assert!(of("tax credit") == 2 * 7 && of("tax credit Σ") == 2 * 12 && of("CP") == 2 * 4);
    assert!(of("range proof") >= 2 * 6 * (4 + 2 * 64));
}

/// ZAP-0068 through the product's own entry: two calls with the same inputs share no point of the credit, of its Σ, of the link or
/// of an opening PoK, no PLONK commitment and no part of a range proof.
#[test]
fn tax_product_calls_share_nothing() {
    let st = stmt(true, true);
    let r = reference();
    let to = both();
    let p = Payment {
        split: split_of(&st),
        reference: Some(&r),
        envelopes: &to,
    };
    let [a, b] =
        [(); 2].map(|()| prove_tax_withdraw(&keys(9).0, var(9), &st, wit(p.split), &p).unwrap());
    let points = |o: &TaxWithdrawProof| {
        let l = o.link.as_ref().unwrap();
        let sigma = o.sigma.legs.iter().flat_map(|l| [l.a2, l.a3, l.a4, l.a6]);
        let own = [l.c_a, l.d_a, l.ccp, l.a1, l.a2, l.a3, l.pok.a, o.pok.a];
        let own = own
            .into_iter()
            .chain([o.sigma.a1, o.sigma.a5])
            .chain(sigma)
            .flat_map(|p| g1_bytes(&p));
        [o.credit.encode(), own.collect()].concat()
    };
    for (what, x, y) in [
        ("a point", points(&a), points(&b)),
        (
            "a PLONK commitment",
            a.proof.to_bytes()[..13 * 128].to_vec(),
            b.proof.to_bytes()[..13 * 128].to_vec(),
        ),
        (
            "a range proof",
            a.range_proofs.clone(),
            b.range_proofs.clone(),
        ),
    ] {
        assert_eq!(x.len(), y.len());
        for (i, (x, y)) in x.chunks(128).zip(y.chunks(128)).enumerate() {
            assert_ne!(x, y, "{what} of two product calls repeated: {i}");
        }
    }
    for o in [&a, &b] {
        assert_eq!(verify(9, &st, o), Ok(()));
    }
}

// ---- ZPX-0009 ----

/// The secrets of the test's note.
struct Secrets {
    ask: Fr,
    nk: Fr,
    rho: Fr,
}

fn secrets() -> Secrets {
    let w = kat::withdraw_wit();
    Secrets {
        ask: w.ask,
        nk: w.nk,
        rho: w.rho,
    }
}

fn at<'a>(d: &'a Domain, credit: &TaxCredit, copies: bool, change_leaf: [u8; 32]) -> Attempt<'a> {
    Attempt {
        domain: d,
        nullifier: [0x11; 32],
        change_leaf,
        record_hash: keccak(&credit.record(&parties(false, copies))),
    }
}

fn xor(a: &[u8; 24], b: &[u8; 24]) -> [u8; 24] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

fn plain(split: [u64; 3]) -> [u8; 24] {
    split.map(u64::to_be_bytes).concat().try_into().unwrap()
}

#[test]
fn tax_split_memo_roundtrip() {
    for (id, fee_leg) in [(8, true), (12, false)] {
        let st = stmt(fee_leg, false);
        let split = split_of(&st);
        let (out, _) = pay(id, &st, split, None, &TaxForge::default()).unwrap();
        let s = secrets();
        let nsec = if id & 4 != 0 { s.rho } else { s.nk };
        let p = parties(fee_leg, false);
        // the derivation written here
        let info = [
            &b"SCAAS-ZETHER-POOL-TAXMEMO-V1"[..],
            &st.domain.chain_uid,
            &st.domain.token,
            &fr_bytes(&out.public.nf),
            &fr_bytes(&out.public.change_leaf),
            &keccak(&out.credit.record(&p)),
        ]
        .concat();
        let mut mask = [0u8; 24];
        hkdf::Hkdf::<Sha256>::new(None, &fr_bytes(&nsec))
            .expand(&info, &mut mask)
            .unwrap();
        assert_eq!(xor(&out.split_memo, &mask), plain(split));
        let w = note::wmemo_recover(out.public.wmemo, nsec, out.public.change_leaf);
        assert_eq!(w, Some(split.iter().sum()));
    }
}

/// A memo whose three values do not sum to the proven `w` is no split.
#[test]
fn tax_split_memo_checked_against_wmemo() {
    let (d, s) = (domain(), secrets());
    let (c, _, _) = link::prove(
        &parties(false, false),
        &DIGEST,
        &[f(400), f(40)],
        f(440),
        1,
        &TaxForge::default(),
    )
    .unwrap();
    let a = at(&d, &c, false, [0x22; 32]);
    let memo = a.split_memo(&s.nk, &[400, 40, 0]);
    assert_eq!(a.open_split(&s.nk, &memo, 440), Some([400, 40, 0]));
    assert_eq!(a.open_split(&s.nk, &memo, 441), None);
    let lie = a.split_memo(&s.nk, &[400, 41, 0]);
    assert_eq!(a.open_split(&s.nk, &lie, 440), None);
    // three values that wrap at 2^64
    let wrap = a.split_memo(&s.nk, &[u64::MAX, 441, 0]);
    assert_eq!(a.open_split(&s.nk, &wrap, 440), None);
}

/// One note, two attempts with an equal change, `w` and fee: two masks and two seeds whenever the credit records differ, one
/// memo when the record is one.
#[test]
fn tax_mask_per_record() {
    let (d, s) = (domain(), secrets());
    let leaf = [0x22; 32];
    let credit = |split: [u64; 2], seed: u64, s: Option<u64>, t: Option<[u64; 2]>| {
        let forge = TaxForge {
            s: s.map(f),
            t: t.map(|t| t.map(f).to_vec()),
            ..TaxForge::default()
        };
        let p = parties(false, t.is_some());
        let v = split.map(f);
        link::prove(&p, &DIGEST, &v, f(440), seed, &forge)
            .unwrap()
            .0
    };
    let run = |c: &TaxCredit, copies: bool, split: [u64; 2]| {
        let a = at(&d, c, copies, leaf);
        let split = [split[0], split[1], 0];
        let memo = a.split_memo(&s.nk, &split);
        assert_eq!(a.open_split(&s.nk, &memo, 440), Some(split));
        (
            memo,
            xor(&memo, &plain(split)),
            *a.seed_pay(&s.ask, VERSIONS),
        )
    };
    let (one, two) = ([400, 40], [390, 50]);
    let lost = xor(&plain([400, 40, 0]), &plain([390, 50, 0]));
    // (a) two splits; (c) two splits under a source that repeats s
    for (x, y) in [
        (credit(one, 1, None, None), credit(two, 2, None, None)),
        (
            credit(one, 1, Some(77), None),
            credit(two, 1, Some(77), None),
        ),
    ] {
        let (a, b) = (run(&x, false, one), run(&y, false, two));
        assert!(a.1 != b.1 && a.2 != b.2);
        assert_ne!(xor(&a.0, &b.0), lost, "a two-time pad");
    }
    // (b) one split under two fresh s
    let a = run(&credit(one, 1, None, None), false, one);
    let b = run(&credit(one, 2, None, None), false, one);
    assert!(a.1 != b.1 && a.2 != b.2);
    // (d) one complete record twice; (e) other t_j
    let c = |t| credit(one, 1, Some(77), Some(t));
    let a = run(&c([5, 6]), true, one);
    assert_eq!(a, run(&c([5, 6]), true, one));
    let b = run(&c([5, 7]), true, one);
    assert!(a.1 != b.1 && a.2 != b.2);
    // one record, another KEM version of either envelope
    let k = c([5, 6]);
    let at = at(&d, &k, true, leaf);
    let seeds = [[3, 8], [4, 8], [3, 9]].map(|v| *at.seed_pay(&s.ask, v));
    assert!(seeds[0] != seeds[1] && seeds[0] != seeds[2] && seeds[1] != seeds[2]);
}

/// Two attempts with two changes: two seeds and two masks.
#[test]
fn tax_seeds_per_attempt() {
    let (d, s) = (domain(), secrets());
    let c = memo_credit();
    let [a, b] = [[0x22; 32], [0x23; 32]].map(|leaf| {
        let a = at(&d, &c, false, leaf);
        (*a.seed_pay(&s.ask, VERSIONS), a.split_memo(&s.nk, &[0; 3]))
    });
    assert!(a.0 != b.0 && a.1 != b.1);
}

fn memo_credit() -> TaxCredit {
    let p = parties(false, false);
    let v = [f(400), f(40)];
    link::prove(&p, &DIGEST, &v, f(440), 1, &TaxForge::default())
        .unwrap()
        .0
}

/// The memo's mask is neither the envelopes' seed, of one secret, nor `wMemo`'s mask.
#[test]
fn tax_memo_label_apart() {
    let (d, s) = (domain(), secrets());
    let a = at(&d, &memo_credit(), false, [0x22; 32]);
    let mask = a.split_memo(&s.nk, &[0; 3]);
    let seed = a.seed_pay(&s.nk, VERSIONS);
    assert!(mask[..] != seed[..24] && mask[..] != seed[8..]);
    let w = fr_bytes(&note::wmemo(
        0,
        s.nk,
        Fr::from_be_bytes_mod_order(&[0x22; 32]),
    ));
    assert!(mask[..] != w[..24] && mask[..] != w[8..]);
}

// ---- the pages ----

/// What the token's readers answer after `out` landed: the spend's position, its leaves on two pages, its taxed entry, the KEM
/// keys at the recorded versions.
struct Pages {
    spend: SpendEntry,
    leaves: Vec<LeafPage>,
    taxed: TaxedEntry,
    kem: Vec<KemAt>,
}

fn pages(st: &TaxWithdrawStmt, out: &TaxWithdrawProof) -> Pages {
    let b = &st.block;
    let kem_at = |i: u8, recipient| KemAt {
        recipient,
        version: VERSIONS[i as usize],
        kem_pk: kem(i, 0).1,
    };
    let newer = KemAt {
        version: VERSIONS[0] + 1,
        kem_pk: kem(0, 1).1,
        ..kem_at(0, b.payee)
    };
    let mut next = vec![[0xaa; 32]; 3];
    next.insert(1, fr_bytes(&out.public.change_leaf));
    Pages {
        spend: SpendEntry {
            nullifier: fr_bytes(&out.public.nf),
            change_index: 65,
            w_memo: fr_bytes(&out.public.wmemo),
        },
        leaves: vec![
            LeafPage {
                from: 0,
                leaves: vec![[0xbb; 32]; 64],
            },
            LeafPage {
                from: 64,
                leaves: next,
            },
        ],
        taxed: TaxedEntry {
            record: out
                .credit
                .record(&st.parties(keys(8).1.cp_bases()[0]).unwrap()),
            payee: b.payee,
            tax_account: b.tax_account,
            fee_payee: b.fee_payee,
            pay_id: b.pay_id,
            tax_class: st.tax_class,
            split_memo: out.split_memo,
            envelopes: out.envelopes.clone(),
        },
        // the payee published a newer version since
        kem: vec![newer, kem_at(0, b.payee), kem_at(1, b.tax_account)],
    }
}

fn recover(p: &Pages, ask: Fr, nsec: Fr) -> Option<TaxedSpend> {
    let d = domain();
    let note = SpentNote {
        domain: &d,
        ask: &ask,
        nsec: &nsec,
    };
    recover_tax_spend(&note, &p.spend, &p.leaves, &p.taxed, &p.kem).unwrap()
}

fn opened(r: &TaxedSpend) -> Vec<bool> {
    let m = reference();
    r.references
        .iter()
        .map(|(_, x)| match x {
            Some(x) => {
                assert!(x.pay_no == m.pay_no && x.salt == m.salt);
                true
            }
            None => false,
        })
        .collect()
}

/// The payer's split and references from its seed and the pages, in both modes; the recorded KEM version, not the newest; a
/// zero change; a missing leaf word waits; the reorganisation that replaced a key at its version loses the reference alone.
#[test]
fn tax_recover_from_pages() {
    let s = secrets();
    let honest = TaxForge::default();
    let st = stmt(true, false);
    let split = split_of(&st);
    for id in [8, 12] {
        let (out, _) = pay(id, &st, split, None, &honest).unwrap();
        let nsec = if id == 12 { s.rho } else { s.nk };
        let mut p = pages(&st, &out);
        let r = recover(&p, s.ask, nsec).unwrap();
        assert_eq!((r.w, r.split), (split.iter().sum(), Some(split)));
        assert_eq!(opened(&r), [true, true]);
        assert_eq!(r.references[0].0, Role::Payee);

        // the recipients open theirs
        for (i, e) in out.envelopes.iter().enumerate() {
            let c = context(&st, e);
            let got = open_envelope(&kem(i as u8, 0).0, &c, &e.bytes).unwrap();
            assert_eq!(got.pay_no, reference().pay_no);
        }

        // key B now holds the payee's version: the split stays, the reference is unavailable; the kept key re-opens it
        let a = std::mem::replace(&mut p.kem[1].kem_pk, kem(0, 1).1);
        let r = recover(&p, s.ask, nsec).unwrap();
        assert_eq!((r.split, opened(&r)), (Some(split), vec![false, true]));
        p.kem[1].kem_pk = a;
        assert_eq!(opened(&recover(&p, s.ask, nsec).unwrap()), [true, true]);

        // a memo that does not sum
        p.taxed.split_memo[23] ^= 1;
        let r = recover(&p, s.ask, nsec).unwrap();
        assert_eq!((r.w, r.split), (split.iter().sum(), None));

        // the change's leaf word is on no page read
        p.leaves.pop();
        assert!(recover(&p, s.ask, nsec).is_none());
    }
    let mut st = stmt(false, false);
    st.block = Block {
        pay_id: st.block.pay_id,
        ..t3(false)
    };
    let split = [V - FEE - 85, 85, 0];
    let (out, _) = pay(8, &st, split, None, &honest).unwrap();
    let r = recover(&pages(&st, &out), s.ask, s.nk).unwrap();
    assert_eq!((r.split, opened(&r)), (Some(split), vec![true, true]));
}

fn context<'a>(st: &'a TaxWithdrawStmt, e: &Envelope) -> EnvelopeContext<'a> {
    EnvelopeContext {
        family: FAMILY_ZETHER_POOL,
        role: e.role,
        chain_uid: &st.domain.chain_uid,
        token: &st.domain.token,
        recipient: match e.role {
            Role::Payee => &st.block.payee,
            Role::TaxAccount => &st.block.tax_account,
        },
        kem_version: e.kem_version,
        pay_id: &st.block.pay_id,
    }
}

/// Under `CREATOR` a holder of the note's `ρ` (the depositor along its line, a reader of its delivery) reads the split and no
/// reference; `ask` re-opens it.
#[test]
fn tax_envelope_seed_not_from_nsec() {
    let s = secrets();
    let st = stmt(true, false);
    let split = split_of(&st);
    let (out, _) = pay(12, &st, split, None, &TaxForge::default()).unwrap();
    let p = pages(&st, &out);
    let r = recover(&p, s.rho, s.rho).unwrap();
    assert_eq!((r.split, opened(&r)), (Some(split), vec![false, false]));
    assert_eq!(opened(&recover(&p, s.ask, s.rho).unwrap()), [true, true]);
}

/// The spending participant's `ask` rebuilds the seed; the depositing participant's does not, nor does a full view key (`ak`,
/// `nk`), which reads the split.
#[test]
fn tax_seed_custody() {
    let s = secrets();
    let st = stmt(true, false);
    let split = split_of(&st);
    let (out, _) = pay(8, &st, split, None, &TaxForge::default()).unwrap();
    let p = pages(&st, &out);
    let depositing = f(0xdeb0);
    for (ask, reads) in [(s.ask, true), (depositing, false), (note::ak(s.ask), false)] {
        let r = recover(&p, ask, s.nk).unwrap();
        assert_eq!((r.split, opened(&r)), (Some(split), vec![reads; 2]));
    }
}

/// `envelope.json`'s family 1 rows through the calls the entry makes: the seal, `envHash`, the payer's re-opening.
#[test]
fn tax_pool_envelope_rows() {
    let v = load("tax/envelope.json");
    let rows: Vec<&Value> = v["rows"].as_array().unwrap().iter().take(2).collect();
    let (p, t) = (rows[0], rows[1]);
    assert!(p["family"] == 1 && p["role"] == 0 && t["family"] == 1 && t["role"] == 1);
    let seed = b32(&p["seedPay"]);
    assert_eq!(p["seedPay"], t["seedPay"]);
    let m = PayRef {
        salt: b32(&p["salt"]),
        pay_no: b32(&p["payNo"]),
    };
    let block = Block {
        payee: b32(&p["recipientUA"]),
        tax_account: b32(&t["recipientUA"]),
        pay_id: b32(&p["payId"]),
        ..Block::default()
    };
    let to = |r: &Value, role| EnvelopeTo {
        role,
        kem_version: num(&r["kemVersion"]) as u64,
        kem_pk: hx(&r["kemPk"]),
    };
    let to = [to(p, Role::Payee), to(t, Role::TaxAccount)];
    let (uid, token) = (b32(&p["chainUid"]), hx(&p["token"]).try_into().unwrap());
    let sealed = seal_envelopes(&seed, (&uid, &token), &block, Some(&m), &to).unwrap();
    for (e, (r, to)) in sealed.iter().zip(rows.iter().zip(&to)) {
        assert_eq!(e.bytes, hx(&r["envelope"]), "{}", r["id"]);
        let c = EnvelopeContext {
            family: FAMILY_ZETHER_POOL,
            role: e.role,
            chain_uid: &uid,
            token: &token,
            recipient: &b32(&r["recipientUA"]),
            kem_version: e.kem_version,
            pay_id: &block.pay_id,
        };
        let again = reopen_envelope(&seed, &c, &to.kem_pk, &e.bytes).unwrap();
        assert_eq!(again.pay_no, m.pay_no);
    }
    let hashes = v["envHash"].as_array().unwrap();
    let both = hashes
        .iter()
        .find(|h| h["id"] == "zether-pool: both")
        .unwrap();
    assert_eq!(env_hash(&sealed), b32(&both["envHash"]));
}
