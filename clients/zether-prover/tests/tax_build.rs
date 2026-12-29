// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Around the proof of a taxed payment (spec 2026-12-22-zether-taxed-payment, ZTX-0004, ZTX-0023; PTX-0010, PTX-0011):
//! `seedPay`, the salt's context, the envelope of family 1 and the entry readers.

mod tax_common;

use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha256;
use tax_common::{hx, key, load, payment, rng, C};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{encode_scalar, generator, keccak256, Fr};
use zether_prover::schnorr::entry_ref;
use zether_prover::tax::{Amounts, Block};
use zether_prover::tax_build::{
    env_hash, open_envelope, reopen_envelope, seal_envelope, seed_pay, Envelope, EnvelopeContext,
    EnvelopeTo, PayRef, Role, ENVELOPE_LEN, FAMILY_ZETHER_POOL,
};
use zether_prover::tax_proof::{prove_tax, verify_tax, TaxBuilt, TaxPayment};
use zether_prover::tax_state::{open, reopen, TaxedEntry, TokenAt};
use zether_prover::zether::{derive_s, derive_t};
use zether_prover::ZError;

/// The KEM seed `d ‖ z ‖ sk_X` of a test recipient and its scheme 1 key.
fn kem(i: u8) -> ([u8; 96], Vec<u8>) {
    use ml_kem::{KeyExport, MlKem1024};
    let mut seed = [0u8; 96];
    for (j, c) in seed.chunks_mut(32).enumerate() {
        c.copy_from_slice(&keccak256(&[i, j as u8]));
    }
    let d_z = ml_kem::Seed::try_from(&seed[..64]).unwrap();
    let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(d_z);
    let ek = dk.encapsulation_key().to_bytes();
    let sk: [u8; 32] = seed[64..].try_into().unwrap();
    let pk_x = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(sk).to_bytes();
    (seed, [&[1u8][..], &ek, &pk_x].concat())
}

fn reference() -> PayRef {
    PayRef {
        salt: [0x51; 32],
        pay_no: [0x4e; 32],
    }
}

/// T1 10 % of 1,000 with a hidden fee, both envelopes, versions 3 and 8.
fn with_envelopes(auditor: bool) -> TaxPayment<C> {
    let b = Block {
        tax_rate_lo: 100_000,
        tax_rate_hi: 100_000,
        fee_payee: [1; 32],
        pay_id: reference().pay_id(),
        ..Block::default()
    };
    let a = Amounts {
        n: 1_000,
        t: 100,
        f: 7,
        fee: 0,
    };
    let mut p = payment(&b, a, auditor, 5);
    p.reference = Some(reference());
    p.envelopes = vec![
        EnvelopeTo {
            role: Role::Payee,
            kem_version: 3,
            kem_pk: kem(1).1,
        },
        EnvelopeTo {
            role: Role::TaxAccount,
            kem_version: 8,
            kem_pk: kem(2).1,
        },
    ];
    p
}

fn build(p: &TaxPayment<C>, seed: u64) -> TaxBuilt<C> {
    let g = Gens::new();
    let b = prove_tax(&g, &key(0), p, &mut rng(seed)).unwrap_or_else(|e| panic!("{e}"));
    verify_tax(&g, &b.statement.encode(), &b.proof.encode()).unwrap();
    b
}

/// PTX-0010's commitment: the rows of `rule.json`.
#[test]
fn tax_pay_id_rows() {
    let v = load("tax/rule.json");
    let rows = v["metaPayId"].as_array().unwrap();
    assert!(rows.len() >= 2);
    for r in rows {
        let m = PayRef {
            salt: hx(&r["meta"]["salt"]).try_into().unwrap(),
            pay_no: hx(&r["meta"]["payNo"]).try_into().unwrap(),
        };
        assert_eq!(m.pay_id().to_vec(), hx(&r["payId"]), "{}", r["id"]);
    }
}

/// PTX-0011: sealed and opened by role; every changed part of the context or of the envelope, another key and a pair of
/// another `payId` is the one answer `None`; the key that is not scheme 1's is refused.
#[test]
fn tax_envelope_roundtrip() {
    let (r, seed) = (reference(), [9u8; 32]);
    let (uid, token, to, id) = ([0x24; 32], [0x11; 20], key(1).ua(), r.pay_id());
    let ((sk, pk), (sk2, pk2)) = (kem(1), kem(2));
    let c = EnvelopeContext {
        family: FAMILY_ZETHER_POOL,
        role: Role::Payee,
        chain_uid: &uid,
        token: &token,
        recipient: &to,
        kem_version: 3,
        pay_id: &id,
    };
    let env = seal_envelope(&seed, &c, &pk, &r).unwrap();
    assert_eq!(env.len(), ENVELOPE_LEN);
    assert_eq!(ENVELOPE_LEN, 1_680);
    assert_eq!(
        seal_envelope(&seed, &c, &pk, &r).unwrap(),
        env,
        "derived coins"
    );
    assert!(open_envelope(&sk, &c, &env) == Some(r.clone()));
    assert!(reopen_envelope(&seed, &c, &pk, &env) == Some(r.clone()));
    let (other_uid, other_token, other_to, other_id) = ([1; 32], [1; 20], [1; 32], [1; 32]);
    for (what, bad) in [
        ("family", EnvelopeContext { family: 2, ..c }),
        (
            "role",
            EnvelopeContext {
                role: Role::TaxAccount,
                ..c
            },
        ),
        (
            "chainUid",
            EnvelopeContext {
                chain_uid: &other_uid,
                ..c
            },
        ),
        (
            "token",
            EnvelopeContext {
                token: &other_token,
                ..c
            },
        ),
        (
            "recipient",
            EnvelopeContext {
                recipient: &other_to,
                ..c
            },
        ),
        (
            "version",
            EnvelopeContext {
                kem_version: 4,
                ..c
            },
        ),
        (
            "payId",
            EnvelopeContext {
                pay_id: &other_id,
                ..c
            },
        ),
    ] {
        assert!(open_envelope(&sk, &bad, &env).is_none(), "{what}");
        assert!(reopen_envelope(&seed, &bad, &pk, &env).is_none(), "{what}");
    }
    for at in [0, 1_567, 1_568, 1_599, 1_600, 1_663, 1_679] {
        let mut e = env.clone();
        e[at] ^= 1;
        assert!(open_envelope(&sk, &c, &e).is_none(), "byte {at}");
        assert!(reopen_envelope(&seed, &c, &pk, &e).is_none(), "byte {at}");
    }
    for n in [0, 1, 1_568, 1_600, 1_616, 1_679] {
        assert!(open_envelope(&sk, &c, &env[..n]).is_none(), "{n} bytes");
        assert!(reopen_envelope(&seed, &c, &pk, &env[..n]).is_none());
    }
    assert!(open_envelope(&sk, &c, &[&env[..], &[0]].concat()).is_none());
    assert!(open_envelope(&sk2, &c, &env).is_none(), "another recipient");
    assert!(
        reopen_envelope(&seed, &c, &pk2, &env).is_none(),
        "a replaced key"
    );
    assert!(reopen_envelope(&[8; 32], &c, &pk, &env).is_none());
    // E of small order: the X25519 share is 0, "no envelope" and never a panic
    let mut low = env.clone();
    low[1_568..1_600].fill(0);
    assert!(open_envelope(&sk, &c, &low).is_none());
    // a reference of another payId is not sealed
    let other = PayRef {
        pay_no: [1; 32],
        ..r.clone()
    };
    assert!(seal_envelope(&seed, &c, &pk, &other).is_err());
    // CTR-MTX-0026: a salt of 0 commits to nothing, sealed or opened, beside the non-zero control above
    let zero = PayRef {
        salt: [0; 32],
        ..r.clone()
    };
    let zid = zero.pay_id();
    let cz = EnvelopeContext { pay_id: &zid, ..c };
    assert!(
        seal_envelope(&seed, &cz, &pk, &zero).is_err(),
        "a salt of 0 sealed"
    );
    #[cfg(feature = "test-hooks")]
    {
        let env0 = zether_prover::tax_build::hooks::seal_any(&seed, &cz, &pk, &zero).unwrap();
        assert!(
            open_envelope(&sk, &cz, &env0).is_none(),
            "a salt of 0 opened"
        );
        assert!(
            reopen_envelope(&seed, &cz, &pk, &env0).is_none(),
            "a salt of 0 reopened"
        );
        let one = PayRef {
            salt: [1; 32],
            ..r.clone()
        };
        let oid = one.pay_id();
        let co = EnvelopeContext { pay_id: &oid, ..c };
        let env1 = zether_prover::tax_build::hooks::seal_any(&seed, &co, &pk, &one).unwrap();
        assert!(
            open_envelope(&sk, &co, &env1) == Some(one),
            "the control: salt 1 opens"
        );
    }
    let mut bad_x = pk.clone();
    bad_x[1_569..].fill(0);
    let mut scheme = pk.clone();
    scheme[0] = 2;
    let mut coeff = pk.clone();
    coeff[1..4].fill(0xff);
    for bad in [&pk[..1_600], &[], &bad_x, &scheme, &coeff] {
        assert!(seal_envelope(&seed, &c, bad, &r).is_err());
        assert!(reopen_envelope(&seed, &c, bad, &env).is_none());
    }
}

/// The shared file of PTX-0011 (written by clientkeys' generator, read here by an implementation written from the spec): every
/// row of both families sealed to its bytes, opened and re-opened; every negative opens to nothing; every `envHash`.
#[test]
fn tax_envelope_rows() {
    let v = load("tax/envelope.json");
    let list = |k: &str| v[k].as_array().unwrap().clone();
    let rows = list("rows");
    let role = |r: &Value| match r["role"].as_u64() {
        Some(0) => Role::Payee,
        Some(1) => Role::TaxAccount,
        x => panic!("role {x:?}"),
    };
    let of = |id: &Value| rows.iter().find(|r| r["id"] == *id).unwrap();
    let open_row = |r: &Value| {
        let b32 = |k: &str| -> [u8; 32] { hx(&r[k]).try_into().unwrap() };
        let token: [u8; 20] = hx(&r["token"]).try_into().unwrap();
        let c = EnvelopeContext {
            family: r["family"].as_u64().unwrap() as u8,
            role: role(r),
            chain_uid: &b32("chainUid"),
            token: &token,
            recipient: &b32("recipientUA"),
            kem_version: r["kemVersion"].as_str().unwrap().parse().unwrap(),
            pay_id: &b32("payId"),
        };
        let m = PayRef {
            salt: b32("salt"),
            pay_no: b32("payNo"),
        };
        let (seed, pk, env) = (b32("seedPay"), hx(&r["kemPk"]), hx(&r["envelope"]));
        let sk: [u8; 96] = hx(&r["kemSeed"]).try_into().unwrap();
        let sealed = seal_envelope(&seed, &c, &pk, &m).ok();
        let again = reopen_envelope(&seed, &c, &pk, &env);
        (m, env.clone(), sealed, open_envelope(&sk, &c, &env), again)
    };
    let mut seen = std::collections::BTreeSet::new();
    for r in &rows {
        let (m, env, sealed, opened, again) = open_row(r);
        assert_eq!(m.pay_id().to_vec(), hx(&r["payId"]), "{}", r["id"]);
        assert_eq!(sealed, Some(env), "{}: the sealed bytes", r["id"]);
        assert!(
            opened.as_ref() == Some(&m) && again.as_ref() == Some(&m),
            "{}",
            r["id"]
        );
        seen.insert((r["family"].as_u64(), r["role"].as_u64()));
    }
    assert_eq!(seen.len(), 4, "both families, both roles");
    let negatives = list("negatives");
    assert_eq!(negatives.len(), 12 * rows.len());
    let mut zero_salts = 0;
    for n in &negatives {
        let mut r = of(&n["of"]).clone();
        let change = n["change"].as_object().unwrap();
        // another salt is another payId, so another ciphertext: one change in three fields
        let zero_salt = change.contains_key("salt");
        let fields = if zero_salt { 3 } else { 1 };
        assert_eq!(change.len(), fields, "{}: one change", n["id"]);
        for (k, x) in change {
            assert_ne!(r[k], *x, "{}", n["id"]);
            r[k] = x.clone();
        }
        let (m, _, sealed, opened, again) = open_row(&r);
        assert!(opened.is_none(), "{}: opened", n["id"]);
        if zero_salt {
            // its payId is the zero salt's own, so only the salt refuses it: at the seal and at both openings
            assert_eq!(m.salt, [0; 32], "{}", n["id"]);
            assert_eq!(m.pay_id().to_vec(), hx(&r["payId"]), "{}", n["id"]);
            assert!(sealed.is_none() && again.is_none(), "{}", n["id"]);
            zero_salts += 1;
        }
    }
    assert_eq!(zero_salts, rows.len(), "a zero salt a row");
    let hashes = list("envHash");
    assert_eq!(hashes.len(), 6);
    for h in &hashes {
        let env: Vec<Envelope> = h["envelopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Envelope {
                role: role(of(&e["of"])),
                kem_version: e["kemVersion"].as_str().unwrap().parse().unwrap(),
                bytes: hx(&of(&e["of"])["envelope"]),
            })
            .collect();
        assert_eq!(env_hash(&env).to_vec(), hx(&h["envHash"]), "{}", h["id"]);
    }
}

/// ZTX-0004: `seedPay` by its own label over the build's words, equal to a derivation written here, and apart from the first
/// 32 bytes of the keying material of `s`, of each `t_j` and of the memo key of the same build.
#[test]
fn tax_env_seed_apart() {
    let p = with_envelopes(true);
    let b = build(&p, 1);
    let (k, h) = (key(0), &b.statement.header);
    let okm = |label: &[u8], tail: &[u8], out: &mut [u8]| {
        let mut n = [0u8; 32];
        n[24..].copy_from_slice(&h.send_counter.to_be_bytes());
        let info = [label, &h.chain_uid, &h.token, &k.ua(), &n, &h.salt, tail].concat();
        Hkdf::<Sha256>::new(None, &encode_scalar::<C>(&k.x))
            .expand(&info, out)
            .unwrap();
    };
    let seed = seed_pay::<C>(&k.x, h, &k.ua(), &h.salt);
    let mut want = [0u8; 32];
    okm(b"ZTX/pay-env/v1", &[], &mut want);
    assert_eq!(*seed, want);
    let mut other = [0u8; 64];
    okm(b"ZTX/s/v2", &[], &mut other);
    assert_ne!(seed[..], other[..32], "the material of s");
    let wide = |b: &[u8; 64]| {
        use ark_ff::PrimeField;
        Fr::<C>::from_be_bytes_mod_order(b)
    };
    assert!(
        wide(&other) == derive_s::<C>(&k.x, h, &k.ua(), &h.salt),
        "it is that of s"
    );
    assert!(b.statement.d_out == generator::<C>() * wide(&other));
    for j in 0..3u8 {
        let mut tail = [0u8; 32];
        tail[31] = j;
        okm(b"SCAAS-ZETHER-AUD-T-V1", &tail, &mut other);
        assert!(wide(&other) == derive_t::<C>(&k.x, h, &k.ua(), &h.salt, j as usize));
        assert_ne!(seed[..], other[..32], "the material of t_{j}");
    }
    let mut memo = [0u8; 32];
    okm(b"ZTX/memo/v1", &[], &mut memo);
    assert_ne!(*seed, memo, "the memo key");
}

/// ZTX-0004: the salt covers each envelope field. On the encoder itself, under a fixed random source, five pairs that differ
/// in exactly one field give two contexts and two salts; one whole build gives the context's salt of its own fields.
#[cfg(feature = "test-hooks")]
#[test]
fn tax_salt_covers_envelope() {
    use zether_prover::tax_build::EnvelopeSalt;
    use zether_prover::tax_proof::hooks::salt_of;
    let p = with_envelopes(false);
    let legs = [
        (p.payee.0, p.payee.1 as u64),
        (p.tax.0, p.tax.1 as u64),
        (p.relay_fee.unwrap().0, 7),
    ];
    let r = reference();
    let reference_hash = keccak256(&[r.salt, r.pay_no].concat());
    let own: Vec<EnvelopeSalt> = p
        .envelopes
        .iter()
        .zip([p.block.payee, p.block.tax_account])
        .map(|(e, recipient)| EnvelopeSalt {
            role: e.role,
            recipient,
            kem_version: e.kem_version,
            kem_pk_hash: keccak256(&e.kem_pk),
            reference_hash,
        })
        .collect();
    let salt = |env: &[EnvelopeSalt]| {
        salt_of(
            &key(0),
            &p.header,
            &p.acc,
            &legs,
            &p.block,
            p.tax_class,
            env,
            &mut rng(77),
        )
        .unwrap()
    };
    let base = salt(&own);
    assert_eq!(salt(&own), base, "a fixed source, the same build");
    let one = |f: fn(&mut EnvelopeSalt)| {
        let mut e = own.clone();
        f(&mut e[0]);
        e
    };
    for (field, env) in [
        ("the second envelope", own[..1].to_vec()),
        ("the role", one(|e| e.role = Role::TaxAccount)),
        ("the recipient", one(|e| e.recipient[0] ^= 1)),
        ("kemVersion", one(|e| e.kem_version += 1)),
        ("keccak256(kemPk)", one(|e| e.kem_pk_hash[0] ^= 1)),
        ("keccak256(salt ‖ payNo)", one(|e| e.reference_hash[0] ^= 1)),
    ] {
        let other = salt(&env);
        assert_ne!(other.0, base.0, "{field} is in the context");
        assert_ne!(other.1, base.1, "{field} moves the salt");
    }
    // the block words and the class
    for (i, f) in [
        |p: &mut TaxPayment<C>| p.tax_class = 3,
        |p: &mut TaxPayment<C>| p.block.tax_cap = 1,
        |p: &mut TaxPayment<C>| p.block.pay_id = [0; 32],
    ]
    .into_iter()
    .enumerate()
    {
        let mut q = p.clone();
        f(&mut q);
        let s = salt_of(
            &key(0),
            &q.header,
            &q.acc,
            &legs,
            &q.block,
            q.tax_class,
            &own,
            &mut rng(77),
        );
        assert_ne!(s.unwrap().1, base.1, "{i}");
    }
    let b = prove_tax(&Gens::new(), &key(0), &p, &mut rng(77)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        b.statement.header.salt, base.1,
        "the builder hands the encoder its own fields"
    );
}

/// The builder's envelopes: both sealed under `seedPay` of the drawn salt, `envHash` their hash in the statement; what it
/// refuses.
#[test]
fn tax_build_envelopes() {
    let p = with_envelopes(false);
    let b = build(&p, 2);
    assert_eq!(b.envelopes.len(), 2);
    let mut raw = vec![2u8];
    for (i, (e, v)) in b.envelopes.iter().zip([3u64, 8]).enumerate() {
        raw.push(i as u8);
        raw.extend(&e.bytes);
        raw.extend(v.to_be_bytes());
    }
    assert_eq!(b.statement.block.env_hash, keccak256(&raw));
    assert_eq!(env_hash(&b.envelopes), keccak256(&raw));
    assert_eq!(env_hash(&[]), [0; 32]);
    let mut plain = p.clone();
    plain.envelopes.clear();
    assert_eq!(build(&plain, 2).statement.block.env_hash, [0; 32]);
    let g = Gens::new();
    let mut second = p.clone();
    second.envelopes.remove(0);
    let one = build(&second, 2);
    assert_eq!(one.envelopes[0].role, Role::TaxAccount);
    type Edit = fn(&mut TaxPayment<C>);
    let edits: [Edit; 6] = [
        |p| p.block.pay_id = [1; 32],
        // CTR-MTX-0026: a salt of 0, its own payId (the unedited payment above is the control)
        |p| {
            let r = PayRef {
                salt: [0; 32],
                ..p.reference.clone().unwrap()
            };
            p.block.pay_id = r.pay_id();
            p.reference = Some(r);
        },
        |p| p.reference = None,
        |p| p.envelopes.swap(0, 1),
        |p| p.envelopes[1].role = Role::Payee,
        |p| p.envelopes[0].kem_pk.truncate(1_600),
    ];
    for (i, f) in edits.into_iter().enumerate() {
        let mut q = p.clone();
        f(&mut q);
        let r = prove_tax(&g, &key(0), &q, &mut rng(3));
        assert!(matches!(r, Err(ZError::BadStatement(_))), "edit {i}");
    }
}

/// CTR-UA-0079: every `admission` row of pqchat/tree.json at the seal: an accepted key takes an envelope, a refused one takes
/// none (a `pk_X` that is not canonical too, which X25519 alone would take).
#[test]
fn tax_envelope_kem_admission() {
    let (r, uid) = (reference(), [0x24; 32]);
    let id = r.pay_id();
    let c = EnvelopeContext {
        family: FAMILY_ZETHER_POOL,
        role: Role::Payee,
        chain_uid: &uid,
        token: &[0x11; 20],
        recipient: &[1; 32],
        kem_version: 3,
        pay_id: &id,
    };
    let v = load("pqchat/tree.json");
    let rows = |k: &str| v["admission"][k].as_array().unwrap().clone();
    let (accepted, refused) = (rows("accepted"), rows("refused"));
    assert_eq!((accepted.len(), refused.len()), (7, 17));
    let sealed = |x: &Value| seal_envelope(&[9; 32], &c, &hx(&x["kemPk"]), &r);
    for x in &accepted {
        assert!(sealed(x).is_ok(), "{}", x["name"]);
    }
    for x in &refused {
        assert!(sealed(x).is_err(), "{}", x["name"]);
    }
}

/// What the views answer for a build.
fn views(b: &TaxBuilt<C>) -> (TokenAt, [u8; 32], TaxedEntry, Vec<u8>) {
    let h = &b.statement.header;
    let at = TokenAt {
        chain_id: h.chain_id,
        chain_uid: h.chain_uid,
        token: h.token,
    };
    let entry = entry_ref(
        h.chain_id,
        &h.chain_uid,
        &h.token,
        &key(0).ua(),
        h.send_counter,
    );
    let has = |r| b.envelopes.iter().any(|e| e.role == r);
    let e = TaxedEntry {
        from_ua: key(0).ua(),
        send_counter: h.send_counter,
        tax_class: b.statement.tax_class,
        fee_leg: b.statement.legs.len() == 3,
        auditor_on: b.statement.auditor_on(),
        envelope_payee: has(Role::Payee),
        envelope_tax: has(Role::TaxAccount),
        pay_id: b.statement.block.pay_id,
    };
    (at, entry, e, b.statement.record())
}

/// ZTX-0023: each recipient opens its own envelope and the sender re-opens both from state and its key; the parts are told by
/// the flags; a key replaced at the recorded version is "no envelope".
#[test]
fn tax_envelopes_from_state() {
    let b = build(&with_envelopes(true), 4);
    let (at, _, e, record) = views(&b);
    let sender = key(0);
    for (env, (i, ua)) in b.envelopes.iter().zip([(1, key(1).ua()), (2, key(2).ua())]) {
        let (sk, pk) = kem(i);
        let v = env.kem_version;
        assert!(open(&at, &e, env.role, &ua, v, &sk, &env.bytes) == Some(reference()));
        let again = |k: &_, pk: &[u8], v| reopen(k, &at, &e, &record, env.role, v, pk, &env.bytes);
        assert!(again(&sender, &pk, v) == Some(reference()));
        assert!(again(&sender, &kem(3).1, v).is_none(), "a replaced key");
        assert!(again(&sender, &pk, v + 1).is_none());
        assert!(again(&key(5), &pk, v).is_none(), "another sender");
        let other = if i == 1 {
            Role::TaxAccount
        } else {
            Role::Payee
        };
        assert!(open(&at, &e, other, &ua, v, &sk, &env.bytes).is_none());
        let mut absent = e.clone();
        (absent.envelope_payee, absent.envelope_tax) = (i == 2, i == 1);
        assert!(open(&at, &absent, env.role, &ua, v, &sk, &env.bytes).is_none());
        assert!(reopen(&sender, &at, &e, &record[1..], env.role, v, &pk, &env.bytes).is_none());
    }
}

#[cfg(feature = "hazmat")]
mod reader {
    use super::*;
    use serde_json::json;
    use zether_prover::api::call;
    use zether_prover::elgamal::BsgsParams;
    use zether_prover::tax_state::{read_taxed_credit, Receiver};

    const P: BsgsParams = BsgsParams {
        table_bits: 18,
        bound_bits: 24,
    };

    /// ZTX-0023: from its key, the token and the views' answers each receiver names the buyer and its own leg; the entry
    /// reference is rebuilt from the buyer and the counter; hostile answers are errors, never a panic.
    #[test]
    fn tax_entry_reader() {
        for auditor in [true, false] {
            let b = build(&with_envelopes(auditor), 5);
            let (at, entry, e, record) = views(&b);
            let amounts = [1_000, 100, 7];
            let who = [Receiver::Payee, Receiver::TaxAccount, Receiver::FeePayee];
            for i in 0..3 {
                let k = key(i as u32 + 1);
                let c = read_taxed_credit(&k, &at, &entry, &e, &record, P).unwrap();
                assert_eq!((c.receiver, c.amount), (who[i], amounts[i]));
                assert_eq!((c.from_ua, c.send_counter), (key(0).ua(), 3));
                assert_eq!((c.entry_ref, c.tax_class, c.pay_id), (entry, 2, e.pay_id));
                assert_eq!((c.payee, c.tax_account), (key(1).ua(), key(2).ua()));
                assert_eq!(c.fee_payee, Some(key(3).ua()));
            }
            let k = key(1);
            let bad = |at: &TokenAt, entry: &[u8; 32], e: &TaxedEntry, r: &[u8], k: &_| {
                assert!(read_taxed_credit(k, at, entry, e, r, P).is_err());
            };
            bad(&at, &entry, &e, &record, &key(7));
            bad(&at, &[1; 32], &e, &record, &k);
            bad(&TokenAt { chain_id: 1, ..at }, &entry, &e, &record, &k);
            for f in [
                |e: &mut TaxedEntry| e.from_ua[0] ^= 1,
                |e: &mut TaxedEntry| e.send_counter += 1,
                |e: &mut TaxedEntry| e.tax_class = 0,
                |e: &mut TaxedEntry| e.tax_class = 17,
                |e: &mut TaxedEntry| e.fee_leg = false,
            ] {
                let mut e = e.clone();
                f(&mut e);
                bad(&at, &entry, &e, &record, &k);
            }
            for n in [0, 15, 16, 656, 1_296, 1_935] {
                bad(&at, &entry, &e, &record[..n], &k);
            }
        }
    }

    fn hex0(b: &[u8]) -> String {
        format!("0x{}", hex::encode(b))
    }

    /// The commands: a payment by its named fields, verified, read by each receiver, recovered by the sender through the
    /// built `recoverTransfer`, both envelopes opened. The tax account's answer has no field for `N` or a rate.
    #[test]
    fn tax_commands() {
        let p = with_envelopes(true);
        let run = |cmd: &str, v: &Value| -> Value {
            let out = call(cmd, &v.to_string()).unwrap_or_else(|e| panic!("{cmd}: {e}"));
            serde_json::from_str(&out).unwrap()
        };
        let keyed = |i: u32| json!({"x": hex0(&encode_scalar::<C>(&key(i).x))});
        let pt = |p: zether_prover::curve::G<C>| hex0(&zether_prover::curve::encode_point::<C>(&p));
        let r = reference();
        let req = json!({
            "curve": "bls12381", "key": keyed(0),
            "chainId": 31337, "chainUid": hex0(&[0x24; 32]), "token": hex0(&[0x11; 20]),
            "envelopeBinding": hex0(&[0x5d; 32]), "sendCounter": 3, "accSeq": 5, "validUntilBlock": 1000,
            "acc": {"C": pt(p.acc.c), "D": pt(p.acc.d)}, "balance": p.balance.to_string(),
            "taxClass": 2,
            "terms": {"taxRateLo": "100000", "taxFloor": "0", "taxRateHi": "100000", "taxCap": "0", "minAmt": "0",
                "feeRateLo": "0", "feeFloor": "0"},
            "net": {"ua": hex0(&key(1).ua()), "yTo": pt(key(1).y), "amount": "1000"},
            "tax": {"ua": hex0(&key(2).ua()), "yTo": pt(key(2).y), "amount": "100"},
            "relayFee": {"ua": hex0(&key(3).ua()), "yTo": pt(key(3).y), "amount": "7"},
            "tokenAuditor": pt(key(9).y), "auditor": true, "auditorUA": hex0(&key(9).ua()),
            "payId": hex0(&r.pay_id()), "reference": {"salt": hex0(&r.salt), "payNo": hex0(&r.pay_no)},
            "envelopes": [{"role": 0, "kemVersion": "3", "kemPk": hex0(&kem(1).1)},
                {"role": 1, "kemVersion": "8", "kemPk": hex0(&kem(2).1)}],
        });
        let b = run("proveTax", &req);
        assert!(b.get("witness").is_none(), "the answer carries no witness");
        // the token has an auditor key, this payment carries no copies: every copy O (review OC-3)
        let mut no_copies = req.clone();
        no_copies["auditor"] = json!(false);
        no_copies["auditorUA"] = Value::Null;
        let nc = run("proveTax", &no_copies);
        let st = hex::decode(&nc["statement"].as_str().unwrap()[2..]).unwrap();
        for j in 0..3 {
            let at = 928 + (6 + 4 * j) * 128;
            assert!(
                st[at + 256..at + 512].iter().all(|x| *x == 0),
                "leg {j}: C_aud and D_aud are O"
            );
        }
        assert!(st[928 + 128..928 + 256].iter().all(|x| *x == 0), "Y_a = O");
        assert_eq!(
            run(
                "verifyTax",
                &json!({"curve": "bls12381", "statement": b["statement"], "proof": b["proof"]})
            ),
            json!({"ok": true})
        );
        let text = b["proof"].as_str().unwrap();
        let last = if text.ends_with('0') { "1" } else { "0" };
        let bad = format!("{}{last}", &text[..text.len() - 1]);
        assert_eq!(
            run(
                "verifyTax",
                &json!({"curve": "bls12381", "statement": b["statement"], "proof": bad})
            )["ok"],
            false
        );
        // the named refusals reach the caller as the name alone
        for (path, v, name) in [
            ("/tax/amount", json!("99"), "TAX_BELOW_FLOOR"),
            ("/net/amount", json!("18446744073709551616"), "AMOUNT_RANGE"),
            (
                "/tax/ua",
                json!(hex0(&key(1).ua())),
                "RECIPIENT_KEY_MISMATCH",
            ),
            ("/tokenAuditor", json!(pt(key(2).y)), "EQUAL_KEYS"),
            // PTX-0011, PTX-0012: a reference beyond the simple one
            ("/reference/schema", json!(1), "PAY_ENVELOPE_META"),
            ("/reference/body", json!("0x01"), "PAY_ENVELOPE_META"),
        ] {
            let mut q = req.clone();
            match q.pointer_mut(path) {
                Some(at) => *at = v,
                None => {
                    let (parent, field) = path.rsplit_once('/').unwrap();
                    q.pointer_mut(parent).unwrap()[field] = v;
                }
            }
            if path == "/tokenAuditor" {
                q["auditorUA"] = json!(hex0(&key(2).ua())); // the name follows the key, so the leg's key is what refuses
            }
            assert_eq!(call("proveTax", &q.to_string()), Err(name.to_string()));
        }
        let entry = json!({"fromUA": hex0(&key(0).ua()), "sendCounter": 3, "taxClass": 2, "feeLeg": true, "auditorOn": true,
            "envelopePayee": true, "envelopeTax": true, "payId": hex0(&r.pay_id())});
        let base = json!({"curve": "bls12381", "chainId": 31337, "chainUid": hex0(&[0x24; 32]), "token": hex0(&[0x11; 20]),
            "entryRef": b["entryRef"], "taxedEntry": entry, "record": b["record"], "tableBits": 18, "boundBits": 24});
        let read = |i: u32| {
            let mut q = base.clone();
            q["key"] = keyed(i);
            run("readTaxedCredit", &q)
        };
        let common = json!({"entryRef": b["entryRef"], "fromUA": hex0(&key(0).ua()), "sendCounter": "3", "taxClass": 2,
            "payId": hex0(&r.pay_id()), "payee": hex0(&key(1).ua()), "taxAccount": hex0(&key(2).ua()),
            "feePayee": hex0(&key(3).ua())});
        for (i, role, field, amount) in [
            (1, "payee", "net", "1000"),
            (2, "taxAccount", "tax", "100"),
            (3, "feePayee", "relayFee", "7"),
        ] {
            let mut want = common.clone();
            want["receiver"] = json!(role);
            want[field] = json!(amount);
            assert_eq!(
                read(i),
                want,
                "{role}: its own leg and nothing computed from it"
            );
        }
        // the sender, by the built recovery: the record is a multi-recipient one (ZTX-0023)
        let sent = run(
            "recoverTransfer",
            &json!({"curve": "bls12381", "key": keyed(0), "chainId": 31337,
            "chainUid": hex0(&[0x24; 32]), "token": hex0(&[0x11; 20]), "sendCounter": 3, "entry": b["record"],
            "memo": b["memo"], "yAud": pt(key(9).y)}),
        );
        assert_eq!(sent["entryRef"], b["entryRef"]);
        let amounts: Vec<_> = sent["legs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["amount"].clone())
            .collect();
        assert_eq!(amounts, ["1000", "100", "7"]);
        for (role, i) in [(0u8, 1u8), (1, 2)] {
            let mut q = base.clone();
            q["role"] = json!(role);
            q["kemVersion"] = b["envelopes"][role as usize]["kemVersion"].clone();
            q["envelope"] = b["envelopes"][role as usize]["envelope"].clone();
            let mut open = q.clone();
            open["recipientUA"] = json!(hex0(&key(i as u32).ua()));
            open["kemSeed"] = json!(hex0(&kem(i).0));
            let mut again = q.clone();
            (again["key"], again["kemPk"]) = (keyed(0), json!(hex0(&kem(i).1)));
            let want = json!({"salt": hex0(&r.salt), "payNo": hex0(&r.pay_no)});
            assert_eq!(run("openPayEnvelope", &open)["reference"], want);
            assert_eq!(run("reopenPayEnvelope", &again)["reference"], want);
            open["kemSeed"] = json!(hex0(&kem(3).0));
            assert_eq!(run("openPayEnvelope", &open), json!({"reference": null}));
        }
    }
}

/// Without `hazmat` the commands that decrypt, open or prove over a caller's ciphertext are refused; the check is not.
#[cfg(not(feature = "hazmat"))]
#[test]
fn tax_commands_refused_without_hazmat() {
    use zether_prover::api::call;
    for cmd in [
        "proveTax",
        "readTaxedCredit",
        "openPayEnvelope",
        "reopenPayEnvelope",
    ] {
        let e = call(cmd, r#"{"curve":"bls12381"}"#).unwrap_err();
        assert!(e.contains("ARCH-POS-13"), "{cmd}: {e}");
    }
    let e = call("verifyTax", r#"{"curve":"bls12381"}"#).unwrap_err();
    assert!(e.contains("missing field"), "{e}");
}
