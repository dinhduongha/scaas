// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The checked build of the taxed payment from the pool (op 17; PPX-0013, PPX-0030, PPX-0031, PPX-0046): step A for `N + T + F`,
//! the taxed step B of the landed record, in every form of the statement; every refusal beside its control with nothing encrypted,
//! sealed or proved. UNAUDITED.
// a build without a pool makes no payment from it
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_tax.rs"]
mod pool_tax;
use pool_tax::*;
use pqz_ffi::pool::hash::PoolMatrix;
use pqz_ffi::stmt::pool::{
    decode_pool, op_tag, Body, Flags, NoteOutTax, PoolName, PoolStmt, PQZH_POOL_TAX_ID_MDS,
    PQZH_POOL_TAX_ID_P2,
};
use pqz_ffi::stmt::PQZL_ID;
use scaas_ua::facade::pqz::{
    AuditorRead, BuildRead, HiddenFee, KemLatest, KeyCache, PaymentKemRead, Served, TaxError,
    TaxPayment, TokenKeyClass,
};
use scaas_ua::facade::pqz_pack::unpack;
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, sign_verify_request, vectors_pqz_pool_at, vectors_pqz_pool_rng, Line, Out,
    PqzPoolKeyRecord, PqzPoolReaderKey, PqzPoolRecordWords, PqzPoolRng, PqzPoolRules,
    PqzPoolSigner, PqzPoolTaxBuilt, PqzPoolTaxLink, PqzPoolTaxPrepared, PqzPoolTaxReaders,
    PqzPoolTaxWarning, PqzPoolToken, PqzPoolVerifier, PqzPoolVerifyClass, PqzPoolVerifyOf,
    PqzPoolVerifyShown, Spent,
};
use scaas_ua::keccak256;
use scaas_ua::pqz3k::{PqzKeyHandle, Refused, Scope};
use scaas_ua::tax::{pool_split, TaxRefusal};
use scaas_ua::wallet::{pqz_pool_typed_data, Error};
use serde_json::{json, Value};

fn proved(op: u8, stmt: &[u8], proof: &[u8]) -> PoolStmt {
    pqz_ffi::pool::init().unwrap();
    assert_eq!(pqz_ffi::pool::verify(op, stmt, proof), Ok(true), "op {op}");
    decode_pool(op, stmt).unwrap()
}
fn body(s: PoolStmt) -> NoteOutTax {
    match s.body {
        Body::NoteOutTax(b) => b,
        _ => panic!("not op 17"),
    }
}
fn lanes(x: &[u64]) -> Vec<u8> {
    x.iter().flat_map(|w| w.to_be_bytes()).collect()
}
fn stored(v: &Value) -> Vec<u8> {
    unpack(&h(v)).unwrap()
}
/// Step A and step B of the payment, each proved, the record between them as step A's statement gives it.
fn build(w: &World, rules: PqzPoolRules, p: &PqzPoolTaxPrepared) -> PqzPoolTaxBuilt {
    let c = yes(p);
    let a = w.h.prove_tax_step_a(&w.args(rules), p, &c).unwrap();
    assert_eq!(Some(&a.op), p.shown().step_a.as_ref());
    proved(9, &a.stmt, &a.proof);
    w.h.prove_tax_step_b(p, &landed(&a.op, &rules), &c).unwrap()
}
/// `keccak256(abi.encode(..))` of the five openings of `out`, written here from the ABI.
fn openings_hash(out: &Value) -> [u8; 32] {
    let word = |n: usize| [&[0; 24][..], &(n as u64).to_be_bytes()].concat();
    let bytes = |b: Vec<u8>| {
        [
            word(b.len()),
            b.clone(),
            vec![0; b.len().wrapping_neg() % 32],
        ]
        .concat()
    };
    let parts = [
        "openingPayee",
        "openingTax",
        "openingAuditor",
        "openingFee",
        "openingFeeAuditor",
    ]
    .map(|k| {
        let (ct, eph, seed) = (
            bytes(h(&out[k]["mlkemCt"])),
            h(&out[k]["x25519Eph"]),
            bytes(h(&out[k]["sealedSeed"])),
        );
        [word(96), eph, word(96 + ct.len()), ct, seed].concat()
    });
    let mut at = 32 * parts.len();
    let mut head = vec![];
    for p in &parts {
        head.extend(word(at));
        at += p.len();
    }
    keccak256(&[head, parts.concat()].concat())
}
fn vectors(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz-pool/{}/{name}",
        env!("CARGO_MANIFEST_DIR"),
        pqz_ffi::stmt::SET
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// Every form of the statement: with openings and without, the auditor's copy or none, no fee leg, one in the payment's
/// randomness, one in its own; both matrices. Step A is the pool's own and says nothing of a tax; step B verifies as op 17 under
/// the tax proof system, its `ctx` the struct's hash and its words the read's; one changed byte of the proof does not verify.
#[test]
fn pool_tax_every_form_proves() {
    let forms: [(PoolMatrix, PqzPoolRules, bool, PoolName); 6] = [
        (PoolMatrix::Mds, NO_AUDITOR, false, PoolName::NoteOutTax),
        (PoolMatrix::P2, PLAIN, false, PoolName::NoteOutTax),
        (PoolMatrix::Mds, NO_AUDITOR, true, PoolName::NoteOutTaxFee),
        // the fee leg shares the randomness where the set admits the auditor over three legs
        (PoolMatrix::P2, PLAIN, true, shared_with_auditor()),
        (
            PoolMatrix::P2,
            PqzPoolRules {
                auditor: false,
                ..OPENING
            },
            true,
            PoolName::NoteOutTaxFee2,
        ),
        (PoolMatrix::Mds, OPENING, true, PoolName::NoteOutTaxFee2),
    ];
    for (matrix, rules, fee, name) in forms {
        let what = format!(
            "{name:?}, openings {}, auditor {}",
            rules.opening, rules.auditor
        );
        let w = world(matrix);
        let (r, p) = (read(&rules), payment(fee));
        let made = w.prepare(rules, 0, &r, &p).unwrap();
        let mut b = build(&w, rules, &made);
        let s = proved(17, &b.stmt, &b.proof);
        let f = Flags {
            a: false,
            c: false,
            l: false,
            u: rules.auditor,
        };
        assert_eq!(s.header.op_tag, op_tag(name, f), "{what}");
        let id = match matrix {
            PoolMatrix::Mds => PQZH_POOL_TAX_ID_MDS,
            PoolMatrix::P2 => PQZH_POOL_TAX_ID_P2,
        };
        assert_eq!(s.header.psid, id, "{what}");
        let td = pqz_pool_typed_data("PqzPoolPayWithTax", &TOKEN, DOMAIN.chain_id, &UID, &b.op);
        assert_eq!(s.header.ctx, td.unwrap().struct_hash().unwrap(), "{what}");
        let s = body(s);
        let bl = &s.block;
        assert_eq!((bl.payee, bl.tax_account), (PAYEE, TAX));
        assert_eq!(bl.fee_payee, if fee { FEE } else { [0; 32] });
        assert_eq!(
            (bl.tax_rate_lo, bl.min_amt, bl.pay_id),
            (100_000, 500, [0x1D; 32])
        );
        assert_eq!(bl.fee_rate_lo, if fee { 10_000 } else { 0 });
        let keys = [0x60, 0x61, 0x62].map(|b| party(UA, b, 1).key.unwrap());
        for (l, k) in s.legs.iter().zip(&keys) {
            assert_eq!(lanes(&l.pk), k[..], "{what}: the read's key");
        }
        // the entry's output is the statement's ciphertexts in the stored form
        let v = ["vNet", "vTax", "vFee"].map(|k| stored(&b.out[k]));
        let v_a = ["vNetAuditor", "vTaxAuditor", "vFeeAuditor"].map(|k| stored(&b.out[k]));
        for j in 0..3 {
            let leg = s.legs.get(j);
            assert_eq!(v[j], leg.map_or(vec![], |l| lanes(&l.v)), "{what}: leg {j}");
            let copy = leg.and_then(|l| l.v_a.as_ref());
            assert_eq!(
                v_a[j],
                copy.map_or(vec![], |v| lanes(v)),
                "{what}: copy {j}"
            );
            assert_eq!(
                copy.is_some(),
                leg.is_some() && rules.auditor,
                "{what}: optional too"
            );
        }
        assert_eq!(stored(&b.out["uPay"]), lanes(&s.u[0]), "{what}");
        assert_eq!(
            stored(&b.out["uFee"]),
            s.u.get(1).map_or(vec![], |u| lanes(u)),
            "{what}"
        );
        let want = if rules.opening {
            openings_hash(&b.out)
        } else {
            [0; 32]
        };
        assert_eq!(h(&b.op["openingsHash"]), want, "{what}");
        for (k, on) in [
            ("openingPayee", true),
            ("openingTax", true),
            ("openingAuditor", rules.auditor),
            ("openingFee", fee),
            ("openingFeeAuditor", fee && rules.auditor),
        ] {
            let len = h(&b.out[k]["mlkemCt"]).len();
            assert_eq!(len != 0, on && rules.opening, "{what}: {k}");
        }
        b.proof[4000] ^= 1;
        assert_ne!(
            pqz_ffi::pool::verify(17, &b.stmt, &b.proof),
            Ok(true),
            "{what}"
        );
    }
}
fn shared_with_auditor() -> PoolName {
    match pqz_ffi::stmt::legs_per_group(true) {
        3.. => PoolName::NoteOutTaxFee,
        _ => PoolName::NoteOutTaxFee2,
    }
}

/// The hash of the openings as the contract takes it, over a call it accepted.
#[test]
fn pool_tax_openings_hash_is_the_contract_s() {
    let mut n = 0;
    let e = vectors("entries.json");
    let mut todo = vec![&e];
    while let Some(v) = todo.pop() {
        match v {
            Value::Array(a) => todo.extend(a),
            Value::Object(o) if o.get("entry") == Some(&json!("mtxPoolPayWithTax")) => {
                let row = vectors(o["rowFile"].as_str().unwrap());
                if o["record"]["opening"] == true {
                    n += 1;
                    assert_eq!(h(&o["args"]["openingsHash"]), openings_hash(&row["out"]));
                }
            }
            Value::Object(o) => todo.extend(o.values()),
            _ => {}
        }
    }
    // the rows are of one set
    assert_eq!(
        n,
        if pqz_ffi::stmt::SET == "n2304-kmax4096" {
            2
        } else {
            0
        }
    );
}

/// `derive.json`'s payment seeds: the label, the legs with their key hashes and versions, the auditor's or none.
#[test]
fn pool_tax_seed_rows() {
    let d = vectors("derive.json");
    let rows = d["seedPay"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let w32 = |v: &Value| -> [u8; 32] { h(v).try_into().unwrap() };
    let kv = |v: &Value| match v {
        Value::String(s) => s.parse::<u64>().unwrap(),
        v => v.as_u64().unwrap(),
    };
    let set = world(PoolMatrix::Mds).t.set;
    for r in rows {
        let party = |l: &Value| (w32(&l["ua"]), w32(&l["pkKeccak"]), kv(&l["keyVersion"]));
        let legs = r["legs"].as_array().unwrap().iter().map(party);
        let (pk_a_hash, kv_a) = match &r["auditor"] {
            Value::Null => (keccak256(&[]), 0),
            a => (w32(&a["pkKeccak"]), kv(&a["keyVersion"])),
        };
        let line = Line::SeedPay {
            spent: Spent {
                chain_uid: w32(&r["chainUid"]),
                token: h(&r["token"]).try_into().unwrap(),
                nf: elem(&h(&r["nullifier"])),
                salt: h(&r["salt"]).try_into().unwrap(),
            },
            legs: legs.collect(),
            pk_a_hash,
            kv_a,
        };
        let Out::Bytes(b) = vectors_pqz_pool_at(set, &h(&r["fvkSeed"]), &line).unwrap() else {
            panic!("bytes")
        };
        assert_eq!(b, h(&r["seedPay"]));
    }
}

type Change = fn(&mut BuildRead, &mut TaxPayment);
/// Each change of the read or the payment refuses by its name, with nothing encrypted or proved; the unchanged one prepares.
fn refused(rules: PqzPoolRules, cases: &[(&str, TaxRefusal, Change)]) {
    let w = world(PoolMatrix::Mds);
    let (r, p) = (read(&rules), payment(true));
    let made = w.prepare(rules, 0, &r, &p).unwrap();
    let after = landed(made.shown().step_a.as_ref().unwrap(), &rules);
    assert!(w.again(rules, &after, &r, &p).is_ok(), "control");
    let before = counters();
    for (what, want, change) in cases {
        let (mut r, mut p) = (r.clone(), p.clone());
        change(&mut r, &mut p);
        let e = w.prepare(rules, 0, &r, &p).err();
        assert_eq!(e, Some(TaxError::Tax(*want)), "{what}");
        let e = w.again(rules, &after, &r, &p).err();
        assert_eq!(e, Some(TaxError::Tax(*want)), "{what}, after step A");
    }
    assert_eq!(counters(), before);
}

/// Every party's key is taken with its evidence: on a token with keys of its own the stored proof, checked here.
#[test]
fn pool_tax_key_registration_checked() {
    use TaxRefusal::*;
    refused(
        PLAIN,
        &[
            ("not proven", KeyRegistrationUnverified, |r, _| {
                r.parties[3].record.as_mut().unwrap().proven = false
            }),
            ("no record", ReadUnverified, |r, _| {
                r.parties[0].record = None
            }),
            (
                "discovered nodes that did not agree",
                ReadUnverified,
                |r, _| r.served = Served::Discovered,
            ),
            ("no auditor answer", ReadUnverified, |r, _| r.auditor = None),
        ],
    );
    refused(
        OPENING,
        &[
            ("no proof stored", KeyRegistrationUnverified, |r, _| {
                let p = &mut r.parties[2];
                p.record.as_mut().unwrap().proven = false;
                p.proof = Some(vec![]);
            }),
            ("a proof not fetched", ReadUnverified, |r, _| {
                r.parties[1].record.as_mut().unwrap().proven = false
            }),
        ],
    );
}

/// The keys under one randomness differ pairwise: of the four, one case for each pair.
#[test]
fn pool_tax_equal_keys() {
    let same =
        |i: usize, j: usize| move |r: &mut BuildRead| r.parties[j].key = r.parties[i].key.clone();
    let w = world(PoolMatrix::Mds);
    for (i, j) in [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)] {
        let mut r = read(&PLAIN);
        same(i, j)(&mut r);
        let e = w.prepare(PLAIN, 0, &r, &payment(true)).err();
        assert_eq!(e, Some(TaxError::Tax(TaxRefusal::EqualKeys)), "{i} and {j}");
    }
}

/// The fee payee's opening key is none of the other group's.
#[test]
fn pool_tax_equal_opening_keys() {
    use TaxRefusal::EqualOpeningKeys;
    refused(
        OPENING,
        &[
            ("the payee's", EqualOpeningKeys, |r, _| {
                r.parties[2].open_kem = r.parties[0].open_kem.clone()
            }),
            ("the tax account's", EqualOpeningKeys, |r, _| {
                r.parties[2].open_kem = r.parties[1].open_kem.clone()
            }),
            ("the auditor's", EqualOpeningKeys, |r, _| {
                r.parties[2].open_kem = r.parties[3].open_kem.clone()
            }),
        ],
    );
}

/// An `msig` as a credited party of a token with openings is refused by name, on a new step A and on a landed one: no wallet can
/// open what is sealed to it there yet. On a token without openings the same read prepares.
#[test]
fn pool_tax_msig_party_refused() {
    let w = world(PoolMatrix::Mds);
    let p = payment(true);
    let e = || Some(TaxError::Sender(Refused::MsigRecipient));
    for (rules, want) in [(OPENING, e()), (PLAIN, None)] {
        let r = read(&rules);
        let made = w.prepare(rules, 0, &r, &p).unwrap();
        let after = landed(made.shown().step_a.as_ref().unwrap(), &rules);
        assert!(w.again(rules, &after, &r, &p).is_ok(), "control");
        let before = counters();
        for (i, ua) in [PAYEE, TAX, FEE].into_iter().enumerate() {
            let mut r = r.clone();
            assert_eq!(r.parties[i].ua, ua);
            r.parties[i].record.as_mut().unwrap().kind = 0x0120;
            let what = format!("party {i}, openings {}", rules.opening);
            assert_eq!(w.prepare(rules, 0, &r, &p).err(), want, "{what}");
            let e = w.again(rules, &after, &r, &p).err();
            assert_eq!(e, want, "{what}, after step A");
        }
        assert_eq!(counters(), before);
    }
}

/// An envelope is sealed to no key the read does not verify (the checks themselves are part 1's, `tax_build`).
#[test]
fn pool_tax_envelope_kem_record_checked() {
    let w = world(PoolMatrix::Mds);
    let mut p = payment(false);
    p.reference = scaas_ua::facade::pqz::PayReference::Sealed {
        meta: meta(),
        to: scaas_ua::facade::pqz::SealTo::Payee,
    };
    let mut r = read(&PLAIN);
    let refused = |r: &BuildRead| w.prepare(PLAIN, 0, r, &p).err();
    let before = counters();
    assert_eq!(refused(&r), Some(TaxError::Tax(TaxRefusal::ReadUnverified)));
    r.payment_kem = vec![PaymentKemRead {
        ua: PAYEE,
        latest: Some(KemLatest::NonePublished),
        record: None,
    }];
    assert_eq!(
        refused(&r),
        Some(TaxError::Tax(TaxRefusal::PayEnvelopeNoKey))
    );
    assert_eq!(counters(), before);
}

/// [`PAYEE`] as the read gives it on a token with keys of its own: its stored registration proof, not a proven record.
fn registered(r: &mut BuildRead) {
    let scope = Scope {
        account: 0,
        index: 0,
        ua: PAYEE,
        kind: 0x0130,
        chain_uid: UID,
        token: Some(TOKEN),
        version: 1,
    };
    let k = PqzKeyHandle::vectors_from_secrets(&[0x60; 32], &[0x60; 96], &scope).unwrap();
    let proof = k.vectors_prove_reg(&PQZL_ID, &[1; 32]).unwrap().proof;
    let p = &mut r.parties[0];
    let rec = p.record.as_mut().unwrap();
    (rec.proven, rec.pop_hash) = (false, keccak256(&proof));
    (p.key, p.open_kem, p.proof) = (Some(k.pk()), Some(k.open_kem_pk()), Some(proof));
}

/// A key whose proof was verified here once is taken from the caller's cache, and only from there; a changed proof is refused.
#[test]
fn pool_tax_key_cache() {
    let w = world(PoolMatrix::Mds);
    let a = w.args(OPENING);
    let (d, p) = (deposits(0), payment(true));
    let prepare = |r: &BuildRead, c: &mut KeyCache| {
        let made =
            w.h.prepare_tax_payment(&a, 0, None, &pay(r, &p, Some(&d)), c);
        made.err()
    };
    let mut r = read(&OPENING);
    registered(&mut r);
    let mut bad = r.clone();
    let f = bad.parties[0].proof.as_mut().unwrap();
    f[4000] ^= 1;
    let hash = keccak256(f);
    bad.parties[0].record.as_mut().unwrap().pop_hash = hash;
    let cache = &mut KeyCache::default();
    let e = Some(TaxError::Tax(TaxRefusal::KeyRegistrationUnverified));
    assert_eq!(prepare(&bad, cache), e, "a proof that does not verify");
    assert!(cache.entries().is_empty());
    assert_eq!(prepare(&r, cache), None);
    let mut bare = r.clone();
    (bare.parties[0].key, bare.parties[0].proof) = (None, None);
    assert_eq!(prepare(&bare, cache), None, "the key from the cache");
    let e = Some(TaxError::Tax(TaxRefusal::ReadUnverified));
    assert_eq!(prepare(&bare, &mut KeyCache::default()), e);
}

/// Step B's salt: its own at each preparation, never step A's; a source that fails or leaves the buffer zero gives nothing.
#[test]
fn pool_tax_salt_source() {
    let w = world(PoolMatrix::Mds);
    let (r, p) = (read(&PLAIN), payment(true));
    let made = w.prepare(PLAIN, 0, &r, &p).unwrap();
    let a = made.shown().step_a.clone().unwrap();
    let after = landed(&a, &PLAIN);
    let mut salts = vec![a["salt"].clone(), made.shown().step_b["salt"].clone()];
    for _ in 0..3 {
        let again = w.again(PLAIN, &after, &r, &p).unwrap();
        salts.push(again.shown().step_b["salt"].clone());
    }
    for (i, s) in salts.iter().enumerate() {
        assert_eq!(h(s).len(), 16);
        assert!(!salts[..i].contains(s), "salt {i} came back");
    }
    let before = counters();
    for bad in [PqzPoolRng::Fails, PqzPoolRng::LeavesZero] {
        vectors_pqz_pool_rng(bad);
        let e = w.again(PLAIN, &after, &r, &p).err();
        assert!(
            matches!(e, Some(TaxError::Sender(ref e)) if format!("{e:?}").contains("Rng")),
            "{e:?}"
        );
    }
    vectors_pqz_pool_rng(PqzPoolRng::Os);
    assert_eq!(counters(), before);
    assert!(w.again(PLAIN, &after, &r, &p).is_ok(), "control");
}

/// One hidden fee or one public `feeB`, never both: on a new step A and on a landed one.
#[test]
fn pool_tax_fee_mode() {
    let w = world(PoolMatrix::Mds);
    let r = read(&PLAIN);
    let mode = || Some(TaxError::Tax(TaxRefusal::PoolTaxFeeMode));
    let before = counters();
    assert_eq!(w.prepare(PLAIN, 3, &r, &payment(true)).err(), mode());
    let with_b = w.prepare(PLAIN, 3, &r, &payment(false)).unwrap();
    assert_eq!(with_b.shown().fee_b, 3, "a public fee without a fee leg");
    let hidden = w.prepare(PLAIN, 0, &r, &payment(true)).unwrap();
    // the landed step A with a `feeB`: no payment with a fee leg follows it
    let after = landed(with_b.shown().step_a.as_ref().unwrap(), &PLAIN);
    assert_eq!(after.fee_b, 3);
    let mut p = payment(false);
    (p.net, p.tax) = (988, 99);
    p.hidden_fee = Some(HiddenFee {
        payee: FEE,
        amount: 13,
    });
    assert_eq!(w.again(PLAIN, &after, &r, &p).err(), mode());
    assert!(w.again(PLAIN, &after, &r, &payment(false)).is_ok());
    let mut other = landed(hidden.shown().step_a.as_ref().unwrap(), &PLAIN);
    other.fee_b = 3;
    let e = w.h.prove_tax_step_b(&hidden, &other, &yes(&hidden)).err();
    assert_eq!(e, mode(), "a landed record that is not the one prepared");
    assert_eq!(counters(), before);
}

/// An amount no split meets is refused by name; the two beside it have one. Exactly 10 %: 1,110 has none, 1,109 is 1,009 and
/// 100, 1,111 is 1,010 and 101.
#[test]
fn pool_tax_no_split_refused() {
    let w = world(PoolMatrix::Mds);
    let r = read(&PLAIN);
    let words = r.terms.as_ref().unwrap().classes[0].words;
    let pay_of = |net, tax| TaxPayment {
        net,
        tax,
        ..payment(false)
    };
    for (total, want) in [
        (1109, Some((1009, 100))),
        (1110, None),
        (1111, Some((1010, 101))),
    ] {
        let split = pool_split(&words, 500, total);
        assert_eq!(split.ok(), want, "{total}");
        if want.is_none() {
            assert_eq!(split, Err(TaxRefusal::PoolTaxSum));
        }
    }
    let made = w.prepare(PLAIN, 0, &r, &pay_of(1009, 100)).unwrap();
    let after = landed(made.shown().step_a.as_ref().unwrap(), &PLAIN);
    let before = counters();
    assert!(w.again(PLAIN, &after, &r, &pay_of(1009, 100)).is_ok());
    let e = w.again(PLAIN, &after, &r, &pay_of(1010, 101)).err();
    assert_eq!(
        e,
        Some(TaxError::Tax(TaxRefusal::PoolTaxSum)),
        "another total than the record's"
    );
    let e = w.again(PLAIN, &after, &r, &pay_of(1009, 101)).err();
    assert_eq!(
        e,
        Some(TaxError::Tax(TaxRefusal::AboveCap)),
        "the rule before the sum"
    );
    assert_eq!(counters(), before);
}

/// Op 17 is proved by the checked build alone, over its own record: another record, epoch, wallet or read builds nothing, and no
/// other file of the crate names the relation.
#[test]
fn pool_tax_only_checked_build_proves() {
    let w = world(PoolMatrix::Mds);
    let (r, p) = (read(&PLAIN), payment(true));
    let made = w.prepare(PLAIN, 0, &r, &p).unwrap();
    let c = yes(&made);
    let good = landed(made.shown().step_a.as_ref().unwrap(), &PLAIN);
    let before = counters();
    let arg = || Some(TaxError::from(Error::Argument));
    for (what, f) in [
        (
            "cw",
            (|l| l.record.cw[0] ^= 1) as fn(&mut scaas_ua::facade::pqz_pool::PqzPoolTaxLanded),
        ),
        ("nullifier", |l| l.record.nullifier[0] ^= 1),
        ("salt", |l| l.record.salt[0] ^= 1),
        ("recipient", |l| l.record.recipient[0] ^= 1),
        ("wMemo", |l| l.record.w_memo[0] ^= 1),
    ] {
        let mut bad = good;
        f(&mut bad);
        assert_eq!(w.h.prove_tax_step_b(&made, &bad, &c).err(), arg(), "{what}");
        assert_eq!(
            w.again(PLAIN, &bad, &r, &p).err(),
            arg(),
            "{what}, prepared again"
        );
    }
    let mut late = good;
    late.auditor_epoch += 1;
    let e = Some(TaxError::Tax(TaxRefusal::ReadUnverified));
    assert_eq!(
        w.h.prove_tax_step_b(&made, &late, &c).err(),
        e,
        "a new auditor"
    );
    assert_eq!(w.again(PLAIN, &late, &r, &p).err(), e);
    for (what, f) in [
        (
            "another chain",
            (|r| r.chain_uid = [1; 32]) as fn(&mut BuildRead),
        ),
        ("another token", |r| r.token = [1; 20]),
        ("another key class", |r| {
            r.class = TokenKeyClass::OffchainShared
        }),
        ("no auditor on a token that has one", |r| {
            r.auditor = Some(AuditorRead::Off)
        }),
    ] {
        let mut x = r.clone();
        f(&mut x);
        assert_eq!(w.prepare(PLAIN, 0, &x, &p).err(), arg(), "{what}");
    }
    assert_eq!(counters(), before);
    // the same confirmed build again gives the same ciphertexts
    let b = [(); 2].map(|()| w.h.prove_tax_step_b(&made, &good, &c).unwrap());
    assert_eq!(
        (&b[0].op, &b[0].out, &b[0].stmt),
        (&b[1].op, &b[1].out, &b[1].stmt)
    );

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut dirs, mut named) = (vec![src], vec![]);
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if std::fs::read_to_string(&p).is_ok_and(|s| s.contains("NoteOutTax")) {
                named.push(p.file_name().unwrap().to_str().unwrap().to_string());
            }
        }
    }
    // the other one rebuilds a landed statement to verify a proof over it (SAU-0040), and proves nothing
    named.sort();
    assert_eq!(named, ["second_proven.rs", "tax.rs"]);
    let src = include_str!("../src/facade/pqz_pool/second_proven.rs");
    assert!(!src.contains(".prove("));
}

/// The key encrypted to is the read's; a bundle of the seller's request that says otherwise is reported and not used.
#[test]
fn pool_tax_bundle_not_evidence() {
    let w = world(PoolMatrix::Mds);
    let (r, p) = (read(&PLAIN), payment(false));
    let a = w.args(PLAIN);
    let d = deposits(0);
    let bundle = |b: u8, version: u64| {
        let key = party(PAYEE, b, 1).key.unwrap();
        request_bundle(&w.t, &key, version)
    };
    for (b, version, differs) in [(0x60, 1, false), (0x55, 1, true), (0x60, 9, true)] {
        let req = bundle(b, version);
        let mut x = pay(&r, &p, Some(&d));
        x.bundle = req.bundle();
        assert!(x.bundle.is_some());
        let made =
            w.h.prepare_tax_payment(&a, 0, None, &x, &mut KeyCache::default())
                .unwrap();
        let s = made.shown();
        assert_eq!(
            s.warnings.contains(&PqzPoolTaxWarning::BundleDiffers),
            differs
        );
        assert_eq!(s.step_b["payeeKeyVersion"], 1);
        if b == 0x55 {
            let after = landed(s.step_a.as_ref().unwrap(), &PLAIN);
            let b = w.h.prove_tax_step_b(&made, &after, &yes(&made)).unwrap();
            let s = body(decode_pool(17, &b.stmt).unwrap());
            assert_eq!(lanes(&s.legs[0].pk), party(PAYEE, 0x60, 1).key.unwrap());
        }
    }
}
/// A payment request of [`PAYEE`]'s wallet with a payout bundle of `key`.
fn request_bundle(
    t: &PqzPoolToken,
    key: &[u8],
    version: u64,
) -> scaas_ua::facade::pqz_pool::PqzPoolRequest {
    use scaas_ua::facade::pqz_pool::*;
    let wallet = wallet();
    let payee = wallet.pqz_pool_spend(PAYEE).unwrap();
    let hash = pqz_key_hash(key).unwrap();
    let read = PqzPoolIssueRead {
        kem_pk_hash: payee.payment_kem_key(1).unwrap().kem_pk_hash(),
        record: Some(PqzPoolKeyRecord {
            scope: 1,
            version,
            pqz_key_hash: hash,
            open_kem_hash: [0; 32],
        }),
        reads_agreed: true,
    };
    let b = json!({"scope": "0x01", "version": hx(&version.to_be_bytes()), "pqzKey": hx(key), "pqzKeyHash": hx(&hash)});
    let f = payee.issue_request(t, 1, 1, &read, Some(&b)).unwrap();
    PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
}

/// The class is the invoice's, one of the token's live ones, never picked by its terms.
#[test]
fn pool_tax_class_from_invoice() {
    use TaxRefusal::*;
    refused(
        PLAIN,
        &[
            ("retired", ClassNotLive, |r, _| {
                r.terms.as_mut().unwrap().classes[0].retired = true
            }),
            ("not the token's", ClassNotLive, |_, p| p.class = Some(2)),
            ("not named, two that fit", ClassRequired, |r, p| {
                let c = &mut r.terms.as_mut().unwrap().classes;
                c.push(scaas_ua::tax::TaxClass { id: 2, ..c[0] });
                p.class = None;
            }),
        ],
    );
}

/// The link of a token that has one: to the read's auditor, over the prepared step A's commitment; it goes with step A and is not
/// asked for elsewhere.
#[test]
fn pool_tax_link_goes_with_step_a() {
    let rules = PqzPoolRules {
        auditor_link: true,
        ..OPENING
    };
    let w = world(PoolMatrix::Mds);
    let (r, p) = (read(&rules), payment(true));
    let made = w.prepare(rules, 0, &r, &p).unwrap();
    let c = yes(&made);
    let a = w.h.prove_tax_step_a(&w.args(rules), &made, &c).unwrap();
    let l = w.h.prove_tax_link(&made, &c).unwrap();
    proved(9, &a.stmt, &a.proof);
    proved(14, &l.stmt, &l.proof);
    for (k, v) in made.shown().link.as_ref().unwrap().as_object().unwrap() {
        assert_eq!(&l.op[k], v, "{k}");
    }
    assert_eq!(l.op["nullifier"], a.op["nullifier"]);
    // built again later, for the landed step A
    let after = landed(&a.op, &rules);
    let d = deposits(FEE_L);
    let link = PqzPoolTaxLink {
        sender: SENDER_L,
        link_commit: digest(&a.op["linkCommit"]),
        deposit_no: NO,
    };
    let x = pay(&r, &p, Some(&d));
    let again = w.h.prepare_tax_step_b(
        &w.t,
        &DOMAIN,
        &rules,
        &after,
        FEE_A + FEE_L,
        Some(link),
        &x,
        &mut KeyCache::default(),
    );
    let again = again.unwrap();
    let l2 = w.h.prove_tax_link(&again, &yes(&again)).unwrap();
    assert_eq!(l2.op, l.op, "the same link");
    let plain = w.prepare(PLAIN, 0, &read(&PLAIN), &p).unwrap();
    let e = w.h.prove_tax_link(&plain, &yes(&plain)).err();
    assert_eq!(
        e,
        Some(TaxError::from(Error::Argument)),
        "no link on this token"
    );
}

/// Who the test's verifier is, and its clock.
const VERIFIER: PqzPoolVerifier = PqzPoolVerifier {
    ua: [0x5E; 32],
    epoch: 2,
    now: 1_800_000_000,
    request_max_secs: 600,
    valid_max_secs: 3600,
    reads_agreed: true,
};
/// The request of the built taxed step B `b` by `subject`.
fn verify_request(b: &PqzPoolTaxBuilt, subject: [u8; 32]) -> Value {
    json!({"v": 1, "chainId": DOMAIN.chain_id, "token": hx(&TOKEN), "verifier": hx(&VERIFIER.ua), "pqzVerifierEpoch": 2,
        "op": {"entry": "mtxPoolPayWithTax", "args": {"b": b.op, "out": b.out}}, "statement": hx(&b.stmt), "proof": hx(&b.proof),
        "verdictValidUntil": "1800000420", "expiresAt": "1800000240", "subject": hx(&subject)})
}
fn verify_shown(q: &Value) -> PqzPoolVerifyShown<'_> {
    PqzPoolVerifyShown {
        class: PqzPoolVerifyClass::NoteOut,
        entry: "mtxPoolPayWithTax",
        token: TOKEN,
        verifier: VERIFIER.ua,
        epoch: VERIFIER.epoch,
        expires_at: 1_800_000_240,
        verdict_valid_until: 1_800_000_420,
        statement_hash: keccak256(&h(&q["statement"])),
        proof_hash: keccak256(&h(&q["proof"])),
        deposit: None,
        links_recipient: true,
        amount_in_clear: false,
    }
}

/// VS-0003, PPX-0063: the seller of a taxed step B asks for its verdict in every form of the statement, which is rebuilt from the
/// entry's named fields, the readers' records and the step-A record; one of them changed, nothing is signed.
#[test]
fn pool_tax_verify_request_is_rebuilt_and_signed() {
    let held = wallet();
    let key = held.ua_key(0x0131, 0, 0).unwrap();
    let payee = scaas_ua::derive_ua(0x0131, &key.key_data(), false).unwrap();
    let sealed = PqzPoolRules {
        auditor: false,
        ..OPENING
    };
    for (matrix, rules, fee) in [
        (PoolMatrix::P2, PLAIN, false),
        (PoolMatrix::Mds, NO_AUDITOR, true),
        (PoolMatrix::P2, sealed, true),
        (PoolMatrix::Mds, OPENING, true),
    ] {
        let what = format!("opening {}, auditor {}", rules.opening, rules.auditor);
        let w = world(matrix);
        let (mut r, mut p) = (read(&rules), payment(fee));
        r.parties[0].ua = payee;
        p.payee = payee;
        let made = w.prepare(rules, 0, &r, &p).unwrap();
        let after = landed(made.shown().step_a.as_ref().unwrap(), &rules).record;
        let b = build(&w, rules, &made);
        let records = r.parties.clone().into_iter().map(|p| {
            let (k, open) = (p.key.unwrap(), p.open_kem.unwrap());
            let record = PqzPoolKeyRecord {
                scope: rules.key_scope,
                version: p.record.unwrap().version,
                pqz_key_hash: pqz_key_hash(&k).unwrap(),
                open_kem_hash: match rules.opening {
                    true => keccak256(&open),
                    false => [0; 32],
                },
            };
            (p.ua, k, open, record)
        });
        let records: Vec<_> = records.collect();
        let reader = |i: usize| {
            let (ua, key, open, record) = &records[i];
            PqzPoolReaderKey {
                ua: *ua,
                key,
                open_kem: rules.opening.then_some(open),
                record,
            }
        };
        let to = PqzPoolTaxReaders {
            payee: reader(0),
            tax_account: reader(1),
            fee_payee: fee.then(|| reader(2)),
            auditor: rules.auditor.then(|| reader(3)),
        };
        let nf = keccak256(&lanes(&after.nullifier));
        // the pool's namespace and `stepA`'s place in it (CTR-PQP)
        let mut root =
            hex::decode("997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a885100");
        root.as_mut().unwrap()[31] = 130;
        let slot = keccak256(&[&nf[..], &root.unwrap()].concat());
        let cw = lanes(&after.cw);
        let words = PqzPoolRecordWords {
            slot,
            words: [
                cw[..32].try_into().unwrap(),
                cw[32..].try_into().unwrap(),
                payee,
                [0; 32],
            ],
        };
        let ask = |q: &Value, to: &PqzPoolTaxReaders, step_a: PqzPoolRecordWords<4>| {
            let of = PqzPoolVerifyOf::PayWithTax {
                rules,
                to: *to,
                step_a,
            };
            let by = PqzPoolSigner::Ua(&key);
            sign_verify_request(
                &DOMAIN,
                &w.t,
                q,
                &of,
                &VERIFIER,
                &verify_shown(q),
                &by,
                None,
                None,
            )
        };
        let q = verify_request(&b, payee);
        assert_eq!(ask(&q, &to, words).err(), None, "{what}");

        // each field of the entry on its own: the statement is rebuilt from it
        let no = |x: &Value, k: &str| {
            let e = ask(x, &to, words).err();
            let e = matches!(e, Some(Error::Argument | Error::HandoffMismatch));
            assert!(e, "{what}: {k}");
        };
        for (at, l) in [("b", &b.op), ("out", &b.out)] {
            for k in l.as_object().unwrap().keys() {
                let mut x = q.clone();
                let v = &mut x["op"]["args"][at][k];
                *v = match &*v {
                    Value::Object(o) if o.contains_key("w0") => {
                        let mut o = o.clone();
                        let mut b = h(&o["w0"]);
                        b[31] ^= 1;
                        o["w0"] = hx(&b).into();
                        o.into()
                    }
                    Value::Object(o) => {
                        let mut o = o.clone();
                        let mut b = h(&o["x25519Eph"]);
                        b[31] ^= 1;
                        o["x25519Eph"] = hx(&b).into();
                        o.into()
                    }
                    Value::String(s) if s.starts_with("0x") => {
                        let mut b = h(v);
                        match b.last_mut() {
                            Some(l) => *l ^= 1,
                            None => b = vec![1],
                        }
                        hx(&b).into()
                    }
                    n => {
                        let n = n.as_str().map_or_else(|| n.as_u64(), |s| s.parse().ok());
                        (n.unwrap() + 1).to_string().into()
                    }
                };
                no(&x, k);
            }
        }
        // the record, a reader's version or key, a reader too many or too few
        let mut other = words;
        other.words[0][31] ^= 1;
        assert!(ask(&q, &to, other).is_err(), "{what}: cw");
        let mut other = words;
        other.words[2][0] ^= 1;
        let e = ask(&q, &to, other).err();
        assert_eq!(e, Some(Error::Argument), "{what}: another recipient");
        let (mut version, mut hash) = (records[1].3, records[1].3);
        version.version += 1;
        hash.pqz_key_hash[0] ^= 1;
        for record in [&version, &hash] {
            let mut x = to;
            x.tax_account.record = record;
            assert_eq!(ask(&q, &x, words).err(), Some(Error::Argument), "{what}");
        }
        let flip = |there: bool, i| (!there).then(|| reader(i));
        for at in [2, 3] {
            let mut x = to;
            match at {
                2 => x.fee_payee = flip(fee, at),
                _ => x.auditor = flip(rules.auditor, at),
            }
            assert_eq!(ask(&q, &x, words).err(), Some(Error::Argument), "{what}");
        }
    }
}
