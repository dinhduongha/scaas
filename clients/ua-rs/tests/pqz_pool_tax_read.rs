// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Reading a taxed payment from the pool (PPX-0013, PPX-0043, PPX-0044, PPX-0051, PPX-0062): the blobs by their record, laid out
//! here and held to the ones the contract wrote; the payer's own payment by encrypting it again, from its words and state; the
//! seller's, the tax account's and the fee payee's credit under the auditor of the landing; a reference that does not open moves
//! nothing else. UNAUDITED.
// a build without a pool makes no payment from it
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_tax.rs"]
mod pool_tax;
use pool_tax::*;
use pqz_ffi::pool::hash::PoolMatrix;
use scaas_ua::derive_ua;
use scaas_ua::facade::pqz::{
    BlobRefusal, BuildRead, FeeBlob, KemLatest, MainBlob, PayReference, PaymentKemRead,
    PaymentKemRecord, ReferenceKeys, SealTo, SentAt, TaxPayment, TaxedBlob,
};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_pool::{
    PqzPoolRules, PqzPoolTaxAt, PqzPoolTaxBuilt, PqzPoolTaxKey, PqzPoolTaxPaid,
};
use scaas_ua::pqz3k::{
    AuditorKeys, Checked, Credit, LandingAuditor, LegKeys, Origin, PqzKeyHandle, Reads, Refused,
    RollEntry, RollOver, RollShown, Scope, TaxChecked, TaxCredit, VersionedKeys,
};
use scaas_ua::ua_portable::{payment_kem_record_digest, purpose_payment_kem, UASig};
use scaas_ua::wallet::{ua_sig, Error, UaKey, Wallet};
use serde_json::Value;

const SELLER: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const KIND: u16 = 0x0131;
const FINAL: Reads = Reads {
    block: 90,
    finalized: true,
    strict_majority: true,
};
const PAY_NO: ([u8; 32], [u8; 32]) = ([0x5A; 32], [0x9A; 32]);

fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
/// PPX-0043's blobs of the call `(args, out)` to `payee`, as the code of each: written here from the spec.
fn blobs(args: &Value, payee: &[u8; 32], out: &Value, r: &TaxedBlob, kv_a: u64) -> [Vec<u8>; 2] {
    let g = |k: &str| h(&out[k]);
    let nf = digest(&args["nullifier"]);
    let kv = |vs: &[(bool, u64)]| {
        let vs: Vec<u64> = vs.iter().filter(|v| v.0).map(|v| v.1).collect();
        let mut b: Vec<u8> = vs.iter().flat_map(|v| v.to_be_bytes()).collect();
        // PFS-0003: the nullifier and the kind 2
        b.extend(nf.iter().flat_map(|w| w.to_be_bytes()));
        b.extend([2, vs.len() as u8]);
        b
    };
    let opening = |k: &str| {
        let o = &out[k];
        [h(&o["mlkemCt"]), h(&o["x25519Eph"]), h(&o["sealedSeed"])].concat()
    };
    let version = |k: &str| num(&args[k]);
    let mut main = vec![0];
    main.extend([h(&args["salt"]), g("uPay")].concat());
    main.extend([g("vNet"), g("vNetAuditor"), payee.to_vec()].concat());
    main.extend([g("vTax"), g("vTaxAuditor"), h(&args["taxAccount"])].concat());
    if r.fee_shared {
        main.extend([g("vFee"), g("vFeeAuditor"), h(&args["feePayee"])].concat());
    }
    main.extend(h(&args["payId"]));
    for (k, wide) in [
        ("taxRateLo", false),
        ("taxFloor", true),
        ("taxRateHi", false),
        ("taxCap", true),
        ("minAmt", true),
        ("feeRateLo", false),
        ("feeFloor", true),
    ] {
        let b = num(&args[k]).to_be_bytes();
        main.extend(&b[if wide { 0 } else { 4 }..]);
    }
    for (on, k) in [(r.envelope0, "envPayee"), (r.envelope1, "envTax")] {
        if on {
            main.extend(g(k));
            main.extend(num(&out[format!("{k}KemVersion")]).to_be_bytes());
        }
    }
    if r.sealed_ref {
        main.extend(g("sealedRef"));
    }
    if r.opening {
        main.extend([opening("openingPayee"), opening("openingTax")].concat());
        if r.auditor_on {
            main.extend(opening("openingAuditor"));
        }
    }
    main.extend([0; 32]);
    main.extend(kv(&[
        (true, version("payeeKeyVersion")),
        (true, version("taxKeyVersion")),
        (r.fee_shared, version("feeKeyVersion")),
        (r.auditor_on, kv_a),
    ]));
    let mut fee = vec![];
    if r.fee_leg && !r.fee_shared {
        fee = [
            vec![0],
            g("uFee"),
            g("vFee"),
            g("vFeeAuditor"),
            h(&args["feePayee"]),
        ]
        .concat();
        if r.opening {
            fee.extend(opening("openingFee"));
            if r.auditor_on {
                fee.extend(opening("openingFeeAuditor"));
            }
        }
        fee.extend(kv(&[
            (true, version("feeKeyVersion")),
            (r.auditor_on, kv_a),
        ]));
    }
    [main, fee]
}

/// A landed payment: its blobs, their records, its nullifier.
struct Landed {
    main: Vec<u8>,
    fee: Vec<u8>,
    rec: TaxedBlob,
    fee_rec: TaxedBlob,
    nf: scaas_ua::facade::pqz_pool::Elem,
}
/// The record of a fee blob beside `r`, the main one's.
fn fee_record(r: &TaxedBlob) -> TaxedBlob {
    TaxedBlob {
        part: 2,
        envelope0: false,
        envelope1: false,
        sealed_ref: false,
        other: [0xB1; 20],
        ..*r
    }
}
fn land(b: &PqzPoolTaxBuilt, payee: &[u8; 32], rules: &PqzPoolRules) -> Landed {
    let some = |k: &str| !h(&b.out[k]).is_empty();
    let fee_leg = some("vFee");
    let rec = TaxedBlob {
        part: 1,
        pool: true,
        fee_shared: fee_leg && !some("uFee"),
        opening: rules.opening,
        auditor_on: rules.auditor,
        fee_leg,
        envelope0: some("envPayee"),
        envelope1: some("envTax"),
        sealed_ref: some("sealedRef"),
        tax_class: 1,
        auditor_epoch: EPOCH as u32,
        auditor_ua: if rules.auditor { AUD } else { [0; 32] },
        other: if some("uFee") { [0xB2; 20] } else { [0; 20] },
    };
    let [main, fee] = blobs(&b.op, payee, &b.out, &rec, 4);
    Landed {
        main,
        fee,
        rec,
        fee_rec: fee_record(&rec),
        nf: digest(&b.op["nullifier"]),
    }
}
/// The payment of `p` built whole and landed.
fn paid(w: &World, rules: PqzPoolRules, r: &BuildRead, p: &TaxPayment) -> Landed {
    let made = w.prepare(rules, 0, r, p).unwrap();
    let after = landed(made.shown().step_a.as_ref().unwrap(), &rules);
    let b = w.h.prove_tax_step_b(&made, &after, &yes(&made)).unwrap();
    land(&b, &p.payee, &rules)
}
/// The keys of a page's tails: the read's parties, and one more version and one more UA that the tails do not name.
fn keys<'a>(r: &'a BuildRead) -> Vec<PqzPoolTaxKey<'a>> {
    let one = |p: &'a scaas_ua::facade::pqz::PartyRead, ua, more| PqzPoolTaxKey {
        ua,
        version: p.record.as_ref().unwrap().version + more,
        pk: p.key.as_ref().unwrap(),
    };
    let mut k = vec![
        one(&r.parties[0], AUD, 9),
        one(&r.parties[1], [0x7E; 32], 0),
    ];
    k.extend(r.parties.iter().map(|p| one(p, p.ua, 0)));
    k
}
fn at<'a>(l: &'a Landed, keys: &'a [PqzPoolTaxKey<'a>]) -> PqzPoolTaxAt<'a> {
    let at = PqzPoolTaxAt {
        nullifier: l.nf,
        main: (&l.main, &l.rec),
        fee: (!l.fee.is_empty()).then_some((&l.fee, &l.fee_rec)),
        keys,
        kem_keys: [None; 2],
    };
    assert_eq!(format!("{at:?}"), "PqzPoolTaxAt { .. }");
    at
}
fn amounts(p: &PqzPoolTaxPaid) -> [u64; 3] {
    [p.net, p.tax, p.hidden_fee]
}
fn no(p: &PqzPoolTaxPaid) -> Option<([u8; 32], [u8; 32])> {
    p.reference.map(|r| (r.salt, r.pay_no))
}

/// The contract's own blobs, of each of its six forms: the layout of [`blobs`], and every object read at its place by the record.
/// The record alone says what a blob is: with one flag changed, and by every reader of a sender's own debit, it is refused.
#[test]
fn pool_tax_blobs_read_by_their_record() {
    let dir = format!(
        "{}/../../smartcontracts/vectors/pqz-pool/{}",
        env!("CARGO_MANIFEST_DIR"),
        pqz_ffi::stmt::SET
    );
    let load = |f: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap()).unwrap()
    };
    let e = load("entries.json");
    let (mut todo, mut n) = (vec![&e], 0);
    while let Some(v) = todo.pop() {
        let o = match v {
            Value::Array(a) => {
                todo.extend(a);
                continue;
            }
            Value::Object(o) if o.get("entry").is_some_and(|e| e == "mtxPoolPayWithTax") => o,
            Value::Object(o) => {
                todo.extend(o.values());
                continue;
            }
            _ => continue,
        };
        n += 1;
        let (args, row) = (&o["args"], load(o["rowFile"].as_str().unwrap()));
        let on = |k: &str| o["record"][k].as_bool().unwrap();
        let w32 = |v: &Value| -> [u8; 32] { h(v).try_into().unwrap() };
        let r = TaxedBlob {
            part: 1,
            pool: on("pool"),
            fee_shared: on("feeShared"),
            opening: on("opening"),
            auditor_on: on("auditorOn"),
            fee_leg: on("feeLeg"),
            envelope0: on("envelope0"),
            envelope1: on("envelope1"),
            sealed_ref: on("sealedRef"),
            tax_class: num(&o["record"]["taxClass"]) as u8,
            auditor_epoch: num(&o["record"]["auditorEpoch"]) as u32,
            auditor_ua: o["record"].get("auditorUA").map_or([0; 32], w32),
            other: [0; 20],
        };
        let payee = w32(&o["payee"]);
        let code = |k: &str| match h(&row[k]) {
            b if b.is_empty() => b,
            b => [vec![0], b].concat(),
        };
        let (main, fee) = (code("mainBlob"), code("feeBlob"));
        assert_eq!(
            blobs(args, &payee, &row["out"], &r, 0),
            [main.clone(), fee.clone()]
        );

        let b = MainBlob::parse(&main, &r).unwrap();
        let out = |k: &str| h(&row["out"][k]);
        let some = |k: &str| Some(out(k)).filter(|b| !b.is_empty());
        assert_eq!((b.payee, b.tax_account), (payee, w32(&args["taxAccount"])));
        assert_eq!(
            (b.pu_pay, b.pay_id),
            (&out("uPay")[..], w32(&args["payId"]))
        );
        assert_eq!(b.pv.map(<[u8]>::to_vec), [out("vNet"), out("vTax")]);
        let copies = [some("vNetAuditor"), some("vTaxAuditor")];
        assert_eq!(b.pv_a.map(|c| c.map(<[u8]>::to_vec)), copies);
        assert_eq!((b.pu_f, b.pv_f, b.tail.own_tag), (None, None, [0; 32]));
        let t = b.terms.unwrap();
        for (k, v) in [
            ("taxRateLo", t.words.rate_lo.into()),
            ("taxFloor", t.words.floor),
            ("taxRateHi", t.words.rate_hi.into()),
            ("taxCap", t.words.cap),
            ("minAmt", t.min_amt),
            ("feeRateLo", t.fee_rate_lo.into()),
            ("feeFloor", t.fee_floor),
        ] {
            assert_eq!(num(&args[k]), v, "{k}");
        }
        let nf = digest(&args["nullifier"]);
        assert_eq!(b.tail.origin, Some(Origin::Pool { nullifier: nf }));
        let (uid, token) = (
            w32(&args["chainUid"]),
            h(&args["token"]).try_into().unwrap(),
        );
        assert_eq!(
            b.tail.origin.unwrap().entry_ref(1, &uid, &token),
            w32(&o["entryRef"])
        );
        let legs = 2 + usize::from(r.fee_shared) + usize::from(r.auditor_on);
        assert_eq!(b.tail.kv.len(), legs);
        assert_eq!(b.fee.is_some(), r.fee_shared);
        if let Some(f) = b.fee {
            assert_eq!(
                (f.pv, f.fee_payee),
                (&out("vFee")[..], w32(&args["feePayee"]))
            );
            assert_eq!(f.pv_a.map(<[u8]>::to_vec), some("vFeeAuditor"));
        }
        let f_rec = fee_record(&r);
        if !fee.is_empty() {
            let f = FeeBlob::parse(&fee, &f_rec).unwrap();
            assert_eq!((f.pu_fee, f.pv), (&out("uFee")[..], &out("vFee")[..]));
            assert_eq!(f.fee_payee, w32(&args["feePayee"]));
            assert_eq!(f.origin, Origin::Pool { nullifier: nf });
        }
        // the built layout, which had no origin
        let n = main.len();
        let bare = [&main[..n - 66], &main[n - 1..]].concat();
        assert_eq!(MainBlob::parse(&bare, &r).err(), Some(BlobRefusal::Origin));

        type Flag = fn(&mut TaxedBlob);
        let flags: [(&str, Flag); 4] = [
            ("the fee leg elsewhere", |r| r.fee_shared = !r.fee_shared),
            ("the auditor", |r| r.auditor_on = !r.auditor_on),
            ("the opening", |r| r.opening = !r.opening),
            ("an envelope", |r| r.envelope0 = !r.envelope0),
        ];
        for (what, f) in flags {
            let mut x = r;
            f(&mut x);
            let e = MainBlob::parse(&main, &x).err();
            assert_eq!(e, Some(BlobRefusal::Malformed), "{what}");
        }
        let x = TaxedBlob {
            pool: false,
            fee_shared: false,
            ..r
        };
        let e = MainBlob::parse(&main, &x).err();
        let want = match r.fee_shared {
            true => BlobRefusal::Malformed, // the count of its legs
            false => BlobRefusal::Origin,
        };
        assert_eq!(e, Some(want), "not the pool's");
        assert_eq!(FeeBlob::parse(&main, &r).err(), Some(BlobRefusal::MainBlob));
        assert_eq!(
            MainBlob::parse(&main, &f_rec).err(),
            Some(BlobRefusal::FeeBlob)
        );

        // nobody's own debit, though its tag is one anybody can write
        let sent = SentAt {
            chain_uid: UID,
            token: TOKEN,
            from_ua: UA,
            send_counter: 0,
            code: &main,
            record: &r,
            fee_payee: None,
            sealed_memo: None,
            reference: ReferenceKeys::None,
        };
        let own = wallet();
        let key = own.pqz_key(0, 0).unwrap();
        assert_eq!(key.read_sent_tax(&sent).err(), Some(Error::Argument));
    }
    // the rows are of one set
    assert_eq!(
        n,
        if pqz_ffi::stmt::SET == "n2304-kmax4096" {
            6
        } else {
            0
        }
    );
}

/// A recipient of an envelope: its payment KEM key 1 with its stored signature.
struct Payee {
    w: Wallet,
    kd: Vec<u8>,
    ua: [u8; 32],
    kem: Vec<u8>,
    sig: UASig,
}
fn payee(index: u32) -> Payee {
    let w = Wallet::from_mnemonic(SELLER, "").unwrap();
    let key = w.ua_key(KIND, 0, index).unwrap();
    let kd = key.key_data();
    let ua = derive_ua(KIND, &kd, false).unwrap();
    let kem = w.payment_kem_key(ua, 2, 1).unwrap().kem_pk();
    let d = payment_kem_record_digest(&ua, 2, 1, &kem).unwrap();
    let sig = ua_sig(&key, None, &purpose_payment_kem(), &d).unwrap();
    Payee {
        w,
        kd,
        ua,
        kem,
        sig,
    }
}
impl Payee {
    fn read(&self) -> PaymentKemRead<'_> {
        PaymentKemRead {
            ua: self.ua,
            latest: Some(KemLatest::Version(1)),
            record: Some(PaymentKemRecord {
                version: 1,
                kem_pk: &self.kem,
                kem_pk_hash: scaas_ua::keccak256(&self.kem),
                sig: &self.sig,
                kind: KIND,
                key_data: &self.kd,
                members: &|_| None,
                at: &|_, _| None,
                accepted: None,
            }),
        }
    }
}

/// The payer from its words and state alone: the amounts, the parties, `payId` and the terms of a payment of each form; the
/// reference where a carrier is in state, and none where none is. The full view handle reads the same.
#[test]
fn pool_tax_recover_from_state() {
    let w = world(PoolMatrix::Mds);
    let sealed = |to| PayReference::Sealed { meta: meta(), to };
    let (s, t) = (payee(0), payee(1));
    let enveloped = |to: SealTo| {
        let mut r = read(&PLAIN);
        (r.parties[0].ua, r.parties[1].ua) = (s.ua, t.ua);
        r.tax_account = Some(t.ua);
        r.payment_kem = vec![s.read(), t.read()];
        let p = TaxPayment {
            payee: s.ua,
            reference: sealed(to),
            ..payment(true)
        };
        (r, p)
    };
    let group = TaxPayment {
        reference: sealed(SealTo::PaymentGroup),
        ..payment(true)
    };
    let (r0, p0) = enveloped(SealTo::Payee);
    let (r1, p1) = enveloped(SealTo::PayeeAndTaxAccount);
    let cases = [
        (NO_AUDITOR, read(&NO_AUDITOR), payment(false), None),
        (NO_AUDITOR, read(&NO_AUDITOR), payment(true), None),
        (PLAIN, read(&PLAIN), payment(true), None),
        (PLAIN, r0, p0, Some(PAY_NO)),
        (PLAIN, r1, p1, Some(PAY_NO)),
        (OPENING, read(&OPENING), payment(false), None),
        (OPENING, read(&OPENING), group, Some(PAY_NO)),
    ];
    for (i, (rules, r, p, want)) in cases.iter().enumerate() {
        let l = paid(&w, *rules, r, p);
        let fee = p.hidden_fee.is_some();
        // restored: another wallet object of the same words
        let restored = wallet();
        let spend = restored.pqz_pool_spend(UA).unwrap();
        let full = spend.full_view().unwrap();
        let k = keys(r);
        let mut at = at(&l, &k);
        at.kem_keys = [Some(&s.kem), Some(&t.kem)];
        let before = counters();
        let got = spend.read_tax_payment(&w.t, &at).unwrap().expect("its own");
        assert_eq!(full.read_tax_payment(&w.t, &at), Ok(Some(got)), "{i}");
        assert_eq!(counters(), before);
        assert_eq!(amounts(&got), [1000, 100, if fee { 13 } else { 0 }], "{i}");
        assert_eq!(
            (got.payee, got.tax_account),
            (p.payee, r.tax_account.unwrap())
        );
        assert_eq!(got.fee_payee, fee.then_some(FEE));
        assert_eq!((got.class, got.terms.words.rate_lo), (1, 100_000));
        assert_eq!((got.terms.min_amt, got.pay_id != [0; 32]), (500, true));
        assert_eq!(no(&got), *want, "{i}: not in state, or read from it");
        assert_eq!(format!("{got:?}"), "PqzPoolTaxPaid");
        // the envelope's own reader, by the same record
        if l.rec.envelope0 {
            let b = MainBlob::parse(&l.main, &l.rec).unwrap();
            let k = s.w.payment_kem_key(s.ua, 2, 1).unwrap();
            let e = k.open_pay_envelope(&UID, &TOKEN, &b).unwrap().unwrap();
            assert_eq!((e.salt, e.pay_no), PAY_NO);
        }
        // a reference that does not reopen takes nothing else away
        if l.rec.envelope0 && !l.rec.envelope1 {
            at.kem_keys = [Some(&t.kem), None];
            let got = spend.read_tax_payment(&w.t, &at).unwrap().unwrap();
            assert_eq!((amounts(&got), no(&got)), ([1000, 100, 13], None));
        }
    }
}

/// What makes a payment the reader's own is the encryption, never the zero tag that every payout of the pool has: another
/// wallet's, or one with any stored ciphertext changed, is read as another payer's, with nothing of it returned.
#[test]
fn pool_tax_payer_reads_by_reencryption() {
    let w = world(PoolMatrix::Mds);
    let other = w.w.pqz_pool_spend([0x52; 32]).unwrap();
    for rules in [PLAIN, OPENING] {
        let r = read(&rules);
        let l = paid(&w, rules, &r, &payment(true));
        let k = keys(&r);
        let own = |l: &Landed| w.h.read_tax_payment(&w.t, &at(l, &k)).unwrap();
        assert!(own(&l).is_some(), "control");
        let foreign = other.read_tax_payment(&w.t, &at(&l, &k));
        assert_eq!(foreign, Ok(None), "another payer's");
        let foreign = other
            .full_view()
            .unwrap()
            .read_tax_payment(&w.t, &at(&l, &k));
        assert_eq!(foreign, Ok(None));
        let bent = |f: &dyn Fn(&mut Landed)| {
            let mut x = Landed {
                main: l.main.clone(),
                fee: l.fee.clone(),
                ..l
            };
            f(&mut x);
            own(&x)
        };
        // the last byte of each packed part, from the blob's start: salt, u, then per leg v, its copy and the UA
        let leg = 1 + 16 + PKP;
        let mut parts = vec![
            ("the salt", 16),
            ("u", leg - 1),
            ("the net", leg + VP - 1),
            ("its copy", leg + 2 * VP - 1),
            ("the tax", leg + 32 + 3 * VP - 1),
            ("its copy", leg + 32 + 4 * VP - 1),
        ];
        if l.rec.fee_shared {
            parts.push(("the fee", leg + 64 + 5 * VP - 1));
            parts.push(("its copy", leg + 64 + 6 * VP - 1));
        }
        for (what, i) in parts {
            assert_eq!(bent(&|l| l.main[i] ^= 1), None, "{what}");
        }
        if !l.fee.is_empty() {
            // the payment group is this wallet's own, so its fee blob is not another payer's: to be read again
            let no = Err(Error::Argument);
            for (what, i) in [("u", PKP), ("v", PKP + VP), ("copy", PKP + 2 * VP)] {
                let mut fee = l.fee.clone();
                fee[i] ^= 1;
                let x = Landed {
                    main: l.main.clone(),
                    fee,
                    ..l
                };
                let got = w.h.read_tax_payment(&w.t, &at(&x, &k));
                assert_eq!(got, no, "the fee's {what}");
            }
            let second = paid(&w, rules, &r, &payment(true));
            let mixed = Landed {
                main: l.main.clone(),
                fee: second.fee,
                ..l
            };
            let got = w.h.read_tax_payment(&w.t, &at(&mixed, &k));
            assert_eq!(got, no, "another payment's fee blob");
        }
        // another nullifier, in the record and in the blobs' origin (PFS-0003): `.. ‖ nullifier(64) ‖ 2 ‖ n`
        let other_nf = |l: &mut Landed| {
            l.nf[0] ^= 1;
            for code in [&mut l.main, &mut l.fee] {
                if let Some(at) = code.len().checked_sub(66) {
                    code[at + 7] ^= 1;
                }
            }
        };
        assert_eq!(bent(&other_nf), None, "another nullifier");

        // a page that is not whole is read again, never taken for another payer's
        let argument = |at: &PqzPoolTaxAt| {
            assert_eq!(w.h.read_tax_payment(&w.t, at), Err(Error::Argument));
        };
        let nf = |f: &dyn Fn(&mut [u64; 8])| {
            let mut nf = l.nf;
            f(&mut nf);
            nf
        };
        // a blob whose origin is not the nullifier it was read under
        argument(&at(
            &Landed {
                main: l.main.clone(),
                fee: l.fee.clone(),
                nf: nf(&|n| n[0] ^= 1),
                ..l
            },
            &k,
        ));
        for i in 2..k.len() {
            let mut less = k.clone();
            less.remove(i);
            argument(&at(&l, &less));
        }
        if !l.fee.is_empty() {
            let mut x = at(&l, &k);
            x.fee = None;
            argument(&x);
            let mut rec = l.fee_rec;
            rec.auditor_epoch += 1;
            x.fee = Some((&l.fee, &rec));
            argument(&x);
        }
        let plain = TaxedBlob {
            pool: false,
            fee_shared: false,
            ..l.rec
        };
        let mut x = at(&l, &k);
        x.main.1 = &plain;
        argument(&x);
    }
}

// ------------------------------------------------------------------------------ the credits, on a token with openings

/// The holders of a payment's keys: the seller, the tax account, the fee payee, the auditor of the landing; the first signs.
struct Readers {
    _w: Wallet,
    key: UaKey,
    ua: [[u8; 32]; 4],
    h: [PqzKeyHandle; 4],
}
fn readers() -> Readers {
    let w = Wallet::from_mnemonic(SELLER, "").unwrap();
    let key = w.ua_key(KIND, 0, 0).unwrap();
    let ua = [
        derive_ua(KIND, &key.key_data(), false).unwrap(),
        TAX,
        FEE,
        AUD,
    ];
    let mut h = [0, 1, 2, 3].map(|i| holder(ua[i], 0x60 + i as u8, i as u64 + 1));
    // the wallet's own handle: a rollover is signed by a UA key of the same wallet
    h[0] = w.pqz_scoped_key(&scope(ua[0], 1)).unwrap();
    Readers { _w: w, key, ua, h }
}
fn scope(ua: [u8; 32], version: u64) -> Scope {
    Scope {
        account: 0,
        index: 0,
        ua,
        kind: 0x0130,
        chain_uid: UID,
        token: Some(TOKEN),
        version,
    }
}
fn holder(ua: [u8; 32], b: u8, version: u64) -> PqzKeyHandle {
    PqzKeyHandle::vectors_from_secrets(&[b; 32], &[b; 96], &scope(ua, version)).unwrap()
}
fn slot(u_off: usize, v_off: usize) -> [u8; 32] {
    let mut w = [0xB1; 32];
    w[20..22].copy_from_slice(&(u_off as u16).to_be_bytes());
    w[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
    w[24..].copy_from_slice(&9u64.to_be_bytes());
    w
}
fn slot_of(leg: usize) -> [u8; 32] {
    match leg {
        0 => slot(16, 16 + PKP),
        1 => slot(16, 48 + PKP + 2 * VP),
        _ => slot(0, PKP),
    }
}
impl Readers {
    /// The payment to them with its reference sealed to the payment's group, landed.
    fn paid(&self, w: &World) -> Landed {
        let mut r = read(&OPENING);
        for (i, p) in r.parties.iter_mut().enumerate() {
            (p.ua, p.key) = (self.ua[i], Some(self.h[i].pk()));
            p.open_kem = Some(self.h[i].open_kem_pk());
        }
        let p = TaxPayment {
            payee: self.ua[0],
            reference: PayReference::Sealed {
                meta: meta(),
                to: SealTo::PaymentGroup,
            },
            ..payment(true)
        };
        paid(w, OPENING, &r, &p)
    }
    /// Reader `leg`'s check of its credit, with the keys of `auditor`.
    fn check(
        &self,
        l: &Landed,
        leg: usize,
        auditor: (&PqzKeyHandle, [u8; 32]),
        change: impl FnOnce(&mut TaxCredit),
    ) -> Result<TaxChecked, Refused> {
        let keys = self.h.each_ref().map(|h| (h.pk(), h.open_kem_pk()));
        let aud = (auditor.0.pk(), auditor.0.open_kem_pk());
        let fee = leg == 2;
        let mut c = TaxCredit {
            token: TOKEN,
            index: 1,
            slot: slot_of(leg),
            code: if fee { &l.fee } else { &l.main },
            record: if fee { &l.fee_rec } else { &l.rec },
            other: (!fee).then(|| VersionedKeys {
                version: 2 - leg as u64,
                keys: LegKeys {
                    pk: &keys[1 - leg].0,
                    kem_pk: &keys[1 - leg].1,
                },
            }),
            auditor: Some(LandingAuditor {
                version: 4,
                keys: AuditorKeys {
                    ua: auditor.1,
                    pk: &aud.0,
                    kem_pk: &aud.1,
                },
            }),
            reads: FINAL,
        };
        change(&mut c);
        self.h[leg].check_tax(&c)
    }
    fn good(&self, l: &Landed, leg: usize) -> TaxChecked {
        self.check(l, leg, (&self.h[3], AUD), |_| ()).unwrap()
    }
}
fn accepted(c: &TaxChecked) -> Option<u64> {
    match c.outcome {
        Checked::Accepted(_, x) => Some(x),
        Checked::Skip(_) => None,
    }
}
fn reference(c: &TaxChecked) -> Option<([u8; 32], [u8; 32])> {
    c.reference.map(|r| (r.salt, r.pay_no))
}

/// The record gives each reader its own opening: the seller's is the first, the tax account's the second. Read as another blob,
/// or by the check of an untaxed credit, it is refused and never skipped.
#[test]
fn pool_tax_reader_checks_record() {
    let (w, r) = (world(PoolMatrix::Mds), readers());
    let l = r.paid(&w);
    for (leg, n, other, no) in [
        (0, 1000, Some(100), Some(PAY_NO)),
        (1, 100, Some(1000), Some(PAY_NO)),
        (2, 13, None, None),
    ] {
        let c = r.good(&l, leg);
        assert_eq!((accepted(&c), c.leg), (Some(n), leg as u8));
        assert_eq!((c.other, reference(&c)), (other, no));
        assert_eq!(c.pay_id.is_some(), leg != 2);
        assert_eq!(r.h[leg].secret_loads(), 0, "no PQZ secret");
    }
    let keys = r.h.each_ref().map(|h| (h.pk(), h.open_kem_pk()));
    let of = |i: usize| VersionedKeys {
        version: i as u64 + 1,
        keys: LegKeys {
            pk: &keys[i].0,
            kem_pk: &keys[i].1,
        },
    };
    let audit = |code, rec, keys: &[VersionedKeys]| r.h[3].audit_tax(&TOKEN, code, rec, keys);
    let a = audit(&l.main, &l.rec, &[of(0), of(1)]).unwrap().unwrap();
    assert_eq!(a.legs, [(Some(1000), true), (Some(100), true)]);
    let a = audit(&l.fee, &l.fee_rec, &[of(2)]).unwrap().unwrap();
    assert_eq!(a.legs, [(Some(13), true)]);

    let plain = TaxedBlob {
        pool: false,
        ..l.rec
    };
    for leg in [0, 1] {
        let e = r.check(&l, leg, (&r.h[3], AUD), |c| {
            c.record = Box::leak(Box::new(plain));
        });
        assert!(matches!(e, Err(Refused::Input(_))), "{leg}: {e:?}");
        // the untaxed credit's check, on a blob it cannot know
        for slot in [slot_of(0), slot_of(1), slot_of(2)] {
            for code in [&l.main, &l.fee] {
                let e = r.h[leg].check(&Credit {
                    token: TOKEN,
                    index: 1,
                    slot,
                    code,
                    auditor: Some(LandingAuditor {
                        version: 4,
                        keys: AuditorKeys {
                            ua: AUD,
                            pk: &keys[3].0,
                            kem_pk: &keys[3].1,
                        },
                    }),
                    reads: FINAL,
                });
                assert!(matches!(e, Err(Refused::Input(_))), "{leg}: {e:?}");
            }
        }
    }
}

/// The token's auditor was replaced twice since: every reader takes the auditor its blob's record names, and with it reads all; the
/// token's current one is refused as another's. The payer's own reading likewise.
#[test]
fn pool_tax_restore_after_auditor_replaced() {
    let w = world(PoolMatrix::Mds);
    let l = readers().paid(&w);
    // restored: the same keys, nothing kept
    let r = readers();
    let now = holder([0x7E; 32], 0x65, 4);
    for (leg, n) in [(0, 1000), (1, 100), (2, 13)] {
        let c = r.good(&l, leg);
        assert_eq!(accepted(&c), Some(n));
        assert_eq!(reference(&c), (leg != 2).then_some(PAY_NO));
        let e = r.check(&l, leg, (&now, [0x7E; 32]), |_| ());
        assert!(
            matches!(e, Err(Refused::Input(_))),
            "{leg}: the current one"
        );
        // its key under the old name: the check runs and fails
        let c = r.check(&l, leg, (&now, AUD), |_| ()).unwrap();
        assert_eq!((accepted(&c), reference(&c)), (None, None));
    }
    let pks: Vec<_> = r.h.iter().map(PqzKeyHandle::pk).collect();
    let (now_pk, mut k) = (now.pk(), vec![]);
    for (i, pk) in pks.iter().enumerate() {
        k.push(PqzPoolTaxKey {
            ua: r.ua[i],
            version: i as u64 + 1,
            pk,
        });
    }
    k.push(PqzPoolTaxKey {
        ua: [0x7E; 32],
        version: 4,
        pk: &now_pk,
    });
    let got = w.h.read_tax_payment(&w.t, &at(&l, &k)).unwrap().unwrap();
    assert_eq!((amounts(&got), no(&got)), ([1000, 100, 13], Some(PAY_NO)));
    let mut x = at(&l, &k);
    let current = TaxedBlob {
        auditor_ua: [0x7E; 32],
        ..l.rec
    };
    let fee = TaxedBlob {
        auditor_ua: [0x7E; 32],
        ..l.fee_rec
    };
    (x.main.1, x.fee) = (&current, Some((&l.fee[..], &fee)));
    assert_eq!(w.h.read_tax_payment(&w.t, &x), Ok(None), "the current one");
}

/// The sealed references of [`sealed_states`]: good, a flipped tag, another payment's, garbage.
fn sealed_states(l: &Landed, other: &Landed) -> [Vec<u8>; 4] {
    let seal = |l: &Landed| {
        MainBlob::parse(&l.main, &l.rec)
            .unwrap()
            .sealed_ref
            .unwrap()
            .to_vec()
    };
    let good = seal(l);
    let at = l.main.windows(80).position(|w| w == good).unwrap();
    let mut tag = good.clone();
    tag[79] ^= 1;
    [good, tag, seal(other), vec![0x5A; 80]].map(|s| {
        let mut m = l.main.clone();
        m[at..at + 80].copy_from_slice(&s);
        m
    })
}

/// A reference that does not open is no reference, and nothing else: the credit, the other leg and the payer's own amounts stand.
#[test]
fn pool_tax_sealedref_failure_keeps_holder_check() {
    let (w, r) = (world(PoolMatrix::Mds), readers());
    let (l, other) = (r.paid(&w), r.paid(&w));
    let pks: Vec<_> = r.h.iter().map(PqzKeyHandle::pk).collect();
    let k: Vec<_> = (0..4)
        .map(|i| PqzPoolTaxKey {
            ua: r.ua[i],
            version: i as u64 + 1,
            pk: &pks[i],
        })
        .collect();
    for (i, main) in sealed_states(&l, &other).into_iter().enumerate() {
        let want = (i == 0).then_some(PAY_NO);
        let l = Landed {
            main,
            fee: l.fee.clone(),
            ..l
        };
        for (leg, n) in [(0, 1000), (1, 100)] {
            let c = r.good(&l, leg);
            assert_eq!((accepted(&c), c.other), (Some(n), Some(1100 - n)), "{i}");
            assert_eq!(reference(&c), want, "{i}");
        }
        let got = w.h.read_tax_payment(&w.t, &at(&l, &k)).unwrap().unwrap();
        assert_eq!((amounts(&got), no(&got)), ([1000, 100, 13], want), "{i}");
    }
}

/// The same four states give the same rollover: the entry is rolled and never marked. A bad opening, the control, is a skip and
/// a mark.
#[test]
fn pool_tax_sealedref_failure_same_rollover() {
    let (w, r) = (world(PoolMatrix::Mds), readers());
    let (l, other) = (r.paid(&w), r.paid(&w));
    let mut slot0 = [0x11u8; 32];
    slot0[..2].fill(0);
    // verified off chain, keys of its own, openings
    (slot0[9], slot0[7], slot0[6]) = (1, 1, 1);
    let roll = |code: &[u8], outcome: &Checked, marks: &[u64]| {
        let entries = [RollEntry {
            index: 1,
            slot: slot_of(0),
            code: Some(code),
            outcome: Some(outcome),
        }];
        let o = RollOver {
            token: TOKEN,
            token_slot0: slot0,
            chain_id: DOMAIN.chain_id,
            roll_seq: 0,
            rolled: 1,
            n: 1,
            marks,
            entries: &entries,
            valid_until_block: 5000,
            reads: FINAL,
        };
        let shown = RollShown {
            n: 1,
            mark_count: marks.len() as u64,
            marks,
        };
        r.h[0].sign_roll_over(&o, &shown, &r.key).map(|_| ())
    };
    let unaccounted = Err(Refused::Unaccounted(1));
    let with = |main: Vec<u8>| Landed {
        main,
        fee: l.fee.clone(),
        ..l
    };
    for (i, main) in sealed_states(&l, &other).into_iter().enumerate() {
        let l = with(main);
        let c = r.good(&l, 0);
        assert_eq!(roll(&l.main, &c.outcome, &[]), Ok(()), "{i}");
        assert_eq!(roll(&l.main, &c.outcome, &[1]), unaccounted, "{i}: no mark");
    }
    let mut bad = l.main.clone();
    let tail = 1 + 8 * 3 + 32;
    let o = bad.len() - tail - 3 * pqz_ffi::opening::OPENING;
    bad[o] ^= 1;
    let l = with(bad);
    let c = r.good(&l, 0);
    assert_eq!((accepted(&c), reference(&c)), (None, None));
    assert_eq!(roll(&l.main, &c.outcome, &[]), unaccounted);
    assert_eq!(roll(&l.main, &c.outcome, &[1]), Ok(()));
}
