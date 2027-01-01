// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PTX-0045: a holder's own taxed payments listed again by its send counter, on the fake token of `common/tax_world.rs`. The
//! payments are `ua-rs`' own, one builder per key class, laid as the token stores them; the reader is the same seed in a store
//! that knows none of them. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;
#[path = "common/pqz_world.rs"]
mod pqz_world;
#[path = "common/tax_world.rs"]
mod tax_world;

use fake_chain::{uid, Fake, CHAIN_ID};
use pqz_world::*;
use scaas_sdk::confidential::{
    PqzTaxSent, PqzTaxSentAmounts, PqzTaxSentPayment, PqzTaxSentRequest,
};
use scaas_sdk::tax::invoice::{InvoiceReference, TaxSentReference};
use scaas_sdk::SdkError;
use scaas_ua::facade::pqz::{
    pqz_set, AcceptTokenKeyExposure, AuditorRead, BuildRead, HiddenFee, KemLatest, KeyCache,
    KeyRecord, Mode, PartyRead, PayReference, PaymentKemRead, PaymentKemRecord, ProvenTax, SealTo,
    Served, TaxPayment, TermsRead, TokenKeyClass,
};
use scaas_ua::facade::pqz_pack::pack;
use scaas_ua::keccak256;
use scaas_ua::pay::PayMeta;
use scaas_ua::pqz3k::{Debit, DebitTerms, Scope};
use scaas_ua::tax::{StatedTax, TaxClass, TaxWords};
use scaas_ua::ua_portable::{payment_kem_record_digest, purpose_payment_kem, UASig};
use scaas_ua::wallet::{ua_sig, Wallet};
use serde_json::{json, Value};
use tax_world::*;

/// `pq_kat`'s keys: the buyer, its payee, the tax account, the hidden fee's payee, the token's auditor and the one before it.
const BUYER: u32 = 1;
const PAYEE: u32 = 0;
const TAX: u32 = 2;
const FEE: u32 = 3;
const AUDITOR: u32 = 4;
const OLD_AUDITOR: u32 = 5;
/// What each debit shields for itself: its whole balance.
const IN: u64 = 5000;
const SALT: W = [0x5A; 32];

/// The token's key class, as its slot 0 says it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Class {
    Registry,
    Own,
    Opening,
    SharedOpening,
}
use Class::*;

impl Class {
    fn opening(self) -> bool {
        matches!(self, Opening | SharedOpening)
    }
    fn of(self) -> TokenKeyClass {
        match self {
            Registry => TokenKeyClass::Registry,
            SharedOpening => TokenKeyClass::OffchainShared,
            c => TokenKeyClass::OffchainToken {
                opening: c == Opening,
            },
        }
    }
    fn scope(self, i: u32, version: u64) -> Scope {
        Scope {
            account: 0,
            index: i,
            ua: ua(i),
            kind: KIND,
            chain_uid: uid32(),
            token: (self != SharedOpening).then(|| a20(TOKEN)),
            version,
        }
    }
    /// Key `i`'s PQZ key of `version`, and its opening KEM key.
    fn key(self, w: &Wallet, i: u32, version: u64) -> (Vec<u8>, Option<Vec<u8>>) {
        match self {
            Registry => (w.pqz_key_version(0, i, version).unwrap().pk(), None),
            Own => (own(w, i, version).pk(), None),
            _ => {
                let k = w.pqz_scoped_key(&self.scope(i, version)).unwrap();
                (k.pk(), Some(k.open_kem_pk()))
            }
        }
    }
}

fn own(w: &Wallet, i: u32, version: u64) -> scaas_ua::facade::pqz::PqzTokenKey {
    let (u, t) = (uid32(), a20(TOKEN));
    w.pqz_token_key_without_opening(0, i, &u, &t, version)
        .unwrap()
}

fn uid32() -> W {
    unhex(&uid()).try_into().unwrap()
}

/// The word of the address `a`.
fn pad(a: &[u8; 20]) -> W {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// The token's field `slot` of its namespace, under `keys`.
fn at(slot: u64, keys: &[W]) -> W {
    keys.iter().fold(add(&root(), slot), |b, k| map(k, &b))
}

/// Whose copy of the amounts a payment carries, and where the token says so.
#[derive(Clone, Copy, PartialEq)]
enum Auditor {
    None,
    /// the shared one of this epoch
    Shared(u32),
    Listed,
}

/// One payment of the buyer: 10 % tax in class 1.
#[derive(Clone, Copy)]
struct Form {
    n: u64,
    version: u64,
    net: u64,
    fee: u64,
    auditor: Auditor,
    /// the reference's reader: on a token with the opening always the group
    seal: Option<SealTo>,
}

const PLAIN: Form = Form {
    n: 1,
    version: 0,
    net: 100,
    fee: 0,
    auditor: Auditor::None,
    seal: None,
};

/// The reference of the payment at `n`.
fn pay_no(n: u64) -> W {
    [0x90 + n as u8; 32]
}

/// The payment `f` of the buyer on a token of `class`.
fn built(class: Class, f: &Form) -> ProvenTax {
    let w = &wallet();
    let auditor = match f.auditor {
        Auditor::None => None,
        Auditor::Shared(1) => Some(OLD_AUDITOR),
        _ => Some(AUDITOR),
    };
    let party = |i: u32| {
        let (key, open_kem) = class.key(w, i, 1);
        PartyRead {
            ua: ua(i),
            record: Some(KeyRecord {
                kind: KIND,
                version: 1,
                ptr: [i as u8 + 1; 20],
                pop_hash: [0; 32],
                proven: true,
            }),
            key: Some(key),
            proof: None,
            open_kem,
        }
    };
    let signed = |i: u32| -> (W, Vec<u8>, UASig, Vec<u8>) {
        let (u, key) = (ua(i), w.ua_key(KIND, 0, i).unwrap());
        let pk = kem_pk(&u, 1);
        let d = payment_kem_record_digest(&u, 2, 1, &pk).unwrap();
        let sig = ua_sig(&key, None, &purpose_payment_kem(), &d).unwrap();
        (u, pk, sig, key.key_data())
    };
    let kem = [PAYEE, TAX].map(signed);
    let read = BuildRead {
        served: Served::NamedOrDefault,
        chain_uid: uid32(),
        registry: a20(REGISTRY),
        token: a20(TOKEN),
        class: class.of(),
        tax_account: Some(ua(TAX)),
        auditor: Some(match auditor {
            None => AuditorRead::Off,
            Some(i) => AuditorRead::Required {
                ua: ua(i),
                epoch: 1,
            },
        }),
        terms: Some(TermsRead {
            classes: vec![TaxClass {
                id: 1,
                retired: false,
                words: TaxWords {
                    rate_lo: 100_000,
                    floor: 0,
                    rate_hi: 100_000,
                    cap: 0,
                },
            }],
            min_amt: 0,
            fee_rate_lo: 0,
            fee_floor: 0,
        }),
        parties: [PAYEE, TAX, FEE]
            .into_iter()
            .chain(auditor)
            .map(party)
            .collect(),
        payment_kem: kem
            .iter()
            .map(|(u, pk, sig, key_data)| PaymentKemRead {
                ua: *u,
                latest: Some(KemLatest::Version(1)),
                record: Some(PaymentKemRecord {
                    version: 1,
                    kem_pk: pk,
                    kem_pk_hash: keccak256(pk),
                    sig,
                    kind: KIND,
                    key_data,
                    members: &|_| None,
                    at: &|_, _| None,
                    accepted: None,
                }),
            })
            .collect(),
    };
    let meta = PayMeta {
        salt: SALT,
        pay_no: pay_no(f.n),
        save: false,
        schema: 0,
        body: vec![],
    };
    let pay = TaxPayment {
        payee: ua(PAYEE),
        net: f.net.into(),
        tax: (f.net / 10).into(),
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: (f.fee > 0).then(|| HiddenFee {
            payee: ua(FEE),
            amount: f.fee.into(),
        }),
        audited: true,
        reference: match f.seal {
            None => PayReference::None,
            Some(to) => PayReference::Sealed {
                meta,
                to: if class.opening() {
                    SealTo::PaymentGroup
                } else {
                    to
                },
            },
        },
    };
    let cache = &mut KeyCache::default();
    if class.opening() {
        let d = Debit {
            token: a20(TOKEN),
            last_debit: 0,
            own: None,
            window: &[],
            shield_in: IN,
        };
        let t = DebitTerms {
            chain_id: CHAIN_ID,
            registry: a20(REGISTRY),
            send_counter: f.n,
            p_last: 0,
            beneficiary_ua: [0; 32],
            confidential_fee: 0,
            verifier_fee: 0,
            valid_until_block: 1000,
            envelope_binding: [0xE1; 32],
        };
        let k = w.pqz_scoped_key(&class.scope(BUYER, f.version)).unwrap();
        return k
            .prove_tax_payment(&d, &t, &read, &pay, Mode::Hash, cache)
            .unwrap();
    }
    // an account that holds nothing yet: the debit's own shield is its balance
    let (psid, zero) = (pqz_set().pqzl_id, hx(&[0; 32]));
    let mut record = pad(&[0xb0; 20]);
    (record[11], record[10]) = (1, 1);
    let mut versions = be(f.version);
    versions[16..24].copy_from_slice(&f.version.to_be_bytes());
    versions[15] = 1;
    let pk = class.key(w, BUYER, f.version).0;
    let mut debit = json!({"chainUid": uid(), "token": TOKEN, "ua": hx(&ua(BUYER)), "block": 1, "psid": hx(&psid),
        "account": [zero, zero, zero, zero], "pending": [], "accWords": [], "sendCounterWord": hx(&be(f.n)),
        "keyVersion": f.version, "keyVersions": hx(&versions), "keyRecord": hx(&record),
        "blobs": [{"address": hx(&[0xb0; 20]), "code": hx(&[&[0u8][..], &pk].concat())}],
        "chainId": CHAIN_ID, "registry": REGISTRY, "fee": 0, "validUntilBlock": 1000, "shieldIn": IN,
        "envelopeBinding": hx(&[0xE1; 32])});
    if class == Own {
        debit["pqzVerifyMode"] = json!(1);
        let k = own(w, BUYER, f.version);
        let (slot0, debit) = (modes(Own), debit.to_string());
        // the holder's word on the exposure of its key of this token (PQP-0142)
        let accept = AcceptTokenKeyExposure {
            chain_uid: unhex(&uid()).try_into().unwrap(),
            token: a20(TOKEN),
        };
        return k
            .prove_tax_payment(
                &slot0,
                &psid,
                debit.as_bytes(),
                &read,
                &pay,
                Mode::Hash,
                cache,
                Some(&accept),
            )
            .unwrap();
    }
    w.pqz_key_version(0, BUYER, f.version)
        .unwrap()
        .prove_tax_payment(debit.to_string().as_bytes(), &read, &pay, Mode::Hash, cache)
        .unwrap()
}

/// Slot 0 of a token of `class`: a memo, the modes, the auditor of epoch 2.
fn modes(class: Class) -> W {
    let mut w = [0; 32];
    let mut byte = |i: usize, v: bool| w[31 - i] = u8::from(v);
    byte(20, true);
    byte(22, class != Registry);
    byte(24, matches!(class, Own | Opening));
    byte(25, class.opening());
    w[31 - 26] = 2;
    w
}

fn entry_ref(n: u64) -> W {
    let tag = keccak256(b"SCAAS-PQZ-ENTRY-V1");
    let who = [uid32(), pad(&a20(TOKEN)), ua(BUYER), be(n)].concat();
    keccak256(&[&tag[..], &be(CHAIN_ID), &who].concat())
}

/// The main blob of the payment at `n`, and its fee blob.
fn blobs(n: u64) -> [[u8; 20]; 2] {
    [0xc1, 0xc3].map(|b| {
        let mut a = [b; 20];
        a[19] = n as u8;
        a
    })
}

fn code_at(c: &Fake, a: &[u8; 20], data: &[u8]) {
    let code = hx(&[&[0u8][..], data].concat());
    c.lock().unwrap().code.insert(hx(a), code);
}

/// The `bytes` value `b` at `slot` of the token.
fn put_bytes(c: &Fake, slot: &W, b: &[u8]) {
    assert!(b.len() > 31);
    put(c, TOKEN, slot, &be(2 * b.len() as u64 + 1));
    let data = keccak256(slot);
    for (i, x) in b.chunks(32).enumerate() {
        let mut w = [0; 32];
        w[..x.len()].copy_from_slice(x);
        put(c, TOKEN, &add(&data, i as u64), &w);
    }
}

/// `p` as the token stores it (`PqzTaxLib`): the entry's pointer, the two blobs with their records, the memo, the debit's record;
/// then what a list of it says.
fn land(c: &Fake, class: Class, f: &Form, p: &ProvenTax) -> PqzTaxSentPayment {
    let a = p.args().unwrap();
    let raw = |k: &str| unhex(a[k].as_str().unwrap());
    let packed = |k: &str| match raw(k) {
        b if b.is_empty() => b,
        b => pack(&b).unwrap(),
    };
    let version = |k: &str| a[k].as_str().unwrap().parse::<u64>().unwrap().to_be_bytes();
    let audited = f.auditor != Auditor::None;
    let kv = |n: usize| {
        // PFS-0003: `fromUA ‖ be8(sendCounter) ‖ 1`
        let origin = [&ua(BUYER)[..], &f.n.to_be_bytes(), &[1]].concat();
        [1u64.to_be_bytes().repeat(n), origin, vec![n as u8]].concat()
    };
    let (all, own_legs) = (p.openings().to_vec(), 2 + usize::from(audited));
    let (main_open, fee_open) = all.split_at(if class.opening() { own_legs } else { 0 });
    let mut main = [
        raw("salt"),
        packed("uPay"),
        packed("vNet"),
        packed("vNetAuditor"),
        raw("payee"),
        packed("vTax"),
        packed("vTaxAuditor"),
        raw("taxAccount"),
        raw("payId"),
    ]
    .concat();
    for (e, v) in [
        ("envelopePayee", "kemVersionPayee"),
        ("envelopeTax", "kemVersionTax"),
    ] {
        if !raw(e).is_empty() {
            main.extend([&raw(e)[..], &version(v)].concat());
        }
    }
    main.extend(
        [
            raw("sealedRef"),
            packed("uFrom"),
            packed("vFrom"),
            main_open.concat(),
        ]
        .concat(),
    );
    main.extend([raw("ownTag"), kv(own_legs)].concat());
    let [at_main, at_fee] = blobs(f.n);
    code_at(c, &at_main, &main);
    // the record, from its high byte down
    let mut rec = [0; 32];
    rec[0] = u8::from(!raw("sealedRef").is_empty());
    rec[1] = u8::from(!raw("envelopeTax").is_empty());
    rec[2] = u8::from(!raw("envelopePayee").is_empty());
    (rec[3], rec[4]) = (u8::from(f.fee > 0), u8::from(audited));
    (rec[5], rec[6], rec[7]) = (u8::from(class.opening()), 1, 1);
    let listed = match f.auditor {
        Auditor::Shared(e) => {
            rec[8..12].copy_from_slice(&e.to_be_bytes());
            [0; 32]
        }
        Auditor::Listed => ua(AUDITOR),
        Auditor::None => [0; 32],
    };
    let record = |a: &[u8; 20], w: &W| {
        put(c, TOKEN, &at(27, &[pad(a)]), w);
        put(c, TOKEN, &add(&at(27, &[pad(a)]), 1), &listed);
    };
    if f.fee > 0 {
        let fee = [
            packed("uFee"),
            packed("vFee"),
            packed("vFeeAuditor"),
            raw("feePayee"),
            fee_open.concat(),
        ];
        code_at(c, &at_fee, &[fee.concat(), kv(own_legs - 1)].concat());
        let mut r = rec;
        (r[0], r[1], r[2], r[6]) = (0, 0, 0, 2);
        r[12..].copy_from_slice(&at_main);
        record(&at_fee, &r);
        rec[12..].copy_from_slice(&at_fee);
    }
    record(&at_main, &rec);
    let e = entry_ref(f.n);
    put(c, TOKEN, &at(9, &[e]), &pad(&at_main));
    put_bytes(c, &at(10, &[e]), p.memo());
    // a wide debit record: `shieldIn`, the key's version, no debit before it
    let debit = at(19, &[ua(BUYER), be(f.n)]);
    let mut w1 = [0; 32];
    w1[..8].copy_from_slice(&IN.to_be_bytes());
    w1[8..16].copy_from_slice(&f.version.to_be_bytes());
    let mut w0 = [0; 32];
    (w0[30], w0[31]) = (1, 3);
    put(c, TOKEN, &debit, &w0);
    put(c, TOKEN, &add(&debit, 1), &w1);
    PqzTaxSentPayment {
        send_counter: f.n,
        entry_ref: hx(&e),
        tax_class: 1,
        payee: hx(&ua(PAYEE)),
        tax_account: hx(&ua(TAX)),
        fee_payee: (f.fee > 0).then(|| hx(&ua(FEE))),
        pay_id: a["payId"].as_str().unwrap().into(),
        balance_left: (IN - f.net - f.net / 10 - f.fee).to_string(),
        amounts: Some(PqzTaxSentAmounts {
            net: f.net.to_string(),
            tax: (f.net / 10).to_string(),
            hidden_fee: f.fee.to_string(),
        }),
        reference: match f.seal {
            None => TaxSentReference::NoEnvelope,
            Some(_) => TaxSentReference::Opened {
                reference: InvoiceReference {
                    salt: hx(&SALT),
                    pay_no: hx(&pay_no(f.n)),
                },
            },
        },
    }
}

/// Another debit of the buyer than a taxed payment: an entry whose blob has no record.
fn other_debit(c: &Fake, n: u64) {
    put(c, TOKEN, &at(9, &[entry_ref(n)]), &pad(&blobs(n)[0]));
}

/// The registry's storage holds key `of`'s PQZ key of the class as `i`'s of version 1, the one the payments were sealed to.
fn pqz_stored(c: &Fake, class: Class, i: u32, of: u32) {
    let keys = match class {
        Registry => map(&ua(i), &be(2)),
        SharedOpening => map(&[0; 32], &map(&ua(i), &be(20))),
        _ => map(&pad(&a20(TOKEN)), &map(&ua(i), &be(20))),
    };
    let ptr = [0xe0 + i as u8; 20];
    put(c, REGISTRY, &map(&be(1), &keys), &pad(&ptr));
    code_at(c, &ptr, &class.key(&wallet(), of, 1).0);
}

/// The same of the payment KEM key, in its record of version 1: the key, then its signature.
fn kem_stored(c: &Fake, i: u32, of: u32) {
    let pieces = map(&be(1), &map(&be(2), &map(&ua(i), &be(27))));
    let ptr = [0xd0 + i as u8; 20];
    put(c, REGISTRY, &pieces, &be(1));
    put(c, REGISTRY, &keccak256(&pieces), &pad(&ptr));
    code_at(c, &ptr, &[&kem_pk(&ua(of), 1)[..], &[7; 96]].concat());
}

/// A token of `class` with the recipients' keys, whose buyer's counter is `counter`.
async fn token(class: Class, counter: u64) -> World {
    let w = one_node().await;
    let c = &w.nodes[0];
    put(c, TOKEN, &root(), &modes(class));
    put(c, TOKEN, &at(7, &[]), &ua(AUDITOR));
    put(c, TOKEN, &at(25, &[be(1)]), &ua(OLD_AUDITOR));
    for i in [PAYEE, TAX] {
        pqz_stored(c, class, i, i);
        kem_stored(c, i, i);
    }
    put(c, TOKEN, &at(12, &[ua(BUYER)]), &be(counter));
    w
}

async fn sent(w: &World, from: u64) -> Result<PqzTaxSent, SdkError> {
    let r = PqzTaxSentRequest {
        signer: signer(&w.seed, BUYER),
        chain: "local".into(),
        token: TOKEN.into(),
        from,
    };
    w.s.confidential().pqz_tax_sent(r).await
}

/// The method and the parameters of every request since the last call.
fn asked(c: &Fake) -> Vec<(String, Value)> {
    let of = |v: Value| {
        (
            v["method"].as_str().unwrap().to_owned(),
            v["params"].clone(),
        )
    };
    let out = log(c).into_iter().map(of).collect();
    c.lock().unwrap().requests.clear();
    out
}

/// [`asked`] whatever the order: counters are read together.
fn all_asked(c: &Fake) -> Vec<String> {
    let of = |(m, p): (String, Value)| format!("{m} {p}");
    let mut all: Vec<_> = asked(c).into_iter().map(of).collect();
    all.sort();
    all
}

/// Two payments with a reference, at counters 1 and 3 of 5.
async fn two(class: Class) -> (World, [PqzTaxSentPayment; 2]) {
    let w = token(class, 5).await;
    let both = Form {
        seal: Some(SealTo::PayeeAndTaxAccount),
        ..PLAIN
    };
    let payee = Form {
        n: 3,
        seal: Some(SealTo::Payee),
        ..PLAIN
    };
    let made = [both, payee].map(|f| land(&w.nodes[0], class, &f, &built(class, &f)));
    (w, made)
}

/// Taxed debits of each form between other debits, over more than 64 counters, on a token of each key class: two calls list
/// every one as it was paid.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_walks_the_counter() {
    let forms = [
        PLAIN,
        Form {
            n: 3,
            fee: 7,
            auditor: Auditor::Shared(1),
            seal: Some(SealTo::PayeeAndTaxAccount),
            ..PLAIN
        },
        Form {
            n: 5,
            auditor: Auditor::Listed,
            seal: Some(SealTo::Payee),
            ..PLAIN
        },
        Form {
            n: 65,
            net: 200,
            fee: 9,
            auditor: Auditor::Shared(2),
            seal: Some(SealTo::PayeeAndTaxAccount),
            ..PLAIN
        },
    ];
    for class in [Registry, Opening, SharedOpening] {
        let w = token(class, 67).await;
        let c = &w.nodes[0];
        let want = forms.map(|f| land(c, class, &f, &built(class, &f)));
        for n in [0, 2, 64, 66] {
            other_debit(c, n);
        }
        let first = sent(&w, 0).await.unwrap();
        assert_eq!((first.next, first.complete), (64, false), "{class:?}");
        assert!(first.payments == want[..3], "{class:?}");
        let rest = sent(&w, first.next).await.unwrap();
        assert_eq!((rest.next, rest.complete), (67, true), "{class:?}");
        assert!(rest.payments == want[3..], "{class:?}");
        assert!(first.refused.is_empty() && rest.refused.is_empty());
        let end = sent(&w, 67).await.unwrap();
        assert!(end.payments.is_empty() && end.complete);
        assert_eq!(code(sent(&w, 68).await), "Argument");
    }
}

/// A token with its own key and no opening: the SDK never accepts that key's exposure for the holder. The call is refused by
/// name with no word of the holder asked, though a payment the key made is there.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_own_key_token_refused() {
    let w = token(Own, 3).await;
    let c = &w.nodes[0];
    land(c, Own, &PLAIN, &built(Own, &PLAIN));
    let words = |all: Vec<(String, Value)>| -> Vec<String> {
        let of = |(method, p): (String, Value)| {
            let ours = method == "eth_getStorageAt" && p[0] == TOKEN;
            ours.then(|| p[1].as_str().unwrap().to_owned())
        };
        all.into_iter().filter_map(of).collect()
    };
    asked(c);
    assert_eq!(code(sent(&w, 0).await), "PqzOpeningUnsupported");
    let first = [hx(&at(2, &[])), hx(&root())];
    assert_eq!(words(asked(c)), first, "no word of the holder");
    // the control: as a token of the registry's key it is walked, and the debit is not that key's
    put(c, TOKEN, &root(), &modes(Registry));
    let got = sent(&w, 0).await.unwrap();
    assert_eq!((got.payments.len(), &got.refused[..]), (0, &[1][..]));
    assert!(words(asked(c)).contains(&hx(&at(12, &[ua(BUYER)]))));
}

/// The buyer's key moved on after its first payment: each is read under the version its debit record names.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_after_key_rotation() {
    for class in [Registry, Opening] {
        let w = token(class, 3).await;
        let made = [(1, 0), (2, 1)].map(|(n, version)| {
            let f = Form {
                n,
                version,
                ..PLAIN
            };
            land(&w.nodes[0], class, &f, &built(class, &f))
        });
        let got = sent(&w, 0).await.unwrap();
        assert!(got.payments == made && got.refused.is_empty(), "{class:?}");
    }
}

/// A recipient whose key is another now: no `payNo` is told, the rest of the payment stays, and an envelope to the other
/// recipient still opens.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_reference_unavailable() {
    let without = |p: &PqzTaxSentPayment| PqzTaxSentPayment {
        reference: TaxSentReference::Unavailable,
        ..p.clone()
    };
    let (w, [both, payee]) = two(Registry).await;
    let c = &w.nodes[0];
    let list = || async { sent(&w, 0).await.unwrap().payments };
    assert!(list().await == [both.clone(), payee.clone()], "control");
    kem_stored(c, PAYEE, FEE);
    let got = list().await;
    assert!(got == [both.clone(), without(&payee)], "the other envelope");
    kem_stored(c, TAX, FEE);
    assert!(list().await == [without(&both), without(&payee)]);
    let (w, [first, second]) = two(Opening).await;
    let list = || async { sent(&w, 0).await.unwrap().payments };
    assert!(list().await == [first.clone(), second.clone()], "control");
    pqz_stored(&w.nodes[0], Opening, PAYEE, FEE);
    assert!(list().await == [without(&first), without(&second)]);
}

/// What was asked says nothing of what opened, and a payment that does not hold together is named and hides no other.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_requests_before_the_key() {
    for class in [Registry, Opening] {
        let (w, [_, second]) = two(class).await;
        let c = &w.nodes[0];
        sent(&w, 0).await.unwrap();
        asked(c);
        assert_eq!(sent(&w, 0).await.unwrap().payments.len(), 2);
        let whole = all_asked(c);
        assert!(whole.len() > 20);
        match class.opening() {
            true => pqz_stored(c, class, PAYEE, FEE),
            false => kem_stored(c, PAYEE, FEE),
        }
        let got = sent(&w, 0).await.unwrap();
        assert_eq!(got.payments[1].reference, TaxSentReference::Unavailable);
        assert!(all_asked(c) == whole, "a reference that does not open");
        // the last byte of the first one's `ownTag`: the tail is the tag, two versions and their count
        {
            let mut c = c.lock().unwrap();
            let code = c.code.get_mut(&hx(&blobs(1)[0])).unwrap();
            let i = code.len() - 2 * (1 + 2 * 8) - 2;
            let other = if &code[i..i + 2] == "00" { "01" } else { "00" };
            code.replace_range(i..i + 2, other);
        }
        let got = sent(&w, 0).await.unwrap();
        assert!(all_asked(c) == whole, "one that is refused");
        assert_eq!((&got.refused[..], got.payments.len()), (&[1][..], 1));
        assert_eq!(got.payments[0].send_counter, second.send_counter);
        assert_eq!((got.next, got.complete), (5, true));
    }
}

/// A payment more costs its own words alone: a key the payments share is asked once, no request twice, whatever the count.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_requests_by_payments() {
    for class in [Registry, Opening] {
        let w = token(class, 5).await;
        let c = &w.nodes[0];
        sent(&w, 0).await.unwrap();
        let (mut want, mut counts) = (vec![], vec![]);
        for n in [1, 2, 4] {
            let f = Form {
                n,
                seal: Some(SealTo::PayeeAndTaxAccount),
                ..PLAIN
            };
            want.push(land(c, class, &f, &built(class, &f)));
            asked(c);
            assert!(sent(&w, 0).await.unwrap().payments == want, "{class:?}");
            let mut all = all_asked(c);
            counts.push(all.len());
            all.retain(|r| r.starts_with("eth_getStorageAt") || r.starts_with("eth_getCode"));
            let words = all.len();
            all.dedup();
            assert_eq!(all.len(), words, "{class:?}: none twice");
        }
        let more = [counts[1] - counts[0], counts[2] - counts[1]];
        assert_eq!(more[0], more[1], "{class:?}: {counts:?}");
        // the two recipients' keys, three requests each at least, are the first payment's alone
        let none = {
            for n in [1, 2, 4] {
                put(c, TOKEN, &at(9, &[entry_ref(n)]), &[0; 32]);
            }
            asked(c);
            sent(&w, 0).await.unwrap();
            asked(c).len()
        };
        assert!(
            counts[0] - none >= more[0] + 6,
            "{class:?}: {none} {counts:?}"
        );
    }
}

/// The counters are asked for together, as a scan's records: a node that answers no more once one is asked for was asked for 32
/// of them, and not for the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tax_sent_asks_counters_together() {
    let w = token(Registry, 40).await;
    let c = &w.nodes[0];
    let slots: Vec<_> = (0..40).map(|n| hx(&at(9, &[entry_ref(n)]))).collect();
    let of = {
        let slots = slots.clone();
        move |p: &Value| {
            let s = p[1].as_str()?.trim_start_matches("0x");
            let s = format!("0x{s:0>64}");
            slots.iter().position(|x| *x == s)
        }
    };
    let first = of.clone();
    c.lock().unwrap().on_rpc = Some(std::sync::Arc::new(move |cc, r| {
        cc.stall |= first(&r["params"]).is_some();
        None
    }));
    let seen = || {
        let all = log(c).into_iter().filter_map(|v| of(&v["params"]));
        all.collect::<std::collections::BTreeSet<_>>()
    };
    let ask = async {
        for _ in 0..6_000 {
            if seen().len() >= 32 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        seen()
    };
    let got = tokio::select! {
        _ = sent(&w, 0) => panic!("a node that answers nothing"),
        got = ask => got,
    };
    assert_eq!(got, (0..32).collect());
}

/// Every word is of the final block, which the answer names; the head is past it.
#[tokio::test(flavor = "multi_thread")]
async fn tax_sent_final_block_only() {
    let (w, _) = two(Registry).await;
    let c = &w.nodes[0];
    let last = {
        let mut c = c.lock().unwrap();
        c.head = c.finalized + 3;
        c.finalized
    };
    asked(c);
    let got = sent(&w, 0).await.unwrap();
    let hash = fake_chain::hash_of(last);
    let at = (got.block, &got.block_hash);
    assert_eq!(at, (last, &hash), "the final block");
    let mut pinned = 0;
    for (method, params) in asked(c) {
        let at = match method.as_str() {
            "eth_getStorageAt" => &params[2],
            "eth_getCode" | "eth_call" => &params[1],
            _ => continue,
        };
        assert_eq!(at["blockHash"], json!(hash), "{method}");
        pinned += 1;
    }
    assert!(pinned > 20);
}

/// ABS-0017 over the same token; its transfers are laid with `scaas-ua`'s test-only encryptions.
#[cfg(feature = "test-hooks")]
#[path = "common/pqz_audit_read.rs"]
mod audit_read;
