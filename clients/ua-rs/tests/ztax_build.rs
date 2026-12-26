// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-tax Z17: the taxed payment's builder over the build read (ZTX-0003 to ZTX-0005, ZTX-0016). Every refusal names its reason and
//! leaves the sender's key unused; the landed input is the control. UNAUDITED.
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether::vectors_key_uses;
use scaas_ua::facade::zether_tax::*;
use scaas_ua::tax::{StatedTax, TaxRefusal};
use scaas_ua::ua_portable::UASig;
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::Bls12381;
use zether_prover::tax::TaxStatement;
use zether_prover::tax_proof::verify_tax;
use ztax::*;

fn tax(e: TaxRefusal) -> ZetherTaxError {
    ZetherTaxError::Tax(e)
}
fn valid(p: &ZetherProvenTax) -> bool {
    verify_tax(&Gens::<Bls12381>::wide(), p.statement(), p.proof()).is_ok()
}
fn statement(p: &ZetherProvenTax) -> TaxStatement<Bls12381> {
    TaxStatement::decode(p.statement()).unwrap()
}
fn sealed(to: SealTo) -> PayReference {
    PayReference::Sealed { meta: meta(), to }
}

/// The entry's struct by the names and the count of the pinned type string, every leg to the read's own parties.
#[test]
fn ztax_builds_the_entry() {
    let x = world();
    let (r, p) = (x.read(), payment(&x));
    let b = x.pay(&r, &p).unwrap();
    assert!(valid(&b));
    let st = statement(&b);
    assert_eq!(
        [st.block.payee, st.block.tax_account, st.block.fee_payee],
        [x.bob.ua, x.dave.ua, x.erin.ua]
    );
    let ops = read("../smartcontracts/vectors/typed/typed_ops.json");
    let fields: Vec<&str> = ops["ops"]["UAZetherPayWithTax"]["types"]["ZetherTaxPay"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    let args = b.args().as_object().unwrap();
    assert_eq!(args.len(), fields.len());
    assert!(fields.iter().all(|f| args.contains_key(*f)));
    let s = b.shown();
    assert_eq!((s.net, s.tax, s.hidden_fee), (500, 50, 5));
    assert_eq!((s.auditor, s.auditor_check), (x.auditor.ua, 0));
    assert_eq!(format!("{b:?}{s:?}"), "ZetherProvenTaxZetherTaxShown");

    // no fee leg, the copies the payer's choice, or no auditor
    let a = AuditorKey {
        ua: x.auditor.ua,
        y: &x.auditor.y,
    };
    for (mode, audited, copies) in [
        (ZetherAuditorRead::Off, true, false),
        (ZetherAuditorRead::Optional(a), false, false),
        (ZetherAuditorRead::Optional(a), true, true),
        (ZetherAuditorRead::Required(a), false, true),
    ] {
        let mut r = r.clone();
        r.auditor = Some(mode);
        let p = TaxPayment {
            hidden_fee: None,
            audited,
            ..p.clone()
        };
        let b = x.pay(&r, &p).unwrap();
        assert!(valid(&b), "{mode:?}");
        assert_eq!(b.shown().auditor != [0; 32], copies, "{mode:?}");
        assert_eq!(statement(&b).legs.len(), 2);
        let zero =
            json!({"x0": hw(&[0; 32]), "x1": hw(&[0; 32]), "y0": hw(&[0; 32]), "y1": hw(&[0; 32])});
        assert_eq!(b.args()["relayFee"]["yTo"], zero);
        assert_eq!(b.args()["net"]["cAud"] != zero, copies, "{mode:?}");
    }
}

/// Two proofs of one payment: another salt, so other legs, and no point or word of one proof in the other.
#[test]
fn ztax_two_proofs_of_one_payment() {
    let x = world();
    let (r, p) = (x.read(), payment(&x));
    let [a, b] = [(); 2].map(|()| x.pay(&r, &p).unwrap());
    assert!(valid(&a) && valid(&b));
    let salt = |p| statement(p).header.salt;
    assert_ne!(salt(&a), salt(&b), "the salts of two payments");
    let (x, y) = (a.proof(), b.proof());
    assert_eq!(x.len(), y.len());
    for (i, (x, y)) in x.chunks(128).zip(y.chunks(128)).enumerate() {
        assert_ne!(x, y, "part {i} of two proofs of one payment repeated");
    }
}

/// ABS-0011: what the header binds of the auditor, and the words the debit is refused by.
#[test]
fn ztax_debit_and_binding() {
    let x = world();
    let (r, p) = (x.read(), payment(&x));
    let words = x.account().to_string();
    let (d, no) = (debit(&words), &mut KemCache::default());
    let word = |d: &ZetherTaxDebit| {
        let b = x.pay_at(d, &r, &p, &mut KemCache::default()).unwrap();
        assert!(valid(&b));
        // the header after the version tag: word 6
        b.statement()[6 * 32..7 * 32].to_vec()
    };
    assert_eq!(word(&d), [7; 32], "relayed: the envelope's");
    let direct = |check| ZetherTaxDebit {
        envelope_binding: None,
        auditor_check: check,
        ..d
    };
    for check in [0u8, 2] {
        let mut flag = [0u8; 32];
        flag[31] = check;
        let tag = scaas_ua::keccak256(b"SCAAS-ZETHER-AUDITOR-V1");
        let want = scaas_ua::keccak256(&[tag, x.auditor.ua, flag].concat());
        assert_eq!(word(&direct(check)), want, "direct");
    }
    let with = |k: &str, v: Value| {
        let mut w = x.account();
        w[k] = v;
        w.to_string()
    };
    let (chain, token, other) = (
        with("chainId", json!(1)),
        with("token", json!(hw(&[9; 20]))),
        with("ua", json!(hw(&x.bob.ua))),
    );
    let before = vectors_key_uses();
    for d in [
        debit(&chain),
        debit(&token),
        debit(&other),
        direct(3),
        ZetherTaxDebit { fee: 1, ..d },
    ] {
        let got = x.pay_at(&d, &r, &p, no).err();
        assert_eq!(got, Some(ZetherTaxError::Wallet(Error::Argument)));
    }
    let mut off = r.clone();
    off.auditor = Some(ZetherAuditorRead::Off);
    let got = x.pay_at(&direct(1), &off, &p, no).err();
    assert_eq!(got, Some(ZetherTaxError::Wallet(Error::Argument)));
    assert_eq!(vectors_key_uses(), before);
    // 843 is in the account
    let big = TaxPayment {
        net: 800,
        tax: 80,
        hidden_fee: None,
        ..p.clone()
    };
    assert_eq!(
        x.pay(&r, &big).err(),
        Some(tax(TaxRefusal::BalanceBelowTotal))
    );
}

/// ZTX-0005: a read the rule did not serve, or one that lacks an item of this payment.
#[test]
fn ztax_read_refused() {
    let x = world();
    let mut p = payment(&x);
    p.reference = sealed(SealTo::Payee);
    let agreed = |asked, agreed| Served::Agreed { asked, agreed };
    for (served, ok) in [
        (Served::Discovered, false),
        (agreed(2, 2), false),
        (agreed(4, 2), false),
        (agreed(3, 2), true),
    ] {
        let r = ZetherBuildRead { served, ..x.read() };
        match ok {
            true => assert!(valid(&x.pay(&r, &p).unwrap())),
            false => x.refuses(
                &r,
                &p,
                tax(TaxRefusal::ReadUnverified),
                &format!("{served:?}"),
            ),
        }
    }
    type Edit = fn(&mut ZetherBuildRead);
    let lacks: [(&str, Edit); 9] = [
        ("tax account", |r| r.tax_account = None),
        ("auditor", |r| r.auditor = None),
        ("terms", |r| r.terms = None),
        ("payee's key", |r| {
            r.keys.remove(0);
        }),
        ("tax account's key", |r| {
            r.keys.remove(1);
        }),
        ("fee payee's key", |r| {
            r.keys.remove(2);
        }),
        ("two keys of one UA", |r| r.keys.push(r.keys[0])),
        ("KEM version", |r| r.payment_kem[0].latest = None),
        ("KEM record", |r| r.payment_kem[0].record = None),
    ];
    for (what, f) in lacks {
        let mut r = x.read();
        f(&mut r);
        x.refuses(&r, &p, tax(TaxRefusal::ReadUnverified), what);
    }
    let mut r = x.read();
    r.auditor = Some(ZetherAuditorRead::Required(AuditorKey {
        ua: x.auditor.ua,
        y: &x.erin.y,
    }));
    x.refuses(&r, &p, tax(TaxRefusal::ReadUnverified), "auditor's key");
    let mut r = x.read();
    r.tax_account = Some([0; 32]);
    let none = ZetherTaxError::Input("the payee has no tax account");
    x.refuses(&r, &p, none, "no tax account");
}

/// ZTX-0005: the key of every leg is the one its UA is the hash of, with an envelope and without one.
#[test]
fn ztax_leg_key_checked_each_leg() {
    let x = world();
    for reference in [PayReference::None, sealed(SealTo::PayeeAndTaxAccount)] {
        let p = TaxPayment {
            reference,
            ..payment(&x)
        };
        assert!(valid(&x.pay(&x.read(), &p).unwrap()), "control");
        for leg in 0..3 {
            for bad in [&x.auditor.y[..], &x.bob.y[..127], &[]] {
                let mut r = x.read();
                r.keys[leg].1 = bad;
                let e = tax(TaxRefusal::RecipientKeyMismatch);
                x.refuses(&r, &p, e, &format!("leg {leg}"));
            }
        }
    }
}

/// ZTX-0016: two parties of one key, whoever they are; the pool's sink takes no taxed credit.
#[test]
fn ztax_equal_keys() {
    let x = world();
    let alice_y = x.alice.y();
    let mut r = x.read();
    r.keys.push((x.alice.ua(), &alice_y));
    r.keys.push((x.auditor.ua, &x.auditor.y));
    let p = payment(&x);
    let fee = |payee| Some(HiddenFee { payee, amount: 5 });
    let e = tax(TaxRefusal::EqualKeys);
    for (what, payee, hidden_fee, tax_account) in [
        ("payee = sender", x.alice.ua(), p.hidden_fee, x.dave.ua),
        ("payee = auditor", x.auditor.ua, p.hidden_fee, x.dave.ua),
        ("payee = tax account", x.bob.ua, p.hidden_fee, x.bob.ua),
        ("tax account = sender", x.bob.ua, p.hidden_fee, x.alice.ua()),
        ("fee payee = payee", x.bob.ua, fee(x.bob.ua), x.dave.ua),
        ("fee payee = sender", x.bob.ua, fee(x.alice.ua()), x.dave.ua),
        (
            "fee payee = auditor",
            x.bob.ua,
            fee(x.auditor.ua),
            x.dave.ua,
        ),
    ] {
        let mut r = r.clone();
        r.tax_account = Some(tax_account);
        let p = TaxPayment {
            payee,
            hidden_fee,
            ..p.clone()
        };
        x.refuses(&r, &p, e, what);
    }
    let sink = zether_prover::pool::h_pool_bytes(&x.chain_uid(), &x.token());
    let ua = scaas_ua::derive_ua(KIND, &sink, false).unwrap();
    r.keys.push((ua, &sink));
    let p = TaxPayment { payee: ua, ..p };
    let e = ZetherTaxError::Input("a party that takes no taxed credit");
    x.refuses(&r, &p, e, "the pool's sink");
}

/// ZTX-0004: the class the invoice maps to or the caller names, never a choice among several.
#[test]
fn ztax_invoice_class_match() {
    let x = world();
    let mut r = x.read();
    let mut retired = class(4, 50_000);
    retired.retired = true;
    r.terms.as_mut().unwrap().classes = vec![
        class(1, 100_000),
        class(2, 80_000),
        class(3, 80_000),
        retired,
    ];
    let p = |stated, class, net, tax| TaxPayment {
        stated,
        class,
        net,
        tax,
        ..payment(&x)
    };
    use StatedTax::*;
    for (stated, c, net, t, want) in [
        (Rate(100_000), None, 500, 50, 1),
        (Rate(80_000), Some(3), 500, 40, 3),
        (Amount { net: 500, tax: 50 }, None, 500, 50, 1),
        (Nothing, Some(2), 500, 40, 2),
    ] {
        let b = x.pay(&r, &p(stated, c, net, t)).unwrap();
        assert!(valid(&b));
        assert_eq!(b.shown().class.id, want);
        assert_eq!(b.args()["taxClass"], want.to_string());
    }
    for (stated, c, net, t, e) in [
        (Rate(80_000), None, 500, 40, TaxRefusal::ClassRequired),
        (Nothing, None, 500, 40, TaxRefusal::ClassRequired),
        (Rate(70_000), None, 500, 35, TaxRefusal::NoMatchingClass),
        (Nothing, Some(4), 500, 25, TaxRefusal::ClassNotLive),
        (Nothing, Some(9), 500, 50, TaxRefusal::ClassNotLive),
        (Nothing, Some(1), 500, 49, TaxRefusal::BelowFloor),
        (Nothing, Some(1), 90, 9, TaxRefusal::NetBelowMin),
    ] {
        x.refuses(
            &r,
            &p(stated, c, net, t),
            tax(e),
            &format!("{stated:?} {c:?}"),
        );
    }
    let e = ZetherTaxError::Input("an amount the invoice does not state");
    let stated = Amount { net: 500, tax: 50 };
    x.refuses(&r, &p(stated, None, 600, 60), e, "another amount");
    let mut low = payment(&x);
    low.hidden_fee.as_mut().unwrap().amount = 4;
    x.refuses(&x.read(), &low, tax(TaxRefusal::FeeBelowFloor), "the fee");
}

/// ZTX-0005: family 1, the version the read names as the latest and no other, each opened by its recipient's own key.
#[test]
fn ztax_envelope_latest_version() {
    let x = world();
    let r = x.read();
    let mut p = payment(&x);
    p.reference = sealed(SealTo::PayeeAndTaxAccount);
    let b = x.pay(&r, &p).unwrap();
    assert!(valid(&b));
    assert_eq!(b.shown().envelopes, [(0, 1), (1, 2)]);
    let pay_id = b.shown().pay_id;
    for (role, who, version, field) in [
        (Role::Payee, &x.bob, 1, "envelopePayee"),
        (Role::TaxAccount, &x.dave, 2, "envelopeTax"),
    ] {
        let env = h(&b.args()[field]);
        let opens = |i: usize| {
            let seed = who.kem[i].vectors_seed().unwrap();
            let seed: &[u8; 96] = seed[..].try_into().unwrap();
            let at = zether_prover::tax_state::TokenAt {
                chain_id: 31337,
                chain_uid: r.chain_uid,
                token: r.token,
            };
            let e = TaxedEntry {
                from_ua: x.alice.ua(),
                send_counter: 3,
                tax_class: 1,
                fee_leg: true,
                auditor_on: true,
                envelope_payee: true,
                envelope_tax: true,
                pay_id,
            };
            zether_prover::tax_state::open(&at, &e, role, &who.ua, version, seed, &env)
        };
        let i = version as usize - 1;
        assert!(opens(i).is_some_and(|r| r.pay_no == [0x9A; 32]));
        assert!(opens(1 - i).is_none(), "the other version's key");
    }
    p.reference = sealed(SealTo::Payee);
    let b = x.pay(&r, &p).unwrap();
    assert_eq!(b.args()["envelopeTax"], "0x");
    assert_eq!(b.args()["kemVersionPayee"], "1");

    let mut r = x.read();
    r.payment_kem[0].latest = Some(KemLatest::Version(2));
    let e = tax(TaxRefusal::PayEnvelopeKeyUnverified);
    x.refuses(&r, &p, e, "the record of another version than the latest");
    // the latest version's own bytes under another version's number
    r.payment_kem[0] = x.bob.read(2);
    assert!(x.pay(&r, &p).is_ok(), "control");
    r.payment_kem[0].record.as_mut().unwrap().version = 1;
    x.refuses(&r, &p, e, "a record that names another version");
    r.payment_kem[0].latest = Some(KemLatest::NonePublished);
    x.refuses(&r, &p, tax(TaxRefusal::PayEnvelopeNoKey), "none");
    p.reference = sealed(SealTo::PaymentGroup);
    let e = ZetherTaxError::Input("the token seals no reference to a group");
    x.refuses(&x.read(), &p, e, "a group");
    p.reference = PayReference::HandedOver { pay_id: [0; 32] };
    let e = ZetherTaxError::Input("a reference with payId 0");
    x.refuses(&x.read(), &p, e, "payId 0");
    let mut saved = meta();
    saved.save = true;
    p.reference = PayReference::Sealed {
        meta: saved,
        to: SealTo::Payee,
    };
    x.refuses(&x.read(), &p, tax(TaxRefusal::PayEnvelopeMeta), "save");
    // handed over: the id alone, no envelope
    p.reference = PayReference::HandedOver { pay_id: [6; 32] };
    let b = x.pay(&x.read(), &p).unwrap();
    assert!(valid(&b) && b.shown().envelopes.is_empty());
    assert_eq!(b.args()["payId"], hw(&[6; 32]));
}

/// The records of ZTX-0005 that are not the recipient's own for family 1, this version and this key.
#[test]
fn ztax_envelope_kem_record_checked() {
    let x = world();
    let (b, t) = (&x.bob, &x.dave);
    let mut p = payment(&x);
    p.reference = sealed(SealTo::Payee);
    let good = b.read(1).record.unwrap();
    let mut flipped = b.sig[0].clone();
    flipped.signature[40] ^= 1;
    // bob's own good record of family 2
    let kem2 = x.w.payment_kem_key(b.ua, 2, 1).unwrap();
    let shown = scaas_ua::wallet::KemVersionShown {
        family: 2,
        version: 1,
        kem_pk_hash: kem2.kem_pk_hash(),
        custody_terms: false,
    };
    let sig2 = UASig {
        signature: b.k.sign_payment_kem_record(&kem2, &shown).unwrap(),
        ..UASig::default()
    };
    let kem2 = kem2.kem_pk();
    for (what, k) in [
        (
            "a hash of other bytes",
            PaymentKemRecord {
                kem_pk_hash: scaas_ua::keccak256(&t.kem_pk[0]),
                ..good
            },
        ),
        (
            "another's key",
            PaymentKemRecord {
                kem_pk: &t.kem_pk[0],
                kem_pk_hash: scaas_ua::keccak256(&t.kem_pk[0]),
                ..good
            },
        ),
        (
            "version 2's key",
            PaymentKemRecord {
                kem_pk: &b.kem_pk[1],
                kem_pk_hash: scaas_ua::keccak256(&b.kem_pk[1]),
                ..good
            },
        ),
        (
            "version 2's signature",
            PaymentKemRecord {
                sig: &b.sig[1],
                ..good
            },
        ),
        (
            "a changed signature",
            PaymentKemRecord {
                sig: &flipped,
                ..good
            },
        ),
        (
            "another UA's record",
            PaymentKemRecord {
                key_data: &t.y,
                sig: &t.sig[0],
                kem_pk: &t.kem_pk[0],
                kem_pk_hash: scaas_ua::keccak256(&t.kem_pk[0]),
                ..good
            },
        ),
        (
            "family 2's record",
            PaymentKemRecord {
                kem_pk: &kem2,
                kem_pk_hash: scaas_ua::keccak256(&kem2),
                sig: &sig2,
                ..good
            },
        ),
    ] {
        let mut r = x.read();
        r.payment_kem[0].record = Some(k);
        x.refuses(&r, &p, tax(TaxRefusal::PayEnvelopeKeyUnverified), what);
    }
    assert!(x.pay(&x.read(), &p).is_ok(), "control");
    // a key the public check refuses, its holder's signature over it good: that check alone refuses it
    let mut x = x;
    x.bob = over_q(&x.w);
    p.payee = x.bob.ua;
    let mut r = x.read();
    x.refuses(&r, &p, tax(TaxRefusal::PayEnvelopeKeyUnverified), "over q");
    r.payment_kem[0] = x.bob.read(2);
    assert!(x.pay(&r, &p).is_ok(), "control: the good key it signed");
}

/// ZTX-0005: the cache saves the check of the very record the read gives and nothing else; an entry changes after a full check only.
#[test]
fn ztax_kem_cache_fresh_hash() {
    let x = world();
    let words = x.account().to_string();
    let d = debit(&words);
    let mut p = payment(&x);
    p.reference = sealed(SealTo::Payee);
    let mut cache = KemCache::default();
    for _ in 0..2 {
        assert!(valid(&x.pay_at(&d, &x.read(), &p, &mut cache).unwrap()));
        assert_eq!(cache.vectors_checks(), 1);
    }
    let kept = cache.entries().to_vec();
    assert_eq!(kept.len(), 1);
    let unverified = Some(tax(TaxRefusal::PayEnvelopeKeyUnverified));

    // the read decides: another record is checked in full, and one that fails leaves the entry
    let mut r = x.read();
    let of = r.payment_kem[0].record.as_mut().unwrap();
    of.kem_pk = &x.dave.kem_pk[0];
    of.kem_pk_hash = scaas_ua::keccak256(of.kem_pk);
    assert_eq!(x.pay_at(&d, &r, &p, &mut cache).err(), unverified);
    assert_eq!(cache.entries(), kept);
    // the kept record itself, its hash the registry's of other bytes: no hit
    r = x.read();
    r.payment_kem[0].record.as_mut().unwrap().kem_pk_hash = scaas_ua::keccak256(&x.dave.kem_pk[0]);
    assert_eq!(x.pay_at(&d, &r, &p, &mut cache).err(), unverified);
    assert_eq!(cache.entries(), kept);
    r = x.read();
    r.payment_kem[0].latest = None;
    let e = tax(TaxRefusal::ReadUnverified);
    assert_eq!(
        x.pay_at(&d, &r, &p, &mut cache).err(),
        Some(e),
        "a hit replaces no read"
    );
    r.payment_kem[0] = x.bob.read(2);
    let b = x.pay_at(&d, &r, &p, &mut cache).unwrap();
    assert_eq!(b.shown().envelopes, [(0, 2)], "a new latest version");
    assert_eq!(cache.entries()[0].kem_pk, x.bob.kem_pk[1]);

    // an entry of a file is checked once here, whoever wrote it, and one that fails is no key to seal to
    let mut cache = KemCache::from_entries(kept.clone());
    for _ in 0..2 {
        assert!(x.pay_at(&d, &x.read(), &p, &mut cache).is_ok());
        assert_eq!((cache.vectors_checks(), cache.entries()), (1, &kept[..]));
    }
    let mut forged = kept.clone();
    forged[0].kem_pk = x.dave.kem_pk[0].clone();
    let mut r = x.read();
    let of = r.payment_kem[0].record.as_mut().unwrap();
    of.kem_pk = &x.dave.kem_pk[0];
    of.kem_pk_hash = scaas_ua::keccak256(of.kem_pk);
    let mut cache = KemCache::from_entries(forged);
    assert_eq!(x.pay_at(&d, &r, &p, &mut cache).err(), unverified);

    // an entry of a file under this record's name with other bytes gives nothing
    let mut entries = kept.clone();
    entries[0].kem_pk = x.dave.kem_pk[0].clone();
    let mut cache = KemCache::from_entries(entries);
    let mut r = x.read();
    assert!(x.pay_at(&d, &r, &p, &mut cache).is_ok());
    assert_eq!((cache.vectors_checks(), cache.entries()), (1, &kept[..]));
    // a leg's key is hashed at every use, whatever is kept
    r.keys[0].1 = &x.erin.y;
    let got = x.pay_at(&d, &r, &p, &mut cache).err();
    assert_eq!(got, Some(tax(TaxRefusal::RecipientKeyMismatch)));
}

/// ZTX-0016: two Zether secrets of one seed are unrelated: `Y_2 - Y_1` is no `[offset]G` of the paths' public numbers.
#[test]
fn zether_key_derivation_one_way() {
    use zether_prover::curve::{decode_point, generator, Fr};
    let w = wallet();
    let y = |a, u| decode_point::<Bls12381>(&w.zether_key(60, a, u).unwrap().y()).unwrap();
    let g = generator::<Bls12381>();
    for (a, u) in [(0, 8), (1, 7), (1, 8), (2, 7)] {
        let d = y(a, u) - y(0, 7);
        for n in 0..64u64 {
            let k = g * Fr::<Bls12381>::from(n);
            assert!(d != k && d != -k, "({a}, {u}): {n}");
        }
    }
}
