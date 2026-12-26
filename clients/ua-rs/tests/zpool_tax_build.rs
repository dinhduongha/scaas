// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool-tax P10: the taxed payment's builder over a note (ZPX-0001 to ZPX-0004, ZPX-0009, ZPX-0010). Each built payment is
//! verified by the pool crate's verifier in bytes, which its own `tests/tax_bytes.rs` holds to `tax_proofs.json`; a refusal of the
//! read, the class, a key or a KEM record comes before the pool handle opens the note. UNAUDITED.
#[path = "support/zpool_tax.rs"]
mod zpool_tax;
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::{pay_with_tax, PoolDomain};
use scaas_ua::facade::zether_tax::*;
use scaas_ua::tax::{StatedTax, TaxRefusal};
use scaas_ua::ua_portable::UASig;
use scaas_ua::wallet::entries::unsigned_entry;
use scaas_ua::wallet::{Error, PoolTaxPayment};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use zether_pool::plonk::VerifyingKey;
use zether_pool::tax_bytes::verify_tax_withdraw_bytes;
use zpool_tax::*;
use ztax::*;

fn tax(e: TaxRefusal) -> ZetherTaxError {
    ZetherTaxError::Tax(e)
}
fn sealed(to: SealTo) -> PayReference {
    PayReference::Sealed { meta: meta(), to }
}
fn verified(p: &PoolTaxPayment) {
    static VK: OnceLock<Mutex<BTreeMap<u8, VerifyingKey>>> = OnceLock::new();
    let mut m = VK.get_or_init(Default::default).lock().unwrap();
    let id = p.circuit_id;
    let vk = m.entry(id).or_insert_with(|| {
        let s = zether_pool::setup::Powers::test_insecure(16_387, 2, zether_pool::kat::SRS_SEED);
        let k = zether_pool::keys::preprocess_id(&s.srs().unwrap(), id);
        k.unwrap().1
    });
    let got = verify_tax_withdraw_bytes(vk, id, &p.statement, &p.out);
    assert_eq!(got, Ok(()), "circuit {id}");
}

/// The payment under both ragequit modes, with and without the fee leg, the copies and the auditor link: every form verifies, spends
/// `N + T + F` and the public fee, and its arguments are the entry's.
#[test]
fn zpool_tax_builds_the_entry() {
    let x = world();
    let h = spend(&x);
    let a = AuditorKey {
        ua: x.auditor.ua,
        y: &x.auditor.y,
    };
    let mut ids = Vec::new();
    for (creator, link, fee_leg, mode, copies) in [
        (false, false, true, ZetherAuditorRead::Required(a), true),
        (true, true, false, ZetherAuditorRead::Optional(a), false),
        (true, false, true, ZetherAuditorRead::Off, false),
    ] {
        let l = deposit(&x, &h, 7, creator);
        let mut r = x.read();
        r.auditor = Some(mode);
        let mut p = payment(&x);
        p.audited = false;
        p.reference = sealed(SealTo::PayeeAndTaxAccount);
        if !fee_leg {
            p.hidden_fee = None;
        }
        let from = TreeState::empty();
        let pages = [&l.leaf[..]];
        let mut args = args(&from, &pages, 0, own(&l), creator);
        args.auditor_link = link;
        let got = h
            .pay_with_tax(keys(), &args, &r, &p, &mut KemCache::default(), None)
            .unwrap();
        verified(&got);
        ids.push(got.circuit_id);
        let fee = if fee_leg { 5 } else { 0 };
        assert_eq!(got.change, V - 500 - 50 - fee - 5);
        let s = &got.shown;
        assert_eq!((s.net, s.tax, s.hidden_fee), (500, 50, fee));
        assert_eq!(s.envelopes, [(0, 1), (1, 2)], "the last version published");
        assert_eq!(got.out.legs.len(), 2 + usize::from(fee_leg));
        assert_eq!(got.out.legs[0].c_a != [0; 128], copies);
        // the epoch is the token's whether the copies are there or not
        let epoch = if mode == ZetherAuditorRead::Off { 0 } else { 3 };
        assert_eq!(got.statement.key_epoch, epoch);
        assert_eq!(format!("{got:?}"), "PoolTaxPayment");
        let e = got.entry_args();
        let op = unsigned_entry("ZetherPoolPayWithTaxCtx", &x.token(), &e).unwrap();
        let op = op.op.unwrap();
        for (k, v) in e["p"].as_object().unwrap() {
            let got = &op["args"]["p"][k];
            let got = got.as_str().map_or(got.to_string(), String::from);
            assert_eq!(got, v.as_str().unwrap(), "{k}");
        }
        // the statement rebuilt from the entry's own fields is the proven one
        let mut f = e.clone();
        let m = f.as_object_mut().unwrap();
        for k in ["sigma", "rangeProofs", "proof"] {
            m.remove(k);
        }
        m.insert("linkOn".into(), json!(link));
        m["p"].as_object_mut().unwrap().remove("chainUid");
        let d = PoolDomain {
            contract: r.token,
            chain_id: r.chain_id,
            chain_uid: r.chain_uid,
        };
        let digest = |f: &serde_json::Value| {
            let t = pay_with_tax(&d, f).unwrap();
            t.statement.unwrap().digest().unwrap()
        };
        assert_eq!(digest(&f), got.out.digest);
        let memo = format!("0x{}", "00".repeat(24));
        for (at, v) in [("/p/fee", "6"), ("/splitMemo", &memo), ("/p/feePayee", "")] {
            let mut other = f.clone();
            let zero = hw(&x.erin.ua);
            *other.pointer_mut(at).unwrap() = json!(if v.is_empty() { &zero } else { v });
            let same = at == "/p/feePayee" && fee_leg;
            assert_eq!(digest(&other) == got.out.digest, same, "{at}");
        }
        // a version without its envelope; version 0 is a published one like any other (ZAP-0054)
        let mut bad = f.clone();
        *bad.pointer_mut("/envelopePayee").unwrap() = json!("0x");
        assert!(pay_with_tax(&d, &bad).is_err());
        *bad.pointer_mut("/p/kemVersionPayee").unwrap() = json!("0");
        let none = digest(&bad);
        let mut zero = f.clone();
        *zero.pointer_mut("/p/kemVersionPayee").unwrap() = json!("0");
        assert!(![none, got.out.digest].contains(&digest(&zero)));
        // ZPX-0010: an envelope of 1,680 bytes, a split memo of 24: no digest of a call the token refuses
        for (at, n) in [
            ("/envelopePayee", 1_680),
            ("/envelopeTax", 1_680),
            ("/splitMemo", 24),
        ] {
            for len in [n - 1, n + 1] {
                let mut bad = f.clone();
                *bad.pointer_mut(at).unwrap() = json!(format!("0x{}", "00".repeat(len)));
                let got = pay_with_tax(&d, &bad).err();
                assert_eq!(got, Some(Error::Argument), "{at}: {len} bytes");
            }
        }
        let p = &e["p"];
        assert_eq!(p["payee"], hw(&x.bob.ua));
        assert_eq!(p["taxAccount"], hw(&x.dave.ua));
        assert_eq!(p["kemVersionPayee"], "1");
        assert_eq!(p["kemVersionTax"], "2");
        let zero =
            json!({"x0": hw(&[0; 32]), "x1": hw(&[0; 32]), "y0": hw(&[0; 32]), "y1": hw(&[0; 32])});
        assert_eq!(e["credit"]["relayFee"]["c"] == zero, !fee_leg);
        // a missing argument is refused: the names above are all of them
        for k in e.as_object().unwrap().keys() {
            let mut short = e.clone();
            short.as_object_mut().unwrap().remove(k);
            let got = unsigned_entry("ZetherPoolPayWithTaxCtx", &x.token(), &short).err();
            assert_eq!(got, Some(Error::Argument), "{k}");
        }
    }
    assert_eq!(ids, [8, 13, 12]);
}

/// The class is the invoice's or the one the caller names, as on a balance; none is picked.
#[test]
fn ztax_invoice_class_match() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let mut r = x.read();
    r.terms.as_mut().unwrap().classes =
        vec![class(1, 100_000), class(2, 100_000), class(3, 50_000)];
    let mut p = payment(&x);
    p.class = None;
    let before = scaas_ua::wallet::vectors_pool_key_uses();
    // two classes of one rate: none is picked
    for (stated, class, e) in [
        (StatedTax::Rate(100_000), None, TaxRefusal::ClassRequired),
        (StatedTax::Nothing, None, TaxRefusal::ClassRequired),
        (StatedTax::Rate(70_000), None, TaxRefusal::NoMatchingClass),
        (StatedTax::Nothing, Some(4), TaxRefusal::ClassNotLive),
    ] {
        (p.stated, p.class) = (stated, class);
        assert_eq!(pay(&h, &l, false, &r, &p).err(), Some(tax(e)), "{stated:?}");
    }
    assert_eq!(scaas_ua::wallet::vectors_pool_key_uses(), before);
    (p.stated, p.class, p.tax) = (StatedTax::Rate(50_000), None, 25);
    let got = pay(&h, &l, false, &r, &p).unwrap();
    verified(&got);
    assert_eq!(got.statement.tax_class, 3);
}

/// Each leg's key by its UA, then each envelope's KEM record; both refused before anything is sealed or proven.
#[test]
fn zpool_tax_envelope_kem_record_checked() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let r = x.read();
    let mut p = payment(&x);
    p.reference = sealed(SealTo::Payee);
    // a record another key signed
    let forged: UASig = x.dave.sig[0].clone();
    let mut bad = r.clone();
    bad.payment_kem[0].record.as_mut().unwrap().sig = &forged;
    let got = pay(&h, &l, false, &bad, &p).err();
    assert_eq!(got, Some(tax(TaxRefusal::PayEnvelopeKeyUnverified)));
    // the key of the other version under a good signature
    let mut bad = r.clone();
    bad.payment_kem[0].record.as_mut().unwrap().kem_pk = &x.bob.kem_pk[1];
    let got = pay(&h, &l, false, &bad, &p).err();
    assert_eq!(got, Some(tax(TaxRefusal::PayEnvelopeKeyUnverified)));
    // each leg's key is its UA's, asked before any record, with an envelope or without one
    for (i, y) in [(0, &x.dave.y), (1, &x.erin.y), (2, &x.bob.y)] {
        let mut wrong = bad.clone();
        wrong.keys[i].1 = y;
        let got = pay(&h, &l, false, &wrong, &p).err();
        assert_eq!(got, Some(tax(TaxRefusal::RecipientKeyMismatch)), "leg {i}");
    }
    verified(&pay(&h, &l, false, &r, &p).unwrap());
    // a key the public check refuses, its holder's signature over it good. It is refused before the note is looked at (the index
    // is no note's here) and before a proof, which builds its circuit's key first
    let mut x = x;
    x.bob = over_q(&x.w);
    p.payee = x.bob.ua;
    let bad = x.read();
    let mut good = x.read();
    good.payment_kem[0] = x.bob.read(2);
    let string = PoolKeys::vectors_test_string();
    let (from, pages) = (TreeState::empty(), [&l.leaf[..]]);
    let mut at = args(&from, &pages, 0, own(&l), false);
    let mut run = |index: u32, r: &ZetherBuildRead| {
        at.index = index;
        let got = h.pay_with_tax(&string, &at, r, &p, &mut KemCache::default(), None);
        (got.err(), string.vectors_key_builds())
    };
    let refused = tax(TaxRefusal::PayEnvelopeKeyUnverified);
    let (note, builds) = run(9, &good);
    assert!(
        note.is_some_and(|e| e != refused) && builds == 0,
        "no such note"
    );
    for index in [9, 0] {
        assert_eq!(run(index, &bad), (Some(refused), 0));
    }
    assert_eq!(run(0, &good), (None, 1), "control: the good key it signed");
}

/// What the note does not hold, and a link the token cannot have.
#[test]
fn zpool_tax_balance_and_link() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let r = x.read();
    let mut p = payment(&x);
    // 900 + 90 + 5 and the public fee 5: all of it
    (p.net, p.tax) = (900, 90);
    p.hidden_fee.as_mut().unwrap().amount = 5;
    let mut open = r.clone();
    open.terms.as_mut().unwrap().fee_rate_lo = 0;
    let got = pay(&h, &l, false, &open, &p).unwrap();
    assert_eq!(got.change, 0);
    verified(&got);
    p.hidden_fee.as_mut().unwrap().amount = 6;
    let got = pay(&h, &l, false, &open, &p).err();
    assert_eq!(got, Some(tax(TaxRefusal::BalanceBelowTotal)));
    let mut off = r.clone();
    off.auditor = Some(ZetherAuditorRead::Off);
    let from = TreeState::empty();
    let pages = [&l.leaf[..]];
    let mut a = args(&from, &pages, 0, own(&l), false);
    a.auditor_link = true;
    let got = h.pay_with_tax(
        keys(),
        &a,
        &off,
        &payment(&x),
        &mut KemCache::default(),
        None,
    );
    assert!(matches!(got, Err(ZetherTaxError::Input(_))));
}

/// The generator that fails under the pool's prover is `Rng`, not a fault of the payment.
#[test]
fn zpool_tax_failed_generator_is_no_argument() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    zether_pool::sigma::fail_os_seed(true);
    let got = pay(&h, &l, false, &x.read(), &payment(&x)).err();
    zether_pool::sigma::fail_os_seed(false);
    assert_eq!(got, Some(ZetherTaxError::Wallet(Error::Rng)));
}
