// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-tax Z18: the taxed payment's readers over the token's raw words (ZTX-0003, ZTX-0005, ZTX-0023): a receiver's credits by its
//! own `pendingSeq`, the seller's check against its invoice, the sender's recovery. Every refused word leaves the key unused.
//! UNAUDITED.
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::{PayReference, SealTo};
use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_tax::*;
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use ztax::*;

fn reference() -> PayRef {
    PayRef {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
    }
}
/// The payment of 500, 50 and 5 with both envelopes, and its words.
fn paid(x: &World) -> (ZetherProvenTax, Value) {
    let mut p = payment(x);
    p.reference = PayReference::Sealed {
        meta: meta(),
        to: SealTo::PayeeAndTaxAccount,
    };
    let b = x.pay(&x.read(), &p).unwrap();
    let l = landed(x, &b);
    (b, l)
}
fn credit(k: &ZetherKey, v: &Value) -> Result<ZetherCredit, Error> {
    let seq = v["pendingSeq"].as_u64().unwrap();
    let mut r = k.read_credits(seq - 1, &[v.to_string().into_bytes()])?;
    assert_eq!(r.len(), 1);
    r.remove(0)
}
/// `credit`'s taxed payment.
fn one(k: &ZetherKey, v: &Value) -> Result<Option<ZetherTaxCredit>, Error> {
    Ok(match credit(k, v)? {
        ZetherCredit::Taxed(c) => Some(c),
        _ => None,
    })
}
fn refused(k: &ZetherKey, v: &Value, what: &str) {
    let before = vectors_key_uses();
    assert_eq!(one(k, v).err(), Some(Error::Argument), "{what}");
    assert_eq!(vectors_key_uses(), before, "{what}: the key unused");
}

/// Each receiver reads its own leg, the parties and its own envelope; a tax account's answer has `T` and the class id and nothing of
/// `N` or a rate; the walk names each `pendingSeq` once, in order.
#[test]
fn ztax_tax_credit_reader_no_net() {
    let x = world();
    let (b, l) = paid(&x);
    let pay_id = b.shown().pay_id;
    for (h, amount, receiver, version) in [
        (&x.bob, 500, Receiver::Payee, Some(1)),
        (&x.dave, 50, Receiver::TaxAccount, Some(2)),
        (&x.erin, 5, Receiver::FeePayee, None),
    ] {
        let c = one(&h.k, &credit_words(&x, &h.k, 7, &l)).unwrap().unwrap();
        // every field of the credit is named here: another one does not compile
        let TaxedCredit {
            receiver: r,
            amount: a,
            from_ua,
            send_counter,
            entry_ref,
            tax_class,
            pay_id: id,
            payee,
            tax_account,
            fee_payee,
        } = c.credit.clone();
        assert_eq!((r, a, c.pending_seq), (receiver, amount, 7));
        assert_eq!((from_ua, send_counter), (x.alice.ua(), 3));
        assert_eq!(hw(&entry_ref), l["entryRef"]);
        assert_eq!((tax_class, id), (1, pay_id));
        assert_eq!((payee, tax_account), (x.bob.ua, x.dave.ua));
        assert_eq!(fee_payee, Some(x.erin.ua));
        assert_eq!(c.envelope.as_ref().map(|e| e.0), version);
        assert_eq!(c.versions, [3, 2, 1], "the landing's words, by number");
        assert_eq!(format!("{c:?}"), "ZetherTaxCredit { pending_seq: 7, .. }");
    }
    // PFS-0011: no fee leg, no version of the fee floors
    let mut p = payment(&x);
    p.hidden_fee = None;
    let bare = landed(&x, &x.pay(&x.read(), &p).unwrap());
    let mut bare = credit_words(&x, &x.bob.k, 7, &bare);
    let c = one(&x.bob.k, &bare).unwrap().unwrap();
    assert_eq!(c.versions, [3, 2, 0]);
    let mut ptr = h(&bare["entryPtr"]);
    ptr[7] = 1;
    bare["entryPtr"] = json!(hw(&ptr));
    refused(&x.bob.k, &bare, "the fee floors' version without the leg");
    let bytes = |v: &Value| v.to_string().into_bytes();
    let mut broken = credit_words(&x, &x.bob.k, 5, &l);
    broken["taxWords"][1]["word"] = json!(hw(&x.erin.ua));
    let walk = [
        bytes(&shield_credit(&x, &x.bob.k, 4)),
        bytes(&broken),
        bytes(&credit_words(&x, &x.bob.k, 6, &l)),
    ];
    let got = x.bob.k.read_credits(3, &walk).unwrap();
    assert!(matches!(
        &got[..],
        [Ok(ZetherCredit::Shield { amount: 9, .. }), Err(Error::Argument), Ok(ZetherCredit::Taxed(c))]
            if c.pending_seq == 6 && c.credit.amount == 500
    ));
    for (handled, w) in [(2, &walk[..]), (3, &walk[1..]), (4, &walk[..1])] {
        let before = vectors_key_uses();
        let r = x.bob.k.read_credits(handled, w).err();
        assert_eq!(r, Some(Error::Argument), "a gap or another credit");
        assert_eq!(vectors_key_uses(), before);
    }
}

/// PFS-0001, PFS-0002, PFS-0008: a receiver's credit that is no taxed payment: the transfer's sender, counter, reference and its
/// own leg's amount; a shield's payer, amount and block, with the key unused.
#[test]
fn ztax_credits_of_every_origin() {
    let x = world();
    let (_, l) = paid(&x);
    let plain = ordinary(&l);
    for (h, amount, leg) in [(&x.bob, 500, 0), (&x.dave, 50, 1), (&x.erin, 5, 2)] {
        let c = credit(&h.k, &credit_words(&x, &h.k, 7, &plain)).unwrap();
        assert!(
            c == ZetherCredit::Transfer {
                entry_ref: self::h(&l["entryRef"]).try_into().unwrap(),
                from_ua: x.alice.ua(),
                send_counter: 3,
                leg,
                amount,
                second: None,
            }
        );
        assert_eq!(format!("{c:?}"), "ZetherCredit { .. }");
    }
    let mut payer = [0; 32];
    payer[12..].fill(0xA5);
    let mut shield = shield_credit(&x, &x.bob.k, 8);
    let before = vectors_key_uses();
    let of = |v: &Value| credit(&x.bob.k, v).unwrap();
    let want = |payer, block| ZetherCredit::Shield {
        payer,
        amount: 9,
        block,
    };
    assert!(of(&shield) == want(payer, 77));
    // a derived UA's: the ledger's address in the first word, the UA in the second; a block that was not kept is 0
    let mut w = [0; 32];
    w[11] = 9;
    w[12..].copy_from_slice(&scaas_ua::keccak256(b"scaas.ua.pool.v1")[12..]);
    shield["shieldWords"][0]["word"] = json!(hw(&w));
    refused(&x.bob.k, &shield, "the ledger with no UA");
    shield["shieldWords"][1]["word"] = json!(hw(&x.erin.ua));
    assert!(of(&shield) == want(x.erin.ua, 0));
    assert_eq!(vectors_key_uses(), before, "a public amount");
}

/// A fault of the device, a table size no table has and a locked wallet are the whole call's, never a refused credit: the reader's
/// `handled` stays before what was not read. A build and a command name them alike.
#[test]
fn ztax_device_fault_is_no_refusal() {
    use zether_prover::elgamal::set_mem_available;
    let x = world();
    let (_, l) = paid(&x);
    let k = &x.bob.k;
    let walk = |table: u32| {
        [4, 5].map(|seq| {
            let mut w = credit_words(&x, k, seq, &l);
            w["tableBits"] = json!(table);
            w.to_string().into_bytes()
        })
    };
    // a size no test of this process holds in memory
    let mut own = sent_words(&x, &l, [None, None]);
    own["tableBits"] = json!(19);
    let mut account = x.account();
    account["tableBits"] = json!(19);
    let account = account.to_string();
    set_mem_available(Some(0));
    let got = k.read_credits(3, &walk(19)).err();
    let mine = x.alice.recover_taxed_payment(own.to_string().as_bytes());
    let cache = &mut scaas_ua::facade::tax_read::KemCache::default();
    let built = x.pay_at(&debit(&account), &x.read(), &payment(&x), cache);
    let balance = x.alice.call("balance", account.as_bytes());
    set_mem_available(None);
    assert_eq!(got, Some(Error::InternalFault), "no memory");
    assert!(mine.is_ok(), "the sender's memo needs no table");
    let fault = ZetherTaxError::Wallet(Error::InternalFault);
    assert_eq!(built.err(), Some(fault), "the builder's");
    assert_eq!(balance.err(), Some(Error::InternalFault), "a command's");
    let before = vectors_key_uses();
    let got = k.read_credits(3, &walk(99)).err();
    assert_eq!(got, Some(Error::Argument), "no such table");
    assert_eq!(vectors_key_uses(), before);
    assert_eq!(k.read_credits(3, &walk(18)).unwrap().len(), 2);
    // an amount above the device's bound is the record's own answer, and hides no other
    let mut far = credit_words(&x, k, 4, &l);
    far["boundBits"] = json!(2);
    let [_, good] = walk(18);
    let far = [far.to_string().into_bytes(), good];
    let got = k.read_credits(3, &far).unwrap();
    assert!(matches!(
        &got[..],
        [Err(Error::Argument), Ok(ZetherCredit::Taxed(c))] if c.credit.amount == 500
    ));
    x.w.lock();
    let got = k.read_credits(3, &walk(18)).err();
    assert_eq!(got, Some(Error::KeyRevoked), "locked");
}

/// A failed generator is `Rng` through both of the prover's doors, never a fault of the caller's values.
#[test]
fn ztax_failed_generator_is_no_argument() {
    struct Failed;
    impl rand_core::RngCore for Failed {
        fn next_u32(&mut self) -> u32 {
            panic!("a failed generator")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("a failed generator")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("a failed generator")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
            Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into())
        }
    }
    impl rand_core::CryptoRng for Failed {}
    let x = world();
    let mut transfer = x.account();
    for (k, v) in [
        ("yTo", json!(hw(&x.bob.y))),
        ("amount", json!("5")),
        ("fee", json!("0")),
        ("beneficiary", json!(hw(&[0; 32]))),
        ("validUntilBlock", json!("1000")),
    ] {
        transfer[k] = v;
    }
    let got = |cmd: &str, v: &Value| {
        x.alice
            .vectors_call(cmd, v.to_string().as_bytes(), &mut Failed)
            .err()
    };
    assert_eq!(got("pop", &json!({})), Some(Error::Rng));
    assert_eq!(got("proveTransfer", &transfer), Some(Error::Rng));
}

/// ZTX-0023: the counter's end. Nothing comes after its last value, and no other value stands for it.
#[test]
fn ztax_credits_at_the_counters_end() {
    use core::slice::from_ref;
    let x = world();
    let k = &x.bob.k;
    let last = shield_credit(&x, k, u64::MAX).to_string().into_bytes();
    let read = |handled, w: &[Vec<u8>]| k.read_credits(handled, w).map(|r| r.len());
    assert_eq!(read(u64::MAX, &[]), Ok(0));
    assert_eq!(read(u64::MAX - 1, from_ref(&last)), Ok(1));
    let refused = Err(Error::Argument);
    assert_eq!(read(u64::MAX, from_ref(&last)), refused, "read again");
    assert_eq!(
        read(u64::MAX - 1, &[last.clone(), last]),
        refused,
        "past it"
    );
}

/// One call reads at most [`TAXED_CREDITS_MAX`] credits, counted before any is parsed.
#[test]
fn ztax_credits_counted_first() {
    let x = world();
    let k = &x.bob.k;
    let walk: Vec<_> = (1..=65)
        .map(|seq| shield_credit(&x, k, seq).to_string().into_bytes())
        .collect();
    assert_eq!(k.read_credits(0, &walk[..64]).unwrap().len(), 64);
    assert_eq!(k.read_credits(0, &walk).err(), Some(Error::Argument));
}

/// ARCH-POS-0013: words that are not this receiver's payment, whichever of them is changed.
#[test]
fn ztax_read_words_refused() {
    let x = world();
    let (_, l) = paid(&x);
    let k = &x.bob.k;
    let good = credit_words(&x, k, 7, &l);
    assert!(one(k, &good).unwrap().is_some(), "control");
    let flip = |v: &Value, at: usize| {
        let mut b = h(v);
        b[at] ^= 1;
        json!(hw(&b))
    };
    let set = |p: &str, v: Value| {
        let mut g = good.clone();
        *g.pointer_mut(p).unwrap() = v;
        g
    };
    let at = |p: &str| good.pointer(p).unwrap();
    let w0 = "/taxWords/0/word";
    for (what, v) in [
        (
            "the index slot",
            set("/indexWords/0/slot", flip(at("/indexWords/0/slot"), 3)),
        ),
        (
            "the entryRef",
            set("/indexWords/0/word", flip(at("/indexWords/0/word"), 3)),
        ),
        (
            "the record's slot",
            set("/taxWords/0/slot", flip(at("/taxWords/0/slot"), 3)),
        ),
        ("the high bytes", set(w0, flip(at(w0), 0))),
        ("the send counter", set(w0, flip(at(w0), 9))),
        ("the fee leg's flag", set(w0, flip(at(w0), 10))),
        ("class 0", set(w0, flip(at(w0), 11))),
        ("the envelopes' pointer", set(w0, flip(at(w0), 31))),
        (
            "the buyer",
            set("/taxWords/1/word", flip(at("/taxWords/1/word"), 3)),
        ),
        ("no index", {
            let mut v = shield_credit(&x, k, 7);
            v["taxWords"] = good["taxWords"].clone();
            v
        }),
        ("another's credit", credit_words(&x, &x.auditor.k, 7, &l)),
        ("a bare leg", {
            let mut g = good.clone();
            g["ciphertext"] = json!(hw(&[1; 256]));
            g
        }),
        ("the location", set("/chainId", json!(1))),
    ] {
        refused(k, &v, what);
    }
    let mut audited = h(at(w0));
    audited[10] ^= 2;
    refused(k, &set(w0, json!(hw(&audited))), "the auditor's flag");
    let mut code = h(at("/envelopeBlob/code"));
    code.pop();
    refused(
        k,
        &set("/envelopeBlob/code", json!(hw(&code))),
        "a short envelope",
    );
    let mut none = good.clone();
    none.as_object_mut().unwrap().remove("envelopeBlob");
    refused(k, &none, "no envelope blob");
    // the index and the tax record name another entry than the one the record's own buyer and counter derive
    let other: Word = [0x0E; 32];
    let mut moved = good.clone();
    moved["indexWords"][0]["word"] = json!(hw(&other));
    moved["nullifierWords"] = spend_word(&other, &[0; 32]);
    for i in 0..3 {
        moved["taxWords"][i]["slot"] = json!(hw(&slot_at(&other, 18, i as u8)));
    }
    refused(k, &moved, "another payment's entry");
    // a payment this key has no leg of, at its own index
    let fake = credit_words(&x, &x.auditor.k, 7, &l);
    refused(&x.auditor.k, &fake, "no leg of this key");
}

/// ZTX-0003: the seller delivers on the net, the record's class and the reference it gave, each compared.
#[test]
fn ztax_seller_checks_class() {
    let x = world();
    let (_, l) = paid(&x);
    let c = one(&x.bob.k, &credit_words(&x, &x.bob.k, 7, &l))
        .unwrap()
        .unwrap();
    let meant = ZetherInvoiceMeant {
        net: 500,
        class: 1,
        reference: reference(),
    };
    assert!(c.check(&meant).unwrap().meets());
    type Change = fn(&mut ZetherInvoiceMeant);
    let changes: [(Change, [bool; 3]); 4] = [
        (|m| m.net = 501, [false, true, true]),
        (|m| m.class = 2, [true, false, true]),
        (|m| m.reference.pay_no[0] ^= 1, [true, true, false]),
        (|m| m.reference.salt[0] ^= 1, [true, true, false]),
    ];
    for (f, want) in changes {
        let mut m = meant.clone();
        f(&mut m);
        let r = c.check(&m).unwrap();
        assert_eq!([r.net, r.class, r.reference], want);
        assert!(!r.meets());
    }
    let t = one(&x.dave.k, &credit_words(&x, &x.dave.k, 7, &l))
        .unwrap()
        .unwrap();
    assert_eq!(t.check(&meant).err(), Some(Error::Argument), "no seller");
}

/// ZTX-0005: the recipient's secret of the sealed version opens the reference. A sender whose read gives another key under that
/// version, or none, has every amount and party and an unavailable reference, never a `payNo`.
#[test]
fn ztax_envelope_reorg_replaced_key() {
    let x = world();
    let (b, l) = paid(&x);
    let c = one(&x.bob.k, &credit_words(&x, &x.bob.k, 7, &l))
        .unwrap()
        .unwrap();
    let open = |k: &scaas_ua::wallet::PaymentKemKey| k.open_zether_envelope(&c);
    assert!(open(&x.bob.kem[0]) == Ok(Some(reference())));
    // another version, UA or family is the caller's fault and opens nothing
    let family2 = x.w.payment_kem_key(x.bob.ua, 2, 1).unwrap();
    for k in [&x.bob.kem[1], &x.dave.kem[0], &family2] {
        assert!(open(k) == Err(Error::Argument));
    }
    // the payee's key of this version is not the one it was sealed to
    let mut read = x.read();
    let other = holder(
        &scaas_ua::wallet::Wallet::from_mnemonic(PHRASE, "").unwrap(),
        "bob",
    );
    let mut p = payment(&x);
    p.payee = other.ua;
    p.reference = PayReference::Sealed {
        meta: meta(),
        to: SealTo::Payee,
    };
    read.keys[0] = (other.ua, &other.y);
    read.payment_kem = vec![other.read(1)];
    let theirs = x.pay(&read, &p).unwrap();
    let mut spliced = c.clone();
    spliced.envelope = Some((1, h(&theirs.args()["envelopePayee"])));
    assert!(x.bob.kem[0].open_zether_envelope(&spliced) == Ok(None));

    let (a, a_tax) = (&x.bob.kem_pk[0][..], &x.dave.kem_pk[1][..]);
    let replaced = &x.bob.kem_pk[1][..];
    use SentReference::*;
    for (kem, want) in [
        (
            [Some(a), Some(a_tax)],
            [Opened(reference()), Opened(reference())],
        ),
        (
            [Some(replaced), Some(a_tax)],
            [Unavailable, Opened(reference())],
        ),
        ([None, None], [Unavailable, Unavailable]),
    ] {
        let v = sent_words(&x, &l, kem).to_string();
        let s = x.alice.recover_taxed_payment(v.as_bytes()).unwrap();
        assert!(s.references == want);
        assert_eq!((s.net, s.tax, s.hidden_fee), (500, 50, 5));
        assert_eq!((s.payee, s.tax_account), (x.bob.ua, x.dave.ua));
        assert_eq!(s.fee_payee, Some(x.erin.ua));
        assert_eq!((s.entry.pay_id, s.entry.tax_class), (b.shown().pay_id, 1));
        assert_eq!(s.versions, [3, 2, 1]);
    }
    let sent = sent_words(&x, &l, [Some(a), Some(a_tax)]);
    let before = vectors_key_uses();
    for (p, v) in [
        ("/taxWords/1/word", hw(&x.bob.ua)),
        ("/fromUA", hw(&x.bob.ua)),
        ("/ua", hw(&x.bob.ua)),
        ("/taxWords/0/slot", hw(&[1; 32])),
    ] {
        let mut s = sent.clone();
        *s.pointer_mut(p).unwrap() = json!(v);
        let r = x.alice.recover_taxed_payment(s.to_string().as_bytes());
        assert!(r.err() == Some(Error::Argument), "{p}");
    }
    assert_eq!(vectors_key_uses(), before);
    // the state command names answer nothing through the general door
    for cmd in ["receivedCredit", "taxedSent"] {
        let r = x.alice.call(cmd, sent.to_string().as_bytes());
        assert_eq!(r.err(), Some(Error::Argument), "{cmd}");
    }
}

const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
