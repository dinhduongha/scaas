// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payments with a second auditor from a balance (SAU-0010, SAU-0012, SAU-0031): built, held to the verifier and to the entry's
//! rows, laid out as the token stores them and read back by C, a payee, the tax account and the payer (SAU-0040, SAU-0042). Every
//! refusal leaves the key unused. UNAUDITED.
#[path = "support/second.rs"]
mod second;
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_second::*;
use scaas_ua::facade::zether_tax::*;
use scaas_ua::wallet::Error;
use second::*;
use serde_json::{json, Value};
use zether_prover::aud2::{verify_transfer_second, SecondTransferProof, SecondTransferStatement};
use zether_prover::aud2_tax::verify_tax_second;
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::schnorr::{verify_second_opening, SecondEntry};
use ztax::*;

const PAY_ID: Word = [0x77; 32];
const GAS: u64 = 1 << 24;

fn auditor(h: &Holder) -> AuditorKey<'_> {
    AuditorKey { ua: h.ua, y: &h.y }
}
fn transfer<'a>(
    x: &'a World,
    c: &'a Holder,
    account: &'a [u8],
    payees: &'a [SecondPayee<'a>],
) -> SecondTransfer<'a> {
    SecondTransfer {
        chain_id: 31337,
        chain_uid: x.chain_uid(),
        token: x.token(),
        account,
        payees,
        auditor: ZetherAuditorRead::Optional(auditor(&x.auditor)),
        audited: true,
        auditor_check: 0,
        second: auditor(c),
        pay_id: PAY_ID,
        inline: false,
        decoy_fee: 0,
        fee: 0,
        beneficiary: [0; 32],
        valid_until_block: 1_000,
        envelope_binding: Some([7; 32]),
        signer_gas: 0,
        tx_gas_cap: Some(GAS),
    }
}
fn payee(h: &Holder, amount: u64) -> SecondPayee<'_> {
    SecondPayee {
        ua: h.ua,
        y: &h.y,
        amount,
    }
}
fn valid(p: &ZetherProvenSecond) -> bool {
    let st = SecondTransferStatement::<Bls12381>::decode(p.statement()).unwrap();
    let proof = SecondTransferProof::decode(p.proof(), st.c_aud2.len()).unwrap();
    verify_transfer_second(&Gens::wide(), &st, &proof).is_ok()
}

/// The words the token stores of alice's payment of send counter 3: `args` the entry's, `c_aud2` C's copies, `tax` the taxed form's.
fn stored(x: &World, args: &Value, a: &Value, copies: &[&Value], inline: bool) -> Value {
    let taxed = args.get("taxClass").is_some();
    let legs: Vec<&Value> = if taxed {
        ["net", "tax", "relayFee"]
            .iter()
            .map(|k| &args[*k])
            .filter(|l| on(&l["yTo"]))
            .collect()
    } else {
        args["legs"].as_array().unwrap().iter().collect()
    };
    let (salt, d_out) = (h(&args["salt"]), g1(&args["dOut"]));
    let mut r = [&salt[..], &[if taxed { 3 } else { 2 }]].concat();
    for (j, l) in legs.iter().enumerate() {
        r.extend(g1(&l["yTo"]));
        r.extend(g1(&l["cOut"]));
        r.extend(&d_out);
        r.extend(g1(&l["cAud"]));
        r.extend(g1(&l["dAud"]));
        if let Some(c) = copies.get(j) {
            r.extend(g1(c));
        }
    }
    let from = x.alice.ua();
    let entry_ref = zether_prover::schnorr::entry_ref(31337, &x.chain_uid(), &x.token(), &from, 3);
    let ua: Word = h(&a["secondAuditorUA"]).try_into().unwrap();
    let copy = h(&a["auditorUA"]) != [0; 32];
    let mut v = two_words(&ua, copy, false, legs.len(), if taxed { 3 } else { 1 });
    let mut origin = [0u8; 32];
    origin[2..10].copy_from_slice(&3u64.to_be_bytes());
    let at = |i| slot_at(&entry_ref, 18, i);
    v["entryRef"] = json!(hw(&entry_ref));
    v["taxWords"] = json!([
        word(&at(0), &origin),
        word(&at(1), &from),
        word(&at(2), &[0; 32])
    ]);
    let record = slot_at(&entry_ref, 30, 0);
    if inline {
        v["entryWords"] = bytes_words(&record, &r);
        v["entryPtr"] = json!(hw(&[0; 32]));
        return v;
    }
    v["entryWords"] = json!([word(&record, &[0; 32])]);
    v["blob"] = blob(&[0xE1; 20], &r);
    let memo = [&salt[..], &h(&args["sealedMemo"])].concat();
    v["memoWords"] = bytes_words(&slot_at(&entry_ref, 32, 0), &memo);
    let mut ptr = [&[0; 12][..], &[0xE1; 20]].concat();
    if taxed {
        let mut data = Vec::new();
        let mut flags = u8::from(legs.len() == 3) | u8::from(copy) << 1;
        for (i, (env, version)) in [
            ("envelopePayee", "kemVersionPayee"),
            ("envelopeTax", "kemVersionTax"),
        ]
        .iter()
        .enumerate()
        {
            let e = h(&args[*env]);
            if !e.is_empty() {
                flags |= 4 << i;
                let version: u64 = args[*version].as_str().unwrap().parse().unwrap();
                data.extend(e);
                data.extend(version.to_be_bytes());
            }
        }
        ptr[..12].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, flags & 1, 0, 2, 0, 3]);
        let mut t = [0u8; 32];
        t[10] = flags;
        t[11] = args["taxClass"].as_str().unwrap().parse().unwrap();
        if !data.is_empty() {
            t[12..].copy_from_slice(&[0xE2; 20]);
            v["envelopeBlob"] = blob(&[0xE2; 20], &data);
        }
        let at = |i| slot_at(&entry_ref, 33, i);
        v["secondTaxWords"] = json!([word(&at(0), &t), word(&at(1), &h(&args["payId"]))]);
    }
    v["entryPtr"] = json!(hw(&ptr));
    v
}
fn transfer_words(x: &World, p: &ZetherProvenSecond) -> Value {
    let a = p.second_args();
    let copies: Vec<&Value> = a["cAud2"].as_array().unwrap().iter().collect();
    let mut v = stored(x, p.args(), a, &copies, a["recordMode"] == 1);
    let pay_id: Word = h(&a["payId"]).try_into().unwrap();
    v["payIdWords"] = pay_words(&p.entry_ref(), &pay_id);
    v
}
fn tax_words(x: &World, p: &ZetherProvenTaxSecond) -> Value {
    let a = p.second_args();
    stored(x, p.tax().args(), a, &[&a["cAud2"]], false)
}
/// C's request of the entry `land`.
fn c_words(x: &World, c: &ZetherKey, land: &Value) -> Value {
    let entry_ref: Word = h(&land["entryRef"]).try_into().unwrap();
    let mut v = with(&x.location(c), land);
    v.as_object_mut().unwrap().remove("envelopeBlob");
    v["listWords"] = list_words(&c.ua(), &entry_ref);
    (v["tableBits"], v["boundBits"]) = (json!(18), json!(20));
    v
}
fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}
fn uses<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = vectors_key_uses();
    let out = f();
    (out, vectors_key_uses() - before)
}
/// Each change refused as `Argument` by both of C's calls and by a member's check, the key unused.
fn refused(k: &ZetherKey, v: &Value) {
    assert_eq!(refusals(v).len(), 11, "every change is on this request");
    // SAU-0077: the location's words are required, and this payment's reference holds them ("another token", "another chain")
    let without = |k: &str| {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove(k).unwrap();
        v
    };
    let unnamed = [
        ("no chain named", without("chainUid")),
        ("no token named", without("token")),
    ];
    for (what, bad) in refusals(v).into_iter().chain(unnamed) {
        let b = bytes(&bad);
        let ((read, member), n) =
            uses(|| (k.read_second_auditor(&b), check_second_auditor(&k.y(), &b)));
        assert_eq!(read.err(), Some(Error::Argument), "{what}");
        assert_eq!(member.err(), Some(Error::Argument), "{what}");
        assert_eq!(n, 0, "{what}: the key unused");
        let (d, n) = uses(|| k.disclose_second_auditor(&bytes(&with(&bad, &json!({"index": 0})))));
        assert_eq!((d.err(), n), (Some(Error::Argument), 0), "{what}");
    }
}

/// One payee and three, inline and behind a pointer, with the auditor's copies and without: every proof holds, C reads every leg.
#[test]
fn second_transfer_built_and_read() {
    let x = world();
    let c = holder(&x.w, "carol");
    let account = bytes(&x.account());
    for (n, inline, audited) in [(1, true, true), (1, false, false), (3, false, true)] {
        let payees = [payee(&x.bob, 300), payee(&x.dave, 0), payee(&x.erin, 21)];
        let mut t = transfer(&x, &c, &account, &payees[..n]);
        (t.inline, t.audited) = (inline, audited);
        let p = x.alice.prove_transfer_second_auditor(&t).unwrap();
        assert!(valid(&p), "{n}");
        assert_eq!(format!("{p:?}"), "ZetherProvenSecond");
        let a = p.second_args();
        assert_eq!(a["cAud2"].as_array().unwrap().len(), n);
        assert_eq!(
            a["auditorUA"],
            hw(&if audited { x.auditor.ua } else { [0; 32] })
        );
        for l in p.args()["legs"].as_array().unwrap() {
            assert_eq!(on(&l["cAud"]), audited);
            assert!(on(&l["dAud"]), "the point both copies share");
        }

        let v = c_words(&x, &c.k, &transfer_words(&x, &p));
        let (read, used) = uses(|| c.k.read_second_auditor(&bytes(&v)).unwrap());
        assert_eq!(used, 1);
        let want: Vec<_> = (payees[..n].iter())
            .map(|l| (l.ua, SecondAmount::Value(l.amount)))
            .collect();
        assert_eq!(read.legs, want);
        assert_eq!((read.landed_block, read.pay_id), (BLOCK, PAY_ID));
        assert_eq!(read.payer, Some((x.alice.ua(), 3)));
        assert_eq!((read.chain_uid, read.token), (x.chain_uid(), x.token()));
        assert!(!read.location_as_given, "its reference is made over them");
        assert_eq!(read.entry_ref, p.entry_ref());
        assert!(!format!("{read:?}{:?}", read.legs).contains("300"));
        refused(&c.k, &v);
        // the origin's sender is held to the reference
        for path in ["/taxWords/1/word", "/payIdWords/0/slot"] {
            let bad = bytes(&flipped(&v, path));
            let (r, n) = uses(|| c.k.read_second_auditor(&bad));
            assert_eq!((r.err(), n), (Some(Error::Argument), 0), "{path}");
        }

        // a member of a threshold key checks the same with no key, and gets the copies C reads and no other point
        let (checked, used) = uses(|| check_second_auditor(&c.y, &bytes(&v)).unwrap());
        assert_eq!(used, 0);
        let copies: Vec<_> = a["cAud2"].as_array().unwrap().iter().map(g1).collect();
        let legs = p.args()["legs"].as_array().unwrap();
        for (j, k) in checked.copies.iter().enumerate() {
            assert_eq!((&k.c, &k.d), (&copies[j], &g1(&legs[j]["dAud"])));
            assert_eq!(k.payee, payees[j].ua);
        }
        assert_eq!(checked.copies.len(), n);
        assert_eq!(
            (checked.chain_uid, checked.token, checked.location_as_given),
            (x.chain_uid(), x.token(), false)
        );

        // C's opening is of its own leg and amount
        for (j, l) in payees[..n].iter().enumerate() {
            let d = with(&v, &json!({"index": j}));
            let d = c.k.disclose_second_auditor(&bytes(&d)).unwrap();
            assert_eq!(
                (d.chain_uid, d.token, d.location_as_given),
                (x.chain_uid(), x.token(), false)
            );
            assert_eq!(
                (d.index, d.amount, d.entry_ref),
                (j as u64, l.amount, p.entry_ref())
            );
            let e = SecondEntry::<Bls12381> {
                chain_id: 31337,
                chain_uid: x.chain_uid(),
                token: x.token(),
                entry_ref: d.entry_ref,
                index: d.index,
                c_aud2: decode_point(&checked.copies[j].c).unwrap(),
                d_aud: decode_point(&checked.copies[j].d).unwrap(),
                second_auditor: c.ua,
            };
            verify_second_opening(&e, d.amount, &d.opening).unwrap();
            assert!(verify_second_opening(&e, d.amount + 1, &d.opening).is_err());
        }
        let past = bytes(&with(&v, &json!({"index": n})));
        let (d, used) = uses(|| c.k.disclose_second_auditor(&past));
        assert_eq!((d.err(), used), (Some(Error::Argument), 0));
    }
}

/// SAU-0070: a payee learns from the words alone who the second auditor is, whether the state's copy is there, and the reference.
#[test]
fn second_payee_reads_its_credit() {
    let x = world();
    let c = holder(&x.w, "carol");
    let account = bytes(&x.account());
    let payees = [payee(&x.bob, 300), payee(&x.erin, 21)];
    for audited in [true, false] {
        let mut t = transfer(&x, &c, &account, &payees);
        t.audited = audited;
        let p = x.alice.prove_transfer_second_auditor(&t).unwrap();
        let land = transfer_words(&x, &p);
        for (j, (who, amount)) in [(&x.bob, 300), (&x.erin, 21)].into_iter().enumerate() {
            let v = credit_words(&x, &who.k, 4, &land);
            let got = who.k.read_credits(3, &[bytes(&v)]).unwrap().remove(0);
            let want = ZetherCredit::Transfer {
                entry_ref: p.entry_ref(),
                from_ua: x.alice.ua(),
                send_counter: 3,
                leg: j,
                amount,
                second: Some(SecondAuditorOf {
                    ua: c.ua,
                    state_copy: audited,
                    pay_id: PAY_ID,
                }),
            };
            assert!(got == Ok(want), "leg {j}");
            for (what, bad) in refusals(&v)
                .into_iter()
                .filter(|(w, _)| {
                    !w.contains("list") && !w.contains("index") && !w.contains("auditor's entry")
                })
                .filter(|(w, _)| *w != "another reference")
            {
                let (r, n) = uses(|| who.k.read_credits(3, &[bytes(&bad)]).unwrap().remove(0));
                assert_eq!((r.err(), n), (Some(Error::Argument), 0), "{what}");
            }
        }
    }
}

/// What a build refuses, the sender's key unused.
#[test]
fn second_transfer_refused() {
    let x = world();
    let c = holder(&x.w, "carol");
    let account = bytes(&x.account());
    let one = [payee(&x.bob, 300)];
    let two = [payee(&x.bob, 300), payee(&x.dave, 1)];
    let good = transfer(&x, &c, &account, &two);
    let alice = x.alice.y();
    let payer = AuditorKey {
        ua: x.alice.ua(),
        y: &alice,
    };
    let bad_key = [SecondPayee {
        y: &x.dave.y,
        ..payee(&x.bob, 1)
    }];
    let keys: Vec<_> = (0..17)
        .map(|i| x.w.zether_key(60, 100 + i, 7).unwrap())
        .map(|k| (k.ua(), k.y()))
        .collect();
    let many: Vec<_> = (keys.iter())
        .map(|(ua, y)| SecondPayee {
            ua: *ua,
            y,
            amount: 1,
        })
        .collect();
    let twice = [payee(&x.bob, 300), payee(&x.bob, 1)];
    let zero = AuditorKey {
        ua: [0; 32],
        y: &c.y,
    };
    let not_its = AuditorKey {
        ua: c.ua,
        y: &x.erin.y,
    };
    let cases: Vec<(&str, SecondTransfer)> = vec![
        (
            "C the payer",
            SecondTransfer {
                second: payer,
                ..good.clone()
            },
        ),
        (
            "C a payee",
            SecondTransfer {
                second: auditor(&x.dave),
                ..good.clone()
            },
        ),
        (
            "C the state's auditor",
            SecondTransfer {
                second: auditor(&x.auditor),
                ..good.clone()
            },
        ),
        (
            "no C",
            SecondTransfer {
                second: zero,
                ..good.clone()
            },
        ),
        (
            "a key that is not C's",
            SecondTransfer {
                second: not_its,
                ..good.clone()
            },
        ),
        (
            "a key that is not the payee's",
            SecondTransfer {
                payees: &bad_key,
                ..good.clone()
            },
        ),
        (
            "no payee",
            SecondTransfer {
                payees: &[],
                ..good.clone()
            },
        ),
        (
            "17 payees",
            SecondTransfer {
                payees: &many,
                ..good.clone()
            },
        ),
        (
            "a payee named twice",
            SecondTransfer {
                payees: &twice,
                ..good.clone()
            },
        ),
        (
            "fees whose sum is no amount",
            SecondTransfer {
                decoy_fee: 1 << 63,
                ..good.clone()
            },
        ),
        (
            "a decoy fee on one payee",
            SecondTransfer {
                payees: &one,
                decoy_fee: 1,
                ..good.clone()
            },
        ),
        (
            "a check flag without the copies",
            SecondTransfer {
                audited: false,
                auditor_check: 1,
                ..good.clone()
            },
        ),
        (
            "a check flag past 2",
            SecondTransfer {
                auditor_check: 3,
                ..good.clone()
            },
        ),
        (
            "a fee to nobody",
            SecondTransfer {
                fee: 1,
                ..good.clone()
            },
        ),
        (
            "another chain",
            SecondTransfer {
                chain_id: 1,
                ..good.clone()
            },
        ),
        (
            "another token",
            SecondTransfer {
                token: [9; 20],
                ..good.clone()
            },
        ),
    ];
    for (what, t) in cases {
        let (r, n) = uses(|| x.alice.prove_transfer_second_auditor(&t));
        assert_eq!(r.err(), Some(Error::Argument), "{what}");
        assert_eq!(n, 0, "{what}: the key unused");
    }
    // the control; and the state's auditor as C of a payment without its copies
    assert!(valid(
        &x.alice.prove_transfer_second_auditor(&good).unwrap()
    ));
    let shared = SecondTransfer {
        second: auditor(&x.auditor),
        audited: false,
        ..good
    };
    assert!(valid(
        &x.alice.prove_transfer_second_auditor(&shared).unwrap()
    ));
}

/// SAU-0031: a direct payment binds the state's auditor and its check flag, both 0 without the copies; a relayed one its envelope.
#[test]
fn second_binding_and_entries() {
    let x = world();
    let c = holder(&x.w, "carol");
    let account = bytes(&x.account());
    let one = [payee(&x.bob, 300)];
    let digest = |ua: Word, check: u8| {
        let mut flag = [0u8; 32];
        flag[31] = check;
        let tag = scaas_ua::keccak256(b"SCAAS-ZETHER-AUDITOR2-V1");
        scaas_ua::keccak256(&[tag, ua, flag].concat())
    };
    for (envelope, audited, check) in [(None, true, 2), (None, false, 0), (Some([7; 32]), true, 1)]
    {
        let t = SecondTransfer {
            envelope_binding: envelope,
            audited,
            auditor_check: check,
            ..transfer(&x, &c, &account, &one)
        };
        let p = x.alice.prove_transfer_second_auditor(&t).unwrap();
        assert!(valid(&p));
        let ua = if audited { x.auditor.ua } else { [0; 32] };
        let want = envelope.unwrap_or_else(|| digest(ua, check));
        assert_eq!(
            p.statement()[6 * 32..7 * 32],
            want,
            "the header's binding word"
        );
        if envelope.is_some() {
            assert_eq!(
                p.direct_calldata().err(),
                Some(Error::Argument),
                "bound to an envelope"
            );
            continue;
        }
        let data = p.direct_calldata().unwrap();
        let sig = b"mtxConfidentialTransferSecondAuditor((uint64,uint64,uint256,bytes16,bytes32,uint256,(bytes32,bytes32,bytes32,bytes32),(bytes32,bytes32,bytes32,bytes32),(bytes32,bytes32,bytes32,bytes32),((bytes32,bytes32,bytes32,bytes32),(bytes32,bytes32,bytes32,bytes32),(bytes32,bytes32,bytes32,bytes32),(bytes32,bytes32,bytes32,bytes32))[],bytes),((bytes32,bytes32,bytes32,bytes32)[],bytes32,uint8,bytes32,bytes32,uint8),bytes)";
        assert_eq!(data[..4], scaas_ua::keccak256(sig)[..4]);
    }
}

/// The taxed payment with C on the payee's leg alone, built, signed for and read back by each reader.
#[test]
fn second_tax_built_and_read() {
    let x = world();
    let c = holder(&x.w, "carol");
    let words = x.account().to_string();
    let a = auditor(&x.auditor);
    for (mode, fee_leg, copies) in [
        (ZetherAuditorRead::Required(a), true, true),
        (ZetherAuditorRead::Optional(a), false, false),
        (ZetherAuditorRead::Off, true, false),
    ] {
        let mut r = x.read();
        r.auditor = Some(mode);
        let mut pay = payment(&x);
        pay.audited = false;
        pay.reference = PayReference::Sealed {
            meta: meta(),
            to: SealTo::PayeeAndTaxAccount,
        };
        if !fee_leg {
            pay.hidden_fee = None;
        }
        let mut d = debit(&words);
        if copies {
            (d.envelope_binding, d.auditor_check) = (None, 1);
        }
        let p = x
            .alice
            .prove_tax_payment_second_auditor(&d, &r, &pay, &auditor(&c), &mut KemCache::default())
            .unwrap();
        let (st, proof) = (p.tax().statement(), p.tax().proof());
        assert!(verify_tax_second(&Gens::<Bls12381>::wide(), st, proof).is_ok());
        let s = p.second_args();
        let named = if copies { x.auditor.ua } else { [0; 32] };
        assert_eq!(
            (&s["auditorUA"], &s["secondAuditorUA"]),
            (&json!(hw(&named)), &json!(hw(&c.ua)))
        );
        assert_eq!(p.direct_calldata().is_ok(), d.envelope_binding.is_none());

        let land = tax_words(&x, &p);
        let v = c_words(&x, &c.k, &land);
        let read = c.k.read_second_auditor(&bytes(&v)).unwrap();
        assert_eq!(
            read.legs,
            [(x.bob.ua, SecondAmount::Value(500))],
            "the payee's leg alone"
        );
        let pay_id = p.tax().shown().pay_id;
        assert_eq!((read.payer, read.pay_id), (Some((x.alice.ua(), 3)), pay_id));
        refused(&c.k, &v);
        let d =
            c.k.disclose_second_auditor(&bytes(&with(&v, &json!({"index": 0}))));
        assert_eq!(d.unwrap().amount, 500);
        let tax_leg = bytes(&with(&v, &json!({"index": 1})));
        let (d, n) = uses(|| c.k.disclose_second_auditor(&tax_leg));
        assert_eq!(
            (d.err(), n),
            (Some(Error::Argument), 0),
            "C has no copy of the tax"
        );

        let second = Some(SecondAuditorOf {
            ua: c.ua,
            state_copy: copies,
            pay_id,
        });
        for (who, amount, receiver) in [
            (&x.bob, 500, Receiver::Payee),
            (&x.dave, 50, Receiver::TaxAccount),
        ] {
            let v = credit_words(&x, &who.k, 4, &land);
            let got = who.k.read_credits(3, &[bytes(&v)]).unwrap().remove(0);
            let Ok(ZetherCredit::Taxed(got)) = got else {
                panic!("the taxed payment")
            };
            let k = &got.credit;
            assert_eq!((k.amount, k.receiver, k.pay_id), (amount, receiver, pay_id));
            assert_eq!((got.second, got.versions[0]), (second, 3));
        }
        // the payer's own rebuild takes every copy, C's too
        let kem = [Some(&x.bob.kem_pk[0][..]), Some(&x.dave.kem_pk[1][..])];
        let v = sent_words(&x, &land, kem);
        let sent = x.alice.recover_taxed_payment(&bytes(&v)).unwrap();
        assert_eq!((sent.net, sent.tax), (500, 50));
        let told = sent.second.map(|s| (s.ua, s.state_copy));
        assert_eq!(
            (told, sent.entry.pay_id),
            (Some((c.ua, copies)), pay_id),
            "who it named"
        );
    }
}

/// What the taxed build refuses more than the built one's: C among the parties, and a key that is not C's.
#[test]
fn second_tax_refused() {
    let x = world();
    let c = holder(&x.w, "carol");
    let words = x.account().to_string();
    let alice = x.alice.y();
    let party = ZetherTaxError::Input("the second auditor is a party of the payment");
    let key = ZetherTaxError::Input("the second auditor's key is not its UA's");
    let payer = AuditorKey {
        ua: x.alice.ua(),
        y: &alice,
    };
    let other = AuditorKey {
        ua: c.ua,
        y: &x.bob.y,
    };
    let build = |second: AuditorKey, r: &ZetherBuildRead| {
        let mut cache = KemCache::default();
        let d = debit(&words);
        uses(|| {
            x.alice
                .prove_tax_payment_second_auditor(&d, r, &payment(&x), &second, &mut cache)
        })
    };
    for (what, second, e) in [
        ("the payer", payer, &party),
        ("the payee", auditor(&x.bob), &party),
        ("the tax account", auditor(&x.dave), &party),
        ("the fee's payee", auditor(&x.erin), &party),
        ("the state's auditor", auditor(&x.auditor), &party),
        ("another key", other, &key),
    ] {
        let (r, n) = build(second, &x.read());
        assert_eq!((r.err().as_ref(), n), (Some(e), 0), "{what}");
    }
    assert!(build(auditor(&c), &x.read()).0.is_ok(), "the control");
}
