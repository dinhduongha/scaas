// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a taxed payment is built from (PTX-0043): one answer of one block by a named node or by the agreement of three, once per
//! payment, read anew only when asked and built from only when confirmed. Fake nodes, each its own state.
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

use alloy::primitives::B256;
use pqz_world::*;
use scaas_rpc::{Class, Policy};
use scaas_sdk::confidential::{PqzTaxPayment, PqzTaxSeal};
use scaas_sdk::op::Prepared;
use scaas_sdk::SdkError;
use scaas_ua::ua_portable::{
    encode_member_sigs, payment_kem_record_message, MemberSig, MsigMember, MsigStructure,
};
use scaas_ua::wallet::ua_sig;
use std::sync::Arc;
use tax_world::*;

const UNVERIFIED: &str = "TAX_READ_UNVERIFIED";

/// The payment's read, kept, then the payment built from it.
async fn pay(w: &World, r: PqzTaxPayment) -> Result<Arc<Prepared>, SdkError> {
    let cf = w.s.confidential();
    cf.pqz_tax_fit(r.clone()).await?;
    cf.prepare_pqz_tax_payment(r).await
}

fn of(p: &Prepared, k: &str) -> String {
    shown(p, k).unwrap_or_else(|| panic!("no {k} in the review"))
}

/// Discovered nodes serve the read only by agreement of at least three; the control is a named node alone.
#[tokio::test(flavor = "multi_thread")]
async fn tax_key_reads_discovered_node() {
    for (n, class, policy, want) in [
        (1, Class::Named, Policy::Failover, "Ok"),
        (1, Class::Discovered, Policy::Failover, UNVERIFIED),
        (3, Class::Discovered, Policy::Failover, UNVERIFIED),
        (2, Class::Discovered, Policy::Failover, UNVERIFIED),
    ] {
        let w = world(n, class, policy).await;
        assert_eq!(code(pay(&w, w.pay("a")).await), want, "{n} {class:?}");
    }
    // agreed, the read is taken; what refuses after it is the holder's own words, not this read
    let w = world(3, Class::Discovered, Policy::StrictMajority).await;
    let r = code(pay(&w, w.pay("a")).await);
    assert_ne!(r, UNVERIFIED);
    assert!(kept(&w).await.is_some(), "the agreed read is kept: {r}");
}

/// The one kept record, opened with the buyer's own handle.
async fn kept(w: &World) -> Option<serde_json::Value> {
    use scaas_sdk::vault::SecureStore;
    use scaas_ua::facade::pqz_pool::PqzPoolRecordScope::Ua;
    let i = w.store.get("sdk.state".into(), "test".into()).await;
    let v: serde_json::Value = serde_json::from_slice(&i.unwrap()?.bytes).unwrap();
    let sealed = v["tax"].as_object()?.values().next()?.as_str().unwrap();
    // a handle lives no longer than its wallet
    let buyer = wallet();
    let h = buyer.pqz_pool_spend(ua(1)).unwrap();
    let plain = h.pool_record_open(2, &Ua, sealed).unwrap();
    let (_, r): (String, _) = serde_json::from_slice(&plain).unwrap();
    Some(r)
}

/// A node that names another tax account, whose keys are genuine, is outvoted; two that differ leave no majority.
#[tokio::test(flavor = "multi_thread")]
async fn tax_assignment_false_genuine_keys() {
    let w = world(3, Class::Named, Policy::StrictMajority).await;
    set_tax_account(&w.nodes[0], &ua(0), &ua(3));
    let p = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(of(&p, "payment.taxAccount"), hx(&ua(2)));
    set_tax_account(&w.nodes[1], &ua(0), &ua(4));
    assert_eq!(code(pay(&w, w.pay("b")).await), UNVERIFIED);
}

/// An `msig` payee's payment key is judged by chain state: the agreement of three, a named node alone is not enough, and the
/// agreement does not replace the signature.
#[tokio::test(flavor = "multi_thread")]
async fn tax_envelope_msig_record_majority() {
    let own = wallet();
    let key = own.ua_key(KIND, 0, 0).unwrap();
    let member = MsigMember {
        kind: KIND,
        id: ua(0),
        weight: 1,
    };
    let kd = MsigStructure {
        threshold: 1,
        members: vec![member],
    }
    .key_data();
    let group = scaas_ua::derive_ua(MSIG, &kd, false).unwrap();
    let signed = |v: u64| {
        let pk = kem_pk(&group, 1);
        let m = payment_kem_record_message(MSIG, &group, 2, v, &pk).unwrap();
        let tag = scaas_ua::purpose_tag("member").unwrap();
        let d = scaas_ua::member_digest(&group, &m);
        encode_member_sigs(&[MemberSig {
            index: 0,
            members: vec![],
            sig: ua_sig(&key, None, &tag, &d).unwrap().signature,
        }])
    };
    for (n, agreed, version, want) in [
        (3, true, 1, "Ok"),
        (3, false, 1, "PAY_ENVELOPE_KEY_UNVERIFIED"),
        (1, true, 1, UNVERIFIED),
        (3, true, 2, "PAY_ENVELOPE_KEY_UNVERIFIED"),
    ] {
        let w = world(n, Class::Named, Policy::Failover).await;
        // one record, the same bytes on every node
        let record = signed(version);
        w.all(|c| {
            set_tax_account(c, &group, &ua(2));
            set_party(c, &group, MSIG, 0, 1);
            register(c, &ua(0), KIND, key.key_data());
            let (g, family) = (B256::from(group), 2);
            let one = alloy::primitives::U256::from(1);
            use alloy::sol_types::SolValue;
            answer(
                c,
                REGISTRY,
                paymentKemCountCall { ua: g, family },
                one.abi_encode(),
            );
            answer(
                c,
                REGISTRY,
                paymentKemLatestCall { ua: g, family },
                1u64.abi_encode(),
            );
            set_kem(c, &group, 1, record.clone());
            register(c, &group, MSIG, kd.clone());
            let st = (0u64, B256::ZERO, B256::with_last_byte(1)).abi_encode();
            answer(c, REGISTRY, msigStateOfCall { ua: g }, st);
        });
        let mut r = w.pay("a");
        if let scaas_sdk::confidential::PqzTaxPay::Amounts { payee, .. } = &mut r.pay {
            *payee = hx(&group);
        }
        r.reference = sealed(PqzTaxSeal::Payee);
        r.read_agreed = agreed;
        let got = code(pay(&w, r.clone()).await);
        assert_eq!(got, want, "{n} {agreed} {version}");
        if !agreed {
            // the same payment with the agreement: read again by it, and nothing changed
            r.read_agreed = true;
            assert_eq!(code(pay(&w, r.clone()).await), "TaxReadUnconfirmed");
            let (by, to) = (r.signer.clone(), hx(&group));
            let cf = w.s.confidential();
            let n = cf.pqz_tax_reread(by, "a".into(), to, None).await.unwrap();
            assert!(n.changes.is_empty(), "{:?}", n.changes);
            // CLI-SDK-0002: a log line holds no word the payment's parties can be guessed from
            assert_eq!(format!("{n:?}"), "PqzTaxReread");
            pay(&w, r).await.unwrap();
        }
    }
}

/// ARCH-POS-0015: a read by agreement is refused where fewer than three nodes are listed, before anything is asked, for any payee; a
/// record one node served is no answer to it.
#[tokio::test(flavor = "multi_thread")]
async fn tax_agreement_needs_three_nodes() {
    let w = world(2, Class::Named, Policy::Failover).await;
    let mut r = w.pay("a");
    r.read_agreed = true;
    assert_eq!(code(pay(&w, r.clone()).await), UNVERIFIED);
    assert_eq!(w.asked::<confTaxClassesCall>(), 0);
    pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(code(pay(&w, r).await), "TaxReadUnconfirmed");
    assert_eq!(code(w.reread("a", None).await), UNVERIFIED);
}

/// A whole read again asks what the payment asks now: an envelope added by a retry, and the relayer named last, not the first one.
#[tokio::test(flavor = "multi_thread")]
async fn tax_reread_asks_what_the_payment_asks_now() {
    let w = one_node().await;
    w.all(|c| publish_kem(c, 0, 1));
    let mut r = w.pay("a");
    r.hidden_fee = fee(3, "5");
    pay(&w, r.clone()).await.unwrap();
    r.reference = sealed(PqzTaxSeal::Payee);
    r.hidden_fee = fee(4, "5");
    assert_eq!(code(pay(&w, r.clone()).await), "TaxReadUnconfirmed");
    let n = w.reread("a", None).await.unwrap();
    let mut items: Vec<_> = n.changes.iter().map(|c| c.item.clone()).collect();
    items.sort();
    let mut want = vec![
        format!("key {}", hx(&ua(3))),
        format!("key {}", hx(&ua(4))),
        format!("payment key {}", hx(&ua(0))),
    ];
    want.sort();
    assert_eq!(items, want);
    w.confirm("a", n.confirm).await.unwrap();
    let p = pay(&w, r).await.unwrap();
    assert_eq!(of(&p, "payment.hiddenFeePayee"), hx(&ua(4)));
    assert_ne!(of(&p, "args.envelopePayee"), "0x");
}

/// An envelope is sealed to the version published last, and only where it was asked for.
#[tokio::test(flavor = "multi_thread")]
async fn tax_envelope_version_latest() {
    let w = one_node().await;
    w.all(|c| {
        publish_kem(c, 0, 2);
        publish_kem(c, 2, 1);
    });
    let p = pay(&w, w.pay("off")).await.unwrap();
    assert_eq!(of(&p, "args.envelopePayee"), "0x");
    assert_eq!(w.asked::<paymentKemAtCall>(), 0);
    let mut r = w.pay("on");
    r.reference = sealed(PqzTaxSeal::PayeeAndTaxAccount);
    let p = pay(&w, r).await.unwrap();
    assert_eq!(
        (of(&p, "args.kemVersionPayee"), of(&p, "args.kemVersionTax")),
        ("2".into(), "1".into())
    );
    assert_ne!(of(&p, "args.envelopePayee"), "0x");
}

/// One read for every build of one payment, another payment its own; a read anew is used once confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn tax_read_once_per_payment() {
    let w = one_node().await;
    let salt = |p: &Prepared| of(p, "args.salt");
    let a = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(w.asked::<confTaxClassesCall>(), 1);
    // the payee's key and the tax account move on; the payment does not
    w.all(|c| {
        set_party(c, &ua(0), KIND, 0, 2);
        set_tax_account(c, &ua(0), &ua(4));
    });
    let again = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(w.asked::<confTaxClassesCall>(), 1);
    assert_eq!(of(&again, "payment.taxAccount"), hx(&ua(2)));
    assert_ne!(salt(&a), salt(&again));
    // another payment reads for itself
    let b = pay(&w, w.pay("b")).await.unwrap();
    assert_eq!(of(&b, "payment.taxAccount"), hx(&ua(4)));
    assert_eq!(w.asked::<confTaxClassesCall>(), 2);
    // read anew: nothing is built before the person confirms this very read
    let r = w.reread("a", None).await.unwrap();
    let items: Vec<&str> = r.changes.iter().map(|c| c.item.as_str()).collect();
    assert!(items.contains(&"tax_account"), "{items:?}");
    assert!(
        items.contains(&format!("key {}", hx(&ua(0))).as_str()),
        "{items:?}"
    );
    assert_eq!(code(pay(&w, w.pay("a")).await), "TaxReadUnconfirmed");
    let bad = w.confirm("a", hx(&[1; 32])).await;
    assert_eq!(code(bad), "Argument");
    assert_eq!(code(pay(&w, w.pay("a")).await), "TaxReadUnconfirmed");
    w.confirm("a", r.confirm).await.unwrap();
    let p = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(of(&p, "payment.taxAccount"), hx(&ua(4)));
    // nothing changed: nothing to confirm
    let r = w.reread("a", None).await.unwrap();
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    pay(&w, w.pay("a")).await.unwrap();
}

/// Another relayer's account: its keys alone are read, once the person says so.
#[tokio::test(flavor = "multi_thread")]
async fn tax_read_new_relayer_alone() {
    let w = one_node().await;
    let mut r = w.pay("a");
    pay(&w, r.clone()).await.unwrap();
    r.hidden_fee = fee(3, "5");
    assert_eq!(code(pay(&w, r.clone()).await), "TaxReadUnconfirmed");
    w.all(|c| set_tax_account(c, &ua(0), &ua(4)));
    let (terms, keys) = (w.asked::<confTaxClassesCall>(), w.asked::<pqzKeyOfCall>());
    let relayer = Some(hx(&ua(3)));
    let n = w.reread("a", relayer).await.unwrap();
    let items: Vec<&str> = n.changes.iter().map(|c| c.item.as_str()).collect();
    assert_eq!(items, [format!("key {}", hx(&ua(3)))]);
    assert_eq!(
        (w.asked::<confTaxClassesCall>(), w.asked::<pqzKeyOfCall>()),
        (terms, keys + 1)
    );
    w.confirm("a", n.confirm).await.unwrap();
    let p = pay(&w, r).await.unwrap();
    assert_eq!(of(&p, "payment.hiddenFeePayee"), hx(&ua(3)));
    assert_eq!(of(&p, "payment.taxAccount"), hx(&ua(2)));
}

/// A missing item refuses the whole read, and another node's answer does not complete it.
#[tokio::test(flavor = "multi_thread")]
async fn tax_read_incomplete() {
    let u = B256::from;
    type Miss = fn(&fake_chain::Fake);
    let items: [Miss; 5] = [
        |c| forget(c, TOKEN, confTaxClassesCall {}),
        |c| forget(c, TOKEN, confFeeFloorsCall {}),
        |c| {
            forget(
                c,
                TOKEN,
                taxAccountOfCall {
                    seller: B256::from(ua(0)),
                },
            )
        },
        |c| {
            forget(
                c,
                REGISTRY,
                pqzKeyOfCall {
                    ua: B256::from(ua(2)),
                },
            )
        },
        |c| {
            let mut c = c.lock().unwrap();
            c.code.insert(hx(&[0x90 + 0x10; 20]), "0x".into());
        },
    ];
    for (i, miss) in items.into_iter().enumerate() {
        let w = one_node().await;
        w.all(miss);
        assert_eq!(code(pay(&w, w.pay("a")).await), UNVERIFIED, "item {i}");
        assert!(kept(&w).await.is_none());
    }
    // two nodes, each without another item: together they have everything
    let w = world(2, Class::Named, Policy::Failover).await;
    forget(&w.nodes[0], TOKEN, confTaxClassesCall {});
    forget(&w.nodes[1], REGISTRY, pqzKeyOfCall { ua: u(ua(2)) });
    assert_eq!(code(pay(&w, w.pay("a")).await), UNVERIFIED);
}

/// Sellers asked about beside the payee are read as it is, in one order that names none of them, a party among them once, and again at
/// a whole read; no answer about one that is no party is kept.
#[tokio::test(flavor = "multi_thread")]
async fn tax_read_batch() {
    let w = one_node().await;
    // below the payee, so that an order which starts with the payee is not the sorted one
    let mut low = ua(4);
    low[0] = 0;
    assert!(low < ua(0));
    w.all(|c| {
        set_party(c, &low, KIND, 4, 1);
        set_tax_account(c, &ua(3), &ua(2));
        set_tax_account(c, &low, &ua(3));
    });
    let mut r = w.pay("a");
    r.read_with = vec![hx(&ua(3)), hx(&ua(0)), hx(&low)];
    pay(&w, r).await.unwrap();
    let sorted = |of: &[W]| {
        let mut v: Vec<_> = of.iter().map(|u| hx(u)[2..].to_string()).collect();
        v.sort();
        v
    };
    let (sellers, keys) = (
        sorted(&[ua(0), ua(3), low]),
        sorted(&[ua(0), ua(2), ua(3), low]),
    );
    assert_eq!(w.args::<taxAccountOfCall>(), sellers);
    assert_eq!(w.args::<pqzKeyOfCall>(), keys);
    let n = w.reread("a", None).await.unwrap();
    assert!(n.changes.is_empty(), "{:?}", n.changes);
    assert_eq!(w.args::<taxAccountOfCall>()[3..], sellers);
    assert_eq!(w.args::<pqzKeyOfCall>()[4..], keys);
    let k = kept(&w).await.unwrap();
    let kept: Vec<String> = k["read"]["parties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| serde_json::from_value::<W>(p["ua"].clone()).unwrap())
        .map(|u| hx(&u))
        .collect();
    assert_eq!(kept.len(), 2);
    assert!(kept.contains(&hx(&ua(0))) && kept.contains(&hx(&ua(2))));
    // a failed answer about one of them fails the whole read
    let mut r = w.pay("b");
    r.read_with = vec![hx(&ua(3))];
    w.all(|c| {
        forget(
            c,
            REGISTRY,
            pqzKeyOfCall {
                ua: B256::from(ua(3)),
            },
        )
    });
    assert_eq!(code(pay(&w, r).await), UNVERIFIED);
}

/// PTX-0043's batch: the requests are equal whichever of its sellers is paid, the payment KEM records an envelope asks for included.
#[tokio::test(flavor = "multi_thread")]
async fn tax_batch_read_hides_the_payee() {
    let w = one_node().await;
    let batch = [0, 3, 4];
    w.all(|c| {
        for (seller, account) in [(0, 2), (3, 2), (4, 3)] {
            set_tax_account(c, &ua(seller), &ua(account));
        }
        for i in [0, 2, 3, 4] {
            publish_kem(c, i, 1);
        }
    });
    let cf = w.s.confidential();
    cf.pqz_tax_fit(w.pay("warm")).await.unwrap();
    let mut asked = vec![];
    for paid in batch {
        let before = log(&w.nodes[0]).len();
        let mut r = w.pay(&format!("to {paid}"));
        if let scaas_sdk::confidential::PqzTaxPay::Amounts { payee, .. } = &mut r.pay {
            *payee = hx(&ua(paid));
        }
        r.reference = sealed(PqzTaxSeal::PayeeAndTaxAccount);
        let others = batch.iter().filter(|a| **a != paid);
        r.read_with = others.map(|a| hx(&ua(*a))).collect();
        cf.pqz_tax_fit(r).await.unwrap();
        let of = |r: &serde_json::Value| (r["method"].clone(), r["params"].clone());
        asked.push(
            log(&w.nodes[0])[before..]
                .iter()
                .map(of)
                .collect::<Vec<_>>(),
        );
    }
    assert!(!asked[0].is_empty());
    assert!(asked.iter().all(|a| *a == asked[0]), "the read tells");
}

/// PTX-0043's batch: what is kept holds the keys and payment KEM records of the paid seller and its tax account, none of another
/// seller, though it was read: a later read would ask the person to confirm a change of an account that is no party.
#[tokio::test(flavor = "multi_thread")]
async fn tax_batch_keeps_the_paid_alone() {
    let w = one_node().await;
    w.all(|c| {
        set_tax_account(c, &ua(3), &ua(2));
        for i in [0, 2, 3] {
            publish_kem(c, i, 1);
        }
    });
    let mut r = w.pay("a");
    r.reference = sealed(PqzTaxSeal::PayeeAndTaxAccount);
    r.read_with = vec![hx(&ua(3))];
    w.s.confidential().pqz_tax_fit(r).await.unwrap();
    let k = kept(&w).await.unwrap();
    for of in ["parties", "kems"] {
        let held = k["read"][of].as_array().unwrap();
        let holds = |a: u32| held.iter().any(|x| x["ua"] == serde_json::json!(ua(a)));
        assert_eq!([0, 2, 3].map(holds), [true, true, false], "{of}");
    }
}

/// PTX-0043: an agreement is over the whole answer, another seller's tax account included; one node that differs is outvoted.
#[tokio::test(flavor = "multi_thread")]
async fn tax_batch_agreed_whole() {
    for (liars, want) in [(1, "Ok"), (2, UNVERIFIED)] {
        let w = world(3, Class::Named, Policy::StrictMajority).await;
        w.all(|c| set_tax_account(c, &ua(3), &ua(2)));
        for (c, a) in w.nodes.iter().zip([0, 4]).take(liars) {
            set_tax_account(c, &ua(3), &ua(a));
        }
        let mut r = w.pay("a");
        r.read_with = vec![hx(&ua(3))];
        assert_eq!(code(pay(&w, r).await), want, "{liars} differ");
    }
}
