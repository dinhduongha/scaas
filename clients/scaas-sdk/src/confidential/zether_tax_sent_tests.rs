// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZTX-0033: an account's own taxed payments listed again by its send counter, on the fake token of `zether_tax_tests.rs` with the
//! registry's payment KEM keys in storage. The reader is the same seed in a new store: no row, no record. UNAUDITED.
use super::super::super::zether_tax_sent::{low20, sent};
use super::super::super::{ZetherTaxSent, ZetherTaxSentPayment, ZetherTaxSentRequest};
use super::*;
use crate::tax::invoice::TaxSentReference;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::wallet::Error;

/// The buyer's send counter is `n`.
fn at_counter(c: &Fake, n: u64) {
    let slot = add(&account(BUYER), 4);
    let mut w = get(c, TOKEN, &slot);
    w[..8].copy_from_slice(&n.to_be_bytes());
    put(c, TOKEN, &slot, &w);
}

/// The payment KEM key account `of` made for `version`, in the registry's storage as account `a`'s record of that version.
fn kem_stored(c: &Fake, a: u32, version: u64, of: u32) {
    let pk = wallet()
        .payment_kem_key(ua(of), 1, version)
        .unwrap()
        .kem_pk();
    let family = map_slot(&be(1), &map_slot(&ua(a), &be(27)));
    let pieces = map_slot(&be(version), &family);
    let ptr = [0xb0 + a as u8; 20];
    put(c, REGISTRY, &pieces, &be(1));
    put(c, REGISTRY, &scaas_ua::keccak256(&pieces), &pad(&ptr));
    // the key, then its signature
    let code = [&[0u8][..], &pk, &[7; 96]].concat();
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
}

/// The auditor of the entry `r` as the token records it: the shared one of epoch 0, or `listed` with the check `check`.
fn audited(c: &Fake, r: &W, listed: Option<u32>, check: u8) {
    let mut meta = [0u8; 32];
    (meta[26], meta[27]) = (u8::from(listed.is_none()), check);
    put(c, TOKEN, &map_slot(r, &add(&ROOT, 17)), &meta);
    let named = listed.map_or([0; 32], ua);
    put(c, TOKEN, &map_slot(r, &add(&ROOT, 24)), &named);
}

/// What the buyer paid at counter `n`, as a list of it must say.
struct Paid {
    n: u64,
    entry_ref: W,
    want: ZetherTaxSentPayment,
}

/// The payment `r` built, and landed at the buyer's counter `n`.
async fn paid(t: &T, n: u64, r: &ZetherTaxPayment) -> Paid {
    let c = &t.nodes[0];
    at_counter(c, n);
    let v = t.review(r).await.unwrap();
    let p = t.prepare(r, &v.confirm).await.unwrap();
    assert_eq!(arg(&p, "args.sendCounter"), n.to_string());
    let fee = r.hidden_fee.is_some();
    let receivers = [SELLER, TAX, RELAYER];
    let entry_ref = land(c, &p, &receivers[..2 + usize::from(fee)]);
    let opened = |on: bool| match on {
        true => TaxSentReference::Opened {
            reference: InvoiceReference {
                salt: of(&v, "reference.salt").unwrap(),
                pay_no: r.reference.pay_no.clone().unwrap(),
            },
        },
        false => TaxSentReference::NoEnvelope,
    };
    let seal = r.reference.seal;
    let both = seal == ZetherTaxSeal::PayeeAndTaxAccount;
    let want = ZetherTaxSentPayment {
        send_counter: n,
        entry_ref: hex(&entry_ref),
        tax_class: 1,
        payee: hex(&ua(SELLER)),
        tax_account: hex(&ua(TAX)),
        fee_payee: fee.then(|| hex(&ua(RELAYER))),
        pay_id: arg(&p, "args.payId"),
        net: "500".into(),
        tax: "50".into(),
        hidden_fee: if fee { "5" } else { "0" }.into(),
        payee_reference: opened(both || seal == ZetherTaxSeal::Payee),
        tax_reference: opened(both),
        second_auditor: None,
    };
    Paid { n, entry_ref, want }
}

fn with_reference(mut r: ZetherTaxPayment, seal: ZetherTaxSeal) -> ZetherTaxPayment {
    r.reference = ZetherTaxReference {
        pay_no: Some(hex(&[9; 32])),
        seal,
        without: false,
    };
    r
}

/// The receivers' payment KEM keys, in the views a build reads and in the storage this list reads.
fn keys_on(c: &Fake) {
    for a in [SELLER, TAX] {
        publish(c, a, &[1], a);
        kem_stored(c, a, 1, a);
    }
}

/// The seed of `t` in a new store over the same nodes, and its request from counter `from`.
async fn restored(t: &T, from: u64) -> (Arc<Sdk>, ZetherTaxSentRequest) {
    let s = open(t.chain_profile.clone(), MemoryStore::new()).await;
    let import = ImportWords {
        label: "restored".into(),
        words: sec(REPO),
        vault_passphrase: sec(PASS),
    };
    let seed = s.vault().import_words(import).await.unwrap().id;
    let q = ZetherTaxSentRequest {
        seed,
        account: BUYER,
        chain: "local".into(),
        token: TOKEN.into(),
        from,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    (s, q)
}

async fn list(s: &Arc<Sdk>, q: &ZetherTaxSentRequest) -> ZetherTaxSent {
    s.confidential().zether_tax_sent(q.clone()).await.unwrap()
}

/// `(method, params)` of every request since the last look, in order.
pub(super) fn asked(c: &Fake) -> Vec<(String, Value)> {
    let mut c = c.lock().unwrap();
    let all = std::mem::take(&mut c.requests);
    let of = |v: &Value| {
        (
            v["method"].as_str().unwrap().to_owned(),
            v["params"].clone(),
        )
    };
    let mut out = vec![];
    for r in all {
        match serde_json::from_str(&r).unwrap() {
            Value::Array(a) => out.extend(a.iter().map(of)),
            v => out.push(of(&v)),
        }
    }
    out
}

/// [`asked`] whatever the order: counters are read together.
fn all_asked(c: &Fake) -> Vec<String> {
    let of = |(m, p): (String, Value)| format!("{m} {p}");
    let mut all: Vec<_> = asked(c).into_iter().map(of).collect();
    all.sort();
    all
}

/// Two payments with an envelope, at counters 1 and 3 of 5, and the reader of them.
async fn two() -> (T, [Paid; 2], Arc<Sdk>, ZetherTaxSentRequest) {
    let t = T::one().await;
    keys_on(&t.nodes[0]);
    let first = with_reference(t.pay("a"), ZetherTaxSeal::PayeeAndTaxAccount);
    let second = with_reference(t.pay("b"), ZetherTaxSeal::Payee);
    let made = [paid(&t, 1, &first).await, paid(&t, 3, &second).await];
    at_counter(&t.nodes[0], 5);
    let (s, q) = restored(&t, 0).await;
    (t, made, s, q)
}

/// Every form of a taxed payment between other counters, over more than one call: with and without the fee leg, the envelopes and
/// the auditor's copy; under the shared auditor of an epoch that is over, and under a listed one.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_walks_the_counter() {
    let t = T::one().await;
    let c = &t.nodes[0];
    keys_on(c);
    set_auditor(c, 1, AUDITOR, true);
    let plain = paid(&t, 0, &t.pay("plain")).await;
    let mut r = with_reference(t.pay("whole"), ZetherTaxSeal::PayeeAndTaxAccount);
    r.hidden_fee = fee(RELAYER, "5");
    let whole = paid(&t, 5, &r).await;
    list_for_seller(c, LISTED, true);
    let mut r = with_reference(t.pay("listed"), ZetherTaxSeal::Payee);
    (r.auditor_of, r.auditor_check) = (Some(ZetherAuditorOf::Recipient), 2);
    let listed = paid(&t, 66, &r).await;
    set_auditor(c, 0, AUDITOR, true);
    let unaudited = paid(&t, 68, &t.pay("unaudited")).await;
    for p in [&plain, &whole] {
        audited(c, &p.entry_ref, None, 0);
    }
    audited(c, &listed.entry_ref, Some(LISTED), 2);
    // the token's auditor is another since: its own key at epoch 1, the first one's kept
    set_auditor(c, 1, RELAYER2, true);
    let mut modes = get(c, TOKEN, &ROOT);
    modes[9] = 1;
    put(c, TOKEN, &ROOT, &modes);
    let kept = map_slot(&be(0), &add(&ROOT, 16));
    put_bytes(c, &kept, &who(AUDITOR).1);
    // an ordinary transfer: its entry and its record, of class 0
    let uid = w32(&uid()).unwrap();
    let other = zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &addr(TOKEN), &ua(BUYER), 4);
    put_bytes(c, &map_slot(&other, &add(&ROOT, 9)), &[3; 528]);
    record_origin(c, &other, 4, &ua(BUYER));
    at_counter(c, 70);

    // SAU-0038: the same record beside a second auditor's two words, a plain payment's (form 1) and, at 6 and 7, a taxed one's
    // (form 3, two legs) and words no payment writes: the last two are named, with the class in no word of the built record
    for (n, form, legs) in [(4, 1, 1), (6, 3, 2), (7, 3, 1)] {
        let r = zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &addr(TOKEN), &ua(BUYER), n);
        record_origin(c, &r, n, &ua(BUYER));
        put(c, TOKEN, &map_slot(&r, &add(&ROOT, 26)), &ua(LISTED));
        // index(64) | stateCopy(1) | pool(1) | legs(8) | form(8) | landedBlock(64), from the low bit
        let meta = (1u128 << 82) | (form << 74) | (legs << 66);
        let meta = [[0; 16], meta.to_be_bytes()].concat();
        put(
            c,
            TOKEN,
            &map_slot(&r, &add(&ROOT, 27)),
            &w32(&hex(&meta)).unwrap(),
        );
    }

    let (s, mut q) = restored(&t, 0).await;
    let one = list(&s, &q).await;
    assert_eq!(one.payments, [plain.want, whole.want], "the first call");
    assert_eq!(one.refused, [6, 7], "with a second auditor");
    assert_eq!((one.next, one.complete), (64, false));
    q.from = one.next;
    let two = list(&s, &q).await;
    assert_eq!(two.payments, [listed.want, unaudited.want]);
    assert_eq!((two.next, two.complete), (70, true));
    assert!(two.refused.is_empty());
    q.from = 70;
    let end = list(&s, &q).await;
    assert_eq!((end.payments.len(), end.next, end.complete), (0, 70, true));
    q.from = 71;
    let past = s.confidential().zether_tax_sent(q.clone()).await;
    assert_eq!(code(past), "Argument");
    (q.from, q.table_bits) = (0, Some(99));
    let table = s.confidential().zether_tax_sent(q).await;
    assert_eq!(code(table), "Argument", "no such table");
    // it kept nothing, and nothing of it is a payment of this store
    assert!(state::rows(&s).await.unwrap().is_empty());
}

/// ZTX-0005: the receiver's key of the recorded version is another now: its envelope tells nothing, the amounts stand.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_reference_unavailable() {
    let (t, [first, second], s, q) = two().await;
    let got = list(&s, &q).await.payments;
    assert_eq!(got, [first.want.clone(), second.want.clone()], "control");
    kem_stored(&t.nodes[0], SELLER, 1, RELAYER);
    let mut want = [first.want, second.want];
    for w in &mut want {
        w.payee_reference = TaxSentReference::Unavailable;
    }
    let got = list(&s, &q).await;
    assert_eq!(got.payments, want, "the key is another now");
    assert!(got.refused.is_empty());
}

/// What was asked says nothing of what opened, and a payment that does not hold together is named and hides no other.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_requests_before_the_key() {
    let (t, [first, second], s, q) = two().await;
    let c = &t.nodes[0];
    list(&s, &q).await;
    asked(c);
    assert_eq!(list(&s, &q).await.payments.len(), 2);
    let whole = all_asked(c);
    assert!(whole.len() > 20);
    kem_stored(c, SELLER, 1, RELAYER);
    let got = list(&s, &q).await;
    assert_eq!(
        got.payments[0].payee_reference,
        TaxSentReference::Unavailable
    );
    assert_eq!(all_asked(c), whole, "an envelope that does not open");
    // the salt of the first payment's record is another: its memo is not this record's
    let ptr = map_slot(&first.entry_ref, &add(&ROOT, 10));
    let blob = hex(&low20(&get(c, TOKEN, &ptr)));
    {
        let mut c = c.lock().unwrap();
        let code = c.code.get_mut(&blob).unwrap();
        code.replace_range(4..6, if &code[4..6] == "00" { "01" } else { "00" });
    }
    let got = list(&s, &q).await;
    assert_eq!(all_asked(c), whole, "one that is refused");
    assert_eq!(got.refused, [first.n]);
    assert_eq!(got.payments[0].send_counter, second.n);
    assert_eq!(
        (got.payments.len(), got.next, got.complete),
        (1, 5, true),
        "the refused one hides nothing and does not stop the walk"
    );
}

/// A payment more costs its own words alone, whatever the count: the payee's and the tax account's key are asked once for all of
/// them, and only the auditor's, five words of the token's, once for each.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_requests_by_payments() {
    let t = T::one().await;
    let c = &t.nodes[0];
    keys_on(c);
    let (s, q) = restored(&t, 0).await;
    list(&s, &q).await;
    let (mut want, mut counts) = (vec![], vec![]);
    for n in [1, 2, 4] {
        let r = with_reference(t.pay(&n.to_string()), ZetherTaxSeal::PayeeAndTaxAccount);
        want.push(paid(&t, n, &r).await.want);
        at_counter(c, 5);
        asked(c);
        assert_eq!(list(&s, &q).await.payments, want);
        let mut all = all_asked(c);
        counts.push(all.len());
        all.retain(|r| r.starts_with("eth_getStorageAt") || r.starts_with("eth_getCode"));
        let words = all.len();
        all.dedup();
        // the shared auditor's key is each payment's own word
        assert!(words - all.len() <= 5 * (want.len() - 1), "{words}");
        let kem = |r: &&String| r.contains(&hex(&[0xb0 + SELLER as u8; 20]));
        assert_eq!(all.iter().filter(kem).count(), 1, "the payee's key");
    }
    assert_eq!(counts[2] - counts[1], counts[1] - counts[0], "{counts:?}");
}

/// The counters are asked for together, as a scan's records: a node that answers no more once one is asked for was asked for 32
/// of them, and not for the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ztax_sent_asks_counters_together() {
    let t = T::one().await;
    let c = &t.nodes[0];
    at_counter(c, 40);
    let (s, q) = restored(&t, 0).await;
    let uid = w32(&uid()).unwrap();
    let first = crate::confidential::read::ns("entryRecords[V].envelopes").unwrap();
    let slots: Vec<_> = (0..40)
        .map(|n| zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &addr(TOKEN), &ua(BUYER), n))
        .map(|r| hex(&map_slot(&r, &first)))
        .collect();
    let of = move |p: &Value| {
        let s = p[1].as_str()?.trim_start_matches("0x");
        let s = format!("0x{s:0>64}");
        slots.iter().position(|x| *x == s)
    };
    let stop = of.clone();
    c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        cc.stall |= stop(&r["params"]).is_some();
        None
    }));
    let mut seen = std::collections::BTreeSet::new();
    let ask = async {
        for _ in 0..6_000 {
            seen.extend(asked(c).iter().filter_map(|(_, p)| of(p)));
            if seen.len() >= 32 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        seen
    };
    let got = tokio::select! {
        _ = list(&s, &q) => panic!("a node that answers nothing"),
        got = ask => got,
    };
    assert_eq!(got, (0..32).collect());
}

/// Every word is of the final block, which the answer names; the head is past it.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_final_block_only() {
    let (t, _, s, q) = two().await;
    let c = &t.nodes[0];
    let last = {
        let mut c = c.lock().unwrap();
        c.head = c.finalized + 3;
        c.finalized
    };
    asked(c);
    let got = list(&s, &q).await;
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

/// A fault that no word caused ends the call: nothing is told, so the caller's `from` stays.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_sent_fault_ends_the_call() {
    let (t, _, s, q) = two().await;
    paid(&t, 4, &t.pay("c")).await;
    at_counter(&t.nodes[0], 5);
    for (fault, want) in [(3, "InternalFault"), (4, "Ok")] {
        let mut calls = 0;
        let got = sent(&s, &q, move |key: &ZetherKey, w: &[u8]| {
            calls += 1;
            match calls == fault {
                true => Err(Error::InternalFault),
                false => key.recover_taxed_payment(w),
            }
        });
        let got = got.await;
        assert!(got.as_ref().map_or(true, |x| x.payments.len() == 3));
        assert_eq!(code(got), want, "a fault at payment {fault}");
    }
}
