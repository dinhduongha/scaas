// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment of a PQZ token through the SDK (taxed-payment spec §6.5) against the fake chain: the review, the buyer's
//! statement, the legs and the reference, the refusals that name a changed value, the invoice's payment. Landings are the
//! contract suites'.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;
#[path = "common/pqz_made.rs"]
mod pqz_made;
#[path = "common/pqz_world.rs"]
mod pqz_world;
#[path = "common/tax_world.rs"]
mod tax_world;

use fake_chain::{left_in, uid, CHAIN_ID};
use pqz_world::*;
use scaas_sdk::confidential::{
    PqzReceivedRequest, PqzTaxInvoiceRequest, PqzTaxPay, PqzTaxPayment, PqzTaxSeal,
};
use scaas_sdk::op::{KeyRef, Prepared, SubmitPath};
use scaas_sdk::tax::invoice::{
    InvoiceChoice, InvoiceOffer, InvoiceReference, InvoiceSigned, IssuedInvoice, TaxChoice,
    TaxInvoice,
};
use scaas_sdk::tax::seller::{
    seller_match, TaxDifference as D, TaxKnown, TaxOpened, TaxReceived, TaxSellerMatch,
};
use scaas_sdk::tax::{TaxClassView, TaxLanding};
use scaas_sdk::SdkError;
use scaas_ua::facade::pqz_pool::PqzPoolRecordScope;
use scaas_ua::wallet::Wallet;
use serde_json::{json, Value};
use std::sync::Arc;
use tax_world::*;

const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// The payment's read, kept, then the payment built from it.
async fn pay(w: &World, r: PqzTaxPayment) -> Result<Arc<Prepared>, SdkError> {
    w.s.confidential().pqz_tax_fit(r.clone()).await?;
    build(w, r).await
}

/// The payment built from its kept read, not reviewed again.
async fn build(w: &World, r: PqzTaxPayment) -> Result<Arc<Prepared>, SdkError> {
    w.s.confidential().prepare_pqz_tax_payment(r).await
}

fn of(p: &Prepared, k: &str) -> String {
    shown(p, k).unwrap_or_else(|| panic!("no {k} in the review"))
}

/// `p` sent through the gateway: the job's named fields.
async fn job(w: &World, p: Arc<Prepared>) -> Value {
    let c = &w.nodes[0];
    let before = c.lock().unwrap().bodies.len();
    let q =
        w.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    w.s.op().submit(p, q).await.unwrap();
    for _ in 0..1_200 {
        if let Some(b) = c.lock().unwrap().bodies.get(before) {
            return serde_json::from_str(b).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the gateway received nothing");
}

/// The stored row `op` once its state or detail says it was tried.
async fn tried(w: &World, op: &str) -> Value {
    use scaas_sdk::vault::SecureStore;
    for _ in 0..1_200 {
        let i = w.store.get("sdk.state".into(), "test".into()).await;
        let v: Value = serde_json::from_slice(&i.unwrap().unwrap().bytes).unwrap();
        let rows = v["ops"].as_array().unwrap();
        let r = rows.iter().find(|r| r["op"] == json!(op)).unwrap().clone();
        if r["detail"] != "Signed" && r["detail"] != "" {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{op} was never tried");
}

/// The operations' item changed by `f` as another process or damage would.
async fn edit(w: &World, f: impl FnOnce(&mut Value)) {
    use scaas_sdk::vault::{SecureStore, StorePolicy};
    let name = || "sdk.state".to_owned();
    let i = w.store.get(name(), "test".into()).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&i.bytes).unwrap();
    f(&mut v);
    v["rev"] = json!(i.rev + 1);
    let b = serde_json::to_vec(&v).unwrap();
    let put = w
        .store
        .put_if(name(), Some(i.rev), b, StorePolicy::default());
    put.await.unwrap();
}

/// `p` sent through the gateway: its operation.
async fn sent(w: &World, p: Arc<Prepared>) -> String {
    let q =
        w.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    let op = w.s.op().submit(p, q).await.unwrap();
    assert_eq!(tried(w, &op).await["state"], "sent");
    op
}

/// The kept operation as one of another account of the wallet: what a payment's name or reference refuses, apart from what an
/// account's own operation keeps back (OPL-0005).
async fn by_another_account(w: &World) {
    edit(w, |v| v["ops"][0]["from"] = json!(hx(&[9; 32]))).await;
}

/// `p` sent by the holder's own transaction.
async fn relay_own(w: &World, p: Arc<Prepared>) -> String {
    let payer = KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let path = SubmitPath::SelfRelay { payer };
    let q = w.s.op().quote(p.clone(), path).await.unwrap();
    w.s.op().submit(p, q).await.unwrap()
}

/// One node, on a chain with a gas figure for the entry.
async fn measured() -> World {
    world_with(
        1,
        scaas_rpc::Class::Named,
        scaas_rpc::Policy::Failover,
        |p| {
            p.gas.base.extend([row("pqz", 6_000_000, 0)]);
            p.gas.verify = vec![verify_row(KIND)];
        },
    )
    .await
}

fn row(kind: &str, regular: u64, state: u64) -> scaas_sdk::GasBase {
    scaas_sdk::GasBase {
        variant: None,
        entry: "mtxConfidentialPayWithTax".into(),
        kind: kind.into(),
        fresh: true,
        gas: regular + state,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: Some(regular),
    }
}

/// The statement's envelope word is the one the token computes: the job's envelope bound, then the token's disclosure mode folded in
/// (`PqzCore._bindMode`). Any other one is `AuthRejected` at the token.
#[tokio::test(flavor = "multi_thread")]
async fn tax_envelope_word_folds_the_mode() {
    use scaas_ua::facade::pqz::{bind_mode, envelope_binding, Mode, PqzEnvelope, Verification};
    for (flag, mode) in [(0u8, Mode::Bundle), (1, Mode::Hash)] {
        let w = one_node().await;
        w.all(|c| {
            let mut s = slot0(c);
            s[32 - 20 - 1] = flag; // `disclosureMode`
            put(c, TOKEN, &root(), &s);
        });
        let r = w.pay("a");
        let (batch, until) = (r.batch.parse().unwrap(), r.envelope.valid_until);
        let p = pay(&w, r).await.unwrap();
        let word = |n: u64| -> W {
            let mut b = [0u8; 32];
            b[24..].copy_from_slice(&n.to_be_bytes());
            b
        };
        let e = PqzEnvelope {
            from: ua(1),
            batch: word(batch),
            nonce: word(0),
            valid_until: word(until),
            mode: word(0),
            relayer: [0; 32],
            fee: word(0),
            fee_recipient: [0; 32],
        };
        let uid: W = unhex(&fake_chain::uid()).try_into().unwrap();
        let bound = envelope_binding(fake_chain::CHAIN_ID, &uid, &a20(TOKEN), &e);
        let want = bind_mode(&bound, mode, Verification::Precompile);
        assert_eq!(of(&p, "pqzAuth.binding"), hx(&want), "mode {flag}");
    }
}

/// The review shows the payment, the job carries it, and the buyer's statement verifies under its own purpose alone.
#[tokio::test(flavor = "multi_thread")]
async fn tax_payment_shown_signed_and_sent() {
    let w = one_node().await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(p.entry(), "mtxConfidentialPayWithTax");
    for (k, v) in [
        ("payment.net", "100"),
        ("payment.tax", "10"),
        ("payment.taxClass", "1"),
        ("payment.taxMode", "1"),
        ("payment.taxRateLo", "100000"),
        ("payment.taxRateHi", "100000"),
        ("payment.hiddenFee", "0"),
        ("payment.payee", &hx(&ua(0))),
        ("payment.taxAccount", &hx(&ua(2))),
    ] {
        assert_eq!(of(&p, k), v, "{k}");
    }
    let mut m = serde_json::Map::new();
    for f in p.review() {
        if let Some(k) = f.name.strip_prefix("pqzAuth.") {
            let v = match k {
                "op" | "taxClass" | "auditorCheck" => json!(f.value.parse::<u8>().unwrap()),
                "auditorOn" => json!(f.value == "true"),
                _ => json!(f.value),
            };
            m.insert(k.into(), v);
        }
    }
    let u: W = unhex(&fake_chain::uid()).try_into().unwrap();
    let digest = scaas_ua::wallet::scaas_typed_data(
        "PqzTaxAuth",
        Some("SCaaS PqzToken"),
        &a20(TOKEN),
        fake_chain::CHAIN_ID,
        &u,
        &Value::Object(m),
    )
    .unwrap()
    .digest()
    .unwrap();
    let b = job(&w, p).await;
    let args = &b["op"]["args"];
    assert_eq!(args["args"]["fromUA"], json!(hx(&ua(1))));
    let sig = unhex(args["pqzAuth"]["signature"].as_str().unwrap());
    let kd = wallet().ua_key(KIND, 0, 1).unwrap().key_data();
    let ok = |tag: &[u8; 32]| {
        let m = scaas_ua::ua_message(KIND, tag, &digest).unwrap();
        scaas_ua::verify::verify(KIND, &kd, &m, &sig, false, false)
    };
    assert!(ok(&scaas_ua::pqz_tax_auth_purpose_tag()));
    assert!(!ok(&scaas_ua::purpose_tag("zether-auth").unwrap()));
    assert!(!ok(&scaas_ua::purpose_tag("metatx").unwrap()));
}

/// An audited payment names its auditor (CTR-GOV-0037): the token's shared one, the version of its key the copy is encrypted to and no
/// check of an assignment asked, the same in the statement the buyer signs and in the job; zeros without a copy.
#[tokio::test(flavor = "multi_thread")]
async fn tax_payment_names_the_auditor() {
    let w = one_node().await;
    let none = pay(&w, w.pay("a")).await.unwrap();
    w.all(|c| {
        set_auditor(c, &ua(4), 1);
        set_party(c, &ua(4), KIND, 4, 3);
    });
    let audited = pay(&w, w.pay("b")).await.unwrap();
    assert_eq!(of(&audited, "payment.auditorKeyVersion"), "3");
    for (p, who, version) in [(none, ZERO.to_string(), "0"), (audited, hx(&ua(4)), "3")] {
        let words = [
            ("auditorUA", &*who),
            ("auditorKeyVersion", version),
            ("auditorCheck", "0"),
        ];
        for (k, v) in words {
            assert_eq!(of(&p, k), v, "{k}");
            assert_eq!(of(&p, &format!("pqzAuth.{k}")), v, "pqzAuth.{k}");
        }
    }
    let mut r = w.pay("c");
    r.batch = "1".into();
    let b = job(&w, pay(&w, r).await.unwrap()).await;
    let a = &b["op"]["args"];
    assert_eq!(a["auditorUA"], json!(hx(&ua(4))));
    assert_eq!(a["auditorKeyVersion"], json!("3"));
    assert_eq!(a["auditorCheck"], json!(0));
}

/// The mode is the issuer's word, which the four words do not always tell: a T2 class of two equal rates is shown as a T2.
#[tokio::test(flavor = "multi_thread")]
async fn tax_mode_shown_as_the_issuer_set_it() {
    let w = one_node().await;
    w.all(|c| {
        let mut t = terms(100_000, 0, 100_000, 0);
        t.mode = 2;
        set_classes(c, &[(1, t, false)]);
    });
    let p = pay(&w, w.pay("a")).await.unwrap();
    assert_eq!(of(&p, "payment.taxMode"), "2");
    let cf = w.s.confidential();
    let i = IssuedInvoice {
        invoice: invoice(),
        signed: None,
    };
    let offer = cf.pqz_invoice_offer("local".into(), hx(&ua(1)), i);
    assert_eq!(offer.await.unwrap().classes[0].mode, Some(2));
}

/// No leg for a fee of 0, whoever is named; a fee of 5 has one.
#[tokio::test(flavor = "multi_thread")]
async fn tax_no_fee_leg_at_zero() {
    let w = one_node().await;
    for (id, f, leg) in [
        ("a", None, false),
        ("b", fee(3, "0"), false),
        ("c", fee(3, "5"), true),
    ] {
        let mut r = w.pay(id);
        r.hidden_fee = f;
        let p = pay(&w, r).await.unwrap();
        assert_eq!(of(&p, "args.uFee") != "0x", leg, "{id}");
        assert_eq!(of(&p, "args.feePayee") != ZERO, leg, "{id}");
    }
}

/// The reference is on by default with a fresh salt, sealed to nobody; `without` carries none.
#[tokio::test(flavor = "multi_thread")]
async fn tax_reference_defaults() {
    let w = one_node().await;
    let a = pay(&w, w.pay("a")).await.unwrap();
    let b = pay(&w, w.pay("b")).await.unwrap();
    assert_ne!(of(&a, "args.payId"), ZERO);
    assert_ne!(of(&a, "args.payId"), of(&b, "args.payId"));
    assert_ne!(of(&a, "reference.salt"), of(&b, "reference.salt"));
    for k in ["args.envelopePayee", "args.envelopeTax", "args.sealedRef"] {
        assert_eq!(of(&a, k), "0x", "{k}");
    }
    let mut r = w.pay("c");
    r.reference.without = true;
    assert_eq!(of(&pay(&w, r).await.unwrap(), "args.payId"), ZERO);
}

/// The payment `a` again on another lane: the refused one is signed and holds its own until it is cancelled (OPL-0005).
fn again(w: &World) -> PqzTaxPayment {
    let mut r = w.pay("a");
    r.batch = "1".into();
    r
}

/// The last operation sent can no longer land.
async fn over(w: &World) {
    edit(w, |v| {
        let all = v["ops"].as_array_mut().unwrap();
        all.last_mut().unwrap()["state"] = json!("expired");
    })
    .await;
}

/// Refuses every estimate with `data` until told otherwise.
fn refuse(w: &World, data: Option<Vec<u8>>) {
    w.all(|c| {
        let data = data.as_ref().map(|d| hx(d));
        c.lock().unwrap().on_rpc = data.map(|d| -> fake_chain::RpcHook {
            Arc::new(move |_, r| {
                (r["method"] == "eth_estimateGas").then(
                    || json!({"error": {"code": 3, "message": "execution reverted", "data": d}}),
                )
            })
        });
    });
}

fn error(sig: &str, words: usize) -> Vec<u8> {
    let mut d = scaas_ua::keccak256(sig.as_bytes())[..4].to_vec();
    d.extend(vec![1u8; 32 * words]);
    d
}

/// A refusal that names a changed value: nothing is built again before a new read, which the person confirms; the new payment
/// is encrypted and signed anew with its own salt. A refusal of the debit itself keeps the read.
#[tokio::test(flavor = "multi_thread")]
async fn tax_rebuild_after_change_fresh_salt() {
    for (i, (sig, words)) in [
        ("TaxAccountMismatch(bytes32,bytes32)", 2),
        ("TaxTermsMismatch()", 0),
        ("FeeFloorMismatch()", 0),
        ("ConfTaxClassRetired(uint8)", 1),
        ("ConfTaxNotConfigured()", 0),
        ("AccountNotRegistered(bytes32)", 1),
        ("PayEnvelopeNoKey(bytes32,uint64)", 2),
        ("KeyReused(bytes32)", 1),
        ("AuditorNotListed(bytes32)", 1),
        ("AuditorKeyMoved(bytes32,uint64,uint64)", 3),
    ]
    .into_iter()
    .enumerate()
    {
        let w = measured().await;
        let p = pay(&w, w.pay("a")).await.unwrap();
        let salt = of(&p, "args.salt");
        refuse(&w, Some(error(sig, words)));
        let op = relay_own(&w, p).await;
        let r = tried(&w, &op).await;
        assert_eq!(r["detail"], "SimRefused", "{sig}: {}", r["refusal"]);
        refuse(&w, None);
        assert_eq!(code(build(&w, again(&w)).await), "LaneCommitted", "{sig}");
        over(&w).await;
        assert_eq!(
            code(pay(&w, again(&w)).await),
            "TaxReadUnconfirmed",
            "{sig}"
        );
        if i > 0 {
            continue;
        }
        w.all(|c| set_tax_account(c, &ua(0), &ua(4)));
        let n = w.reread("a", None).await.unwrap();
        assert_eq!(code(pay(&w, again(&w)).await), "TaxReadUnconfirmed");
        w.confirm("a", n.confirm).await.unwrap();
        let p = pay(&w, again(&w)).await.unwrap();
        assert_eq!(of(&p, "payment.taxAccount"), hx(&ua(4)));
        assert_ne!(of(&p, "args.salt"), salt);
    }
}

/// The same refusal by the gateway a relayed payment goes to: its code, words and data are kept, and nothing is built again before a
/// new read. A gateway's word does not free a payment that may still land.
#[tokio::test(flavor = "multi_thread")]
async fn tax_rebuild_after_a_gateways_refusal() {
    let w = one_node().await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    w.all(|c| {
        let mut c = c.lock().unwrap();
        c.gw = fake_chain::Gw::Refuse;
        c.gw_refusal = (
            422,
            json!({"code": "SIMULATION_REVERT", "detail": "execution reverted",
                "revert_data": hx(&error("TaxTermsMismatch()", 0))}),
        );
    });
    let q =
        w.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    let op = w.s.op().submit(p, q).await.unwrap();
    let r = tried(&w, &op).await;
    assert_eq!(
        (&r["state"], &r["detail"]),
        (&json!("sent"), &json!("GivenUpByEveryNode"))
    );
    let why = w.s.op().refusal(op.clone()).await.unwrap().unwrap();
    assert!(why.starts_with("SIMULATION_REVERT 0x"), "{why}");
    let n = w.reread("a", None).await;
    assert!(n.unwrap().changes.is_empty());
    let r = PqzTaxPayment {
        accept_token_key_exposure: None,
        paid_confirmed: vec![op],
        ..again(&w)
    };
    assert_eq!(code(build(&w, r).await), "LaneCommitted");
    over(&w).await;
    pay(&w, again(&w)).await.unwrap();
}

/// Two payments built on one state: the token refuses the second as a statement its holder did not sign (`AuthRejected()`), which a
/// rotated key's refusal is too. So the payment is read again; with nothing changed it is built anew, with a new key confirmed first.
#[tokio::test(flavor = "multi_thread")]
async fn tax_second_in_flight_refused_then_rebuilt() {
    for rotated in [false, true] {
        let w = measured().await;
        let p = pay(&w, w.pay("a")).await.unwrap();
        let reads = w.asked::<confTaxClassesCall>();
        refuse(&w, Some(error("AuthRejected()", 0)));
        let op = relay_own(&w, p).await;
        assert_eq!(tried(&w, &op).await["detail"], "SimRefused");
        assert!(w.s.op().refusal(op).await.unwrap().is_some());
        refuse(&w, None);
        over(&w).await;
        if rotated {
            w.all(|c| set_party(c, &ua(0), KIND, 0, 2));
        }
        assert_eq!(code(pay(&w, again(&w)).await), "TaxReadUnconfirmed");
        let n = w.reread("a", None).await.unwrap();
        let items: Vec<_> = n.changes.iter().map(|c| c.item.clone()).collect();
        if rotated {
            assert_eq!(items, [format!("key {}", hx(&ua(0)))]);
            assert_eq!(code(pay(&w, again(&w)).await), "TaxReadUnconfirmed");
            w.confirm("a", n.confirm).await.unwrap();
        } else {
            assert!(items.is_empty(), "{items:?}");
        }
        pay(&w, again(&w)).await.unwrap();
        assert_eq!(w.asked::<confTaxClassesCall>(), reads + 1);
    }
}

/// OPL-0007: a payment the holder can make and one it cannot make the same requests; none follows the proof, which alone tells them
/// apart.
#[tokio::test(flavor = "multi_thread")]
async fn tax_requests_equal_for_both_outcomes() {
    let w = one_node().await;
    // the pool's first contact (its chain pin) is a session's, not an operation's
    pay(&w, w.pay("first")).await.unwrap();
    let mut traces = vec![];
    for (id, net, tax, want) in [
        ("a", "100", "10", "Ok"),
        ("b", "1000000", "100000", "BALANCE_BELOW_TOTAL"),
    ] {
        let before = log(&w.nodes[0]).len();
        let mut r = w.pay(id);
        if let PqzTaxPay::Amounts { net: n, tax: t, .. } = &mut r.pay {
            (*n, *t) = (net.into(), tax.into());
        }
        assert_eq!(code(pay(&w, r).await), want);
        let asked: Vec<_> = log(&w.nodes[0])[before..]
            .iter()
            .map(|r| (r["method"].clone(), r["params"].clone()))
            .collect();
        assert!(!asked.is_empty());
        traces.push(asked);
    }
    assert!(traces[0] == traces[1]);
}

/// The rows of the entry's forms and parts, each at one figure, a credit's and a materialised `acc`'s at none.
fn form_rows(regular: u64, state: u64) -> Vec<scaas_sdk::GasBase> {
    let kinds = ["000", "001", "100", "010", "reference", "envelope", "epoch"];
    let rows = kinds.map(|k| row(&format!("pqz.{k}"), regular, state));
    let none = ["pqz.credit", "pqz.materialised"].map(|k| row(k, 0, 0));
    rows.into_iter().chain(none).collect()
}

/// CLI-SDK-0009: a self-relay is quoted over the rows of the payment's form, as its fit is, the check of the holder's key twice at what
/// it costs on the chain; without a row of the form, or of the check, there is no figure.
#[tokio::test(flavor = "multi_thread")]
async fn tax_quote_is_over_the_forms_rows() {
    // a byte costs nothing here: a proof's length is its own
    let on = |forms: bool, check: Option<u64>| async move {
        let named = scaas_rpc::Class::Named;
        world_with(1, named, scaas_rpc::Policy::Failover, |p| {
            let mut tx = tx_row();
            tx.per_byte.as_mut().unwrap().gas = 0;
            p.gas.base = vec![tx];
            if forms {
                p.gas.base.extend(form_rows(1_000_000, 20_000_000));
            }
            let held = |gas| scaas_sdk::GasVerify {
                gas,
                ..verify_row(KIND)
            };
            p.gas.verify = [verify_row(0)].into_iter().chain(check.map(held)).collect();
        })
        .await
    };
    let quote = |w: World| async move {
        let p = pay(&w, w.pay("a")).await.unwrap();
        let payer = KeyRef::Native {
            seed: w.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        w.s.op().quote(p, SubmitPath::SelfRelay { payer }).await
    };
    for check in [100_000, 700_000] {
        let q = quote(on(true, Some(check)).await).await.unwrap();
        let regular = 21_000 + 1_000_000 + 2 * check;
        assert_eq!(q.regular_gas, regular, "{check}");
        let whole = regular + 20_000_000;
        assert_eq!(q.gas, Some(whole + whole / 2), "{check}");
    }
    assert_eq!(
        code(quote(on(false, Some(0)).await).await),
        "GasUnquoted",
        "no form"
    );
    let w = on(true, None).await;
    assert_eq!(code(pay(&w, w.pay("a")).await), "GasUnquoted", "no check");
}

/// CLI-SDK-0009: a payment that went to the gateways and is sent again by the holder's own transaction keeps its own figure, the sum of
/// its form's rows: the quote of another operation does not lower it.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_payments_resend_keeps_its_own_figure() {
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        p.gas.base = vec![tx_row()];
        p.gas.base.extend(form_rows(1_000_000, 20_000_000));
        p.gas.verify = vec![verify_row(0), verify_row(KIND)];
    })
    .await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    let payer = KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let path = SubmitPath::SelfRelay { payer };
    let own = w.s.op().quote(p.clone(), path).await.unwrap();
    let op = sent(&w, p).await;
    let low = scaas_sdk::op::SubmitQuote {
        gas_limit: 1_000_000,
        regular_gas: 500_000,
        gas: Some(1_000_000),
        ..own.clone()
    };
    w.s.op().resend(op.clone(), low).await.unwrap();
    let row = tried(&w, &op).await;
    assert_eq!(row["path"], "self");
    let limit = row["gas_limit"].as_u64().unwrap();
    assert!(limit >= own.gas_limit, "{limit}, {}", own.gas_limit);
}

/// A payment the chain's limits do not hold is refused before the proof (a net no proof has stands for "not reached").
#[tokio::test(flavor = "multi_thread")]
async fn tax_fit_before_the_proof() {
    let w = world_with(
        1,
        scaas_rpc::Class::Named,
        scaas_rpc::Policy::Failover,
        |p| {
            p.gas.base = form_rows(6_000_000, 20_000_000);
            p.gas.base.push(tx_row());
            p.gas.verify = vec![verify_row(0), verify_row(KIND)];
        },
    )
    .await;
    let over = |id: &str| {
        let mut r = w.pay(id);
        if let PqzTaxPay::Amounts { net, tax, .. } = &mut r.pay {
            (*net, *tax) = ("1000000".into(), "100000".into());
        }
        r
    };
    // above the buyer's balance: the proof refuses it, unless the limits do first
    w.all(|c| c.lock().unwrap().block_gas_limit = 60_000_000);
    assert_eq!(code(pay(&w, over("a")).await), "BALANCE_BELOW_TOTAL");
    w.all(|c| c.lock().unwrap().block_gas_limit = 20_000_000);
    let e = pay(&w, over("b")).await.err().unwrap();
    assert_eq!(e.code(), "TX_EXCEEDS_CHAIN_LIMIT");
    let f =
        w.s.confidential()
            .pqz_tax_fit(over("c"))
            .await
            .unwrap()
            .fit
            .unwrap();
    // the fit's read is the payment's one read
    let reads = w.asked::<confTaxClassesCall>();
    assert_eq!(code(pay(&w, over("c")).await), "TX_EXCEEDS_CHAIN_LIMIT");
    assert_eq!(w.asked::<confTaxClassesCall>(), reads);
    assert_eq!(f.block_gas_limit, 20_000_000);
    assert!(f.total_gas > f.block_gas_limit && f.regular_gas <= f.regular_cap.unwrap());
    // an audited payment of a token with an auditor list writes its auditor's word (ABS-0008), one part more
    w.all(|c| set_auditor(c, &ua(4), 1));
    let a = w.s.confidential().pqz_tax_fit(over("d")).await;
    let a = a.unwrap().fit.unwrap();
    // the auditor's copy of two legs in its calldata (CLI-SDK-0009)
    let copy = 64 * 2 * scaas_ua::facade::pqz::V_BYTES as u64;
    assert_eq!(a.total_gas, f.total_gas + 26_000_000 + copy);
    // the auditor on, no list (`auditorList`, byte 30 of slot 0): its token writes no word
    w.all(|c| {
        let mut s = slot0(c);
        s[32 - 30 - 1] = 0;
        put(c, TOKEN, &root(), &s);
    });
    let a = w.s.confidential().pqz_tax_fit(over("e")).await;
    assert_eq!(a.unwrap().fit.unwrap().total_gas, f.total_gas + copy);
}

/// An invoice of 100 at 10 %, its reference `(5a…, 9a…)`, that says of itself that it is signed.
fn invoice() -> TaxInvoice {
    TaxInvoice {
        chain_uid: fake_chain::uid(),
        token: TOKEN.into(),
        to: hx(&ua(0)),
        payer: None,
        amount: Some("100".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        valid_until: Some(now() + 600),
        reference: Some(InvoiceReference {
            salt: hx(&[0x5a; 32]),
            pay_no: hx(&[0x9a; 32]),
        }),
    }
}

/// `i` without a signature, which the person confirmed.
fn from_invoice(w: &World, id: &str, i: TaxInvoice) -> PqzTaxPayment {
    let mut r = from_issued(
        w,
        id,
        IssuedInvoice {
            invoice: i,
            signed: None,
        },
    );
    if let PqzTaxPay::Invoice { choice, .. } = &mut r.pay {
        choice.unsigned_confirmed = true;
    }
    r
}

fn from_issued(w: &World, id: &str, invoice: IssuedInvoice) -> PqzTaxPayment {
    let mut r = w.pay(id);
    r.pay = PqzTaxPay::Invoice {
        invoice,
        choice: InvoiceChoice {
            price: None,
            pay: Some(TaxChoice::Class { id: 1 }),
            unsigned_confirmed: false,
        },
    };
    r
}

/// [`invoice`] of a seller with a P-256 key (kind 0x0101), signed by it; the seller is a party of the token on every node.
fn issued(w: &World) -> IssuedInvoice {
    use p256::ecdsa::signature::Signer as _;
    use scaas_ua::facade::pay_request as qr;
    const P256: u16 = 0x0101;
    let k = p256::ecdsa::SigningKey::from_slice(&scaas_ua::sha256(b"scaas-sdk.invoice")).unwrap();
    let key = k.verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
    let to = scaas_ua::derive_ua(P256, &key, false).unwrap();
    w.all(|c| {
        set_party(c, &to, P256, 0, 1);
        set_tax_account(c, &to, &ua(2));
    });
    let invoice = TaxInvoice {
        to: hx(&to),
        ..invoice()
    };
    let word = |s: &str| unhex(s).try_into().unwrap();
    let digest = qr::TaxInvoice {
        chain_uid: word(&invoice.chain_uid),
        chain_id: fake_chain::CHAIN_ID,
        token: unhex(TOKEN).try_into().unwrap(),
        to,
        amount: Some(100),
        tax: qr::InvoiceTax::Rate(100_000),
        reference: Some(([0x5a; 32], [0x9a; 32])),
        valid_until: invoice.valid_until,
        payer: None,
    }
    .digest()
    .unwrap();
    let m = scaas_ua::ua_message(P256, &scaas_ua::pay_request_purpose_tag(), &digest).unwrap();
    let sig: p256::ecdsa::Signature = k.sign(&m);
    IssuedInvoice {
        invoice,
        signed: Some(InvoiceSigned {
            kind: P256,
            key: hx(&key),
            signature: hx(&sig.normalize_s().to_bytes()),
        }),
    }
}

/// OPL-0010, 6: the payment, its fit and its offer check the invoice's signature themselves, before anything is read: what the
/// caller says of it counts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_invoice_checked_by_review() {
    let w = one_node().await;
    let good = issued(&w);
    let mut forged = good.clone();
    forged.invoice.to = hx(&ua(0));
    let cf = w.s.confidential();
    let asked = log(&w.nodes[0]).len();
    let r = from_issued(&w, "a", forged.clone());
    assert_eq!(code(pay(&w, r.clone()).await), "QrSignatureInvalid");
    assert_eq!(code(cf.pqz_tax_fit(r).await), "QrSignatureInvalid");
    let offer = |i: &IssuedInvoice| cf.pqz_invoice_offer("local".into(), hx(&ua(1)), i.clone());
    assert_eq!(code(offer(&forged).await), "QrSignatureInvalid");
    assert_eq!(log(&w.nodes[0]).len(), asked, "nothing read");
    // no signature
    let bare = IssuedInvoice {
        signed: None,
        ..good.clone()
    };
    assert!(!offer(&bare).await.unwrap().signed && offer(&good).await.unwrap().signed);
    let r = from_issued(&w, "a", bare);
    assert_eq!(code(pay(&w, r).await), "InvoiceUnsigned");
    let p = pay(&w, from_issued(&w, "a", good)).await.unwrap();
    assert_eq!(of(&p, "invoice"), "signed");
}

/// The seller of the token's key 0, its invoice of 100 at 10 % under `payNo` 9a….
fn to_issue(w: &World) -> PqzTaxInvoiceRequest {
    PqzTaxInvoiceRequest {
        signer: KeyRef::Ua {
            seed: w.seed.clone(),
            kind: KIND,
            account: 0,
            index: 0,
        },
        chain: "local".into(),
        token: TOKEN.into(),
        amount: Some("100".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        pay_no: Some(hx(&[0x9a; 32])),
        payer: Some(hx(&ua(1))),
        valid_until: Some(now() + 600),
        sign: true,
    }
}

/// The token's catalogue row on every node: its kind, or 0 for no row.
fn set_kind(w: &World, kind: u8) {
    w.all(|c| {
        let k = {
            let c = c.lock().unwrap();
            let k = c.storage.keys().find(|k| k.0 == FACTORY).unwrap();
            k.1.clone()
        };
        let mut rec = [0u8; 32];
        (rec[29], rec[31]) = (kind, u8::from(kind != 0));
        put(c, FACTORY, &unhex(&k).try_into().unwrap(), &rec);
    });
}

/// PTX-0015, CLI-SDK-0047: the seller's own invoice is the one the buyer's calls take. Its read names the token alone, its salt is
/// fresh, it says no class, and it is signed where asked.
#[tokio::test(flavor = "multi_thread")]
async fn tax_seller_issues_its_invoice() {
    let w = one_node().await;
    let cf = w.s.confidential();
    let node = &w.nodes[0];
    let from = log(node).len();
    let i = cf.pqz_tax_invoice(to_issue(&w)).await.unwrap();
    let j = cf.pqz_tax_invoice(to_issue(&w)).await.unwrap();
    assert_eq!(i.invoice.to, hx(&ua(0)));
    let (a, b) = (i.invoice.reference.clone(), j.invoice.reference.clone());
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!((&a.pay_no, &b.pay_no), (&hx(&[0x9a; 32]), &a.pay_no));
    assert!(a.salt != b.salt && a.salt != ZERO, "a fresh salt each");
    let said = serde_json::to_string(&i).unwrap().to_lowercase();
    assert!(!said.contains("class"), "no class is stated");
    // the requests: the token, and no field of the invoice
    let asked = json!(log(node)[from..]).to_string().to_lowercase();
    assert!(asked.contains(&TOKEN[2..]), "the control: the token");
    for x in [&a.salt, &b.salt, &a.pay_no, &hx(&ua(0)), &hx(&ua(1))] {
        assert!(!left_in(&asked, x), "a field of the invoice asked");
    }
    // what a buyer's calls say of it, and its payment
    let checked = cf.pqz_tax_invoice_check("local".into(), hx(&ua(1)), i.clone());
    assert!(checked.await.unwrap().signed);
    let offer = cf.pqz_invoice_offer("local".into(), hx(&ua(1)), i.clone());
    assert!(offer.await.unwrap().signed);
    let p = pay(&w, from_issued(&w, "a", i)).await.unwrap();
    assert_eq!(of(&p, "invoice"), "signed");
    // not signed where it was not asked
    let r = PqzTaxInvoiceRequest {
        sign: false,
        ..to_issue(&w)
    };
    assert_eq!(cf.pqz_tax_invoice(r).await.unwrap().signed, None);
}

/// The helper every "no request names it" test stands on: each form a value goes out in, and one that is not it.
#[test]
fn a_value_in_a_request_is_seen_in_every_form() {
    let v = format!("0x0012{}", "Ab".repeat(30));
    let digits = v[2..].to_lowercase();
    for asked in [
        json!(["0xc1", format!("0x{digits}")]),
        json!([format!("0x{}", digits.trim_start_matches('0'))]),
        json!([{"data": format!("0x6352211e{}{digits}01", "00".repeat(32))}]),
    ] {
        assert!(left_in(&asked.to_string(), &v), "{asked}");
    }
    assert!(!left_in(&json!(["0x12", "ab".repeat(29)]).to_string(), &v));
}

/// Each refusal of the seller's invoice beside one that is made: the buyer's own names, by the buyer's own code.
#[tokio::test(flavor = "multi_thread")]
async fn tax_seller_refused_as_its_buyer_would_be() {
    let w = one_node().await;
    let cf = w.s.confidential();
    let make = |r: PqzTaxInvoiceRequest| cf.pqz_tax_invoice(r);
    let fixed = |amount: &str, tax: &str| PqzTaxInvoiceRequest {
        amount: Some(amount.into()),
        tax_rate_ppm: None,
        tax_amount: Some(tax.into()),
        ..to_issue(&w)
    };
    // before anything is asked
    let from = log(&w.nodes[0]).len();
    let late = PqzTaxInvoiceRequest {
        valid_until: Some(now() - 1),
        ..to_issue(&w)
    };
    assert_eq!(code(make(late).await), "QrExpired");
    let both = PqzTaxInvoiceRequest {
        tax_amount: Some("10".into()),
        ..to_issue(&w)
    };
    assert_eq!(code(make(both).await), "QrMalformed");
    assert_eq!(log(&w.nodes[0]).len(), from, "nothing asked");
    // against the token
    w.all(|c| answer(c, TOKEN, shieldScaleCall {}, be(1_000).to_vec()));
    assert!(make(fixed("100000", "10000")).await.is_ok());
    let odd = make(fixed("100000", "10001")).await;
    assert_eq!(code(odd), "QrAmountNotScaled");
    let odd = make(fixed("100001", "10000")).await;
    assert_eq!(code(odd), "QrAmountNotScaled");
    // beside a rate the price is a suggestion; no class has another rate
    assert!(make(to_issue(&w)).await.is_ok());
    let other = PqzTaxInvoiceRequest {
        tax_rate_ppm: Some(90_000),
        ..to_issue(&w)
    };
    assert_eq!(code(make(other).await), "TAX_NO_MATCHING_CLASS");
    let bare = || PqzTaxInvoiceRequest {
        tax_rate_ppm: None,
        pay_no: None,
        ..to_issue(&w)
    };
    assert!(make(bare()).await.is_ok());
    w.all(|c| set_classes(c, &[(1, terms(100_000, 0, 100_000, 0), true)]));
    assert_eq!(code(make(bare()).await), "QrFieldUnknown");
    assert_eq!(code(make(to_issue(&w)).await), "QrFieldUnknown");
    w.all(|c| set_classes(c, &[(1, terms(100_000, 0, 100_000, 0), false)]));
    // a PQZ kind without tax classes, no row, and the control
    for (kind, refused) in [(4, true), (0, true), (13, false)] {
        set_kind(&w, kind);
        let r = make(to_issue(&w)).await;
        assert_eq!(r.is_err(), refused, "kind {kind}");
        if refused {
            assert_eq!(code(r), "TokenUncatalogued");
        }
    }
}

/// CLI-SDK-0046: the check asks nothing, whatever it says; the offer asks after the check alone, the same of every invoice on a
/// token, and names every class it could be paid in, a retired one apart.
#[tokio::test(flavor = "multi_thread")]
async fn tax_offer_reads_after_the_check() {
    let w = one_node().await;
    let cf = w.s.confidential();
    let good = issued(&w);
    w.all(|c| {
        set_classes(
            c,
            &[
                (2, terms(100_000, 0, 100_000, 0), false),
                (3, terms(100_000, 0, 100_000, 0), true),
                (1, terms(100_000, 0, 100_000, 0), false),
                (4, terms(80_000, 0, 80_000, 0), true),
            ],
        );
    });
    let node = &w.nodes[0];
    let check = |i: &IssuedInvoice, buyer: u32| {
        cf.pqz_tax_invoice_check("local".into(), hx(&ua(buyer)), i.clone())
    };
    let offer = |i: &IssuedInvoice| cf.pqz_invoice_offer("local".into(), hx(&ua(1)), i.clone());
    let with = |f: &dyn Fn(&mut TaxInvoice)| {
        let mut invoice = good.invoice.clone();
        f(&mut invoice);
        IssuedInvoice {
            invoice,
            signed: None,
        }
    };
    let mut forged = good.clone();
    forged.invoice.amount = Some("99".into());
    let elsewhere = IssuedInvoice {
        invoice: TaxInvoice {
            chain_uid: hx(&[7; 32]),
            ..good.invoice.clone()
        },
        ..good.clone()
    };
    let late = with(&|i| i.valid_until = Some(now() - 1));
    let to_other = with(&|i| i.payer = Some(hx(&ua(3))));
    let zero = with(&|i| i.reference.as_mut().unwrap().salt = ZERO.into());
    let from = log(node).len();
    assert!(check(&good, 1).await.unwrap().signed);
    assert!(check(&to_other, 3).await.is_ok(), "the payer it names");
    for (i, why) in [
        (&forged, "QrSignatureInvalid"),
        (&elsewhere, "QrTokenNotAllowed"),
        (&late, "QrExpired"),
        (&to_other, "QrPayerMismatch"),
        (&zero, "QrMalformed"),
    ] {
        assert_eq!(code(check(i, 1).await), why);
        assert_eq!(code(offer(i).await), why);
    }
    assert_eq!(log(node).len(), from, "nothing asked");
    // the first offer's requests may hold the session's own
    offer(&good).await.unwrap();
    let from = log(node).len();
    // the offer: the token's order, nothing chosen
    let o = offer(&good).await.unwrap();
    let ids = |c: &[TaxClassView]| c.iter().map(|c| c.id).collect::<Vec<_>>();
    assert_eq!((ids(&o.classes), ids(&o.retired)), (vec![2, 1], vec![3]));
    let first = log(node)[from..].to_vec();
    assert!(!first.is_empty(), "the control: it asks");
    let other = with(&|i| {
        i.to = hx(&ua(0));
        i.amount = Some("7".into());
        i.reference = None;
    });
    let from = log(node).len();
    offer(&other).await.unwrap();
    let bare = |l: &[Value]| {
        let of = |r: &Value| json!([r["method"], r["params"]]);
        l.iter().map(of).collect::<Vec<_>>()
    };
    assert_eq!(bare(&first), bare(&log(node)[from..]), "the same requests");
    // a token that is none of the kind has no offer
    set_kind(&w, 4);
    assert_eq!(code(offer(&good).await), "TokenUncatalogued");
}

/// Nothing of the invoice is on the wire but the payee, the token, `payId` and the class.
#[tokio::test(flavor = "multi_thread")]
async fn tax_invoice_nothing_onchain() {
    let w = one_node().await;
    let i = issued(&w);
    let p = pay(&w, from_issued(&w, "a", i.clone())).await.unwrap();
    assert_eq!(of(&p, "invoice"), "signed");
    assert_eq!(
        (of(&p, "payment.net"), of(&p, "payment.tax")),
        ("100".into(), "10".into())
    );
    let b = job(&w, p).await.to_string();
    let bare = |b: &[u8]| hx(b)[2..].to_string();
    assert!(!b.contains(&bare(&[0x5a; 32])) && !b.contains(&bare(&[0x9a; 32])));
    // an invoice whose signature failed builds nothing and asks nothing
    let asked = log(&w.nodes[0]).len();
    let mut i = i;
    i.invoice.amount = Some("99".into());
    let r = from_issued(&w, "b", i);
    assert_eq!(code(pay(&w, r).await), "QrSignatureInvalid");
    assert_eq!(log(&w.nodes[0]).len(), asked);
}

/// What `r` answered, or the failure of the case it is asked in, by its code.
fn in_case<T>(case: &str, r: Result<T, SdkError>) -> T {
    r.unwrap_or_else(|e| panic!("{case}: {}", e.code()))
}

/// The operations `r` is refused for as already paid, by its prepare and by its review alike.
async fn paid_by(w: &World, r: &PqzTaxPayment, case: &str) -> Vec<String> {
    let v = in_case(case, w.s.confidential().pqz_tax_fit(r.clone()).await);
    let warned = v.warnings.iter().any(|f| f.name == "warning.paid");
    assert!(!warned, "{case}: refused, not warned of");
    match build(w, r.clone()).await {
        Err(SdkError::PayIdPaid(ops)) => assert_eq!(ops, v.paid, "{case}"),
        e => panic!("{case}: {}", code(e)),
    }
    v.paid
}

/// A second payment under a reference that is paid or on its way waits for the person, who is shown by which operations.
#[tokio::test(flavor = "multi_thread")]
async fn tax_warns_paid_pay_id() {
    let w = one_node().await;
    let p = pay(&w, from_invoice(&w, "a", invoice())).await.unwrap();
    // prepared, never sent: no payment yet
    pay(&w, from_invoice(&w, "b", invoice())).await.unwrap();
    let op = sent(&w, p).await;
    by_another_account(&w).await;
    let mut r = from_invoice(&w, "c", invoice());
    r.batch = "1".into();
    assert_eq!(paid_by(&w, &r, "one").await, std::slice::from_ref(&op));
    r.paid_confirmed = vec![op.clone()];
    let p = pay(&w, r.clone()).await.unwrap();
    assert!(of(&p, "warning.paid").ends_with(&format!(": {op}")));
    // one more since: what was handed back is one of two
    edit(&w, |v| {
        let mut x = v["ops"][0].clone();
        (x["op"], x["payment"]) = (json!("another"), json!("pqz:another"));
        v["ops"].as_array_mut().unwrap().push(x);
    })
    .await;
    let mut both = paid_by(&w, &r, "one more since").await;
    r.paid_confirmed = both.clone();
    pay(&w, r).await.unwrap();
    both.sort_unstable();
    let mut want = [op, "another".into()];
    want.sort_unstable();
    assert_eq!(both, want);
}

/// OPL-0010, 8: a reference that another account of the seed paid is the same reference.
#[tokio::test(flavor = "multi_thread")]
async fn tax_warns_reference_paid_from_another_account() {
    let w = one_node().await;
    let op = sent(&w, pay(&w, from_invoice(&w, "a", invoice())).await.unwrap()).await;
    edit(&w, |v| v["ops"][0]["from"] = json!(hx(&ua(2)))).await;
    let r = from_invoice(&w, "b", invoice());
    assert_eq!(paid_by(&w, &r, "another account's row").await, [op]);
}

/// OPL-0010, 8: the warning outlives the rows. A pruned payment that landed, or whose nonce was spent, warns by its own name, which
/// is handed back; one that spent nothing warns of nothing; and what is left of any names no reference to who has no seed.
#[tokio::test(flavor = "multi_thread")]
async fn tax_warns_paid_pay_id_after_the_prune() {
    let w = one_node().await;
    sent(&w, pay(&w, from_invoice(&w, "a", invoice())).await.unwrap()).await;
    let row = stored(&w).await["ops"][0].clone();
    let name = row["payment"].as_str().unwrap();
    let pay_id = row["message"]["args"]["payId"].as_str().unwrap();
    for (i, (end, warns)) in [("expired", false), ("consumed", true), ("landed", true)]
        .into_iter()
        .enumerate()
    {
        edit(&w, |v| {
            let mut r = row.clone();
            (r["state"], r["ended_at"]) = (json!(end), json!(1));
            (v["ops"], v["tax"]) = (json!([r]), json!({}));
            (v["payments"], v["references"]) = (json!({}), json!({}));
        })
        .await;
        // any later write prunes: here a review of another payment, whose reference is its own
        let v =
            w.s.confidential()
                .pqz_tax_fit(w.pay(&format!("x{i}")))
                .await;
        assert!(in_case(end, v).paid.is_empty(), "{end}: another payment");
        let left = stored(&w).await;
        assert_eq!(left["ops"], json!([]), "{end}: pruned");
        let told = left.to_string().contains(&pay_id[2..]);
        assert!(!told, "{end}: the store tells the reference");
        let mut r = from_invoice(&w, &format!("b{i}"), invoice());
        r.batch = "1".into();
        if warns {
            assert_eq!(paid_by(&w, &r, end).await, [name], "{end}");
            r.paid_confirmed = vec![name.into()];
        }
        let p = in_case(end, pay(&w, r).await);
        let said = shown(&p, "warning.paid");
        assert_eq!(said.is_some(), warns, "{end}: {said:?}");
        let other = invoice_salted(0x5b);
        let v =
            w.s.confidential()
                .pqz_tax_fit(from_invoice(&w, "c", other))
                .await;
        assert!(in_case(end, v).paid.is_empty(), "{end}: another reference");
    }
}

/// [`invoice`] under another salt: another reference.
fn invoice_salted(b: u8) -> TaxInvoice {
    let mut i = invoice();
    i.reference.as_mut().unwrap().salt = hx(&[b; 32]);
    i
}

/// OPL-0010, 8: of two payments of one reference prepared before either was sent the second is stale and nothing of it is written or
/// sent. Shown the first and confirmed it goes through, whatever became of that one since; another reference is free.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_compared_at_submit() {
    let w = one_node().await;
    let on = |id: &str, batch: usize| {
        let mut r = from_invoice(&w, id, invoice());
        r.batch = batch.to_string();
        r
    };
    let one = pay(&w, on("a", 0)).await.unwrap();
    let two = pay(&w, on("b", 1)).await.unwrap();
    let mut free = from_invoice(&w, "c", invoice_salted(0x5b));
    free.batch = "2".into();
    let free = pay(&w, free).await.unwrap();
    let q = w.s.op().quote(two.clone(), SubmitPath::Gateway).await;
    let op = sent(&w, one).await;
    by_another_account(&w).await;
    let before = stored(&w).await;
    let late = w.s.op().submit(two, q.unwrap()).await;
    assert_eq!(code(late), "PreparedStale");
    assert!(stored(&w).await == before, "nothing written");
    assert_eq!(w.nodes[0].lock().unwrap().bodies.len(), 1);
    let row = before["ops"][0].clone();
    for (i, since) in ["", "landed", "built again", "expired", "pruned"]
        .into_iter()
        .enumerate()
    {
        edit(&w, |v| v["ops"] = json!([row])).await;
        let mut r = on(&format!("b{i}"), 3 + i);
        assert_eq!(
            paid_by(&w, &r, since).await,
            std::slice::from_ref(&op),
            "{since}"
        );
        r.paid_confirmed = vec![op.clone()];
        let p = pay(&w, r).await.unwrap();
        edit(&w, |v| match since {
            "" => {}
            "pruned" => {
                v["ops"] = json!([]);
                v["payments"] = json!({ row["payment"].as_str().unwrap(): "l" });
            }
            "built again" => {
                let mut x = row.clone();
                x["op"] = json!("built again");
                v["ops"].as_array_mut().unwrap().push(x);
            }
            end => v["ops"][0]["state"] = json!(end),
        })
        .await;
        sent(&w, p).await;
    }
    edit(&w, |v| v["ops"] = json!([row])).await;
    sent(&w, free).await;
}

/// Without an invoice each try has its own reference, so the payment's own id is what says that it is on its way: from the send on, not
/// only once it landed. Another payment is free.
#[tokio::test(flavor = "multi_thread")]
async fn tax_warns_a_payment_on_its_way() {
    let w = one_node().await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    let q =
        w.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    let op = w.s.op().submit(p, q).await.unwrap();
    assert_eq!(tried(&w, &op).await["state"], "sent");
    assert_eq!(code(build(&w, again(&w)).await), "LaneCommitted");
    // another payment of the account waits for its end too (OPL-0005), then is its own
    let mut other = w.pay("b");
    other.batch = "1".into();
    assert_eq!(code(pay(&w, other.clone()).await), "LaneCommitted");
    w.all(|c| {
        c.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    });
    pay(&w, other).await.unwrap();
}

/// OPL-0010, 3: of two builds of one id prepared before either was sent, on two lanes, one is sent; the other is stale and leaves
/// nothing. Prepared again it waits for the first to end.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_two_prepares_one_payment() {
    let w = one_node().await;
    let one = pay(&w, w.pay("a")).await.unwrap();
    let two = pay(&w, again(&w)).await.unwrap();
    let q =
        w.s.op()
            .quote(two.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    sent(&w, one).await;
    assert_eq!(code(w.s.op().submit(two, q).await), "PreparedStale");
    assert_eq!(w.nodes[0].lock().unwrap().bodies.len(), 1);
    assert_eq!(code(build(&w, again(&w)).await), "LaneCommitted");
}

/// The operations' item as the store holds it.
async fn stored(w: &World) -> Value {
    let mut all = Value::Null;
    edit(w, |v| all = v.clone()).await;
    all.as_object_mut().unwrap().remove("rev");
    all
}

/// OPL-0010, 2, 4 and 5: the rows say that a payment is made or may still be, and after them the stub, with the record or without:
/// while one operation may land, a refused simulation and an import included, nothing is built beside it, on any lane, from any
/// account and whatever the person confirmed; what the chain decided waits for the person once it landed and is free once it is over.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_pqz_live_binds() {
    let w = one_node().await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    let q = w.s.op().quote(p.clone(), SubmitPath::Gateway).await;
    let (op, q) = (sent(&w, p).await, q.unwrap());
    // its own bytes go out again as they were
    w.s.op().resend(op.clone(), q).await.unwrap();
    let bodies = w.nodes[0].lock().unwrap().bodies.clone();
    assert!(bodies.len() == 2 && bodies[0] == bodies[1]);
    let held = stored(&w).await;
    let (row, tax) = (held["ops"][0].clone(), held["tax"].clone());
    let name = row["payment"].as_str().unwrap().to_owned();
    // its review goes on, and says what may land and when it no longer can
    for lost in [false, true] {
        if lost {
            edit(&w, |v| v["tax"] = json!({})).await;
        }
        let v = w.s.confidential().pqz_tax_fit(w.pay("a")).await.unwrap();
        let of = |k| v.warnings.iter().find(|f| f.name == k).map(|f| &f.value);
        let (said, until) = (of("warning.live").unwrap(), row["valid_until"].to_string());
        assert!(said.contains(&op) && said.contains(&until), "{said}");
        assert_eq!(of("warning.record").is_some(), lost);
    }
    let live = "LaneCommitted";
    for (what, state, detail, stub, want, confirmed) in [
        ("sent", "sent", "Queued", None, live, live),
        (
            "its simulation refused",
            "signed",
            "SimRefused",
            None,
            live,
            live,
        ),
        ("imported", "imported", "", None, live, live),
        ("reverted", "reverted", "", None, live, live),
        ("landed", "landed", "", None, "PayIdPaid", "Ok"),
        ("pruned, landed", "", "", Some("l"), "PayIdPaid", "Ok"),
        ("expired", "expired", "", None, "Ok", "Ok"),
        ("pruned, expired", "", "", Some("e"), "Ok", "Ok"),
    ] {
        for lost in [false, true] {
            let set = || {
                edit(&w, |v| {
                    v["tax"] = if lost { json!({}) } else { tax.clone() };
                    v["ops"] = json!([]);
                    if !state.is_empty() {
                        let mut r = row.clone();
                        (r["state"], r["detail"]) = (json!(state), json!(detail));
                        v["ops"] = json!([r]);
                    }
                    v["payments"] = stub.map_or(json!({}), |s| json!({ &name: s }));
                })
            };
            let mut other = again(&w);
            other.signer = signer(&w.seed, 0);
            for (at, r) in [
                ("the lane", w.pay("a")),
                ("another lane", again(&w)),
                ("another account", other),
            ] {
                let what = format!("{what}, record lost {lost}, {at}");
                let sure = PqzTaxPayment {
                    accept_token_key_exposure: None,
                    paid_confirmed: vec![op.clone(), name.clone()],
                    ..r.clone()
                };
                for (r, want) in [(r, want), (sure, confirmed)] {
                    set().await;
                    let got = match want == live {
                        true => build(&w, r).await,
                        // another account holds other funds
                        false if at == "another account" => continue,
                        false => pay(&w, r).await,
                    };
                    assert_eq!(code(got), want, "{what}");
                }
            }
        }
    }
}

/// PTX-0043's refresh rule names its cases, and a revert that says no reason is none: the payment's review goes on from its record
/// and asks nothing about the seller. The control: a refusal by a name the rule lists.
#[tokio::test(flavor = "multi_thread")]
async fn tax_bare_revert_reads_nothing() {
    let w = one_node().await;
    let p = pay(&w, w.pay("a")).await.unwrap();
    sent(&w, p).await;
    let reads = w.asked::<confTaxClassesCall>();
    let cf = w.s.confidential();
    edit(&w, |v| v["ops"][0]["state"] = json!("reverted")).await;
    let v = cf.pqz_tax_fit(w.pay("a")).await.unwrap();
    assert!(v.warnings.iter().any(|f| f.name == "warning.live"));
    assert_eq!(w.asked::<confTaxClassesCall>(), reads);
    edit(&w, |v| v["ops"][0]["refusal"] = json!("TaxTermsMismatch()")).await;
    assert_eq!(code(cf.pqz_tax_fit(w.pay("a")).await), "TaxReadUnconfirmed");
}

/// OPL-0010, 3: a prepare writes nothing: it takes the record its review kept, and with none, or with one of another question, it is
/// not built. The build joins the record at its submit.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_prepare_writes_nothing() {
    let w = one_node().await;
    let cf = w.s.confidential();
    pay(&w, w.pay("b")).await.unwrap();
    let before = stored(&w).await;
    let r = w.pay("a");
    assert_eq!(
        code(cf.prepare_pqz_tax_payment(r.clone()).await),
        "TaxReadUnconfirmed"
    );
    assert_eq!(stored(&w).await, before, "never reviewed");
    cf.pqz_tax_fit(r.clone()).await.unwrap();
    let before = stored(&w).await;
    let mut fee_too = r.clone();
    fee_too.hidden_fee = fee(3, "5");
    assert_eq!(
        code(cf.prepare_pqz_tax_payment(fee_too).await),
        "TaxReadUnconfirmed"
    );
    let p = cf.prepare_pqz_tax_payment(r).await.unwrap();
    assert!(stored(&w).await == before, "a prepare wrote");
    sent(&w, p).await;
    assert!(stored(&w).await["tax"] != before["tax"]);
}

/// OPL-0010, 3: nor does one write what it sees of an earlier attempt: a landing or a spent nonce refuses it, and one that expired
/// frees nothing until a review wrote it down.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_prepare_writes_nothing_of_the_chain() {
    for (then, want, after) in [
        ("lands", "PayIdPaid", "Ok"),
        ("spent", "PaymentNonceSpent", "PaymentNonceSpent"),
        ("passed", "LaneCommitted", "Ok"),
    ] {
        let w = one_node().await;
        let op = sent(&w, pay(&w, w.pay("a")).await.unwrap()).await;
        let digest = stored(&w).await["ops"][0]["digest"].clone();
        w.all(|c| {
            let mut c = c.lock().unwrap();
            match then {
                "passed" => c.timestamp = now() + 7_200,
                _ => drop(c.nonces.insert(TOKEN.into(), 1)),
            }
            if then == "lands" {
                let (d, n) = (digest.as_str().unwrap(), c.finalized);
                let log = fake_chain::executed_log(TOKEN, d, n, false);
                c.logs.push(log);
            }
        });
        let before = stored(&w).await;
        let mut r = w.pay("a");
        r.envelope.valid_until += 14_400;
        assert_eq!(code(build(&w, r.clone()).await), want, "{then}");
        assert!(stored(&w).await == before, "{then}: a prepare wrote");
        let fit = w.s.confidential().pqz_tax_fit(r.clone()).await;
        if let Ok(v) = &fit {
            assert_eq!(v.paid.contains(&op), then == "lands", "{then}");
        }
        assert_eq!(code(fit), after, "{then}");
        let state = stored(&w).await["ops"][0]["state"].clone();
        assert_ne!(
            state, before["ops"][0]["state"],
            "{then}: its review does, {op}"
        );
        let then_built = if then == "lands" { want } else { after };
        assert_eq!(code(build(&w, r).await), then_built, "{then}");
    }
}

/// OPL-0010, 2 and 4: one landed, and of a second one the person confirmed another call spent the nonce: the payment was paid, so a
/// further one takes the same confirmation, from the rows or from what the pruning left of them. Where the spent nonce is not the
/// landed one's, on its lane, the second may have been paid too: it is named beside the first, and so is what a stub speaks for; a
/// confirmation of all but the last of them opens nothing.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_landing_outlives_a_spent_nonce() {
    let w = one_node().await;
    sent(&w, pay(&w, w.pay("a")).await.unwrap()).await;
    let row = stored(&w).await["ops"][0].clone();
    let name = row["payment"].as_str().unwrap();
    let of = |op: &str, state: &str| {
        let mut r = row.clone();
        (r["op"], r["state"]) = (json!(op), json!(state));
        r
    };
    let but = |field: &str, v: &str| {
        let mut r = of("2", "consumed");
        assert_ne!(r[field], v);
        r[field] = json!(v);
        r
    };
    let landed = || of("1", "landed");
    let account = hx(&[0x77; 32]);
    let mut wrong = vec![];
    for (what, ops, stub, named) in [
        (
            "first",
            json!([landed(), of("2", "consumed")]),
            None,
            vec!["1"],
        ),
        (
            "last",
            json!([of("2", "consumed"), landed()]),
            None,
            vec!["1"],
        ),
        ("pruned", json!([]), Some("l"), vec![name]),
        (
            "its own nonce",
            json!([but("nonce", "1"), landed()]),
            None,
            vec!["1", "2"],
        ),
        // the same number on another account's lane is another nonce
        (
            "another account",
            json!([but("from", &account), landed()]),
            None,
            vec!["1", "2"],
        ),
        (
            "another batch",
            json!([but("batch", "1"), landed()]),
            None,
            vec!["1", "2"],
        ),
        (
            "the landed one pruned",
            json!([but("nonce", "1")]),
            Some("l"),
            vec![name, "2"],
        ),
        (
            "two landed, one pruned",
            json!([landed()]),
            Some("l"),
            vec!["1", name],
        ),
        (
            "the spent one pruned",
            json!([landed()]),
            Some("c"),
            vec!["1", name],
        ),
        (
            "an expired one pruned",
            json!([landed()]),
            Some("e"),
            vec!["1"],
        ),
    ] {
        edit(&w, |v| {
            v["ops"] = ops.clone();
            v["payments"] = stub.map_or(json!({}), |s| json!({ name: s }));
        })
        .await;
        let mut r = again(&w);
        let (_, all_but_one) = named.split_last().unwrap();
        r.paid_confirmed = all_but_one.iter().map(|n| (*n).to_owned()).collect();
        let v = w.s.confidential().pqz_tax_fit(r.clone()).await.unwrap();
        if v.paid != named {
            wrong.push(format!("{what}: {:?}", v.paid));
            continue;
        }
        assert_eq!(paid_by(&w, &r, what).await, named, "{what}");
        r.paid_confirmed = named.iter().map(|n| (*n).to_owned()).collect();
        let v = w.s.confidential().pqz_tax_fit(r).await.unwrap();
        assert!(v.paid.is_empty(), "{what}");
        let said = v.warnings.iter().find(|f| f.name == "warning.paid");
        let said = &said.unwrap().value;
        assert!(said.ends_with(&format!(": {}", named.join(", "))), "{said}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// OPL-0010, 4: a nonce spent with no landing in sight does not say that the payment was not made: no second one under its id,
/// whatever was confirmed, from the row or from what the pruning left of it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_consumed_two_meanings() {
    let w = one_node().await;
    sent(&w, pay(&w, w.pay("a")).await.unwrap()).await;
    let row = stored(&w).await["ops"][0].clone();
    for pruned in [false, true] {
        edit(&w, |v| {
            let mut r = row.clone();
            r["state"] = json!("consumed");
            v["ops"] = if pruned { json!([]) } else { json!([r]) };
            let name = row["payment"].as_str().unwrap();
            v["payments"] = if pruned {
                json!({ name: "c" })
            } else {
                json!({})
            };
        })
        .await;
        let all = ["op", "payment"].map(|k| row[k].as_str().unwrap().to_owned());
        for paid_confirmed in [vec![], all.to_vec()] {
            let r = PqzTaxPayment {
                accept_token_key_exposure: None,
                paid_confirmed,
                ..again(&w)
            };
            let cf = w.s.confidential();
            assert_eq!(
                code(cf.pqz_tax_fit(r.clone()).await),
                "PaymentNonceSpent",
                "{pruned}"
            );
            assert_eq!(
                code(cf.prepare_pqz_tax_payment(r).await),
                "PaymentNonceSpent",
                "{pruned}"
            );
        }
        pay(&w, w.pay("b")).await.unwrap();
    }
}

/// OPL-0010, 1 and 5: neither the caller's id nor what the payment is built from stands in the store, before the send and after; a
/// record that is lost is said so beside an operation it does not hold, decided or not.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_name_keyed() {
    let (w, id) = (one_node().await, "order-7f3a");
    let p = pay(&w, w.pay(id)).await.unwrap();
    assert!(shown(&p, "warning.record").is_none());
    let payee = hx(&ua(0))[2..].to_owned();
    // the control: what is looked for below is found where it was written
    for clear in [id, &payee] {
        edit(&w, |v| v["cursors"] = json!({ clear: 1 })).await;
        assert!(stored(&w).await.to_string().contains(clear), "{clear}");
        edit(&w, |v| v["cursors"] = json!({})).await;
    }
    let text = stored(&w).await.to_string();
    assert!(!text.contains(id), "the id in clear");
    assert!(
        !text.contains(&payee) && !text.contains(&json!(ua(0)).to_string()),
        "the payee in clear"
    );
    sent(&w, p).await;
    assert!(
        !stored(&w).await.to_string().contains(id),
        "the id in clear, sent"
    );
    // keyed from the seed's words: the name under another seed is another
    let name = |w: &Wallet| {
        let of = [b"payment/", &ua(0)[..], id.as_bytes()].concat();
        let h = w.pqz_pool_spend([0; 32]).unwrap();
        let digits = h.pool_store_name(&PqzPoolRecordScope::Ua, &of).unwrap();
        json!(format!("pqz:{}", &hx(&digits)[2..]))
    };
    let held = stored(&w).await["ops"][0]["payment"].clone();
    assert_eq!(name(&Wallet::from_mnemonic(PQ_KAT, "").unwrap()), held);
    assert_ne!(name(&Wallet::generate().unwrap().0), held);
    edit(&w, |v| v["ops"][0]["state"] = json!("expired")).await;
    let p = pay(&w, w.pay(id)).await.unwrap();
    assert!(shown(&p, "warning.record").is_none(), "the record holds it");
    edit(&w, |v| v["tax"] = json!({})).await;
    let p = pay(&w, w.pay(id)).await.unwrap();
    assert!(shown(&p, "warning.record").is_some());
}

/// OPL-0010, 5: a record that does not open is a lost one though nothing was sent of it: the review that reads anew says so, once.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_broken_record_is_said() {
    let w = one_node().await;
    let cf = w.s.confidential();
    let said = async || {
        let v = cf.pqz_tax_fit(w.pay("a")).await.unwrap();
        v.warnings.iter().any(|f| f.name == "warning.record")
    };
    assert!(!said().await);
    edit(&w, |v| {
        for (_, r) in v["tax"].as_object_mut().unwrap() {
            *r = json!("{}");
        }
    })
    .await;
    assert!(said().await);
    assert!(!said().await, "once");
}

/// Two sellers may give the same number: one id to two payees is two payments, and neither is told that the other is paid.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_id_is_per_payee() {
    let w = one_node().await;
    w.all(|c| set_tax_account(c, &ua(4), &ua(2)));
    sent(&w, pay(&w, w.pay("1001")).await.unwrap()).await;
    by_another_account(&w).await;
    let mut other = w.pay("1001");
    other.batch = "1".into();
    if let PqzTaxPay::Amounts { payee, .. } = &mut other.pay {
        *payee = hx(&ua(4));
    }
    sent(&w, pay(&w, other).await.unwrap()).await;
    assert_eq!(code(build(&w, w.pay("1001")).await), "LaneCommitted");
    // a new read and its word are of one payee's too
    let c = w.s.confidential();
    let (by, id, to) = (w.pay("1001").signer, || "1001".to_owned(), hx(&ua(3)));
    let n = c.pqz_tax_reread(by.clone(), id(), to.clone(), None).await;
    assert_eq!(code(n), "Argument");
    w.all(|c| set_tax_account(c, &ua(0), &ua(4)));
    let n = w.reread("1001", None).await.unwrap();
    let other = c.pqz_tax_confirm(by, id(), to, n.confirm.clone()).await;
    assert_eq!(code(other), "Argument");
    w.confirm("1001", n.confirm).await.unwrap();
}

/// OPL-0010, 1, 2 and 5: one id to one payee is one payment, whatever the token. A record of another token is a lost one: a prepare
/// asks for a review, the review reads anew, writes over it and says so. What was sent on that token answers first.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_record_of_another_token_is_lost() {
    for chain in ["local", "far"] {
        another_token_or_chain(chain).await;
    }
}

async fn another_token_or_chain(chain: &str) {
    let w = two_chains().await;
    let two = match chain {
        "local" => second_token(&w),
        _ => TOKEN.to_owned(),
    };
    let other = || PqzTaxPayment {
        accept_token_key_exposure: None,
        chain: chain.into(),
        token: two.clone(),
        ..w.pay("a")
    };
    let fit = async |r| w.s.confidential().pqz_tax_fit(r).await;
    let lost = |v: &scaas_sdk::confidential::PqzTaxReview| {
        v.warnings.iter().any(|f| f.name == "warning.record")
    };
    // seen on the wrong token, nothing sent
    assert!(!lost(&fit(w.pay("a")).await.unwrap()));
    assert_eq!(code(build(&w, other()).await), "TaxReadUnconfirmed");
    assert!(lost(&fit(other()).await.unwrap()));
    build(&w, other()).await.unwrap();
    assert!(!lost(&fit(other()).await.unwrap()));
    // the first token again: that one's record is the lost one now
    assert_eq!(code(build(&w, w.pay("a")).await), "TaxReadUnconfirmed");
    // of two builds prepared before either was sent one is sent
    let late = pay(&w, other()).await.unwrap();
    let first = pay(&w, w.pay("a")).await.unwrap();
    let q = w.s.op().quote(late.clone(), SubmitPath::Gateway).await;
    let op = sent(&w, first).await;
    let late = w.s.op().submit(late, q.unwrap()).await;
    assert_eq!(code(late), "PreparedStale");
    assert_eq!(stored(&w).await["ops"].as_array().unwrap().len(), 1);
    // what was sent there binds the payment here, its record kept or not
    let held = stored(&w).await;
    for tax in [held["tax"].clone(), json!({})] {
        edit(&w, |v| v["tax"] = tax.clone()).await;
        assert_eq!(code(build(&w, other()).await), "LaneCommitted");
        let v = fit(other()).await.unwrap();
        let live = v.warnings.iter().find(|f| f.name == "warning.live");
        assert!(live.unwrap().value.contains(&op) && lost(&v));
        assert_eq!(code(build(&w, other()).await), "LaneCommitted");
    }
    for (state, want) in [
        ("landed", "PayIdPaid"),
        ("consumed", "PaymentNonceSpent"),
        ("expired", "Ok"),
    ] {
        edit(&w, |v| {
            (v["tax"], v["ops"][0]["state"]) = (held["tax"].clone(), json!(state))
        })
        .await;
        // a review names what was paid where the prepare refuses
        let v = fit(other()).await;
        let named = v.as_ref().map_or(vec![], |v| v.paid.clone());
        let got = match named.is_empty() {
            true => code(v),
            false => {
                assert_eq!(named, std::slice::from_ref(&op), "{state}");
                code(build(&w, other()).await)
            }
        };
        assert_eq!(got, want, "{state}");
    }
}

/// OPL-0010, 4: with no room for its row a payment is refused before its proof, and at its submit; nothing gives way to it, nothing
/// is sent, and the same build is sent once there is room.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_full_store() {
    let w = one_node().await;
    w.s.confidential().pqz_tax_fit(w.pay("a")).await.unwrap();
    let room = |left: Option<usize>| {
        edit(&w, move |v| {
            v["cursors"] = json!({});
            if let Some(left) = left {
                let key = "x".repeat((16 << 20) - v.to_string().len() - left);
                v["cursors"] = json!({key: 1});
            }
        })
    };
    let held = async || {
        let v = stored(&w).await;
        (v["ops"].clone(), v["tax"].clone())
    };
    let before = held().await;
    room(Some(10_000)).await;
    assert_eq!(code(build(&w, w.pay("a")).await), "StateFull");
    room(None).await;
    let p = build(&w, w.pay("a")).await.unwrap();
    let op = w.s.op();
    let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    room(Some(10_000)).await;
    let full = op.submit(p.clone(), q.clone()).await;
    assert_eq!(code(full), "StateFull");
    assert_eq!(held().await, before);
    assert!(w.nodes[0].lock().unwrap().bodies.is_empty());
    room(None).await;
    op.submit(p, q).await.unwrap();
}

/// OPL-0010, 4: a row that may land keeps every byte; once the chain decided it, it keeps no proof, ciphertext or calldata, and says
/// what it said of the payment.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_decided_row_is_small() {
    fn longest(v: &Value) -> usize {
        match v {
            Value::String(s) => s.len(),
            Value::Array(a) => a.iter().map(longest).max().unwrap_or(0),
            Value::Object(o) => o.values().map(longest).max().unwrap_or(0),
            _ => 0,
        }
    }
    let w = one_node().await;
    sent(&w, pay(&w, w.pay("a")).await.unwrap()).await;
    let live = stored(&w).await["ops"][0].clone();
    let body = w.nodes[0].lock().unwrap().bodies[0].clone();
    fake_chain::holds_what_was_sent(&live, &body);
    let proof = live["message"]["proof"].as_str().unwrap();
    assert!(proof.len() > 1_000, "it may land: the message's proof");
    assert!(
        live["extra"]["pqzVerdict"].is_object(),
        "it may land: extra"
    );
    // the read of a payment is a write of the item
    let c = w.s.confidential();
    c.pqz_tax_fit(w.pay("a")).await.unwrap();
    let held = stored(&w).await;
    assert_eq!(held["ops"][0], live, "it may land");
    for (state, want) in [
        ("landed", "PayIdPaid"),
        ("expired", "Ok"),
        ("consumed", "PaymentNonceSpent"),
    ] {
        edit(&w, |v| {
            v["ops"] = json!([live]);
            v["ops"][0]["state"] = json!(state);
        })
        .await;
        c.pqz_tax_fit(w.pay(state)).await.unwrap();
        let row = stored(&w).await["ops"][0].clone();
        println!(
            "a landed PQZ balance row: {} of {} bytes",
            row.to_string().len(),
            live.to_string().len()
        );
        assert!(longest(&row) <= 128, "{state}: {}", longest(&row));
        for k in [
            "/digest",
            "/payment",
            "/message/args/payId",
            "/message/args/salt",
        ] {
            assert_eq!(row.pointer(k), live.pointer(k), "{k}");
        }
        assert_eq!(code(pay(&w, w.pay("a")).await), want);
    }
    println!(
        "a kept PQZ record: {} bytes",
        held["tax"][live["payment"].as_str().unwrap()]
            .to_string()
            .len()
    );
}

/// The token of `c` as an `OFFCHAIN` one of its own key, its holders' keys and its verifier, whose key is returned.
fn verified(c: &fake_chain::Fake) -> (Wallet, scaas_ua::wallet::UaKey) {
    hash_token(c);
    own_key(c, 1, "B:", 250);
    for i in [0, 2] {
        set_scoped(c, &ua(i), i);
    }
    let k = verifier_key(7);
    name_verifier(c, 7);
    verifier_read(c, &k.1);
    // the tax id its verdict names (PQP-0101)
    let id = fake_chain::keccak_hex(b"proofSystemIdTax()")[..10].to_owned();
    let view = (TOKEN.to_owned(), id, hx(&[0x7a; 32]));
    c.lock().unwrap().answers.push(view);
    k
}

/// OPL-0005: on a chain profile that names no path of the verifier's signer the same payment asks at its send, by `POST /v1/pqz-verdict`.
#[tokio::test(flavor = "multi_thread")]
async fn a_tax_payment_without_a_signers_path_is_asked_at_its_send() {
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        p.verifiers = p.gateways.clone();
    })
    .await;
    let c = &w.nodes[0];
    verified(c);
    let p = pay(
        &w,
        PqzTaxPayment {
            accept_token_key_exposure: accepted(TOKEN),
            ..w.pay("a")
        },
    );
    let p = p.await.unwrap();
    assert_eq!(of(&p, "commitment"), "at-send");
    let q = w.s.op().quote(p.clone(), SubmitPath::Gateway).await;
    w.s.op().submit(p, q.unwrap()).await.unwrap();
    let asked = c.lock().unwrap().verdict_bodies.clone();
    pqz_made::made("kept", &serde_json::from_str(&asked[0]).unwrap());
}

/// PQP-0143 point 7, OPL-0005 (b): on a token of its own key without the opening the buyer pays under that key and its word on the key's
/// exposure, refused by name without it; the payment's `pqzAuth` authenticates its verdict's request, which leaves once it is submitted
/// and is the operation's own fields.
#[tokio::test(flavor = "multi_thread")]
async fn a_tax_payment_on_a_tokens_own_key_is_asked_at_its_request() {
    let w = measured().await;
    let c = &w.nodes[0];
    let (_w, k) = verified(c);
    let url = fake_chain::serve(c.clone()).await;
    w.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
    let with = |id: &str, token: &str| PqzTaxPayment {
        accept_token_key_exposure: accepted(token),
        ..w.pay(id)
    };
    let not = "TokenKeyExposureNotAccepted";
    assert_eq!(code(pay(&w, w.pay("a")).await), not);
    assert_eq!(code(pay(&w, with("a", REGISTRY)).await), not);
    let p = pay(&w, with("a", TOKEN)).await.unwrap();
    assert!(of(&p, "exposure.tokenKey").contains(TOKEN));
    assert_eq!(of(&p, "commitment"), "at-request");
    let asked = || -> Vec<Value> {
        let r = c.lock().unwrap().requests.clone();
        let r = r.iter().filter_map(|b| serde_json::from_str(b).ok());
        r.filter(|b: &Value| b.get("pqzAuth").is_some() && b["op"].is_object())
            .collect()
    };
    assert!(asked().is_empty(), "asked before the submit");
    let q =
        w.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    let op = w.s.op().submit(p, q).await.unwrap();
    let v = stored(&w).await;
    let row = v["ops"].as_array().unwrap().iter();
    let row = row.clone().find(|r| r["op"] == json!(op)).unwrap().clone();
    assert_eq!(row["detail"], "VerdictCommitted");
    let sent = asked();
    assert_eq!(sent.len(), 1, "refused: {}", row["refusal"]);
    pqz_made::made("lean", &sent[0]);
    let (o, m) = (&sent[0]["op"], &row["message"]);
    assert_eq!(o["entry"], "mtxConfidentialPayWithTax");
    for k in ["args", "auditorUA", "auditorKeyVersion", "auditorCheck"] {
        assert!(!m[k].is_null(), "{k}");
        assert_eq!(o[k], m[k], "{k}");
    }
    assert_eq!(sent[0]["proof"], m["proof"]);
    assert_eq!(sent[0]["pqzAuth"], row["verdict"]["extra"]["pqzAuth"]);
    // with its verdict it goes to the gateway
    {
        let mut c = c.lock().unwrap();
        c.verify_fn = Some(|body| verify_answers_by(body, &hx(&[0x7a; 32])));
        let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
        let auth = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
        c.answers.push((REGISTRY.into(), auth, "0x".into()));
    }
    let landed = w.s.op().resume().await.unwrap();
    let why = w.s.op().refusal(op).await.unwrap();
    assert_eq!(landed, 1, "{why:?}");
    for _ in 0..200 {
        if !c.lock().unwrap().bodies.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let body = c.lock().unwrap().bodies[0].clone();
    let body: Value = serde_json::from_str(&body).unwrap();
    pqz_made::posted(&body["op"], None);
    pqz_made::carried(&body["op"], true);
}

/// On an `OFFCHAIN` token too, a payment whose form has no row is refused nothing before its proof: the gateways take it, the holder's
/// own transaction has no figure. With the form's row the check of the verdict must have its own, or nothing is built.
#[tokio::test(flavor = "multi_thread")]
async fn a_tax_payment_without_its_forms_row_goes_by_the_gateways() {
    let on = |forms: bool, check: bool| async move {
        let named = scaas_rpc::Class::Named;
        let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
            // a byte costs nothing here; what a new slot costs is what a verdict's check is held to the limits with
            let mut tx = tx_row();
            tx.per_byte.as_mut().unwrap().gas = 0;
            let standard = scaas_sdk::GasBase {
                entry: "transaction.standard".into(),
                per_item: Some(scaas_sdk::GasPerItem {
                    item: "slots".into(),
                    gas: 0,
                    regular: None,
                    measured_max: None,
                }),
                ..tx.clone()
            };
            p.gas.base = vec![tx, standard];
            if forms {
                let rows = form_rows(1_000_000, 1_000_000);
                let path = |r: &scaas_sdk::GasBase| scaas_sdk::GasBase {
                    variant: Some("path=offchain".into()),
                    ..r.clone()
                };
                p.gas.base.extend(rows.iter().map(path));
                p.gas.base.extend(rows);
            }
            p.gas.verify = vec![verify_row(0), verify_row(KIND)];
            p.gas.verify.extend(check.then(|| verify_row(0x0108)));
        })
        .await;
        let c = &w.nodes[0];
        own_key_token(c);
        own_key(c, 1, "B:", 250);
        for i in [0, 2] {
            set_scoped(c, &ua(i), i);
        }
        let (_w, k) = verifier_key(7);
        name_verifier(c, 7);
        verifier_read(c, &k);
        let url = fake_chain::serve(c.clone()).await;
        w.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
        w
    };
    let ask = |w: &World| PqzTaxPayment {
        accept_token_key_exposure: accepted(TOKEN),
        ..w.pay("a")
    };
    for (forms, check, own) in [
        (false, false, "GasUnquoted"),
        (false, true, "GasUnquoted"),
        (true, true, "Ok"),
    ] {
        let w = on(forms, check).await;
        let p = pay(&w, ask(&w)).await.unwrap();
        let payer = KeyRef::Native {
            seed: w.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        let path = SubmitPath::SelfRelay { payer };
        let got = w.s.op().quote(p.clone(), path).await;
        assert_eq!(code(got), own, "{forms} {check}");
        let q = w.s.op().quote(p, SubmitPath::Gateway).await;
        assert!(q.is_ok(), "{forms} {check}: {q:?}");
    }
    let w = on(true, false).await;
    assert_eq!(code(pay(&w, ask(&w)).await), "GasUnquoted", "no check");
}

/// PTX-0015, PQP-0142: the taxed payment of a token with the sealed opening, of its own key and of the shared one: built from the scoped records
/// under the holder's key there, an opening for the payee and one for the tax account in the job, asked at its request like any other. The
/// same token that names the plain relation is refused by name.
#[tokio::test(flavor = "multi_thread")]
async fn a_tax_payment_on_an_opening_token_seals_to_its_readers() {
    use alloy::primitives::{Address, B256};
    use alloy::sol_types::SolValue;
    alloy::sol! {
        struct Kem { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function pqzOpenKemAt(bytes32 ua, address scope, uint64 version) external view returns (Kem);
    }
    for own in [false, true] {
        let w = one_node().await;
        let c = &w.nodes[0];
        opening_token(c, own);
        let scope: Address = match own {
            true => TOKEN.parse().unwrap(),
            false => Address::ZERO,
        };
        for i in 0..3u8 {
            let (k, of) = (opening_key(&wallet(), i.into(), own), ua(i.into()));
            let (at, kem) = (0xb0 + 2 * i, k.open_kem_pk());
            opening_record(c, own, &of, (&k.pk(), &kem), at);
            let of = B256::from(of);
            let r = (0u64, Address::from([at; 20]), B256::ZERO, true).abi_encode();
            answer(c, REGISTRY, pqzScopedKeyOfCall { ua: of, scope }, r);
            let key = Kem {
                scheme: kem[0],
                mlkemEk: kem[1..1569].to_vec().into(),
                x25519: B256::from_slice(&kem[1569..]),
            };
            let call = pqzOpenKemAtCall {
                ua: of,
                scope,
                version: 0,
            };
            answer(c, REGISTRY, call, key.abi_encode());
        }
        one_shield(c, &ua(1), 250);
        let (_w, k) = verifier_key(7);
        name_verifier(c, 7);
        verifier_read(c, &k);
        let url = fake_chain::serve(c.clone()).await;
        w.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
        // the plain relation on such a token: none of the factory's, nothing proven
        let psid = add(&root(), 2);
        let split = scaas_ua::facade::pqz::PQZL_SPLIT_ID;
        let plain = pqz_world::row("A v1")["request"]["psid"].clone();
        put(c, TOKEN, &psid, &pqz_world::w(&plain));
        assert_eq!(code(pay(&w, w.pay("z")).await), "PqzSetMismatch");
        put(c, TOKEN, &psid, &split);
        let p = pay(&w, w.pay("a")).await.unwrap();
        assert_eq!(shown(&p, "exposure.tokenKey"), None, "own {own}");
        assert_eq!(of(&p, "commitment"), "at-request");
        let path = SubmitPath::Gateway;
        let q = w.s.op().quote(p.clone(), path).await.unwrap();
        w.s.op().submit(p, q).await.unwrap();
        let v = stored(&w).await;
        let a = &v["ops"][0]["message"]["args"];
        for (k, some) in [
            ("openingPayee", true),
            ("openingTax", true),
            ("openingAuditor", false),
        ] {
            let ct = a[k]["mlkemCt"]
                .as_str()
                .unwrap_or_else(|| panic!("{k}: {a}"));
            assert_eq!(ct.len() > 2000, some, "own {own}: {k}");
        }
    }
}

/// The comparison alone: classes 1 = 8 %, 2 = 10 %, 3 = 5 % to 9 %, 4 = 5 % (a raise to 8 % pending at the landing).
#[test]
fn tax_seller_match() {
    let view = |id: u8, rate_min_ppm: u32, rate_max_ppm: u32| TaxClassView {
        id,
        retired: false,
        mode: None,
        rate_min_ppm,
        floor: 0,
        rate_max_ppm,
        cap: 0,
    };
    let (exact, bound) = (view(1, 80_000, 80_000), view(3, 50_000, 90_000));
    let i = invoice();
    let (salt, pay_no) = ([0x5a; 32], [0x9a; 32]);
    let id = |pay_no| {
        let m = scaas_ua::pay::PayMeta {
            salt,
            pay_no,
            save: false,
            schema: 0,
            body: vec![],
        };
        hx(&scaas_ua::pay::meta_pay_id_v3(&m).unwrap())
    };
    let words = |c: &TaxClassView| TaxLanding {
        terms: c.clone(),
        min_amt: 0,
        fee_rate_min_ppm: 0,
        fee_floor: 0,
        fee: "0".into(),
    };
    let landed = |c: &TaxClassView| TaxReceived {
        chain_uid: i.chain_uid.clone(),
        token: i.token.clone(),
        entry_ref: hx(&[7; 32]),
        block: 9,
        from: Some(hx(&ua(1))),
        payee: i.to.clone(),
        tax_account: hx(&ua(2)),
        pay_id: id(pay_no),
        tax_class: c.id,
        landing: words(c),
        reference: None,
        shield_scale: "1".into(),
    };
    let net = |net| Some(TaxOpened { net, tax: None });
    let rate = |ppm| TaxInvoice {
        amount: Some("1000".into()),
        tax_rate_ppm: Some(ppm),
        ..i.clone()
    };
    let check = |r: &TaxReceived, i: &TaxInvoice, o| {
        let m = seller_match(r, i, o).unwrap();
        assert_eq!(m.paid, m.differences.is_empty());
        (m.differences, m.tax)
    };
    // a rate invoice of 10 %: the payment in class 2, and one difference at a time
    let good = landed(&view(2, 100_000, 100_000));
    let tax = |tax| TaxKnown::Exact { tax };
    assert_eq!(check(&good, &rate(100_000), net(1000)), (vec![], tax(100)));
    assert_eq!(
        check(&landed(&exact), &rate(100_000), net(1000)),
        (vec![D::Class], tax(80))
    );
    assert_eq!(
        check(&good, &rate(100_000), net(900)),
        (vec![D::Amount], tax(90))
    );
    let mut other = good.clone();
    other.pay_id = id([1; 32]);
    assert_eq!(
        check(&other, &rate(100_000), net(1000)).0,
        vec![D::Reference]
    );
    // a net the seller did not open is not a net that agrees
    assert_eq!(
        check(&good, &rate(100_000), None),
        (vec![D::AmountNotOpened], TaxKnown::Unknown)
    );
    // an amount invoice of 80 two classes match
    let amount = TaxInvoice {
        amount: Some("1000".into()),
        tax_rate_ppm: None,
        tax_amount: Some("80".into()),
        ..i.clone()
    };
    assert_eq!(
        check(&landed(&exact), &amount, net(1000)),
        (vec![], tax(80))
    );
    let least = TaxKnown::Bound {
        least: 50,
        most: 90,
    };
    assert_eq!(check(&landed(&bound), &amount, net(1000)), (vec![], least));
    let opened = Some(TaxOpened {
        net: 1000,
        tax: Some(50),
    });
    assert_eq!(
        check(&landed(&bound), &amount, opened),
        (vec![D::Tax], TaxKnown::Opened { tax: 50 })
    );
    // the terms of the landing: class 4 at 5 % does not match 8 %; and words of another class are no payment's
    let four = landed(&view(4, 50_000, 50_000));
    assert_eq!(check(&four, &rate(80_000), net(1000)).0, vec![D::Class]);
    let mut mixed = landed(&exact);
    mixed.landing = words(&view(2, 100_000, 100_000));
    assert_eq!(
        code(seller_match(&mixed, &rate(100_000), net(1000))),
        "Argument"
    );
    // beside a rate the price is a suggestion, which the buyer rounds to a whole number of shielded units: compared, not refused
    let scaled = |amount: &str, net| {
        let mut r = good.clone();
        r.shield_scale = "10000".into();
        let i = TaxInvoice {
            amount: Some(amount.into()),
            ..rate(100_000)
        };
        let m = seller_match(&r, &i, Some(TaxOpened { net, tax: None })).unwrap();
        (m.differences, m.invoice_net)
    };
    assert_eq!(scaled("70001", 7), (vec![D::Amount], None));
    assert_eq!(scaled("70000", 7), (vec![], Some(7)));
    assert_eq!(scaled("70000", 70_000), (vec![D::Amount], Some(7)));
    // another token's payment is no answer to this invoice
    let mut foreign = good.clone();
    foreign.token = REGISTRY.into();
    assert_eq!(
        code(seller_match(&foreign, &rate(100_000), net(1000))),
        "Argument"
    );
}

/// PFS-0005, PFS-0012: the seller finds its payment from its own pending slot and reads the words it landed under from state, by the
/// versions the payment's record keeps, after the class was changed twice and retired, and its reference out of its envelope. No
/// log is served and none is asked for; the transaction is not read.
#[tokio::test(flavor = "multi_thread")]
async fn tax_received_reads_the_landing_from_state() {
    use alloy::sol_types::{SolCall, SolValue};
    alloy::sol! {
        function taxedEntry(bytes32 entryRef) external view returns (address, uint8);
        function taxedBlob(address blob) external view returns (uint8);
    }
    let w = measured().await;
    let c = &w.nodes[0];
    publish_kem(c, 0, 1);
    let mut r = from_invoice(&w, "a", invoice());
    r.reference.seal = PqzTaxSeal::Payee;
    let p = pay(&w, r).await.unwrap();
    let op = relay_own(&w, p).await;
    let row = tried(&w, &op).await;
    // the blob the token stores of these arguments (PTX-0034), two legs, no auditor, the payee's envelope
    let a = &row["message"]["args"];
    let f = |k: &str| unhex(a[k].as_str().unwrap());
    // stored packed, sent in 64-bit lanes
    let packed = |k: &str| scaas_ua::facade::pqz_pack::pack(&f(k)).unwrap();
    let one = 1u64.to_be_bytes().to_vec();
    let blob: Vec<Vec<u8>> = vec![
        vec![0],
        f("salt"),
        packed("uPay"),
        packed("vNet"),
        f("payee"),
        packed("vTax"),
        f("taxAccount"),
        f("payId"),
        f("envelopePayee"),
        one.clone(),
        packed("vFrom"),
        f("ownTag"),
        one.clone(),
        one,
        // the origin (PFS-0003): the sender, its counter, the kind; then the count of versions
        ua(1).to_vec(),
        vec![0; 8],
        vec![1, 2],
    ];
    let at: alloy::primitives::Address = "0x00000000000000000000000000000000000b10b0"
        .parse()
        .unwrap();
    let word = |v: u8| alloy::primitives::B256::with_last_byte(v);
    let id: W = unhex(&uid()).try_into().unwrap();
    let entry = scaas_ua::facade::pqz_path::entry_ref(CHAIN_ID, &id, &a20(TOKEN), &ua(1), 0);
    let entry = alloy::primitives::B256::from(entry);
    let view = [1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0].map(word);
    // the versions 2, 3 and, with no fee leg, 0; no public fee
    let entry_of = |terms: u8, min: u8, floors: u8, fee: u8| {
        let landing = [terms, min, floors, fee, 0].map(word);
        let parts = [&at.into_word()[..], &view.concat(), &landing.concat()];
        answer(c, TOKEN, taxedEntryCall { entryRef: entry }, parts.concat());
    };
    let entry_is = |terms, min, floors| entry_of(terms, min, floors, 0);
    entry_is(2, 3, 0);
    let class_at = |version| confTaxClassAtCall {
        taxClass: 1,
        version,
    };
    let row = |rate, from: u64| (terms(rate, 0, rate, 0), from).abi_encode();
    answer(c, TOKEN, class_at(2), row(100_000, 5));
    answer(c, TOKEN, class_at(3), row(70_000, 9));
    let min = |version| confMinAmtAtCall { version };
    answer(c, TOKEN, min(3), (40u64, 5u64).abi_encode());
    // version 0 has no row, and the token answers zeros for it: a reader that asks for it fails
    let no_floors = confFeeFloorsAtCall { version: 0 };
    answer(c, TOKEN, no_floors, vec![0; 96]);
    answer(c, TOKEN, min(0), vec![0; 64]);
    answer(c, TOKEN, taxedBlobCall { blob: at }, view.concat());
    c.lock()
        .unwrap()
        .code
        .insert(hx(at.as_slice()), hx(&blob.concat()));
    // the seller's pending slots, `n` of them, in blocks 0x10 on: the payee's leg, `u` at 16 and `v` after it
    let base = map(&be(1), &map(&ua(0), &add(&root(), 8)));
    let slots = |n: u64| {
        put(c, TOKEN, &base, &be(n));
        for i in 0..n {
            let mut e = [0u8; 32];
            e[..20].copy_from_slice(at.as_slice());
            let v_off = 16 + scaas_ua::facade::pqz_pack::PKP;
            (e[21], e[31]) = (16, 0x10 + i as u8);
            e[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
            put(c, TOKEN, &map(&be(i), &add(&base, 4)), &e);
        }
    };
    slots(1);
    // the class moves twice after the landing, and is retired
    set_classes(c, &[(1, terms(70_000, 0, 70_000, 0), true)]);
    let ask = |handled| PqzReceivedRequest {
        accept_token_key_exposure: None,
        signer: signer(&w.seed, 0),
        chain: "local".into(),
        token: TOKEN.into(),
        key_version: 1,
        handled,
        payers: 0,
    };
    // the payment above was sent and followed by its transaction; the reads below are asked of state alone
    c.lock().unwrap().requests.clear();
    let read = || async {
        let v = w.s.confidential().pqz_tax_received(ask(0)).await.unwrap();
        assert_eq!((v.key_version, v.handled, v.complete), (1, 1, true));
        let v = v.received;
        assert_eq!(v.len(), 1);
        v[0].clone()
    };
    let got = read().await;
    let landed = got.landing.clone();
    let words = &landed.terms;
    assert_eq!(
        (words.id, words.rate_min_ppm, words.rate_max_ppm),
        (1, 100_000, 100_000)
    );
    assert_eq!((words.mode, words.retired), (Some(1), false));
    let rest = (landed.min_amt, landed.fee_rate_min_ppm, landed.fee_floor);
    assert_eq!((rest, landed.fee.as_str()), ((40, 0, 0), "0"));
    assert_eq!((got.block, got.from.clone()), (0x10, Some(hx(&ua(1)))));
    assert_eq!(got.entry_ref, hx(entry.as_slice()));
    let tx = |r: &String| r.contains("eth_getTransaction") || r.contains("eth_getLogs");
    assert!(!c.lock().unwrap().requests.iter().any(tx));
    let i = invoice();
    assert_eq!(got.reference, i.reference);
    let m = w.s.confidential();
    let opened = Some(TaxOpened {
        net: 100,
        tax: None,
    });
    let m = m.pqz_tax_seller_match(got, i, opened).await.unwrap();
    assert!(m.paid, "{:?}", m.differences);
    // a landing in the version after it has that version's words; a number with no row is no answer, never the words in force
    entry_is(3, 0, 0);
    let later = read().await.landing;
    assert_eq!((later.terms.rate_min_ppm, later.min_amt), (70_000, 0));
    entry_is(4, 0, 0);
    answer(c, TOKEN, class_at(4), row(0, 0));
    assert!(w.s.confidential().pqz_tax_received(ask(0)).await.is_err());
    entry_is(2, 3, 0);
    // the public fee is the statement's figure, in shielded units, whatever a unit is worth: the scale stands beside it
    let scale = |n: u64| answer(c, TOKEN, shieldScaleCall {}, (n,).abi_encode());
    scale(1_000_000_000_000);
    entry_of(2, 3, 0, 7);
    let scaled = read().await;
    let shown = (scaled.landing.fee.as_str(), scaled.shield_scale.as_str());
    assert_eq!(shown, ("7", "1000000000000"));
    scale(1);
    entry_is(2, 3, 0);
    // a blob that is not its record's is no answer, never a payment passed over
    let set_code = |b: &[u8]| {
        let mut c = c.lock().unwrap();
        c.code.insert(hx(at.as_slice()), hx(b));
    };
    set_code(&blob[..14].concat());
    assert!(w.s.confidential().pqz_tax_received(ask(0)).await.is_err());
    set_code(&blob.concat());
    // more than one call answers: the next one goes on from where the last one stopped, and no payment comes twice
    slots(70);
    let api = w.s.confidential();
    let page = |n| api.pqz_tax_received(ask(n));
    let (first, rest) = (page(0).await.unwrap(), page(64).await.unwrap());
    let blocks: Vec<u64> = [first.received, rest.received]
        .concat()
        .iter()
        .map(|x| x.block)
        .collect();
    assert_eq!(blocks, (0x10..0x10 + 70).collect::<Vec<_>>());
    assert_eq!((first.handled, first.complete), (64, false));
    assert_eq!((rest.handled, rest.complete), (70, true));
    assert_eq!(code(page(71).await), "Argument");

    // a payout of the pool: the class's words stand in its blob and the numbers of its record are 0, so no row is asked for; the
    // public fee is its spend's
    let mut paid = view;
    paid[11] = word(1);
    answer(c, TOKEN, taxedBlobCall { blob: at }, paid.concat());
    let terms = [
        &80_000u32.to_be_bytes()[..],
        &2u64.to_be_bytes(),
        &90_000u32.to_be_bytes(),
        &3u64.to_be_bytes(),
        &60u64.to_be_bytes(),
        &[0; 12],
    ];
    let nf = [0x4e; 64];
    let kv = [1u64.to_be_bytes(); 2].concat();
    let tail = [&[0; 32][..], &kv, &nf, &[2, 2]].concat();
    let [head, envelope] = [&blob[..8], &blob[8..10]].map(|x| x.concat());
    set_code(&[head, terms.concat(), envelope, tail].concat());
    // `salt ‖ fee ‖ …` after the first word of `scaas.pqz.pool`'s `spends`, slot 129
    let mut spends = [0u8; 32];
    spends.copy_from_slice(&unhex(
        "0x997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a885100",
    ));
    let spend = map(&scaas_ua::keccak256(&nf), &add(&spends, 129));
    let mut w1 = [0u8; 32];
    (w1[15], w1[31]) = (9, 3);
    put(c, TOKEN, &add(&spend, 1), &w1);
    slots(1);
    c.lock().unwrap().requests.clear();
    let got = read().await;
    assert_eq!((got.from, got.reference), (None, invoice().reference));
    let l = got.landing;
    let class = (l.terms.id, l.terms.rate_min_ppm, l.terms.floor);
    assert_eq!(class, (1, 80_000, 2));
    assert_eq!((l.terms.rate_max_ppm, l.terms.cap), (90_000, 3));
    let rest = (l.min_amt, l.fee_rate_min_ppm, l.fee_floor);
    assert_eq!((rest, l.fee.as_str()), ((60, 0, 0), "9"));
    let rows = [
        hx(&confTaxClassAtCall::SELECTOR),
        hx(&confMinAmtAtCall::SELECTOR),
        hx(&taxedEntryCall::SELECTOR),
    ];
    let asked = |r: &String| rows.iter().any(|s| r.contains(s.as_str()));
    assert!(!c.lock().unwrap().requests.iter().any(asked));
}

/// The seller's read feeds a decryption (CLI-RPC-0006): a discovered node alone may not serve it, a named one may.
#[tokio::test(flavor = "multi_thread")]
async fn tax_received_not_from_a_discovered_node_alone() {
    use scaas_rpc::{Class, Policy};
    for (class, served) in [(Class::Named, true), (Class::Discovered, false)] {
        let w = world(1, class, Policy::Failover).await;
        let r = PqzReceivedRequest {
            accept_token_key_exposure: None,
            signer: signer(&w.seed, 0),
            chain: "local".into(),
            token: TOKEN.into(),
            key_version: 1,
            handled: 1,
            payers: 0,
        };
        let got = w.s.confidential().pqz_tax_received(r).await;
        assert_eq!(got.is_ok(), served, "{class:?}");
    }
}

/// CLI-SDK-0002: what a log line would show of a payment and of what its seller opened is their name.
#[test]
fn tax_debug_shows_no_amount_and_no_reference() {
    let p = payment("seed", "a");
    let offer = InvoiceOffer {
        classes: vec![],
        untaxed: true,
        price: Some("70000".into()),
        price_fixed: true,
        signed: false,
        retired: vec![],
    };
    let compared = TaxSellerMatch {
        paid: false,
        differences: vec![],
        pay_id: "p".into(),
        invoice_pay_id: None,
        net: Some(7),
        invoice_net: Some(7),
        tax_class: 1,
        terms: TaxClassView {
            id: 1,
            retired: false,
            mode: Some(1),
            rate_min_ppm: 0,
            floor: 0,
            rate_max_ppm: 0,
            cap: 0,
        },
        tax: TaxKnown::Opened { tax: 5 },
        invoice_tax: Some(5),
    };
    let shown = [
        format!("{p:?}"),
        format!("{:?}", p.pay),
        format!("{:?}", p.reference),
        format!("{:?}", fee(3, "5").unwrap()),
        format!("{:?}", TaxOpened { net: 7, tax: None }),
        format!("{:?}", invoice()),
        format!("{:?}", invoice().reference.unwrap()),
        format!("{offer:?}"),
        format!("{:?}", compared.tax),
        format!("{compared:?}"),
    ];
    let names = [
        "PqzTaxPayment",
        "PqzTaxPay",
        "PqzTaxReference",
        "PqzHiddenFee",
        "TaxOpened",
        "TaxInvoice",
        "InvoiceReference",
        "InvoiceOffer",
        "TaxKnown",
        "TaxSellerMatch",
    ];
    assert_eq!(shown, names);
}
