// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An untaxed payout of the PQZ pool with a second auditor over the scripted pool of the scan's tests: the review and its word, the merged
//! payout, the two steps, and every refusal before a proof. The taxed one is in `tax_pay_tests.rs`. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::VERIFIER;
use super::super::ops::Ends;
use super::super::owed::{PqzAnonOwed, PqzAnonOwedBy};
use super::super::spend::{PqzAnonCarrier, PqzAnonPayout, PqzAnonWithdraw};
use super::super::withdraw::nullifier_key;
use super::super::world::*;
use crate::confidential::pqz_second::{PqzSecondAuditor, PqzSecondReview};
use crate::confidential::AnonPayee;
use crate::op::tests::committed::{configure, Shelf};
use crate::op::{hex, unhex, Prepared, ReviewField};
use crate::{GasRows, SdkError};
use alloy::primitives::Address;
use serde_json::{json, Value};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

pub(in super::super) const SECOND: [u8; 32] = [0xc5; 32];
/// The reference the scripted pool's records of a step A with a second auditor have.
const REF: [u8; 32] = [0x1d; 32];
const LANE: [u8; 20] = [0xaa; 20];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

/// `g` with a row of the payout with a second auditor for each of the same payout without one, at `regular` gas, in place of any it has.
pub(in super::super) fn with_second(mut g: GasRows, regular: u64) -> GasRows {
    let entries = [
        "mtxPoolWithdrawHidden",
        "mtxPoolWithdrawStepA",
        "mtxPoolWithdrawStepB",
        "mtxPoolPayWithTax",
    ];
    g.base.retain(|b| !b.entry.ends_with("SecondAuditor"));
    let rows = g.base.iter().filter(|b| entries.contains(&&*b.entry));
    let twins = rows.cloned().map(|mut b| {
        b.entry += "SecondAuditor";
        // a form's row, not one of a part it has
        if b.kind == "pqz" || b.kind.starts_with("pqz.0") {
            (b.gas, b.regular) = (regular, Some(regular));
        }
        b
    });
    let twins: Vec<_> = twins.collect();
    g.base.extend(twins);
    g
}

/// The rows of the SDK's reference table, without those of the entry `but`.
pub(in super::super) fn measured(but: &str) -> GasRows {
    let t = crate::op::gas::reference_file();
    let mut g = crate::GasTable::parse_own(t).unwrap().rows;
    g.base.retain(|b| b.entry != but);
    g
}

impl World {
    /// The registry has a key of its own as [`SECOND`]'s, and the chain's rows are `gas`.
    pub(in super::super) async fn with_second(&mut self, gas: GasRows) {
        let pk = wallet(OWNER).pqz_key_version(0, 1, 1).unwrap().pk();
        self.keyed_own(SECOND, 0x5c, &pk);
        if self.node.s.lock().unwrap().keyed.is_none() {
            self.keyed(1);
        }
        self.over_at(&[], gas).await;
    }
    pub(in super::super) fn to_second(
        &self,
        note: (super::super::scan::PqzAnonNoteId, u32),
    ) -> PqzAnonWithdraw {
        PqzAnonWithdraw {
            scan: self.r.clone(),
            note: note.0,
            position: note.1,
            payout: PqzAnonPayout::Hidden {
                request: payout_request(),
            },
            amount: "300".into(),
            by: PqzAnonCarrier::Own {
                account: hex(&LANE),
                linked: true,
                // what a payout in two steps leaves to its step B
                fee_b: (self.node.s.lock().unwrap().form == 2).then(|| "0".into()),
                fee_l: None,
            },
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 100,
            second_auditor: Some(PqzSecondAuditor {
                ua: hex(&SECOND),
                pay_id: Some(hex(&REF)),
                confirm: None,
            }),
        }
    }
    pub(in super::super) async fn told_of(
        &self,
        r: &PqzAnonWithdraw,
    ) -> Result<PqzSecondReview, SdkError> {
        let c = self.sdk.confidential();
        c.pqz_pool_withdraw_second_auditor_review(r.clone()).await
    }
    async fn pays_out(&self, r: PqzAnonWithdraw) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.confidential().pqz_anon_withdraw(r).await
    }
    fn made(&self) -> u32 {
        self.sdk.proofs.load(SeqCst)
    }
}

/// A received note of 400 in a pool whose hidden payout is merged, or in two steps.
async fn held(merged: bool) -> (World, (super::super::scan::PqzAnonNoteId, u32)) {
    let mut w = World::payee(false).await;
    if merged {
        w.one_step();
    }
    w.sim.paid(400, false, (1, 5));
    w.land();
    w.with_second(with_second(every_shape(&[]), 5_000_000))
        .await;
    let id = named(one(&w.scan().await));
    (w, id)
}

fn line(f: &[ReviewField], k: &str) -> Option<String> {
    f.iter().find(|f| f.name == k).map(|f| f.value.clone())
}

/// The job a gateway is given for `p` has in `k` all that the entry has there of C (SAU-0072), an integer as its decimal string.
pub(in super::super) fn job_has(p: &Prepared, k: &str) {
    fn decimal(v: &Value) -> Value {
        match v {
            Value::Object(m) => m.iter().map(|(k, v)| (k.clone(), decimal(v))).collect(),
            Value::Number(n) => n.to_string().into(),
            v => v.clone(),
        }
    }
    let b = crate::op::submit::build(p, &Value::Null, &p.t.extra).unwrap();
    let op = b.op.unwrap();
    assert_eq!(op["entry"], p.entry());
    assert!(p.t.extra[k].is_object(), "{k}");
    assert_eq!(op["args"][k], decimal(&p.t.extra[k]), "{k}");
}

fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_owned)
}

/// SAU-0005, SAU-0033, SAU-0070: a payout is shown whole before anything is proved, is built with the word of that review alone, and its
/// entry, its struct's twin and the record it ends by are those of its form.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_is_shown_then_built_with_its_word() {
    for (merged, entry, event) in [
        (true, "mtxPoolWithdrawHiddenSecondAuditor", 9),
        (false, "mtxPoolWithdrawStepASecondAuditor", 7),
    ] {
        let (w, id) = held(merged).await;
        let mut r = w.to_second(id);
        assert_eq!(code(w.pays_out(r.clone()).await), "ConfirmationMissing");
        let s = w.told_of(&r).await.unwrap();
        assert_eq!(w.made(), 0, "nothing proved before the word");
        for (k, v) in [
            ("payment.amount", Some("300".to_owned())),
            ("payment.token", Some(low(TOKEN))),
            ("secondAuditor.ua", Some(hex(&SECOND))),
            ("secondAuditor.keyVersion", Some("1".into())),
            ("secondAuditor.payId", Some(hex(&REF))),
            // no tax round on this token: one way out of the record
            ("secondAuditor.waysOut", None),
        ] {
            assert_eq!(line(&s.fields, k), v, "{k}");
        }
        for k in ["secondAuditor.cost", "secondAuditor.private"] {
            assert!(line(&s.fields, k).is_some(), "{k}");
        }
        // what binds the payer once its step A is out
        for k in ["secondAuditor.after", "secondAuditor.reference"] {
            assert_eq!(line(&s.fields, k).is_some(), !merged, "{k}");
        }
        // the word of another payment is none
        let of = |w: &str| {
            let c = r.second_auditor.clone().unwrap();
            Some(PqzSecondAuditor {
                confirm: Some(w.into()),
                ..c
            })
        };
        let other = PqzAnonWithdraw {
            amount: "299".into(),
            second_auditor: of(&s.confirm),
            ..r.clone()
        };
        assert_eq!(code(w.pays_out(other).await), "ConfirmationMissing");
        assert_eq!(w.made(), 0);
        r.second_auditor = of(&s.confirm);
        let p = w.pays_out(r).await.unwrap();
        assert_eq!((p.entry(), w.made()), (entry.into(), 1));
        let a = &p.t.extra["a"];
        assert_eq!(text(&a["secondAuditorUA"]), hex(&SECOND));
        assert_eq!(text(&a["payId"]), hex(&REF));
        assert_eq!(a.get("vSecondAuditor").is_some(), merged);
        job_has(&p, "a");
        let row = p.t.pqz_pool.get().unwrap();
        let Ends::FirstSpend { event: e, .. } = &row.ends else {
            panic!("{:?}", row.ends)
        };
        assert_eq!((*e, row.owes), (event, (!merged, false)));
        let all = p.review();
        assert_eq!(line(&all, "secondAuditor.ua"), Some(hex(&SECOND)));
    }
}

/// The word of a payout is of the note it spends and of whom its change pays: neither another note of the same value nor a change passed to
/// another payee is built by it.
#[tokio::test(flavor = "multi_thread")]
async fn a_payouts_word_is_of_its_note_and_its_change() {
    let mut w = World::owner(true).await;
    w.one_step();
    for _ in 0..2 {
        w.sim.public(400);
    }
    w.land();
    w.with_second(with_second(every_shape(&[]), 5_000_000))
        .await;
    let notes = w.scan().await.notes;
    let mut r = w.to_second(named(&notes[0]));
    let s = w.told_of(&r).await.unwrap();
    for (k, v) in [("change", "100"), ("payee", "self")] {
        assert_eq!(line(&s.fields, k).as_deref(), Some(v), "{k}");
    }
    assert!(line(&s.fields, "note").is_some());
    r.second_auditor.as_mut().unwrap().confirm = Some(s.confirm);
    let pay = AnonPayee::Request {
        request: w.request_of_the_payee(),
    };
    let c = w.sdk.confidential();
    let terms = c.pqz_anon_payee_terms("local".into(), low(TOKEN), pay.clone());
    let passed = PqzAnonWithdraw {
        confirmed: Some(terms.await.unwrap()),
        payee: Some(pay),
        ..r.clone()
    };
    let other = PqzAnonWithdraw {
        note: named(&notes[1]).0,
        position: named(&notes[1]).1,
        ..r.clone()
    };
    for (what, of) in [("another note", other), ("another payee", passed)] {
        assert_eq!(code(w.told_of(&of).await), "ok", "{what}: control");
        assert_eq!(code(w.pays_out(of).await), "ConfirmationMissing", "{what}");
    }
    assert_eq!(w.made(), 0);
    assert_eq!(code(w.pays_out(r).await), "ok", "control");
}

/// docs/clients/scaas-sdk.md#linea-local-quote: on a chain whose fees follow the signed call a payout with a second auditor is not sent one wei
/// above what was confirmed: the new quote waits, and sends it once it is confirmed. At the confirmed cost it is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_above_the_confirmed_cost_is_asked_again() {
    use crate::op::SubmitPath;
    for at_it in [true, false] {
        let (mut w, id) = held(true).await;
        {
            let mut c = w.node.c.lock().unwrap();
            (c.block_gas_limit, c.extra_data) = (1 << 27, fake_chain::linea_header());
        }
        let gas = with_second(every_shape(&[]), 5_000_000);
        let linea = |p: &mut crate::ChainProfile| p.l1_fee = Some(crate::L1Fee::Linea);
        w.over_edited(&[], gas, linea).await;
        let payer = native(&w.r.seed, 0);
        let mut r = w.to_second(id);
        let account = crate::op::quote::payer_address(&w.sdk, &payer).unwrap();
        r.by = PqzAnonCarrier::Own {
            account: hex(account.as_slice()),
            linked: true,
            fee_b: None,
            fee_l: None,
        };
        let word = w.told_of(&r).await.unwrap().confirm;
        r.second_auditor.as_mut().unwrap().confirm = Some(word);
        let p = w.pays_out(r).await.unwrap();
        let o = w.sdk.op();
        let q = o.quote(p.clone(), SubmitPath::SelfRelay { payer });
        let mut q = q.await.unwrap();
        let fee = 90_000_000u128;
        w.node.c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee));
        let cost = u128::from(q.gas_limit) * fee;
        q.max_cost = (cost - u128::from(!at_it)).to_string();
        let op = o.submit(p, q).await.unwrap();
        let refusal = o.refusal(op.clone()).await.unwrap();
        assert_eq!(refusal.as_deref(), (!at_it).then_some("QuoteRaised"));
        let sent = || w.node.c.lock().unwrap().sent.len();
        if !at_it {
            assert_eq!(sent(), 0);
            let new = o.raised_quote(op.clone()).await.unwrap().unwrap();
            assert_eq!(new.max_cost, cost.to_string());
            o.resend(op, new).await.unwrap();
        }
        for _ in 0..1_200 {
            if sent() > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(sent(), 1, "at the confirmed cost: {at_it}");
    }
}

/// SAU-0070's refusals, each by its name and before a proof, beside the control that the same payout is shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_is_refused_by_name_before_its_proof() {
    let (w, id) = held(true).await;
    let payee: Value = serde_json::from_str(&payout_request()).unwrap();
    let with = |ua: &str| {
        let mut r = w.to_second(id);
        r.second_auditor.as_mut().unwrap().ua = ua.into();
        r
    };
    let to = payee["recipient"].as_str().unwrap();
    let pk = wallet(OWNER).pqz_key_version(0, 2, 1).unwrap().pk();
    w.keyed_own(unhex(to).unwrap().try_into().unwrap(), 0x5d, &pk);
    let mut public = w.to_second(id);
    public.payout = PqzAnonPayout::Public {
        recipient: hex(&OTHER),
    };
    let none = ([0x5e; 32], Address::ZERO);
    w.node.s.lock().unwrap().keyed_apart.push(none);
    assert_eq!(code(w.told_of(&w.to_second(id)).await), "ok");
    for (what, r, e) in [
        ("a public payout", public, "SecondAuditorFormUnsupported"),
        ("no one", with(&hex(&[0; 32])), "SecondAuditorRequired"),
        ("the payee", with(to), "SecondAuditorAsParty"),
        ("no key", with(&hex(&[0x5e; 32])), "SecondAuditorKeyMissing"),
    ] {
        assert_eq!(code(w.told_of(&r).await), e, "{what}");
    }
    let mut none = w.to_second(id);
    none.second_auditor = None;
    assert_eq!(code(w.told_of(&none).await), "Argument");
    // a token whose verdicts are its verifier's: one name, until the request of such a payout is built
    w.offchain(VERIFIER);
    let r = w.told_of(&w.to_second(id)).await;
    assert_eq!(code(r), "PoolReleaseUnsupported");
    assert_eq!(w.made(), 0);
}

/// A chain without a measured row of the payout has no figure, before the first step and for what follows it; the rows of the same payout
/// without a second auditor stand in for none.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_without_a_row_has_no_figure() {
    let (mut w, id) = held(false).await;
    let all = with_second(every_shape(&[]), 5_000_000);
    assert_eq!(code(w.told_of(&w.to_second(id)).await), "ok");
    for entry in [
        "mtxPoolWithdrawStepASecondAuditor",
        "mtxPoolWithdrawStepBSecondAuditor",
    ] {
        let mut g = all.clone();
        g.base.retain(|b| b.entry != entry);
        w.over_at(&[], g).await;
        assert_eq!(code(w.told_of(&w.to_second(id)).await), "GasUnquoted");
    }
    // its step B is over the chain's cap: no step A
    let mut g = all.clone();
    for b in &mut g.base {
        if b.entry == "mtxPoolWithdrawStepBSecondAuditor" {
            (b.gas, b.regular) = (1 << 24, Some(1 << 24));
        }
    }
    w.over_at(&[], g).await;
    let r = w.told_of(&w.to_second(id)).await;
    assert_eq!(code(r), "AnonContinuationUnfit");
    assert_eq!(w.made(), 0);
}

/// The reference table's measured rows price the merged payout and both steps of the other one, below the chain's two limits; without the
/// rows of one of them the payout that needs it is `GasUnquoted`, and the others are not.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_is_quoted_by_its_measured_rows() {
    let [hidden, a, b] =
        ["Hidden", "StepA", "StepB"].map(|e| format!("mtxPoolWithdraw{e}SecondAuditor"));
    for merged in [true, false] {
        let (mut w, id) = held(merged).await;
        w.node.c.lock().unwrap().block_gas_limit = 60_000_000;
        for but in ["", &hidden, &a, &b] {
            w.over_at(&[], measured(but)).await;
            let needs = !but.is_empty() && merged == (but == hidden);
            let want = if needs { "GasUnquoted" } else { "ok" };
            let r = w.told_of(&w.to_second(id)).await;
            assert_eq!(code(r), want, "merged {merged}, without {but}");
        }
        assert_eq!(w.made(), 0);
    }
}

/// SAU-0033, SAU-0039: what a step A with a second auditor owes is the step B with the same one, its UA and the reference out of state
/// and the version of its key the head's.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_b_names_its_step_as_second_auditor() {
    let mut w = World::payee(false).await;
    w.keyed(1);
    w.with_second(with_second(every_shape(&[]), 5_000_000))
        .await;
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    w.named(SECOND);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    let by = || PqzAnonOwedBy::Own {
        account: hex(&LANE),
        linked: true,
        fee_recipient: Some(hex(&[0x7e; 32])),
    };
    let c = w.sdk.confidential();
    let o = c.pqz_anon_withdraw_owed(w.r.clone(), nf.clone(), by(), 100);
    let PqzAnonOwed::Ready { prepared: p } = o.await.unwrap() else {
        panic!("a step B")
    };
    assert_eq!(p.entry(), "mtxPoolWithdrawStepBSecondAuditor");
    let row = p.t.pqz_pool.get().unwrap();
    let key = nullifier_key(&unhex(&nf).unwrap());
    assert_eq!(row.ends, Ends::Continuation { key, event: 8 });
    let a = &p.t.extra["a"];
    assert_eq!(text(&a["secondAuditorKeyVersion"]), "1");
    assert_ne!(a["vSecondAuditor"], json!("0x"));
    job_has(&p, "a");
    let f = p.review();
    assert_eq!(line(&f, "secondAuditor.ua"), Some(hex(&SECOND)));
    assert_eq!(line(&f, "secondAuditor.payId"), Some(hex(&REF)));
    // told before its step A, and true of it alone
    for k in ["secondAuditor.cost", "secondAuditor.after"] {
        assert_eq!(line(&f, k), None, "{k}");
    }
    // a token whose verdicts are its verifier's: one name, until the request of such a payout is built
    w.offchain(VERIFIER);
    w.over_at(&[], with_second(every_shape(&[]), 5_000_000))
        .await;
    configure(
        &w.sdk,
        &Shelf::over(w.store.clone(), Some(token().pool_psid)),
    );
    w.later();
    let c = w.sdk.confidential();
    let r = c.pqz_anon_withdraw_owed(w.r.clone(), nf, by(), 100);
    assert_eq!(code(r.await), "PoolReleaseUnsupported");
}
