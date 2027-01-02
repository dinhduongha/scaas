// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The second auditor of a PQZ payment from a balance (SAU-0070) against the fake chain: the review and its word, what is refused
//! before a proof, the job, and the figures a chain without a measured row does not have. The account here (key 1) is the one of
//! `tax_world.rs`; the second auditor is key 5. Landings are the contract suites'.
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

use alloy::primitives::{B256, U256};
use alloy::sol_types::SolValue;
use pqz_world::*;
use scaas_sdk::confidential::{
    PqzHiddenFee, PqzLeg, PqzSecondAuditor, PqzSecondReview, PqzTaxPayment, PqzTaxReview,
    PqzTransferMulti,
};
use scaas_sdk::op::{KeyRef, Prepared, SubmitPath};
use scaas_sdk::tax::fit::TaxFitOffer;
use scaas_sdk::SdkError;
use serde_json::{json, Value};
use std::sync::Arc;
use tax_world::*;

alloy::sol! {
    function secondAuditorBothMaxPayees() external view returns (uint256);
}

const ENTRY: &str = "mtxConfidentialTransferSecondAuditor";
/// The second auditor's key.
const C: u32 = 5;

fn gas(variant: &str, regular: u64, state: u64) -> scaas_sdk::GasBase {
    scaas_sdk::GasBase {
        variant: Some(variant.into()),
        entry: ENTRY.into(),
        kind: "pqz".into(),
        fresh: true,
        gas: regular + state,
        regular: Some(regular),
        ..tx_row()
    }
}

/// Every form of the transfer with a row of one test figure, no part of an account's state with one, on a token whose view says `cap`.
async fn world_of(cap: u64, regular: u64) -> World {
    world_on(cap, regular, None).await
}

/// [`world_of`] on a chain of the fee model `l1`.
async fn world_on(cap: u64, regular: u64, l1: Option<scaas_sdk::L1Fee>) -> World {
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        p.l1_fee = l1;
        for m in [1, 2, 4, 8] {
            for a in ["audited", "no-copy"] {
                for form in ["inline", "commit"] {
                    let mut g = gas(&format!("legs-{m}.{a}.{form}"), regular, 1_000_000);
                    g.per_byte = None;
                    p.gas.base.push(g);
                }
            }
        }
        for part in ["credit", "materialised", "epoch", "log", "version"] {
            let mut g = gas("", 0, 0);
            (g.variant, g.per_byte) = (None, None);
            (g.entry, g.kind) = ("mtxConfidentialPayWithTax".into(), format!("pqz.{part}"));
            p.gas.base.push(g);
        }
        p.gas.verify = vec![verify_row(KIND)];
        // a signed call is then no longer than its quote took it
        if l1.is_some() {
            p.gas.verify[0].sig_bytes = 6_000;
        }
    })
    .await;
    w.all(|c| {
        for i in [1].into_iter().chain(5..14) {
            set_party(c, &ua(i), KIND, i, 1);
        }
        let max = U256::from(cap).abi_encode();
        answer(c, TOKEN, secondAuditorBothMaxPayeesCall {}, max);
    });
    w
}

/// `amounts` to the keys 0, 6, 7, … with the second auditor `c`.
fn transfer(w: &World, amounts: &[u64], c: &W) -> PqzTransferMulti {
    let to = [0u32, 6, 7, 8, 9, 10, 11, 12];
    let leg = |(a, i): (&u64, &u32)| PqzLeg {
        to_ua: hx(&ua(*i)),
        amount: a.to_string(),
    };
    PqzTransferMulti {
        signer: signer(&w.seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        legs: amounts.iter().zip(&to).map(leg).collect(),
        decoys: 0,
        decoy_fee: "0".into(),
        valid_until_block: 1000,
        envelope: env(),
        rebuilds: None,
        accept_token_key_exposure: None,
        second_auditor: Some(PqzSecondAuditor {
            ua: hx(c),
            pay_id: None,
            confirm: None,
        }),
    }
}

async fn review(w: &World, r: &PqzTransferMulti) -> Result<PqzSecondReview, SdkError> {
    let c = w.s.confidential();
    c.pqz_transfer_second_auditor_review(r.clone(), false).await
}

/// `r` with the word of its review.
async fn confirmed(w: &World, r: &PqzTransferMulti) -> PqzTransferMulti {
    let word = review(w, r).await.unwrap().confirm;
    let mut r = r.clone();
    r.second_auditor.as_mut().unwrap().confirm = Some(word);
    r
}

async fn build(w: &World, r: &PqzTransferMulti) -> Result<Arc<Prepared>, SdkError> {
    w.s.confidential()
        .prepare_pqz_transfer_multi(r.clone())
        .await
}

fn line(s: &PqzSecondReview, k: &str) -> Option<String> {
    let f = s.fields.iter().find(|f| f.name == k);
    f.map(|f| f.value.clone())
}

/// The job a gateway is given for `p` (SAU-0072): it names C and carries the copies beside the proof, as the node builds its call from
/// these fields alone. What it has of C.
async fn relayed(w: &World, p: Arc<Prepared>) -> Value {
    job(w, p, 0).await.1["args"]["second"].clone()
}

/// `p` sent to its gateway, its job the one after `before` others: its operation here, and the job's.
async fn job(w: &World, p: Arc<Prepared>, before: usize) -> (String, Value) {
    let (o, entry) = (w.s.op(), p.entry());
    let q = o.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    let id = o.submit(p, q).await.unwrap();
    for _ in 0..1_200 {
        if let Some(b) = w.nodes[0].lock().unwrap().bodies.get(before) {
            let b: Value = serde_json::from_str(b).unwrap();
            let op = &b["op"];
            assert_eq!(op["entry"], entry);
            assert!(op["args"]["proof"].as_str().unwrap().len() > 100);
            let second = &op["args"]["second"];
            assert_eq!(second["secondAuditorUA"], hx(&ua(C)));
            assert_eq!(second["secondAuditorKeyVersion"], "1");
            return (id, op.clone());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no job");
}

/// `p`'s transaction in hex, sent by the payer itself.
async fn own(w: &World, p: Arc<Prepared>) -> String {
    let o = w.s.op();
    let payer = KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let q = o.quote(p.clone(), SubmitPath::SelfRelay { payer });
    o.submit(p, q.await.unwrap()).await.unwrap();
    first_sent(w).await
}

/// The first transaction the node received.
async fn first_sent(w: &World) -> String {
    for _ in 0..1_200 {
        if let Some(t) = w.nodes[0].lock().unwrap().sent.first() {
            return t.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("nothing was sent");
}

/// docs/clients/scaas-sdk.md#linea-local-quote: on a chain whose fees follow the signed call a payment with a second auditor is priced at
/// its own length, and is not sent one wei above what was confirmed: the new quote waits, and sends it once it is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_cost_above_the_confirmed_one_is_asked_again() {
    for at_it in [true, false] {
        let w = world_on(4, 3_000_000, Some(scaas_sdk::L1Fee::Linea)).await;
        w.all(|c| c.lock().unwrap().extra_data = fake_chain::linea_header());
        let r = confirmed(&w, &transfer(&w, &[60], &ua(C))).await;
        let p = build(&w, &r).await.unwrap();
        let payer = KeyRef::Native {
            seed: w.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        let o = w.s.op();
        let q = o.quote(p.clone(), SubmitPath::SelfRelay { payer });
        let mut q = q.await.unwrap();
        let shown: u128 = q.max_priority_fee_per_gas.parse().unwrap();
        let fee = 90_000_000u128;
        w.all(|c| c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee)));
        let cost = u128::from(q.gas_limit) * fee;
        q.max_cost = (cost - u128::from(!at_it)).to_string();
        // the row's state gas beside the regular one
        let whole = q.regular_gas + 1_000_000;
        let id = o.submit(p, q).await.unwrap();
        let refusal = o.refusal(id.clone()).await.unwrap();
        assert_eq!(refusal.as_deref(), (!at_it).then_some("QuoteRaised"));
        if !at_it {
            assert!(w.nodes[0].lock().unwrap().sent.is_empty());
            let new = o.raised_quote(id.clone()).await.unwrap().unwrap();
            assert_eq!(new.max_cost, cost.to_string());
            o.resend(id, new).await.unwrap();
        }
        let tx = first_sent(&w).await;
        assert!(holds(&tx, &ua(C)));
        // the quote's own fee is no less than the chain's for a call of the sent length
        let sent = (tx.len() / 2) as u64 - 200;
        let least = fake_chain::linea_priority(sent, whole);
        assert!(shown >= least, "{shown} under {least}, {sent} bytes");
    }
}

/// Whether the call `tx` holds the word `w`.
fn holds(tx: &str, w: &W) -> bool {
    tx.contains(hx(w).trim_start_matches("0x"))
}

/// The review says who reads what and under which key, the payment is built only with its word, its call is the entry's with
/// both auditors' words; a payment of one and of two payees, with and without the
/// token's auditor.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_is_shown_built_and_sent() {
    for (amounts, both, by_gateway) in [
        (&[60u64][..], true, false),
        (&[60, 40][..], false, false),
        (&[60][..], true, true),
        (&[60, 40][..], false, true),
    ] {
        let w = world_of(4, 3_000_000).await;
        if both {
            w.all(|c| set_auditor(c, &ua(4), 1));
        }
        let mut r = transfer(&w, amounts, &ua(C));
        r.second_auditor.as_mut().unwrap().pay_id = Some(hx(&[7; 32]));
        let s = review(&w, &r).await.unwrap();
        for (k, v) in [
            ("secondAuditor.ua", hx(&ua(C))),
            ("secondAuditor.keyVersion", "1".into()),
            ("secondAuditor.key", "its registry key".into()),
            ("secondAuditor.payId", hx(&[7; 32])),
            ("request.to[0]", hx(&ua(0))),
            ("request.amount[0]", "60".into()),
            ("auditor", if both { "include" } else { "omit" }.into()),
        ] {
            assert_eq!(line(&s, k), Some(v), "{k}");
        }
        let reads = line(&s, "secondAuditor.reads").unwrap();
        assert_eq!(reads.contains("EVERY payee"), amounts.len() > 1, "{reads}");
        assert!(line(&s, "secondAuditor.public").is_some());
        // a registry key is never exposed to a verifier: no such line
        assert_eq!(line(&s, "secondAuditor.exposure"), None);
        assert_eq!(code(build(&w, &r).await), "ConfirmationMissing", "no word");
        r.second_auditor.as_mut().unwrap().confirm = Some(s.confirm.clone());
        // another payment under the word of this one
        let mut other = r.clone();
        other.legs[0].amount = "61".into();
        assert_eq!(code(build(&w, &other).await), "ConfirmationMissing");
        let p = build(&w, &r).await.unwrap();
        assert_eq!(p.entry(), ENTRY);
        assert_eq!(shown(&p, "secondAuditor.ua"), Some(hx(&ua(C))));
        if by_gateway {
            let second = relayed(&w, p).await;
            assert_eq!(second["payId"], hx(&[7; 32]));
            let copies = second["vSecondAuditor"].as_array().unwrap();
            assert_eq!(copies.len(), amounts.len());
            assert!(copies.iter().all(|c| c.as_str().unwrap().len() > 100));
            let auditor = if both { ua(4) } else { [0; 32] };
            assert_eq!(second["auditorUA"], hx(&auditor));
            continue;
        }
        let tx = own(&w, p).await;
        assert!(holds(&tx, &ua(C)) && holds(&tx, &[7; 32]));
        assert_eq!(holds(&tx, &ua(4)), both, "the token's auditor");
    }
}

/// Each refusal of SAU-0070's table that the read decides, by the token's own name, before the word of the review is given: beside the
/// control that the same payment is shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_is_refused_by_the_tokens_names() {
    let w = world_of(4, 3_000_000).await;
    w.all(|c| set_auditor(c, &ua(4), 1));
    let refused = |r: PqzTransferMulti| {
        let w = &w;
        async move { code(review(w, &r).await) }
    };
    let good = transfer(&w, &[60], &ua(C));
    assert_eq!(refused(good.clone()).await, "Ok", "control");
    for (who, want) in [
        ([0; 32], "SecondAuditorRequired"),
        (ua(1), "SecondAuditorAsParty"),
        (ua(0), "SecondAuditorAsParty"),
        (ua(4), "SecondAuditorAsParty"),
    ] {
        assert_eq!(refused(transfer(&w, &[60], &who)).await, want);
    }
    // three payees: no proof of that many
    assert_eq!(
        refused(transfer(&w, &[1, 2, 3], &ua(C))).await,
        "OpUnsupported"
    );
    // one payee pays no decoy fee
    let mut r = good.clone();
    r.decoy_fee = "1".into();
    assert_eq!(refused(r).await, "Argument");
    // a token of the other proof system
    let psid = scaas_ua::facade::pqz::pqz_set().pqzh_id.unwrap();
    let was = {
        let c = w.nodes[0].lock().unwrap();
        c.storage[&(TOKEN.to_string(), hx(&add(&root(), 2)))].clone()
    };
    w.all(|c| put(c, TOKEN, &add(&root(), 2), &psid));
    assert_eq!(refused(good.clone()).await, "OpUnsupported");
    w.all(|c| put(c, TOKEN, &add(&root(), 2), &unhex(&was).try_into().unwrap()));
    assert_eq!(refused(good).await, "Ok", "control");
}

/// SAU-0027: without the key the token's class reads, the refusal says whose and which registration is missing; one the registry did not
/// check is none on a token that checks the proofs itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_key_is_named_with_its_registration() {
    let w = world_of(4, 3_000_000).await;
    let r = transfer(&w, &[60], &ua(C));
    let at = pqzKeyOfCall {
        ua: B256::from(ua(C)),
    };
    for proven in [false, true] {
        let ptr = [if proven { 0u8 } else { 0xa5 }; 20];
        let key = (
            1u64,
            alloy::primitives::Address::from(ptr),
            B256::ZERO,
            proven,
        );
        w.all(|c| answer(c, REGISTRY, at.clone(), key.abi_encode()));
        match review(&w, &r).await.err() {
            Some(SdkError::SecondAuditorKeyMissing(k)) => {
                assert_eq!(k.ua, hx(&ua(C)));
                assert_eq!(k.registration, "its PQZ key in the registry");
            }
            e => panic!("proven {proven}: {e:?}"),
        }
    }
    w.all(|c| set_party(c, &ua(C), KIND, C, 1));
    assert!(review(&w, &r).await.is_ok(), "control");
}

/// The registry has no PQZ key of `who`.
fn unregistered(w: &World, who: &W) {
    let at = pqzKeyOfCall {
        ua: B256::from(*who),
    };
    let none = (0u64, alloy::primitives::Address::ZERO, B256::ZERO, false);
    w.all(|c| answer(c, REGISTRY, at.clone(), none.abi_encode()));
}

/// The receivers of `PqzSecondAuditorAuth` and `PqzTaxSecondAuditorAuth` (`receiver_tests.rs`, "proved"): one without a key is refused by
/// name with the review's own word given, so before the proof and the signature that word allows: each payee of a transfer to one and to two, the
/// seller, the tax account and the hidden fee's payee. Control: the same payment is built while all of them are registered.
#[tokio::test(flavor = "multi_thread")]
async fn an_unregistered_receiver_is_refused_before_the_proof() {
    for (amounts, who) in [(&[60u64][..], 0), (&[60, 40][..], 0), (&[60, 40][..], 6)] {
        let w = world_of(4, 3_000_000).await;
        let r = confirmed(&w, &transfer(&w, amounts, &ua(C))).await;
        assert_eq!(code(build(&w, &r).await), "Ok", "control");
        unregistered(&w, &ua(who));
        assert_eq!(code(review(&w, &r).await), "ReceiverUnregistered", "{who}");
        assert_eq!(code(build(&w, &r).await), "ReceiverUnregistered", "{who}");
    }
    for who in [None, Some(0), Some(2), Some(3)] {
        let pay = |w: &World| PqzTaxPayment {
            hidden_fee: Some(PqzHiddenFee {
                payee: hx(&ua(3)),
                amount: "3".into(),
            }),
            ..taxed(w, "a")
        };
        // the word of the same payment where all have their keys: the first read of a payment is kept
        let w = taxed_world(|_| Some(3_000_000)).await;
        let mut r = pay(&w);
        let s = taxed_review(&w, &r).await.unwrap().second.unwrap();
        r.second_auditor.as_mut().unwrap().confirm = Some(s.confirm);
        let Some(who) = who else {
            assert_eq!(code(taxed_build(&w, &r).await), "Ok", "control");
            continue;
        };
        let w = taxed_world(|_| Some(3_000_000)).await;
        unregistered(&w, &ua(who));
        r.signer = pay(&w).signer;
        for got in [
            code(taxed_review(&w, &r).await),
            code(taxed_build(&w, &r).await),
        ] {
            assert_eq!(got, "ReceiverUnregistered", "{who}");
        }
    }
}

/// The line's one generation has the PQZ keys of `uas`, which a transfer draws its decoys from.
fn listed(w: &World, uas: &[W]) {
    let sel = |sig: &str| fake_chain::keccak_hex(sig.as_bytes())[..10].to_string();
    let n = uas.len();
    let list: String = uas.iter().map(|u| hx(u)[2..].to_owned()).collect();
    w.all(|c| {
        for (f, v) in [
            ("predecessor()", format!("{:064x}", 0)),
            ("kindEnabled(uint16)", format!("{:064x}", 1)),
            ("uaCount(uint16)", format!("{n:064x}")),
            (
                "uaPage(uint16,uint256,uint256)",
                format!("{:064x}{n:064x}{list}", 32),
            ),
        ] {
            let mut c = c.lock().unwrap();
            let (to, f) = (REGISTRY.to_string(), sel(f));
            c.answers.retain(|a| (&a.0, &a.1) != (&to, &f));
            c.answers.push((to, f, format!("0x{v}")));
        }
    });
}

/// The UAs of a job's legs, in their order.
fn legs(job: &Value) -> Vec<String> {
    let l = job["args"]["args"]["legs"].as_array().unwrap();
    l.iter()
        .map(|l| l["ua"].as_str().unwrap().to_owned())
        .collect()
}

/// SAU-0004 with CTR-UA-0029: the second auditor is no decoy of the payment that names it, though the line lists its key. The payment built
/// again after a refusal has the earlier attempt's legs in their order, the same second auditor and its own word; one that was drawn as a
/// decoy then is no second auditor of it now.
#[tokio::test(flavor = "multi_thread")]
async fn decoys_and_a_rebuild_keep_the_second_auditor_apart() {
    let w = world_of(4, 3_000_000).await;
    let of = |decoys, rebuilds: Option<&String>, c: u32| {
        let mut r = transfer(&w, &[60], &ua(c));
        (r.decoys, r.rebuilds) = (decoys, rebuilds.cloned());
        r
    };
    // nobody else to draw: it is no candidate, and the draw ends as over an empty list
    let mut got = vec![];
    for uas in [&[][..], &[ua(C)][..]] {
        listed(&w, uas);
        let r = confirmed(&w, &of(1, None, C)).await;
        got.push(code(build(&w, &r).await));
    }
    assert_eq!(got[1], got[0]);
    assert_ne!(got[0], "Ok");

    listed(&w, &[ua(C), ua(6), ua(7), ua(8)]);
    w.all(|c| {
        let mut c = c.lock().unwrap();
        c.gw = fake_chain::Gw::Refuse;
        let why = "execution reverted: AuditorNotListed(bytes32)";
        c.gw_refusal = (422, json!({"code": "SIMULATION_REVERT", "detail": why}));
    });
    let r = confirmed(&w, &of(3, None, C)).await;
    let (id, first) = job(&w, build(&w, &r).await.unwrap(), 0).await;
    let mut all = legs(&first);
    all.sort();
    let mut want = [0, 6, 7, 8].map(|i| hx(&ua(i)));
    want.sort();
    assert_eq!(all, want);
    let o = w.s.op();
    for _ in 0..200 {
        if o.refusal(id.clone()).await.unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let again = of(3, Some(&id), C);
    assert_eq!(code(build(&w, &again).await), "ConfirmationMissing");
    let again = confirmed(&w, &again).await;
    let mut other = again.clone();
    other.second_auditor.as_mut().unwrap().pay_id = Some(hx(&[7; 32]));
    assert_eq!(code(review(&w, &other).await), "LaneCommitted", "reference");
    let drawn = confirmed(&w, &of(3, Some(&id), 6)).await;
    assert_eq!(code(build(&w, &drawn).await), "PreparedStale", "a decoy");
    let p = build(&w, &again).await.unwrap();
    let (_, second) = job(&w, p, 1).await;
    assert_eq!(legs(&second), legs(&first));
}

/// SAU-0070: the record mode is a line of the review and a part of its word, whether the call or the token chose it, and so is the batch: the
/// word of the inline payment does not build the compact one, nor the reverse. Each is made in the mode that was shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_word_is_of_one_record_mode_and_batch() {
    for (by_call, token) in [(false, 0u8), (true, 0), (false, 1)] {
        let w = world_of(4, 3_000_000).await;
        w.all(|c| {
            let mut slot = slot0(c);
            slot[32 - 20 - 1] = token;
            put(c, TOKEN, &root(), &slot);
        });
        let cf = w.s.confidential();
        let shown = async |compact| {
            let r = transfer(&w, &[60], &ua(C));
            let s = cf.pqz_transfer_second_auditor_review(r, compact);
            s.await.unwrap()
        };
        let made = async |word: &PqzSecondReview, compact: bool, batch: &str| {
            let mut r = transfer(&w, &[60], &ua(C));
            r.batch = batch.into();
            r.second_auditor.as_mut().unwrap().confirm = Some(word.confirm.clone());
            match compact {
                true => cf.prepare_pqz_transfer_multi_compact(r).await,
                false => cf.prepare_pqz_transfer_multi(r).await,
            }
        };
        let (s, hash) = (shown(by_call).await, by_call || token == 1);
        let mode = line(&s, "payment.recordMode").unwrap();
        let want = if hash { "compact: " } else { "inline: " };
        assert!(mode.starts_with(want), "{mode}");
        assert_eq!(line(&s, "payment.batch").as_deref(), Some("0"));
        let other = made(&s, by_call, "1").await;
        assert_eq!(code(other), "ConfirmationMissing", "another batch");
        if token == 0 {
            let other = made(&s, !by_call, "0").await;
            assert_eq!(code(other), "ConfirmationMissing", "compact {by_call}");
        }
        let p = made(&s, by_call, "0").await.unwrap();
        let second = relayed(&w, p).await;
        assert_eq!(second["recordMode"], if hash { 0 } else { 1 });
    }
}

/// SAU-0022: with both auditors the token's own view decides how many payees one payment takes; the second auditor alone has no cap.
#[tokio::test(flavor = "multi_thread")]
async fn the_payee_cap_is_the_tokens_view() {
    for (cap, both, m, want) in [
        (4, true, 8, Some((8, 4))),
        (4, true, 4, None),
        (4, false, 8, None),
        (8, true, 8, None),
    ] {
        let w = world_of(cap, 3_000_000).await;
        if both {
            w.all(|c| set_auditor(c, &ua(4), 1));
        }
        let amounts: Vec<u64> = (1..=m).collect();
        let r = transfer(&w, &amounts, &ua(C));
        match (review(&w, &r).await, want) {
            (Ok(_), None) => {}
            (Err(SdkError::SecondAuditorPayeesOverCap(o)), Some(of)) => {
                assert_eq!((o.payees, o.cap), of);
            }
            (r, _) => panic!("{cap} {both} {m}: {:?}", r.err()),
        }
    }
}

/// A chain without a measured row of the form has no figure (`GasUnquoted`), another form's or another number of payees' is none; one
/// whose limit the payment is over says so with its figures, and a chain with room takes the same payment.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_without_a_row_has_no_figure() {
    let one = |keep: &'static str| async move {
        let named = scaas_rpc::Class::Named;
        world_with(1, named, scaas_rpc::Policy::Failover, |p| {
            p.gas.base.push(scaas_sdk::GasBase {
                per_byte: None,
                ..gas(keep, 3_000_000, 1_000_000)
            });
            p.gas.verify = vec![verify_row(KIND)];
        })
        .await
    };
    for (row, want) in [
        ("legs-2.no-copy.inline", "GasUnquoted"),
        ("legs-1.audited.inline", "GasUnquoted"),
        ("legs-1.no-copy.commit", "GasUnquoted"),
    ] {
        let w = one(row).await;
        w.all(|c| {
            set_party(c, &ua(C), KIND, C, 1);
            answer(
                c,
                TOKEN,
                secondAuditorBothMaxPayeesCall {},
                U256::from(4).abi_encode(),
            );
        });
        let r = transfer(&w, &[60], &ua(C));
        assert_eq!(code(review(&w, &r).await), want, "{row}");
    }
    let over = world_of(4, 40_000_000).await;
    let r = transfer(&over, &[60], &ua(C));
    match review(&over, &r).await.err() {
        Some(SdkError::TxExceedsChainLimit(f)) => {
            assert!(f.regular_gas > 40_000_000, "{f:?}");
            assert_eq!(f.regular_cap, Some(1 << 24));
            assert!(f.fits.is_empty(), "no form is offered: {f:?}");
        }
        e => panic!("{e:?}"),
    }
    let room = world_of(4, 3_000_000).await;
    let r = transfer(&room, &[60], &ua(C));
    assert!(review(&room, &r).await.is_ok(), "control");
}

/// A chain on the SDK's reference table whose limits are above every form here, its holder's two checks run in software; the token's view says
/// `cap`.
async fn measured(cap: u64) -> World {
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        p.gas = Default::default();
        p.gas_opt_in = vec!["reference".into()];
        p.tx_gas_cap = Some(1 << 27);
    })
    .await;
    w.all(|c| {
        c.lock().unwrap().block_gas_limit = 200_000_000;
        for i in [1].into_iter().chain(5..14) {
            set_party(c, &ua(i), KIND, i, 1);
        }
        let max = U256::from(cap).abi_encode();
        answer(c, TOKEN, secondAuditorBothMaxPayeesCall {}, max);
    });
    w
}

/// The reference table's measured rows price every form of the transfer, inline and compact, and of the taxed payment; the one form nobody
/// measured, eight payees with both auditors, is `GasUnquoted` on a token whose view would take it.
#[tokio::test(flavor = "multi_thread")]
async fn every_measured_form_is_quoted() {
    let c = |w: &World| w.s.confidential();
    for both in [false, true] {
        let w = measured(8).await;
        if both {
            w.all(|c| set_auditor(c, &ua(4), 1));
        }
        for m in [1, 2, 4, 8u64] {
            let amounts: Vec<u64> = (1..=m).collect();
            let want = if both && m == 8 { "GasUnquoted" } else { "Ok" };
            for compact in [false, true] {
                let r = transfer(&w, &amounts, &ua(C));
                let got = c(&w).pqz_transfer_second_auditor_review(r, compact).await;
                assert_eq!(code(got), want, "{m} payees, both {both}, {compact}");
            }
        }
        let hidden = PqzTaxPayment {
            hidden_fee: Some(PqzHiddenFee {
                payee: hx(&ua(3)),
                amount: "3".into(),
            }),
            ..taxed(&w, "b")
        };
        // each payment its own id: a kept tax read serves the review that asked for it
        for r in [taxed(&w, "a"), hidden] {
            assert_eq!(code(taxed_review(&w, &r).await), "Ok", "both {both}");
        }
    }
}

/// A token whose verdicts are its verifier's: refused by one name until the request of a payment with a second auditor is built; the same
/// payment without one is not.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_token_is_refused_by_name() {
    let w = world_of(4, 3_000_000).await;
    w.all(own_key_token);
    let mut r = transfer(&w, &[60], &ua(C));
    assert_eq!(code(review(&w, &r).await), "TokenKeyExposureNotAccepted");
    r.accept_token_key_exposure = accepted(TOKEN);
    assert_eq!(code(review(&w, &r).await), "PoolReleaseUnsupported");
    // one that takes its proofs by their hash as well
    w.all(hash_token);
    assert_eq!(code(review(&w, &r).await), "PoolReleaseUnsupported");
    r.second_auditor = None;
    assert_ne!(
        code(build(&w, &r).await),
        "PoolReleaseUnsupported",
        "control"
    );
}

/// SAU-0030: a token with the opening takes one payee, and says so before anything else of the payment is looked at.
#[tokio::test(flavor = "multi_thread")]
async fn several_payees_on_an_opening_token_are_refused_first() {
    let w = world_of(4, 3_000_000).await;
    w.all(|c| opening_token(c, true));
    let r = transfer(&w, &[60, 40], &[9; 32]);
    assert_eq!(code(review(&w, &r).await), "OpUnsupported");
    let r = transfer(&w, &[60], &[9; 32]);
    assert_eq!(
        code(review(&w, &r).await),
        "PoolReleaseUnsupported",
        "control"
    );
}

/// A public fee is in the review by its amount and its payee; nothing of the payment is in a log line.
#[tokio::test(flavor = "multi_thread")]
async fn the_public_fee_is_shown_and_nothing_is_logged() {
    let w = world_of(4, 3_000_000).await;
    let mut r = transfer(&w, &[60], &ua(C));
    assert_eq!(line(&review(&w, &r).await.unwrap(), "warning.fee"), None);
    r.envelope.mode = 1;
    r.envelope.fee = "3".into();
    r.envelope.relayer = Some(format!("0x{}", "ab".repeat(20)));
    r.envelope.fee_recipient = Some(format!("0x{}", "cd".repeat(20)));
    let s = review(&w, &r).await.unwrap();
    let said = line(&s, "warning.fee").unwrap();
    assert!(said.contains("3 to 0xcdcd"), "{said}");
    let r = confirmed(&w, &r).await;
    let all = format!("{r:?} {:?} {s:?}", r.second_auditor);
    for hidden in [&hx(&ua(C))[2..], &s.confirm[2..], "60"] {
        assert!(!all.contains(hidden), "{hidden} in {all}");
    }
}

const TAXED: &str = "mtxConfidentialPayWithTaxSecondAuditor";

/// The taxed payment's forms with C, by `figure` of the form's kind (`S`, `F`, `A`; the public fee apart), beside parts of no cost.
async fn taxed_world(figure: fn(&str) -> Option<u64>) -> World {
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        let mut push = |kind: String, regular| {
            p.gas.base.push(scaas_sdk::GasBase {
                variant: None,
                entry: TAXED.into(),
                kind,
                per_byte: None,
                ..gas("", regular, 0)
            });
        };
        for form in ["pqz.000", "pqz.001", "pqz.010", "pqz.011"] {
            if let Some(f) = figure(form) {
                push(form.into(), f);
            }
        }
        for part in [
            "credit",
            "materialised",
            "epoch",
            "log",
            "version",
            "memo",
            "envelope",
        ] {
            push(format!("pqz.{part}"), 0);
        }
        p.gas.verify = vec![verify_row(KIND)];
    })
    .await;
    w.all(|c| set_party(c, &ua(C), KIND, C, 1));
    w
}

fn taxed(w: &World, id: &str) -> PqzTaxPayment {
    PqzTaxPayment {
        second_auditor: Some(PqzSecondAuditor {
            ua: hx(&ua(C)),
            pay_id: None,
            confirm: None,
        }),
        ..w.pay(id)
    }
}

async fn taxed_review(w: &World, r: &PqzTaxPayment) -> Result<PqzTaxReview, SdkError> {
    w.s.confidential().pqz_tax_fit(r.clone()).await
}

async fn taxed_build(w: &World, r: &PqzTaxPayment) -> Result<Arc<Prepared>, SdkError> {
    let c = w.s.confidential();
    c.prepare_pqz_tax_payment(r.clone()).await
}

/// The taxed payment: shown with what C reads of it, built with that word alone, its call the entry's with C's words; its reference is the
/// payment's own, and C's is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_payment_is_shown_built_and_sent() {
    for (both, by_gateway) in [(false, false), (true, false), (false, true)] {
        let w = taxed_world(|_| Some(3_000_000)).await;
        if both {
            w.all(|c| set_auditor(c, &ua(4), 1));
        }
        let mut r = taxed(&w, "a");
        let mut named = r.clone();
        named.second_auditor.as_mut().unwrap().pay_id = Some(hx(&[7; 32]));
        assert_eq!(code(taxed_review(&w, &named).await), "Argument");
        let s = taxed_review(&w, &r).await.unwrap();
        assert_eq!(s.fit, None);
        let s = s.second.unwrap();
        for (k, v) in [
            ("secondAuditor.ua", hx(&ua(C))),
            ("payment.net", "100".into()),
            ("payment.tax", "10".into()),
            ("auditor", if both { "include" } else { "omit" }.into()),
            ("payment.batch", "0".into()),
        ] {
            assert_eq!(line(&s, k), Some(v), "{k}");
        }
        let mode = line(&s, "payment.recordMode").unwrap();
        assert!(mode.starts_with("inline: "), "{mode}");
        let reads = line(&s, "secondAuditor.reads").unwrap();
        assert!(reads.contains("of the tax and of a hidden fee it has no copy"));
        assert_eq!(line(&s, "secondAuditor.payId"), None, "the payment's own");
        assert!(s.fields.iter().all(|f| f.name != "reference.salt"));
        assert_eq!(code(taxed_build(&w, &r).await), "ConfirmationMissing");
        r.second_auditor.as_mut().unwrap().confirm = Some(s.confirm);
        // on another batch, and of a token whose every record is a hash: each another payment than the one shown
        let other = PqzTaxPayment {
            batch: "1".into(),
            ..r.clone()
        };
        assert_eq!(code(taxed_build(&w, &other).await), "ConfirmationMissing");
        let set = |v: u8| {
            w.all(|c| {
                let mut slot = slot0(c);
                slot[32 - 20 - 1] = v;
                put(c, TOKEN, &root(), &slot);
            })
        };
        set(1);
        assert_eq!(code(taxed_build(&w, &r).await), "ConfirmationMissing");
        set(0);
        let p = taxed_build(&w, &r).await.unwrap();
        assert_eq!(p.entry(), TAXED);
        assert_eq!(shown(&p, "secondAuditor.ua"), Some(hx(&ua(C))));
        if by_gateway {
            let second = relayed(&w, p).await;
            assert!(second["vNetSecondAuditor"].as_str().unwrap().len() > 100);
            continue;
        }
        let tx = own(&w, p).await;
        assert!(holds(&tx, &ua(C)));
        assert_eq!(holds(&tx, &ua(4)), both, "the token's auditor");
    }
}

/// Another second auditor than the kept read's is a new read, and a party of the payment is none: the payee, its tax account, the payer,
/// the token's auditor where it has its copy.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_payment_refuses_a_party() {
    for (i, want) in [
        (0, "SecondAuditorAsParty"),
        (1, "SecondAuditorAsParty"),
        (2, "SecondAuditorAsParty"),
        (4, "SecondAuditorAsParty"),
        (C, "Ok"),
    ] {
        let w = taxed_world(|_| Some(3_000_000)).await;
        w.all(|c| {
            set_auditor(c, &ua(4), 1);
            set_party(c, &ua(1), KIND, 1, 1);
        });
        let mut r = taxed(&w, "a");
        r.second_auditor.as_mut().unwrap().ua = hx(&ua(i));
        assert_eq!(code(taxed_review(&w, &r).await), want, "{i}");
    }
}

/// The hidden fee's three cases (SAU-0070, the anchor `fee-fit`), each before anything is drawn: it fits; only the public one does, with
/// both figures, and that one is built when it is asked for, its review saying that the fee is public; neither does.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_fee_that_does_not_fit_is_never_replaced() {
    let hidden = |w: &World| PqzTaxPayment {
        hidden_fee: Some(PqzHiddenFee {
            payee: hx(&ua(3)),
            amount: "3".into(),
        }),
        ..taxed(w, "a")
    };
    let public = |w: &World| {
        let mut r = taxed(w, "a");
        r.envelope.mode = 1;
        r.envelope.fee = "3".into();
        r.envelope.fee_recipient = Some(format!("0x{}", "cd".repeat(20)));
        r
    };
    let w = taxed_world(|_| Some(3_000_000)).await;
    let s = taxed_review(&w, &hidden(&w)).await.unwrap().second.unwrap();
    assert_eq!(line(&s, "payment.hiddenFee"), Some("3".into()));
    assert_eq!(line(&s, "warning.fee"), None, "it is hidden");

    let w = taxed_world(|k| {
        Some(if k == "pqz.010" {
            40_000_000
        } else {
            3_000_000
        })
    })
    .await;
    match taxed_review(&w, &hidden(&w)).await.err() {
        Some(SdkError::HiddenFeeUnfit(f)) => {
            assert!(f.hidden.regular_gas > 40_000_000, "{f:?}");
            assert_eq!(f.hidden.fits, [TaxFitOffer::WithoutHiddenFee]);
            assert!(f.public_regular_gas < 1 << 24, "{f:?}");
        }
        e => panic!("{e:?}"),
    }
    let s = taxed_review(&w, &public(&w)).await.unwrap().second.unwrap();
    assert!(line(&s, "warning.fee").unwrap().contains("PUBLIC"));

    let w = taxed_world(|_| Some(40_000_000)).await;
    let s = taxed_review(&w, &hidden(&w)).await.unwrap();
    assert!(s.fit.unwrap().fits.is_empty());
    assert_eq!(s.second, None, "nothing to confirm");
}

/// A chain without the row of the form says so, and no row of the payment without a second auditor stands in.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_form_without_a_row_has_no_figure() {
    let w = taxed_world(|k| (k != "pqz.000").then_some(3_000_000)).await;
    assert_eq!(code(taxed_review(&w, &taxed(&w, "a")).await), "GasUnquoted");
    let w = taxed_world(|_| Some(3_000_000)).await;
    assert_eq!(
        code(taxed_review(&w, &taxed(&w, "a")).await),
        "Ok",
        "control"
    );
}
