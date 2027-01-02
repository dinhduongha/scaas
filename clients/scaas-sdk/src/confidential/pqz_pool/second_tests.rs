// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payouts with the payer's second auditor in a wallet's scan (SAU-0036, SAU-0038) over the scripted pool: kinds 4 and 5 of a
//! nullifier, events 7 to 9, followed from the pages alone; every reader asks the same. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use super::audit::{PqzAnonAuditAmount, PqzAnonAuditRequest};
use super::fixture::vectors;
use super::owed::PqzAnonOwedBy;
use super::pages::abi::{poolSecondAuditorSpendsCall, poolSpendsCall, SecondAuditorRecord};
use super::pages::{
    el, seconded, seconds, step_a, El, EVENTS, KIND_SECOND_MERGED, KIND_SECOND_STEP_A,
};
use super::scan::{PqzAnonAmount, PqzAnonNotes, PqzAnonOwes};
use super::world::fake_chain::CHAIN_ID;
use super::world::{Served as Node, *};
use crate::confidential::pqz_audit::{PqzAuditLeg, PqzAuditPaid, PqzAuditTax};
use crate::confidential::pqz_received::abi::TaxedBlobView;
use crate::text::hex;
use crate::vault::MemoryStore;
use crate::SdkError;
use alloy::primitives::Address;
use alloy::sol_types::SolCall;
use scaas_ua::facade::pqz::{
    AuditorRead, BuildRead, HiddenFee, KeyCache, KeyRecord, PartyRead, PayReference, Served,
    TaxPayment, TermsRead, TokenKeyClass, PQZL_SPLIT_ID,
};
use scaas_ua::facade::pqz_ffi;
use scaas_ua::facade::pqz_pack::{pack, PKP, VP};
use scaas_ua::facade::pqz_pool::{
    PqzPoolDomain, PqzPoolPayoutKeys, PqzPoolPayoutOp, PqzPoolRules, PqzPoolSender,
    PqzPoolStepARecord, PqzPoolStepASecond, PqzPoolTaxConfirmed, PqzPoolTaxDeposits,
    PqzPoolTaxFeasible, PqzPoolTaxLanded, PqzPoolTaxPay,
};
use scaas_ua::pqz3k::Scope;
use scaas_ua::tax::{StatedTax, TaxClass, TaxWords};
use serde_json::json;

// built by `ua-rs`'s own prover, stored as its tests store it
#[path = "../../../../ua-rs/tests/support/pool_second.rs"]
mod stored;

/// The second auditor, whose key the fake registry has as everyone's.
const C: [u8; 32] = [0x7d; 32];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
fn value(n: u64) -> PqzAnonAmount {
    PqzAnonAmount::Value {
        amount: n.to_string(),
    }
}
/// The one note's live value, its spend's amount and what that owes.
fn paid(n: &PqzAnonNotes) -> (PqzAnonAmount, PqzAnonAmount, Option<PqzAnonOwes>) {
    let n = one(n);
    let s = &n.spends[0];
    assert!(s.hidden && s.tax.is_none());
    (n.live_value.clone(), s.amount.clone(), s.owes)
}
/// The requests of one read, those of one unit in no order.
fn sorted(w: &World) -> Vec<String> {
    let mut l = w.asked();
    l.sort();
    l
}

/// The payee of a note of 1,000 pays 300 of it by a step A with C: the world, the spend's key and its nullifier.
async fn stepped() -> (World, [u8; 32], String) {
    let mut w = World::payee(false).await;
    w.keyed(1);
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    let key = w.named(C);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    (w, key, nf)
}
fn landed(w: &mut World, key: [u8; 32], nf: &str) {
    let nf = El::from_slice(&crate::text::unhex(nf).unwrap());
    w.second_step_b(key, &nf);
    w.land();
}

/// The two pages of the spend log as the contract returns them, every nullifier kind and event of a payout with a second auditor
/// beside a built step A's (`PqzPoolSecondAuditorPages.t.sol`): what this SDK takes each position for.
#[test]
fn the_contracts_pages_hold_the_kinds_and_events_followed_here() {
    let v = vectors("pqz-pool/spends-second-auditor.json");
    let mut seen = vec![];
    for t in v["tokens"].as_array().unwrap() {
        let page = |k: &str| crate::text::unhex(t[k].as_str().unwrap()).unwrap();
        let log = poolSpendsCall::abi_decode_returns(&page("poolSpends")).unwrap();
        let with =
            poolSecondAuditorSpendsCall::abi_decode_returns(&page("poolSecondAuditorSpends"))
                .unwrap();
        let want = t["spends"].as_array().unwrap();
        assert_eq!([log.spendCount, with.spendCount], [want.len() as u64; 2]);
        assert_eq!([log.spends.len(), with.records.len()], [want.len(); 2]);
        for ((s, r), want) in log.spends.iter().zip(&with.records).zip(want) {
            let (event, kind) = (s.spendEvent, s.nullifier.kind);
            assert_eq!(
                json!([event, kind, r.stepA.consumed]),
                json!([want["event"], want["kind"], want["consumed"]])
            );
            assert!(event <= EVENTS);
            assert_eq!(seconded(s), event > 6, "{event}");
            assert_eq!(seconds(s), event > 7, "the payout's own landing: {event}");
            assert_eq!(step_a(s), kind != KIND_SECOND_MERGED, "{event}");
            // the page beside the log holds the step A made with a second auditor, and it alone
            let c = if kind == KIND_SECOND_STEP_A {
                t["secondAuditorUA"].as_str().unwrap().to_owned()
            } else {
                hex(&[0; 32])
            };
            assert_eq!(hex(r.secondAuditorUA.as_slice()), c, "{event}");
            seen.push((event, kind));
        }
    }
    let all = [(3, 3), (7, 4), (8, 4), (7, 4), (10, 4), (7, 4), (9, 5)];
    assert_eq!(seen, all);
}

/// Step A, then step B: the same install and one restored from its words between the steps and after them see the same note, and the step
/// B still owed is refused by name, for this release builds none with C.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_a_with_c_is_followed_to_its_step_b() {
    let (mut w, key, nf) = stepped().await;
    let owes = (value(686), value(300), Some(PqzAnonOwes::StepB));
    assert_eq!(paid(&w.notes().await), owes);
    assert_eq!(paid(&w.restored(PAYEE).await), owes);
    let by = PqzAnonOwedBy::Own {
        account: hex(&[0xaa; 20]),
        linked: true,
        fee_recipient: Some(hex(&OTHER)),
    };
    let c = w.sdk.confidential();
    let r = c.pqz_anon_withdraw_owed(w.r.clone(), nf.clone(), by, 100);
    assert_eq!(code(r.await), "PoolReleaseUnsupported");
    landed(&mut w, key, &nf);
    let done = (value(686), value(300), None);
    assert_eq!(paid(&w.scan().await), done);
    assert_eq!(paid(&w.notes().await), done, "as kept");
    assert_eq!(paid(&w.restored(PAYEE).await), done);
}

/// The merged payout with C: its amount by encrypting it again to its three readers, by a wallet that kept nothing too. The control has no
/// C, and a payout whose C is another reads as nobody's: the line waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_merged_payout_with_c_is_read_from_its_blob() {
    for (c, audited) in [(None, false), (Some(C), false), (Some(C), true)] {
        let mut w = World::owner(false).await;
        w.keyed(1);
        if audited {
            w.audited([0x7e; 32], None);
        }
        let own = wallet(OWNER);
        let me = own.pqz_pool_spend(OWNER_UA).unwrap();
        let a = w.sim.public(1_000);
        w.merged_to(&a, 300, &me, c);
        w.land();
        let what = format!("{c:?}, audited {audited}");
        let done = (value(689), value(300), None);
        assert_eq!(paid(&w.scan().await), done, "{what}");
        assert_eq!(paid(&w.restored(OWNER).await), done, "{what}");
    }
}

/// SAU-0038's read set: the payer, who follows the spend, and a wallet it is nothing to ask the same of the node, each read once; the
/// step-A record comes with its page, never by the nullifier's own view; a page of spends without C asks for none of it.
#[tokio::test(flavor = "multi_thread")]
async fn payer_and_non_payer_make_the_same_reads_of_a_payout_with_c() {
    let (mut w, key, nf) = stepped().await;
    landed(&mut w, key, &nf);
    let blob = format!("code {}", low(payout_ptr(&key)));
    w.asked();
    traced(&w.node);
    assert_eq!(one(&w.restored(PAYEE).await).spends.len(), 1);
    let (mine, all) = (sorted(&w), traced(&w.node));
    for x in ["second steps 0+2", "second auditor", &blob] {
        assert_eq!(mine.iter().filter(|l| *l == x).count(), 1, "{x}: {mine:?}");
    }
    // both words, each of the spend's one reference
    let slots = {
        let state = w.node.s.lock().unwrap();
        let (r, _) = state.second.first_key_value().unwrap();
        super::pages::second_slots(r).map(|s| hex(&s))
    };
    let asked = |s: &str| {
        let s = s.trim_start_matches("0x").trim_start_matches('0');
        all.iter().any(|r| r.to_string().contains(s))
    };
    assert!(slots.iter().all(|s| asked(s)));
    let keyed = &scaas_ua::keccak256(b"poolStepASecondAuditor((uint256,uint256))")[..4];
    assert!(!asked(&hex(keyed)), "the keyed view names the nullifier");
    assert!(asked(&hex(&poolSpendsCall::SELECTOR)), "the control");
    assert_eq!(w.restored(OWNER).await.notes.len(), 0);
    assert_eq!(sorted(&w), mine);

    let mut w = World::payee(false).await;
    w.keyed(1);
    let a = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&a, 300);
    w.land();
    w.scan().await;
    assert!(w.asked().iter().all(|l| !l.starts_with("second")));
}

/// A node's words that contradict each other stop the read: a step A whose own page names no C, a payout whose reference is another
/// blob's, or whose words name another C than its step A's.
#[tokio::test(flavor = "multi_thread")]
async fn words_of_another_payout_are_refused() {
    let (mut w, key, nf) = stepped().await;
    landed(&mut w, key, &nf);
    type Lie = fn(&mut Node);
    let lies: [(&str, Lie); 3] = [
        ("no C", |s| {
            s.second_steps[0].secondAuditorUA = [0; 32].into()
        }),
        ("another blob", |s| {
            let (r, _) = s.second.first_entry().unwrap().into_mut();
            r.blob = Address::repeat_byte(9);
        }),
        ("another C", |s| {
            for r in &mut s.second_steps {
                r.secondAuditorUA = [0x7e; 32].into();
            }
        }),
    ];
    for (what, lie) in lies {
        let was = w.node.s.lock().unwrap().clone();
        lie(&mut w.node.s.lock().unwrap());
        let sdk = sdk_on(MemoryStore::new(), &[&w.node.url]).await;
        let got = w.by(&sdk, PAYEE).await;
        assert_eq!(code(got), "EndpointAllFailed", "{what}");
        *w.node.s.lock().unwrap() = was;
        let sdk = sdk_on(MemoryStore::new(), &[&w.node.url]).await;
        assert_eq!(code(w.by(&sdk, PAYEE).await), "ok", "{what}: the control");
    }
}

/// The token's own auditor beside C: it reads its copy of a merged payout, whoever C is.
#[tokio::test(flavor = "multi_thread")]
async fn the_token_s_auditor_reads_a_payout_with_c() {
    let (mut w, signer) = World::signing(false, 0x0131).await;
    let (ua, own) = (w.depositors.0, wallet(OWNER));
    let me = own.pqz_pool_spend(ua).unwrap();
    w.keyed(1);
    w.audited(ua, None);
    let n = w.sim.public(1_000);
    w.merged_to(&n, 300, &me, Some(C));
    w.land();
    let c = w.sdk.confidential();
    let got = c.pqz_anon_audit_scan(audit_by(signer)).await.unwrap();
    assert_eq!(got.spends[0].recipient, Some(hex(&OTHER)));
    let want = PqzAnonAuditAmount::Value {
        amount: "300".into(),
    };
    assert!(got.spends[0].amount == want);
}

/// The token's auditor and its key of the shared scope, version 1.
struct Auditor {
    ua: [u8; 32],
    pk: Vec<u8>,
    open_kem: Vec<u8>,
}
/// A token with the opening whose auditor is the signer's UA. Each reader has a PQZ key of its own, as the token holds them; the fake registry
/// serves one opening KEM key for all but the fee payee, which a payer refuses to pay under another reader's.
async fn opening() -> (World, PqzAnonAuditRequest, Auditor) {
    let (w, signer) = World::signing(false, 0x0131).await;
    let (ua, own) = (w.depositors.0, wallet(OWNER));
    let k = own
        .pqz_scoped_key(&Scope {
            account: 0,
            index: 0,
            ua,
            kind: 0x0131,
            chain_uid: token().chain_uid,
            token: None,
            version: 1,
        })
        .unwrap();
    let (pk, open_kem) = (k.pk(), k.open_kem_pk());
    w.keyed(1);
    w.audited(ua, Some(Address::ZERO));
    w.keyed_own(ua, 0x4e, &pk);
    w.node.s.lock().unwrap().open_kem = open_kem.clone();
    let psid = (low(TOKEN), hex(&crate::confidential::pqz::ns("psid")));
    let mut c = w.node.c.lock().unwrap();
    c.storage.insert(psid, hex(&PQZL_SPLIT_ID));
    drop(c);
    (w, audit_by(signer), Auditor { ua, pk, open_kem })
}
fn audit_by(signer: crate::op::KeyRef) -> PqzAnonAuditRequest {
    PqzAnonAuditRequest {
        signer,
        chain: "local".into(),
        token: low(TOKEN),
        from_block: 1,
        accept_token_key_exposure: false,
    }
}
/// The pool's rules on that token.
const OPENING: PqzPoolRules = PqzPoolRules {
    creator: false,
    association: false,
    auditor_link: true,
    withdraw_form: 2,
    auditor: true,
    opening: true,
    key_scope: 2,
    reads_agreed: true,
};

/// A merged payout with C (kind 5) on a token with the opening: the auditor reads the amount by its opening, which is checked against the
/// payee's own key, and sees whom the payer named and the reference beside it.
#[tokio::test(flavor = "multi_thread")]
async fn the_auditor_reads_a_merged_payout_with_c_by_its_opening() {
    let (mut w, r, a) = opening().await;
    let (own, other) = (wallet(OWNER), wallet(PAYEE));
    let me = own.pqz_pool_spend(a.ua).unwrap();
    let of_c = other.pqz_key_version(0, 0, 1).unwrap().pk();
    w.keyed_own(C, 0x4d, &of_c);
    w.one_step();
    let n = w.sim.public(1_000);
    let (salt, nf) = (w.sim.salt(), w.sim.nf(&me, &n));
    w.sim
        .spend_with(&me, &n, 300, How::Merged, Change::Kept, salt, None);
    let key = w.named(C);
    let (one, kem) = (hex(&1u64.to_be_bytes()), hex(&a.open_kem));
    let to = json!({"recipient": hex(&OTHER), "keyVersion": one, "salt": hex(&salt),
        "pqzKey": hex(&other.pqz_key(0, 0).unwrap().pk()), "openKem": kem,
        "auditor": hex(&a.ua), "auditorKeyVersion": one, "auditorKey": hex(&a.pk), "auditorOpenKem": kem,
        "secondAuditor": hex(&C), "secondAuditorKeyVersion": one, "secondAuditorKey": hex(&of_c),
        "secondAuditorOpenKem": kem});
    let to = PqzPoolPayoutKeys::read(&to).unwrap();
    let p = me
        .vectors_payout(&token(), PqzPoolPayoutOp::Withdraw, &nf, &to, 300)
        .unwrap();
    // the payee's, the auditor's, C's
    assert_eq!((p.auditor_at, p.second_at), (Some(1), Some(2)));
    let mut main = [&[0][..], &salt, &pack(&p.enc.u[..]).unwrap()].concat();
    for v in &p.enc.vs {
        main.extend(pack(&v[..]).unwrap());
    }
    main.extend(OTHER);
    main.extend([0; PKP + VP]);
    for o in [p.opening_to, p.opening_auditor, p.opening_second] {
        main.extend(o.unwrap());
    }
    main.extend([0; 32]);
    let nf = el(&digest(&nf));
    let nf = json!({"w0": hex(&nf[..32]), "w1": hex(&nf[32..])});
    main.extend(stored::Landed::end(&nf, &[1; 3]));
    let parts = stored::Parts {
        at: (CHAIN_ID, token().chain_uid, token().token),
        rules: &OPENING,
        slot2: PQZL_SPLIT_ID,
        payee: OTHER,
        second_auditor: C,
        pay_id: w.second[&key].1,
        auditor: (a.ua, 1),
        salt,
    };
    let l = stored::Landed::of(&parts, &nf, 1, 4, (main, None));
    w.put_second(key, &l);
    w.land();
    let got = w.sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
    let s = &got.spends[0];
    let want = PqzAnonAuditAmount::Value {
        amount: "300".into(),
    };
    assert!(s.amount == want);
    assert_eq!((s.kind, &s.recipient), (5, &Some(hex(&OTHER))));
    assert_eq!(s.second_auditor, Some(hex(&C)));
    assert_eq!(s.second_reads, Some(true));
    assert_eq!(s.pay_id, Some(hex(&parts.pay_id)));
}

/// A taxed payout with C and a hidden fee (event 10) on a token with the opening: each of its three legs, each to its own account, by the
/// auditor's two openings, the payment's and the fee's; what the payer named too.
#[tokio::test(flavor = "multi_thread")]
async fn the_auditor_reads_every_leg_of_a_taxed_payout_with_c() {
    let (mut w, r, a) = opening().await;
    let (key, l) = taxed_step_b(&mut w, Some(&a));
    w.taxed_second(key, &l);
    w.land();
    let got = w.sdk.confidential().pqz_anon_audit_scan(r).await.unwrap();
    let s = &got.spends[0];
    let leg = |ua: &[u8; 32], n: u64| PqzAuditLeg {
        to: PqzAuditPaid::Account { ua: hex(ua) },
        amount: Some(n.to_string()),
        recipient_reads: Some(true),
    };
    let want = PqzAnonAuditAmount::Taxed {
        legs: vec![leg(&OTHER, 300), leg(&TAX, 30), leg(&FEE, 4)],
        tax: PqzAuditTax {
            tax_class: 1,
            payee: hex(&OTHER),
            tax_account: hex(&TAX),
            fee_payee: Some(hex(&FEE)),
            pay_id: hex(&l.pay_id),
            reference: None,
        },
    };
    assert!(s.amount == want);
    assert_eq!((s.kind, &s.recipient), (4, &Some(hex(&OTHER))));
    assert_eq!(s.second_auditor, Some(hex(&C)));
    assert_eq!(s.second_reads, Some(true));
    assert_eq!(s.pay_id, Some(hex(&l.pay_id)));
}

/// The tax account and the fee payee of the taxed payouts.
const TAX: [u8; 32] = [0x7a; 32];
const FEE: [u8; 32] = [0x7b; 32];

/// The payee of a note of 1,000 pays 300 and the tax of 30 to [`OTHER`] with C, by a step A and the taxed step B as the token stores it. `a`: on
/// the token of [`opening`], with a hidden fee of 4 beside.
fn taxed_step_b(w: &mut World, a: Option<&Auditor>) -> ([u8; 32], stored::Landed) {
    let fee = a.map(|_| 4);
    let n = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&n, 330 + fee.unwrap_or(0));
    if fee.is_some() {
        // a payment has one fee: the hidden one or step B's
        w.sim.spends.last_mut().unwrap().fee_b = 0;
    }
    let key = w.named(C);
    let own = wallet(PAYEE);
    let me = own.pqz_pool_spend(PAYEE_UA).unwrap();
    let (l, nf) = (w.sim.spends.last().unwrap(), w.sim.nf(&me, &n));
    let after = PqzPoolTaxLanded {
        record: PqzPoolStepARecord {
            nullifier: nf,
            salt: l.salt,
            cw: l.cw,
            w_memo: l.w_memo,
            recipient: OTHER,
        },
        fee_b: l.fee_b,
        auditor_epoch: 0,
        second_auditor: Some(PqzPoolStepASecond {
            ua: C,
            pay_id: w.second[&key].1,
        }),
    };
    let rules = match a {
        Some(_) => OPENING,
        None => PqzPoolRules {
            auditor_link: false,
            auditor: false,
            opening: false,
            key_scope: 1,
            ..OPENING
        },
    };
    // no two readers of one payment have one key
    let pk = own.pqz_key(0, 0).unwrap().pk().to_vec();
    let owner = wallet(OWNER);
    let of_tax = owner.pqz_key(0, 0).unwrap().pk().to_vec();
    let of_fee = owner.pqz_key_version(0, 0, 1).unwrap().pk().to_vec();
    let of_c = own.pqz_key_version(0, 0, 1).unwrap().pk().to_vec();
    w.keyed_own(TAX, 0x4c, &of_tax);
    w.keyed_own(C, 0x4d, &of_c);
    w.keyed_own(FEE, 0x4f, &of_fee);
    let kem_of_fee = pqz_ffi::opening::open_kem_pk(&[0x4f; 96]).to_vec();
    w.node.s.lock().unwrap().open_kem_apart = vec![(FEE, kem_of_fee.clone())];
    let party = |ua, at: u8, pk: &[u8]| PartyRead {
        ua,
        record: Some(KeyRecord {
            kind: 0x0131,
            version: 1,
            ptr: [at; 20],
            pop_hash: [0; 32],
            proven: true,
        }),
        key: Some(pk.to_vec()),
        proof: None,
        open_kem: a.map(|a| match ua == FEE {
            true => kem_of_fee.clone(),
            false => a.open_kem.clone(),
        }),
    };
    let words = TaxWords {
        rate_lo: 100_000,
        floor: 0,
        rate_hi: 100_000,
        cap: 0,
    };
    let (t, at) = (token(), (CHAIN_ID, token().chain_uid, token().token));
    let read = BuildRead {
        served: Served::NamedOrDefault,
        chain_uid: t.chain_uid,
        registry: REG.into_array(),
        token: t.token,
        class: a.map_or(TokenKeyClass::Registry, |_| TokenKeyClass::OffchainShared),
        tax_account: Some(TAX),
        auditor: Some(a.map_or(AuditorRead::Off, |a| AuditorRead::Required {
            ua: a.ua,
            epoch: 0,
        })),
        terms: Some(TermsRead {
            classes: vec![TaxClass {
                id: 1,
                retired: false,
                words,
            }],
            min_amt: 0,
            fee_rate_lo: 0,
            fee_floor: 0,
        }),
        parties: [
            party(OTHER, 0x4b, &pk),
            party(TAX, 0x4c, &of_tax),
            party(C, 0x4d, &of_c),
            party(FEE, 0x4f, &of_fee),
        ]
        .into_iter()
        .chain(a.map(|a| party(a.ua, 0x4e, &a.pk)))
        .collect(),
        payment_kem: vec![],
    };
    let pay_id = w.second[&key].1;
    let payment = TaxPayment {
        payee: OTHER,
        net: 300,
        tax: 30,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: fee.map(|n| HiddenFee {
            payee: FEE,
            amount: n.into(),
        }),
        audited: a.is_some(),
        reference: PayReference::HandedOver { pay_id },
    };
    let deposits = PqzPoolTaxDeposits {
        step_a_fees: 11,
        admitted: (0..10).map(|n| (n, None)).collect(),
        own_ended: vec![],
        foreign_ragequits: 0,
    };
    let q = PqzPoolTaxPay {
        read: &read,
        pay: &payment,
        second_auditor: Some(C),
        sender: PqzPoolSender {
            relayer: [0xa2; 20],
            fee_recipient: [0xa2; 32],
            valid_until_block: 900,
        },
        bundle: None,
        quote: fee,
        paid: &[],
        deposits: Some(&deposits),
    };
    let domain = PqzPoolDomain {
        contract: t.token,
        chain_id: at.0,
        chain_uid: t.chain_uid,
    };
    let cache = &mut KeyCache::default();
    let p = me
        .prepare_tax_step_b(&t, &domain, &rules, &after, 11, None, &q, cache)
        .unwrap();
    let yes = PqzPoolTaxConfirmed {
        shown: p.shown().clone(),
        one_deposit: !matches!(p.shown().feasible, PqzPoolTaxFeasible::Of(_)),
    };
    let b = me.prove_tax_step_b(&p, &after, &yes).unwrap();
    let l = stored::Landed::taxed(
        &b,
        &stored::Parts {
            at,
            rules: &rules,
            slot2: match a {
                Some(_) => PQZL_SPLIT_ID,
                None => pqz_ffi::stmt::PQZL_ID,
            },
            payee: OTHER,
            second_auditor: C,
            pay_id,
            auditor: a.map_or(([0; 32], 0), |a| (a.ua, 1)),
            salt: [0; 16],
        },
    );
    (key, l)
}

/// The taxed step B with C (event 10): a payment of 300 and its tax of 30 is read back by the wallet's own seed from the entry's words
/// alone, by the same reads whoever asks; with another C's words it is no payment of this wallet's, and never its amounts.
#[tokio::test(flavor = "multi_thread")]
async fn a_taxed_payout_with_c_is_read_back() {
    let mut w = World::payee(false).await;
    w.keyed(1);
    let (key, l) = taxed_step_b(&mut w, None);
    w.taxed_second(key, &l);
    w.land();
    let got = w.restored(PAYEE).await;
    let s = one(&got).spends[0].clone();
    let tax = s.tax.expect("its own payment");
    assert_eq!((s.amount, s.owes), (value(330), None));
    assert_eq!((tax.payee, tax.tax_account), (hex(&OTHER), hex(&TAX)));
    assert_eq!(
        (tax.amounts.net, tax.amounts.tax),
        ("300".into(), "30".into())
    );
    assert_eq!((tax.pay_id, tax.fee_payee), (hex(&l.pay_id), None));

    w.asked();
    w.restored(PAYEE).await;
    let mine = sorted(&w);
    for x in ["second auditor", "second auditor's taxed entry"] {
        assert_eq!(mine.iter().filter(|l| *l == x).count(), 1, "{x}: {mine:?}");
    }
    assert_eq!(w.restored(OWNER).await.notes.len(), 0);
    assert_eq!(sorted(&w), mine, "a wallet it is nothing to");

    // the words name another C: the seed took C's UA, so nothing here is this wallet's payment
    const OTHER_C: [u8; 32] = [0x7e; 32];
    let [slot, _] = super::pages::second_slots(&l.entry_ref);
    let at = (low(TOKEN), hex(&slot));
    w.node.c.lock().unwrap().storage.insert(at, hex(&OTHER_C));
    {
        let mut s = w.node.s.lock().unwrap();
        for r in &mut s.second_steps {
            r.secondAuditorUA = OTHER_C.into();
        }
        let (r, _) = s.second.get_mut(&l.entry_ref).unwrap();
        r.secondAuditorUA = OTHER_C.into();
    }
    let got = w.restored(PAYEE).await;
    assert!(one(&got).spends[0].tax.is_none());
}

impl World {
    /// The step A under `key` is paid out by the taxed step B `l`.
    fn taxed_second(&mut self, key: [u8; 32], l: &stored::Landed) {
        self.logged();
        self.put_second(key, l);
        self.spends.push((key, 10));
    }
    /// The blobs and words of the payout `l` under `key`, as the token answers them.
    fn put_second(&self, key: [u8; 32], l: &stored::Landed) {
        let (blob, two) = (payout_ptr(&key), Address::repeat_byte(0xb2));
        let mut c = self.node.c.lock().unwrap();
        c.code.insert(low(blob), hex(&l.main));
        if let Some(o) = &l.other {
            c.code.insert(low(two), hex(o));
        }
        let slots = super::pages::second_slots(&l.entry_ref);
        for (slot, w) in slots.into_iter().zip([l.second_auditor, l.meta]) {
            c.storage.insert((low(TOKEN), hex(&slot)), hex(&w));
        }
        drop(c);
        let view = l.record.map(|r| TaxedBlobView {
            part: r.part,
            opening: r.opening,
            auditorOn: r.auditor_on,
            feeLeg: r.fee_leg,
            envelope0: r.envelope0,
            envelope1: r.envelope1,
            sealedRef: r.sealed_ref,
            taxClass: r.tax_class,
            auditorEpoch: r.auditor_epoch,
            auditorUA: r.auditor_ua.into(),
            other: r.other.into(),
            pool: r.pool,
            feeShared: r.fee_shared,
            ..Default::default()
        });
        // the meta word's legs and form
        let meta = u128::from_be_bytes(l.meta[16..].try_into().unwrap());
        let of = SecondAuditorRecord {
            secondAuditorUA: l.second_auditor.into(),
            stateCopy: l.auditor.is_some(),
            pool: true,
            legs: (meta >> 66) as u8,
            form: (meta >> 74) as u8,
            payId: l.pay_id.into(),
            keyVersion: 1,
            blob,
            split: l.split,
            other: if l.other.is_some() {
                two
            } else {
                Address::ZERO
            },
            ..Default::default()
        };
        let mut s = self.node.s.lock().unwrap();
        s.second.insert(l.entry_ref, (of, view));
    }
}
