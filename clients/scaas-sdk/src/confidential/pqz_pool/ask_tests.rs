// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQP-0097's `pqz_signers` over the scripted pool: the caps of an entry, and the one name every call of the pool gives where an
//! `OFFCHAIN` token's verifier has no path. Every refusal beside its control. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::{world, UNTIL};
use super::super::owed::PqzAnonOwedBy;
use super::super::ragequit::PqzAnonRagequit;
use super::super::scan::PqzAnonNoteId;
use super::super::spend::{PqzAnonCarrier, PqzAnonPayout, PqzAnonWithdraw};
use super::super::world::*;
use super::*;
use crate::confidential::{PqzAnonDepositHidden, PqzAnonOwnSteps};
use crate::wallet::ops::Envelope;
use std::sync::atomic::Ordering::SeqCst;

const KIND: u16 = 0x0131;

pub(in super::super) fn verifier(b: u8) -> W {
    let mut ua = [0; 32];
    ua[12..].fill(b);
    ua
}
fn signer(ua: W, urls: &[&str]) -> PqzSignerConfig {
    PqzSignerConfig {
        ua: hex(&ua),
        endpoints: urls
            .iter()
            .map(|u| EndpointConfig {
                url: (*u).into(),
                class: scaas_rpc::Class::Named,
                label: None,
                auth: None,
            })
            .collect(),
        stores: vec![],
        sig_max: None,
        request_max_secs: None,
        valid_max_secs: None,
    }
}
fn lean(l: &[PqzSignerConfig]) -> Result<Lean, SdkError> {
    Lean::of(l, |e| crate::list(e, scaas_rpc::Policy::Failover))
}
/// The chain of `sdk` names a path for the signer `ua` alone.
pub(in super::super) fn path_to(sdk: &Sdk, ua: W) {
    let l = lean(&[signer(ua, &["http://127.0.0.1:9"])]).unwrap();
    let mut m = sdk.lean.lock().unwrap();
    m.insert("local".into(), Arc::new(l));
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

/// VS-0004, VS-0005, PQP-0098 (d): what an operator does not tell is 7,856 B, 600 s and 300 s; what it tells is taken.
#[test]
fn pqz_signers_absent_caps() {
    let (a, b) = (verifier(1), verifier(2));
    let told = PqzSignerConfig {
        sig_max: Some(8_192),
        request_max_secs: Some(120),
        valid_max_secs: Some(240),
        ..signer(b, &["https://b.example"])
    };
    let l = lean(&[signer(a, &["https://a.example"]), told]).unwrap();
    assert_eq!(l.caps[&a], (7_856, 600, 300));
    assert_eq!(l.caps[&b], (8_192, 120, 240));
    // a signer that takes 300 s leaves a time to ask it at every head, one of 240 s none (PQP-0105)
    let at = |caps: (usize, u64, u64)| times(43_201, (caps.1, caps.2), None, 180, |_| 0);
    assert!(at(l.caps[&a]).is_some());
    assert!(at(l.caps[&b]).is_none());
}

/// The call `f` in every form of a chain profile that names no path for `BY`, then with one: refused by the one name with no note tried, no
/// proof and nothing sent; by `low` with one the verifier's threshold is not reached by (PQP-0098 (d): its cap leaves no time to ask);
/// and past both. The endpoint is a closed port: a request to it would not go unseen as `VerdictRefused`.
pub(in super::super) async fn told<T>(
    (w, sdk): (&World, &Sdk),
    what: &str,
    (named, low): (&str, &str),
    f: impl AsyncFn() -> Result<T, SdkError>,
) {
    let by = verifier(0x44);
    let put = |l: Option<Lean>| {
        let mut m = sdk.lean.lock().unwrap();
        m.clear();
        m.extend(l.map(|l| ("local".to_owned(), Arc::new(l))));
    };
    // a pool with no verifier to ask never has the name
    assert_ne!(code(f().await), named, "{what}: not an OFFCHAIN token");
    w.verified(Some(by));
    let count = || (sdk.trials.load(SeqCst), sdk.proofs.load(SeqCst));
    let before = count();
    let url = &["http://127.0.0.1:9"];
    let other = signer(verifier(0x45), url);
    let short = PqzSignerConfig {
        valid_max_secs: Some(240),
        ..signer(by, url)
    };
    for (form, l, name) in [
        ("no entry", None, named),
        ("another's", Some(lean(&[other]).unwrap()), named),
        (
            "no endpoint",
            Some(lean(&[signer(by, &[])]).unwrap()),
            named,
        ),
        ("below the threshold", Some(lean(&[short]).unwrap()), low),
    ] {
        put(l);
        assert_eq!(code(f().await), name, "{what}: {form}");
        assert_eq!(count(), before, "{what}: {form}");
        assert!(w.node.c.lock().unwrap().sent.is_empty(), "{what}: {form}");
    }
    put(Some(lean(&[signer(by, url)]).unwrap()));
    let got = code(f().await);
    assert!(![named, low].contains(&got), "{what}: with a path: {got}");
    w.verified(None);
}

/// PQP-0097, PQP-0116: every call of the pool that needs a verdict.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_signers_absent_is_named() {
    let both = ("SignerPathUnconfigured", "NoFittingPath");
    let (mut w, key) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    let (note, position) = named(one(&w.scan().await));
    w.keyed(1);
    let own = own_account(&w.sdk, &w.r.seed);
    let c = w.sdk.confidential();
    // a note this wallet does not have gets the same name: the path is decided before the note is looked at
    let none = PqzAnonNoteId::Deposit { deposit_no: 77 };
    for (note, of) in [(note, "its own"), (none, "no such note")] {
        for hidden in [false, true] {
            let r = PqzAnonRagequit {
                scan: w.r.clone(),
                key: key.clone(),
                note,
                value: "400".into(),
                hidden,
                valid_blocks: 100,
                own_account: own.0.clone(),
                own_link: own.1.clone(),
            };
            let what = format!("ragequit, {of}, hidden {hidden}");
            told((&w, &w.sdk), &what, both, async || {
                c.pqz_anon_ragequit(r.clone()).await
            })
            .await;
        }
        let r = PqzAnonWithdraw {
            scan: w.r.clone(),
            note,
            position,
            payout: PqzAnonPayout::Public {
                recipient: hex(&OTHER),
            },
            amount: "400".into(),
            by: PqzAnonCarrier::Own {
                account: hex(&[0xab; 20]),
                linked: true,
                fee_b: None,
                fee_l: None,
            },
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 100,
            second_auditor: None,
        };
        told((&w, &w.sdk), &format!("withdraw, {of}"), both, async || {
            c.pqz_anon_withdraw(r.clone()).await
        })
        .await;
    }
    // its step 2 is priced
    let named = [scaas_rpc::Class::Named];
    let gas = priced(KIND, 100_000, Some(100_000));
    let (mem, urls) = (crate::vault::MemoryStore::new(), [&w.node.url[..]]);
    let sdk = sdk_priced(mem, &urls, &named, scaas_rpc::Policy::Failover, gas).await;
    let own = words_in(&sdk, OWNER).await;
    let mut key = key;
    if let crate::op::KeyRef::Ua { seed, .. } = &mut key {
        *seed = own.clone();
    }
    let c = sdk.confidential();
    let r = PqzAnonDepositHidden {
        seed: own.clone(),
        key,
        key_version: 1,
        chain: "local".into(),
        token: low(TOKEN),
        amount: "5".into(),
        payee: None,
        confirmed: None,
        batch: None,
        valid_until_block: UNTIL,
        envelope: Envelope {
            valid_until: 1 << 40,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
        payer: Some(native(&own, 0)),
        own_steps: Some(PqzAnonOwnSteps::Both),
        own_link: own_account(&sdk, &own).1,
        submitter: false,
        group: None,
        attestation: None,
        accept_token_key_exposure: None,
    };
    // PQP-0093 "The own account": a payer named is no path, and the choice is confirmed before anything is read
    let no_choice = PqzAnonDepositHidden {
        own_steps: None,
        own_link: None,
        ..r.clone()
    };
    let paid = PqzAnonDepositHidden {
        envelope: Envelope {
            fee: "1".into(),
            ..r.envelope.clone()
        },
        ..r.clone()
    };
    for (what, q, want) in [
        ("a payer without the choice", no_choice, "SubmitPathNone"),
        (
            "step 2 alone, and no gateway for step 1",
            PqzAnonDepositHidden {
                own_steps: Some(PqzAnonOwnSteps::Two),
                ..r.clone()
            },
            "SubmitPathNone",
        ),
        (
            "step 1 alone, and nothing for step 2",
            PqzAnonDepositHidden {
                own_steps: Some(PqzAnonOwnSteps::One),
                ..r.clone()
            },
            "SubmitPathNone",
        ),
        (
            "unconfirmed",
            PqzAnonDepositHidden {
                own_link: None,
                ..r.clone()
            },
            "ConfirmationMissing",
        ),
        (
            "steps of no account",
            PqzAnonDepositHidden {
                payer: None,
                ..r.clone()
            },
            "Argument",
        ),
        ("a step 1 that pays a relayer", paid, "Argument"),
    ] {
        traced(&w.node);
        assert_eq!(code(c.pqz_anon_deposit_hidden(q).await), want, "{what}");
        if want != "SubmitPathNone" {
            assert!(traced(&w.node).is_empty(), "{what}: read");
        }
        assert_eq!(
            (sdk.signs.load(SeqCst), sdk.proofs.load(SeqCst)),
            (0, 0),
            "{what}"
        );
    }
    // a token with the opening: its depositor's key is one this build holds, so its verifier's path alone is asked for
    let ask = async || code(c.pqz_anon_deposit_hidden(r.clone()).await);
    let fits = async || {
        let a = c.pqz_anon_availability("local".into(), low(TOKEN)).await;
        let a = a.unwrap();
        (a.available, a.entry)
    };
    let free = ask().await;
    assert!(
        !["SignerPathUnconfigured", "AnonDepositUnavailable"].contains(&free),
        "{free}"
    );
    assert_eq!(fits().await, (true, None), "the control");
    w.verified(Some(verifier(0x44)));
    w.opens();
    assert_eq!(ask().await, "SignerPathUnconfigured");
    path_to(&sdk, verifier(0x44));
    let before = (sdk.signs.load(SeqCst), sdk.proofs.load(SeqCst));
    let opening = ask().await;
    assert!(
        !["SignerPathUnconfigured", "AnonDepositUnavailable"].contains(&opening),
        "{opening}"
    );
    assert_eq!((sdk.signs.load(SeqCst), sdk.proofs.load(SeqCst)), before);
    assert!(w.node.c.lock().unwrap().sent.is_empty());
    assert_eq!(fits().await, (true, None));
    // PQP-0143 point 1: a token of its own key without the opening asks its holder's word first
    w.closes();
    w.own_key();
    assert_eq!(fits().await, (true, None));
    assert_eq!(ask().await, "TokenKeyExposureNotAccepted");
    assert_eq!((sdk.signs.load(SeqCst), sdk.proofs.load(SeqCst)), before);

    // step 2 alone: an own step 1 on the chain
    let w = world().await;
    w.scan().await;
    let own = own_account(&w.sdk, &w.r.seed);
    let c = w.sdk.confidential();
    told((&w, &w.sdk), "step 2", both, async || {
        c.pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, own.0.clone(), own.1.clone())
            .await
    })
    .await;
    let state = crate::op::state::fill;
    state(&w.sdk, &w.mem, Some(10_000)).await;
    let full = c
        .pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, own.0.clone(), own.1.clone())
        .await;
    assert_eq!(code(full), "StateFull", "no room for its row");

    // what a first spend owes; what landed owes nothing and needs no path
    let mut w = World::payee(false).await;
    w.keyed(1);
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    let by = PqzAnonOwedBy::Own {
        fee_recipient: Some(hex(&OTHER)),
        account: hex(&[0xab; 20]),
        linked: true,
    };
    let c = w.sdk.confidential();
    told((&w, &w.sdk), "owed", both, async || {
        c.pqz_anon_withdraw_owed(w.r.clone(), nf.clone(), by.clone(), 100)
            .await
    })
    .await;
    let proofs = w.sdk.proofs.load(SeqCst);
    state(&w.sdk, &w.mem, Some(10_000)).await;
    let full = c.pqz_anon_withdraw_owed(w.r.clone(), nf.clone(), by.clone(), 100);
    assert_eq!(code(full.await), "StateFull", "no room for its row");
    assert_eq!(w.sdk.proofs.load(SeqCst), proofs);
    state(&w.sdk, &w.mem, None).await;
    w.verified(Some(verifier(0x44)));
    w.sdk.lean.lock().unwrap().clear();
    w.step_b();
    w.land();
    w.scan().await;
    let got = c
        .pqz_anon_withdraw_owed(w.r.clone(), nf, by, 100)
        .await
        .unwrap();
    assert!(
        matches!(got, crate::confidential::PqzAnonOwed::Landed),
        "{got:?}"
    );
}

/// PQP-0097: signers named without an endpoint are no path: the review says so before the token's verifier is asked for, so a node that
/// fails that read changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_signer_without_an_endpoint_is_no_path_and_no_read() {
    let w = World::owner(false).await;
    let l = lean(&[signer(verifier(7), &[]), signer(verifier(8), &[])]).unwrap();
    w.sdk
        .lean
        .lock()
        .unwrap()
        .insert("local".into(), Arc::new(l));
    w.node.s.lock().unwrap().left = Some(0);
    let said = async || {
        let r = commitment(&w.sdk, "local", &low(TOKEN), AT_REQUEST[0]).await;
        r.map_err(|e| e.code())
    };
    assert_eq!(said().await, Ok(Commitment::SendUnpathed));
    path_to(&w.sdk, verifier(7));
    assert!(said().await.is_err(), "the control: a path, and the read");
}
