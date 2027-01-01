// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T9 on the SDK's fake chain and the fake Matrix server (CLI-PQC-0008, CLI-PQC-0009, CLI-PQC-0010, CLI-PQC-0013, K11, K18,
//! K25): a fresh store finds every session from the factory's index and `sessionsOf` on each listed instance, de-duplicated,
//! with progress; a session shown only when its home is listed, holds the equal record and has epochs; a pending session
//! makes no store read, join, receipt or write and its wrap is opened only on the user's look; after acceptance the latest
//! messages of the chain store and the room; a session the UA left declined; a fresh device asked again (O6 (a)); the device
//! id bound to the app's anchor; events kept while the seed is locked, across a restart, and read at unlock, none dropped;
//! a trusted read never answered by a discovered endpoint alone. Each negative beside its positive control.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod common;

use common::epochs::*;
use common::matrix::{Client, Server};
use common::sdk::fake_chain::{fake, serve};
use common::sdk::*;
use pqchat_core::consent::Consent;
use pqchat_core::content::Content;
use pqchat_core::matrix::{self, MatrixIn, RoomEvent, RoomUse, LOCKED_MAX};
use pqchat_core::model::{hex, Epoch};
use pqchat_core::net::{Net, SdkNet};
use pqchat_core::session::StoreEntry;
use pqchat_core::stores::{ChainSpend, Delivery};
use pqchat_core::{Ended, Event, ExitReason, Items, MemoryStore, PqChat, PqChatError};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const ALICE: &str = "@alice:fake.local";
const BOB: &str = "@bob:fake.local";

/// A `sealedInfo` handle's name.
fn name_of(i: &scaas_sdk::SecretBytes) -> String {
    i.with(|b| serde_json::from_slice::<pqchat_core::session::Info>(b))
        .unwrap()
        .name
}

fn txt(s: &str) -> Content {
    Content::Text {
        media_type: None,
        body: s.into(),
    }
}

/// A fresh crate over `store` on the world's scope and port.
fn device(w: &World, store: Arc<MemoryStore>) -> Arc<PqChat> {
    PqChat::with_net(w.app.clone(), w.net.clone(), store, conf())
}

fn info_of(contract: &str, version: u64) -> Value {
    json!({"addr": contract, "creatorId": hex(&[0; 32]), "contractClass": "3", "kind": "0",
        "version": version.to_string(), "createdBlock": "1", "createdAt": "1"})
}

/// The factory's index: `entries` (instance, version) in one page.
fn index(w: &World, entries: &[(&str, u64)]) {
    let page: Vec<Value> = entries.iter().map(|(c, v)| info_of(c, *v)).collect();
    w.net.answer(
        FACTORY,
        "IOpenFactory.contractsPage",
        json!({"contractClass": "3", "from": "0", "n": "64"}),
        json!({"page": page, "total": entries.len().to_string()}),
    );
}

/// `ua`'s session ids at `contract`.
fn sessions_at(w: &World, contract: &str, ua: &str, ids: &[&str]) {
    w.net.answer(
        contract,
        "IPqChat.sessionCount",
        json!({ "ua": ua }),
        json!({"0": ids.len().to_string()}),
    );
    w.net.answer(
        contract,
        "IPqChat.sessionsOf",
        json!({"ua": ua, "offset": "0", "limit": "64"}),
        json!({ "0": ids }),
    );
}

/// `s` at home with `epochs` epochs, its latest `latest`.
fn at_home(w: &World, s: &Epoch, epochs: u64, latest: &str) {
    w.net.answer(
        HOME,
        "IPqChat.epochCount",
        json!({"sessionId": s.session_id}),
        json!({"0": epochs.to_string()}),
    );
    w.net.answer(
        HOME,
        "IPqChat.latestEpoch",
        json!({"sessionId": s.session_id}),
        json!({ "epochId": latest }),
    );
}

/// `e`'s `sessionOf` at `contract`, naming `home` (put_record's form with another home).
fn session_at(w: &World, contract: &str, e: &Epoch, home: &str, sig_hash: &str) {
    let members: Vec<Value> = e
        .members
        .iter()
        .map(|m| json!({"ua": m.ua, "keyId": m.key_id.to_string(), "via": m.via}))
        .collect();
    let s = json!({"creator": e.author, "nonce": e.nonce.to_string(), "homeChain": common::sdk::uid(),
        "homeChatContract": home, "groupMode": "0", "pathRefreshBound": "0", "confirmTag": format!("0x{}", "00".repeat(32)), "admins": e.admins, "members": members, "wrapHashes": e.wrap_hashes,
        "sealedInfo": hex(&e.sealed_info)});
    w.net.answer(
        contract,
        "IPqChat.sessionOf",
        json!({"sessionId": e.id}),
        json!({"s": s, "sigHash": sig_hash}),
    );
}

/// alice's session with bob over `stores` at HOME, one epoch, discoverable at HOME.
async fn found_one(w: &World, stores: Vec<Value>) -> Signed {
    let s = signed(
        w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        &[&w.alice],
        info(stores, &[]),
    )
    .await;
    index(w, &[(HOME, 1)]);
    sessions_at(w, HOME, &w.bob.ua, &[&s.e.id]);
    sessions_at(w, HOME, &w.alice.ua, &[&s.e.id]);
    at_home(w, &s.e, 1, &s.e.id);
    s
}

/// A fresh store finds the session through the factory's index and `sessionsOf` on each listed instance (an instance of
/// version 0 not read), repeated entries de-duplicated, with progress per instance; nothing opened, nothing written.
#[tokio::test(flavor = "multi_thread")]
async fn finds_every_session_once() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = signed(
        &w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        &[&w.alice],
        info(vec![chain_entry(HOME)], &[]),
    )
    .await;
    put_record(&w.net, REPLICA, &s.e);
    index(&w, &[(HOME, 1), (UNLISTED, 0), (REPLICA, 1)]);
    sessions_at(&w, HOME, &w.bob.ua, &[&s.e.id, &s.e.id]);
    sessions_at(&w, REPLICA, &w.bob.ua, &[&s.e.id]);
    sessions_at(&w, UNLISTED, &w.bob.ua, &[&s.e.id]);
    at_home(&w, &s.e, 1, &s.e.id);
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let found = bob.sessions(&me(&w.bob)).await.unwrap();
    let ids: Vec<_> = found.iter().map(|f| &f.s).collect();
    assert_eq!(found.len(), 1, "{ids:?}");
    assert_eq!(
        (found[0].consent, &found[0].latest, found[0].epochs),
        (Consent::Pending, &s.e.id, 1)
    );
    assert_eq!(found[0].s, sref(&s.e));
    let unlisted_reads = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0 == UNLISTED)
        .count();
    assert_eq!(unlisted_reads, 0);
    let progress: Vec<Event> = bob
        .events()
        .into_iter()
        .filter(|e| matches!(e, Event::RecoveryProgress { .. }))
        .collect();
    assert_eq!(progress.len(), 2);
    assert_eq!(
        progress[1],
        Event::RecoveryProgress {
            chain: CHAIN.into(),
            instances_done: 2,
            instances: 2,
            found: 1
        }
    );
    assert_eq!((bob.unwrap_calls(), w.net.writes()), (0, 0));
}

/// A tree session (`groupMode = 1`) the account is in is listed from its home's state, marked as one (spec §10 step 1: its
/// record checked by the replay, `tree_state`, before anything of it is shown or opened): pending, nothing opened or written.
/// A tree record whose home serves a record naming another home is not listed. The control: the flat session beside it is
/// listed as before, not marked.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_session_is_listed_as_one() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let tree = format!("0x{}", "ab".repeat(32));
    let far = format!("0x{}", "cd".repeat(32));
    for (id, home) in [(&tree, HOME), (&far, REPLICA)] {
        let rec = json!({"creator": w.alice.ua, "nonce": "9", "homeChain": uid(), "homeChatContract": home,
            "groupMode": "1", "pathRefreshBound": "20", "confirmTag": format!("0x{}", "00".repeat(32)), "admins": [w.alice.ua],
            "members": [], "wrapHashes": [], "sealedInfo": "0x"});
        w.net.answer(
            HOME,
            "IPqChat.sessionOf",
            json!({ "sessionId": id }),
            json!({"s": rec, "sigHash": format!("0x{}", "00".repeat(32))}),
        );
        w.net.answer(
            HOME,
            "IPqChat.epochCount",
            json!({ "sessionId": id }),
            json!({"0": "2"}),
        );
        w.net.answer(
            HOME,
            "IPqChat.latestEpoch",
            json!({ "sessionId": id }),
            json!({ "epochId": id }),
        );
    }
    // the home `far` names (REPLICA) serves a tree record of it naming HOME, with epochs: not its own home's record
    let rec = json!({"creator": w.alice.ua, "nonce": "9", "homeChain": uid(), "homeChatContract": HOME,
        "groupMode": "1", "pathRefreshBound": "20", "confirmTag": format!("0x{}", "00".repeat(32)), "admins": [w.alice.ua],
        "members": [], "wrapHashes": [], "sealedInfo": "0x"});
    let args = json!({ "sessionId": far });
    w.net.answer(
        REPLICA,
        "IPqChat.sessionOf",
        args.clone(),
        json!({"s": rec, "sigHash": format!("0x{}", "00".repeat(32))}),
    );
    w.net.answer(
        REPLICA,
        "IPqChat.epochCount",
        args.clone(),
        json!({"0": "2"}),
    );
    w.net.answer(
        REPLICA,
        "IPqChat.latestEpoch",
        args,
        json!({ "epochId": far }),
    );
    sessions_at(&w, HOME, &w.bob.ua, &[&s.e.id, &tree, &far]);
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let found = bob.sessions(&me(&w.bob)).await.unwrap();
    let rows: Vec<_> = found
        .iter()
        .map(|f| (f.s.session_id.clone(), f.tree, f.consent, f.epochs))
        .collect();
    assert_eq!(
        rows,
        vec![
            (s.e.id.clone(), false, Consent::Pending, 1),
            (tree.clone(), true, Consent::Pending, 2)
        ]
    );
    assert_eq!((bob.unwrap_calls(), w.net.writes()), (0, 0));
}

/// Shown only when the home is listed and reachable, holds the equal record and has an epoch (K25): a record whose home is
/// not listed, one unequal to the home's, one with no epoch at home not shown; the equal one is.
#[tokio::test(flavor = "multi_thread")]
async fn shown_only_with_a_listed_equal_home() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let mut sids = vec![];
    let mut ss = vec![];
    for n in 1..=4 {
        let s = signed(
            &w,
            &w.alice,
            None,
            n,
            &[&w.alice, &w.bob],
            &[&w.alice],
            info(vec![chain_entry(HOME)], &[]),
        )
        .await;
        at_home(&w, &s.e, 1, &s.e.id);
        sids.push(s.e.id.clone());
        ss.push(s);
    }
    // 1: its record at REPLICA names UNLISTED as home (unlisted there, its own record equal)
    session_at(&w, REPLICA, &ss[0].e, UNLISTED, &ss[0].e.sig_hash);
    session_at(&w, UNLISTED, &ss[0].e, UNLISTED, &ss[0].e.sig_hash);
    list(&w.net, UNLISTED, 3, 0);
    // everything else answered there, so only the listing keeps it out
    let e0 = &ss[0].e;
    w.net.answer(
        UNLISTED,
        "IPqChat.epochCount",
        json!({"sessionId": e0.id}),
        json!({"0": "1"}),
    );
    w.net.answer(
        UNLISTED,
        "IPqChat.latestEpoch",
        json!({"sessionId": e0.id}),
        json!({ "epochId": e0.id }),
    );
    w.net.answer(
        UNLISTED,
        "IPqChat.leftIn",
        json!({"epochId": e0.id, "member": w.bob.ua}),
        json!({"0": false}),
    );
    // 2: REPLICA's record unequal to the home's
    session_at(&w, REPLICA, &ss[1].e, HOME, &hex(&[0x77; 32]));
    // 3: no epoch at home
    at_home(&w, &ss[2].e, 0, &ss[2].e.id);
    put_record(&w.net, REPLICA, &ss[2].e);
    // 4: equal at REPLICA: shown
    put_record(&w.net, REPLICA, &ss[3].e);
    index(&w, &[(REPLICA, 1)]);
    let ids: Vec<&str> = sids.iter().map(String::as_str).collect();
    sessions_at(&w, REPLICA, &w.bob.ua, &ids);
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let found = bob.sessions(&me(&w.bob)).await.unwrap();
    let shown: Vec<&str> = found.iter().map(|f| f.s.session_id.as_str()).collect();
    assert_eq!(shown, [sids[3].as_str()]);
    assert_eq!(found[0].s.home, HOME);
}

/// A transport that refuses to hold the room a pending session names (scaas-matrix: a room the account uses as a Matrix room)
/// makes the preview fail closed (`MatrixRoom`); the control holds and previews.
#[tokio::test(flavor = "multi_thread")]
async fn preview_fails_closed_when_the_hold_is_refused() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let server = Server::new();
    let room = server.ordinary(ALICE, &[], false);
    let s = found_one(&w, vec![room_entry(&room), chain_entry(HOME)]).await;
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let c = Client::new(&server, BOB);
    bob.attach_matrix(c.clone());
    let sr = sref(&s.e);
    c.refuse_hold
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(code(bob.preview(&sr, &me(&w.bob)).await), "MatrixRoom");
    c.refuse_hold
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(bob.preview(&sr, &me(&w.bob)).await.is_ok());
    assert!(c.held.lock().unwrap().contains(&room));
    // a room the account is already joined to (the user's own session seen from a fresh device) is not held: no refusal
    let joined = server.ordinary(ALICE, &[BOB], false);
    let s2 = found_one(&w, vec![room_entry(&joined), chain_entry(HOME)]).await;
    c.refuse_hold
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(bob.preview(&sref(&s2.e), &me(&w.bob)).await.is_ok());
    assert!(!c.calls_of("hold_invite").contains(&joined));
}

/// A pending session makes no store read, no join, no receipt and no write; its wrap is opened only on the user's look,
/// which holds its room's invite; declining writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn pending_session_reaches_nothing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let server = Server::new();
    let room = server.ordinary(ALICE, &[], false);
    let s = found_one(&w, vec![room_entry(&room), chain_entry(HOME)]).await;
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let c = Client::new(&server, BOB);
    bob.attach_matrix(c.clone());
    let found = bob.sessions(&me(&w.bob)).await.unwrap();
    assert_eq!(found[0].consent, Consent::Pending);
    assert_eq!(bob.unwrap_calls(), 0);
    let sr = sref(&s.e);
    assert_eq!(
        code(
            bob.send_content(&sr, &me(&w.bob), &txt("x"), None, &opts(&w))
                .await
        ),
        "SessionPending"
    );
    let ep = s.open();
    let st: StoreEntry = serde_json::from_value(chain_entry(HOME)).unwrap();
    assert_eq!(code(bob.read_chain_store(&ep, &st).await), "SessionPending");
    assert_eq!(code(bob.join_room(&ep).await), "SessionPending");
    let e = ev(&w, &w.alice, &s, 0).await;
    assert_eq!(bob.matrix_event(&room, e).await.unwrap(), MatrixIn::Ignored);
    // the user's look: the own wrap and sealedInfo opened locally, the invite held, nothing else
    let p = bob.preview(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(
        (
            name_of(&p.info).as_str(),
            p.creator.as_str(),
            p.chain_stores,
            p.matrix
        ),
        ("t8", w.alice.ua.as_str(), 1, true)
    );
    assert_eq!(bob.unwrap_calls(), 1);
    assert_eq!(c.calls_of("hold_invite"), std::slice::from_ref(&room));
    assert_eq!(c.acting(), 0);
    bob.decline(&sr).await.unwrap();
    assert_eq!(
        bob.consent(&sr.session_id).await.unwrap(),
        Some(Consent::Declined)
    );
    assert_eq!(w.net.writes(), 0);
    assert_eq!(w.net.reads_of("IPqChat.storedRange"), 0);
    assert!(server.events_of(&room).is_empty());
}

/// After an explicit `accept`: the latest messages from the chain store and the room's history, the room joined.
#[tokio::test(flavor = "multi_thread")]
async fn accepted_reads_the_stores_and_the_room() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let server = Server::new();
    let room = server.ordinary(ALICE, &[], false);
    server
        .rooms
        .lock()
        .unwrap()
        .get_mut(&room)
        .unwrap()
        .invited
        .insert(BOB.into());
    let s = found_one(&w, vec![room_entry(&room), chain_entry(HOME)]).await;
    let m0 = sealed(
        &w,
        &w.alice,
        &s.e,
        &s.k,
        0,
        r#"{"body":"chain","type":"text"}"#,
    )
    .await;
    let hint = w.app.pqchat_hint(s.k.clone()).unwrap();
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [hex(&m0.payload)]}),
    );
    for c in 1..3 {
        server.post_as(
            &room,
            ALICE,
            serde_json::from_slice(&ev(&w, &w.alice, &s, c).await.content).unwrap(),
        );
    }
    let bob = device(&w, Arc::new(MemoryStore::new()));
    let c = Client::new(&server, BOB);
    bob.attach_matrix(c.clone());
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s.e);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!((o.room, o.shown), (RoomUse::Bound, 3));
    assert_eq!(bob.timeline(&sr.session_id).len(), 3);
    assert_eq!(c.calls_of("join"), [room]);
}

/// Reviews A-1, D-3, E-2 (CLI-PQC-0006: the session stays readable from the stores it can read): a `chainstore` entry this app
/// cannot serve (a chain id no served chain has) is skipped with its code, the room joined and its history read.
#[tokio::test(flavor = "multi_thread")]
async fn open_skips_an_unservable_chain_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let server = Server::new();
    let room = server.ordinary(ALICE, &[], false);
    server
        .rooms
        .lock()
        .unwrap()
        .get_mut(&room)
        .unwrap()
        .invited
        .insert(BOB.into());
    let other = json!({"kind": "chainstore", "chainId": "1", "chainUid": common::sdk::uid(), "contract": STORE});
    let s = found_one(&w, vec![room_entry(&room), other]).await;
    for c in 1..3 {
        server.post_as(
            &room,
            ALICE,
            serde_json::from_slice(&ev(&w, &w.alice, &s, c).await.content).unwrap(),
        );
    }
    let bob = device(&w, Arc::new(MemoryStore::new()));
    bob.attach_matrix(Client::new(&server, BOB));
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s.e);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!((o.room, o.shown), (RoomUse::Bound, 2));
    assert_eq!(o.skipped, [(1, "InstanceUnlisted".to_string())]);
}

/// Review E-3 (CLI-PQC-0006: a store the user has not seen is neither joined nor read until the user confirms it): a member's
/// rekey adding a chain store is not confirmed by the next open: that store is skipped as `StoreUnconfirmed`, nothing read
/// there; the store confirmed at the first open is read (the control).
#[tokio::test(flavor = "multi_thread")]
async fn open_does_not_confirm_a_rekeyed_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
    // `k`'s hint holds nothing at `contract`
    let empty = |contract: &str, k: &Arc<scaas_sdk::app_core::AppKey>| {
        let hint = w.app.pqchat_hint(k.clone()).unwrap();
        w.net.answer(
            contract,
            "IPqChat.storedRange",
            json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
            json!({"0": []}),
        );
    };
    empty(HOME, &s0.k);
    let bob = device(&w, Arc::new(MemoryStore::new()));
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s0.e);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    assert!(bob
        .open_session(&sr, &me(&w.bob))
        .await
        .unwrap()
        .skipped
        .is_empty());
    // bob's own rekey adding REPLICA (a member, not an admin)
    let s1 = signed(
        &w,
        &w.bob,
        Some(&s0.e),
        2,
        &[&w.alice, &w.bob],
        &[&w.alice],
        info(vec![chain_entry(HOME), chain_entry(REPLICA)], &[]),
    )
    .await;
    child(&w.net, HOME, &s0.e.id, &s1.e.id);
    at_home(&w, &s0.e, 2, &s1.e.id);
    empty(HOME, &s1.k);
    empty(REPLICA, &s1.k);
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(o.epoch.epoch.id, s1.e.id);
    assert_eq!(o.skipped, [(1, "StoreUnconfirmed".to_string())]);
    let at_replica = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0 == REPLICA && r.1.starts_with("IPqChat.stored"))
        .count();
    assert_eq!(at_replica, 0, "nothing read at the unconfirmed store");
}

/// Message-cost, point 4: a chain-store spend consent given with no gas figure stands while the release has none, and is asked
/// again from the first open that finds a figure for the session's stores: cleared (a send refused by `ChainCostUnconfirmed`,
/// nothing written), and every open says so until the user answers; no open asks after that. One given with a figure is
/// never asked again (the control), and one kept before the field existed reads as given with none.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_without_a_figure_is_asked_again_once() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    nothing_at(&w, HOME, &s.k);
    let (sr, b) = (sref(&s.e), me(&w.bob));
    // (what the consent said was shown, a stored consent of before the field, whether a figure asks again)
    for (shown, old, again) in [
        (false, false, true),
        (true, true, true),
        (true, false, false),
    ] {
        let case = format!("shown {shown}, old {old}");
        w.net.figure.store(false, Ordering::SeqCst);
        let store = Arc::new(MemoryStore::new());
        let bob = device(&w, store.clone());
        bob.sessions(&b).await.unwrap();
        let answer = match shown {
            true => ChainSpend::YesWithFigure,
            false => ChainSpend::YesWithoutFigure,
        };
        bob.accept(&sr, answer).await.unwrap();
        if old {
            let key = format!("prefs/{}", sr.session_id);
            let cut = |v: Option<Value>| {
                let mut v = v.unwrap();
                assert!(v.as_object_mut().unwrap().remove("figure_shown").is_some());
                Ok(v)
            };
            Items(&*store).update(&key, cut).await.unwrap();
        }
        let open = || async { bob.open_session(&sr, &b).await.unwrap().ask_spend };
        let write = || async {
            let r = bob.send_content(&sr, &b, &txt("m"), None, &opts(&w)).await;
            code(r)
        };
        assert!(!open().await, "{case}: no figure yet");
        assert_eq!(write().await, "Ok", "{case}: the consent stands");
        w.net.figure.store(true, Ordering::SeqCst);
        assert_eq!(open().await, again, "{case}: a figure exists");
        if again {
            let before = w.net.writes();
            assert_eq!(write().await, "ChainCostUnconfirmed", "{case}");
            assert_eq!(w.net.writes(), before, "{case}: nothing written");
            assert!(open().await, "{case}: said until it is answered");
            assert_eq!(write().await, "ChainCostUnconfirmed", "{case}");
            let sid = &sr.session_id;
            bob.consent_chain_spend(sid, ChainSpend::YesWithoutFigure)
                .await
                .unwrap();
        }
        assert!(!open().await, "{case}: not again");
        assert_eq!(write().await, "Ok", "{case}");
    }
}

/// `k`'s hint holds nothing at `contract`.
fn nothing_at(w: &World, contract: &str, k: &Arc<scaas_sdk::app_core::AppKey>) {
    let hint = w.app.pqchat_hint(k.clone()).unwrap();
    w.net.answer(
        contract,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": []}),
    );
}

/// Review R-1 (CLI-PQC-0006: the acceptance confirms the list the user saw): bob previews the session at epoch 0 (one chain
/// store), a member's rekey adds REPLICA before bob accepts; the first open reads the previewed store and skips REPLICA
/// (`StoreUnconfirmed`), and a send writes the previewed store only (REPLICA `Unconfirmed`).
#[tokio::test(flavor = "multi_thread")]
async fn accept_confirms_the_previewed_list() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
    let bob = device(&w, Arc::new(MemoryStore::new()));
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s0.e);
    assert_eq!(bob.preview(&sr, &me(&w.bob)).await.unwrap().chain_stores, 1);
    let s1 = signed(
        &w,
        &w.alice,
        Some(&s0.e),
        2,
        &[&w.alice, &w.bob],
        &[&w.alice],
        info(vec![chain_entry(HOME), chain_entry(REPLICA)], &[]),
    )
    .await;
    child(&w.net, HOME, &s0.e.id, &s1.e.id);
    at_home(&w, &s0.e, 2, &s1.e.id);
    nothing_at(&w, HOME, &s1.k);
    nothing_at(&w, REPLICA, &s1.k);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(o.epoch.epoch.id, s1.e.id);
    assert_eq!(o.skipped, [(1, "StoreUnconfirmed".to_string())]);
    let rep = bob
        .send_content(&sr, &me(&w.bob), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert!(
        matches!(rep.stores[0], (0, Delivery::Sent(_))),
        "{:?}",
        rep.stores
    );
    assert_eq!(rep.stores[1], (1, Delivery::Unconfirmed));
}

/// Reviews E-3, R-10 (a): accepted without a preview, the first open confirms the list with the spend consent given at the
/// acceptance kept (only a later confirmation adding a chain store asks again): a send writes the chain store.
#[tokio::test(flavor = "multi_thread")]
async fn first_open_keeps_the_spend_consent() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    nothing_at(&w, HOME, &s.k);
    let bob = device(&w, Arc::new(MemoryStore::new()));
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s.e);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    assert!(bob
        .open_session(&sr, &me(&w.bob))
        .await
        .unwrap()
        .skipped
        .is_empty());
    let rep = bob
        .send_content(&sr, &me(&w.bob), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert!(
        matches!(rep.stores[..], [(0, Delivery::Sent(_))]),
        "{:?}",
        rep.stores
    );
}

/// `k`'s hint at `contract` holding `page` from `offset`.
fn page_at(
    w: &World,
    contract: &str,
    k: &Arc<scaas_sdk::app_core::AppKey>,
    offset: u64,
    page: Vec<String>,
) {
    let hint = w.app.pqchat_hint(k.clone()).unwrap();
    w.net.answer(
        contract,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": offset.to_string(), "limit": "16"}),
        json!({ "0": page }),
    );
}

/// Bob's device, the session accepted with the spend consent.
async fn bob_accepted(w: &World, s: &Signed) -> (Arc<PqChat>, pqchat_core::reads::SessionRef) {
    let bob = device(w, Arc::new(MemoryStore::new()));
    bob.sessions(&me(&w.bob)).await.unwrap();
    let sr = sref(&s.e);
    bob.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    (bob, sr)
}

/// The deciding test of `pqchat-core.md#flat-session-ended` (b): a member taken out by a record under the head (its removal, its
/// own leave), with no rekey after it, opens the session as ended, reads it, and sends nothing. Control: a member that did not
/// exit opens it as current and sends.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_exited_under_the_head_sends_nothing() {
    let _one = ONE.lock().await;
    let mut got = vec![];
    for exit in [None, Some("IPqChat.removedIn"), Some("IPqChat.leftIn")] {
        let w = ready().await;
        let s = found_one(&w, vec![chain_entry(HOME)]).await;
        let m = sealed(
            &w,
            &w.alice,
            &s.e,
            &s.k,
            0,
            r#"{"body":"before","type":"text"}"#,
        )
        .await;
        page_at(&w, HOME, &s.k, 0, vec![hex(&m.payload)]);
        let (bob, sr) = bob_accepted(&w, &s).await;
        if let Some(item) = exit {
            let at = json!({"epochId": s.e.id, "member": w.bob.ua});
            w.net.answer(HOME, item, at, json!({"0": true}));
        }
        let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
        assert_eq!(o.shown, 1, "{exit:?}: read as before");
        let open = o.ended.map(|e| (e.epoch, e.reason));
        let sent = bob
            .send_content(&sr, &me(&w.bob), &txt("after"), None, &opts(&w))
            .await;
        got.push((
            open,
            code(sent),
            w.net.writes_of("IPqChat.storeMessage").len(),
        ));
    }
    assert_eq!(
        got,
        [
            (None, "Ok", 1),
            (Some((0, ExitReason::Removed)), "SessionEnded", 0),
            (Some((0, ExitReason::Left)), "SessionEnded", 0),
        ]
    );
}

/// `pqchat-core.md#flat-session-ended` (a): once a rekey took the UA out, the open names the epoch of its exit and why
/// (`SessionEnded`), also epochs later, and so does a send of a device that had the last epoch in use; its rekey, removal and leave
/// are refused so with nothing signed; the epochs it was in still open. A UA that a rekey dropped with no exit kept was removed; one
/// that never was in the session is `NotMember` (the control).
#[tokio::test(flavor = "multi_thread")]
async fn a_member_a_rekey_took_out_is_told_its_exit() {
    let _one = ONE.lock().await;
    for (exit, reason) in [
        (Some("IPqChat.leftIn"), ExitReason::Left),
        (Some("IPqChat.removedIn"), ExitReason::Removed),
        (None, ExitReason::Removed),
    ] {
        let w = ready().await;
        let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
        nothing_at(&w, HOME, &s0.k);
        let (bob, sr) = bob_accepted(&w, &s0).await;
        bob.open_session(&sr, &me(&w.bob)).await.unwrap();
        if let Some(item) = exit {
            let at = json!({"epochId": s0.e.id, "member": w.bob.ua});
            w.net.answer(HOME, item, at, json!({"0": true}));
        }
        let mut last = s0.e.clone();
        for nonce in 2..4 {
            let next = signed(
                &w,
                &w.alice,
                Some(&last),
                nonce,
                &[&w.alice],
                &[&w.alice],
                info(vec![chain_entry(HOME)], &[]),
            )
            .await;
            child(&w.net, HOME, &last.id, &next.e.id);
            at_home(&w, &s0.e, nonce, &next.e.id);
            last = next.e;
            let is = |r: Option<PqChatError>, what: &str| match r {
                Some(PqChatError::SessionEnded(e)) => {
                    assert_eq!(e, Ended { epoch: 0, reason }, "{what}")
                }
                r => panic!("{exit:?} {what}: {r:?}"),
            };
            let (m, p) = (me(&w.bob), payer(&w));
            is(bob.open_session(&sr, &m).await.err(), "open");
            is(
                bob.send_content(&sr, &m, &txt("x"), None, &opts(&w))
                    .await
                    .err(),
                "send",
            );
            let ep = bob.open_epoch(&sr, &s0.e.id, &m.key, &m.ua, None).await;
            let ep = ep.expect("an epoch in its range opens");
            let r = pqchat_core::session::Rekey {
                me: m.clone(),
                nonce: 9,
                members: vec![w.alice.ua.clone(), w.bob.ua.clone()],
                admins: vec![w.alice.ua.clone()],
                info: serde_json::from_value(info(vec![chain_entry(HOME)], &[])).unwrap(),
                payer: p.clone(),
            };
            is(bob.rekey(&sr, &ep, r).await.err(), "rekey");
            is(bob.leave(&sr, &s0.e, &m, 9, &p).await.err(), "leave");
            let who = std::slice::from_ref(&w.alice.ua);
            is(bob.remove(&sr, &s0.e, &m, 9, who, &p).await.err(), "remove");
        }
        assert_eq!(
            (w.net.signs.load(Ordering::SeqCst), w.net.writes()),
            (0, 0),
            "nothing signed, nothing sent"
        );
        let carol = device(&w, Arc::new(MemoryStore::new()));
        carol.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
        assert_eq!(
            code(carol.open_session(&sr, &me(&w.carol)).await),
            "NotMember"
        );
    }
}

/// `last` followed by `n` epochs of alice alone, the newest at home; the newest. The records are stand-ins (the instance keeps no
/// signatures): nothing opens them.
fn rekeyed_without_bob(w: &World, last: &Epoch, n: u64) -> Epoch {
    let mut e = last.clone();
    for _ in 0..n {
        let mut next = e.clone();
        next.epoch += 1;
        next.id = format!("0x{:064x}", 0xe0_0000 + next.epoch);
        next.parent = e.id.clone();
        next.author = w.alice.ua.clone();
        next.members.retain(|m| m.ua == w.alice.ua);
        next.admins = vec![w.alice.ua.clone()];
        next.wrap_hashes.truncate(1);
        put_record(&w.net, HOME, &next);
        child(&w.net, HOME, &e.id, &next.id);
        complete(&w.net, &next.id, true);
        e = next;
    }
    at_home(w, last, e.epoch + 1, &e.id);
    e
}

/// `pqchat-core.md#flat-session-ended` (a), its cost: the walk down from the head reads a bounded number of records a call and says
/// so by name (`ExitUnread`) until it is through; what it found is kept, so the next open and send read the new epochs alone. A
/// kept end never outlives a re-join: a UA added again is in the session, and out again only from its new exit.
#[tokio::test(flavor = "multi_thread")]
async fn the_walk_to_an_exit_is_bounded_and_kept() {
    let _one = ONE.lock().await;
    const STEPS: u64 = 256;
    let w = ready().await;
    let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
    nothing_at(&w, HOME, &s0.k);
    let (bob, sr) = bob_accepted(&w, &s0).await;
    let b = me(&w.bob);
    bob.open_session(&sr, &b).await.unwrap();
    // the answer of an open, and the epoch records it read
    let open = |pq: Arc<PqChat>, b: pqchat_core::session::Me| {
        let (w, sr) = (&w, &sr);
        async move {
            let of = || w.net.reads_of("IPqChat.epochOf") + w.net.reads_of("IPqChat.sessionOf");
            let before = of();
            let r = pq.open_session(sr, &b).await;
            let n = (of() - before) as u64;
            match r {
                Err(PqChatError::SessionEnded(e)) => (format!("ended at {}", e.epoch), n),
                r => (code(r).to_string(), n),
            }
        }
    };
    let head = rekeyed_without_bob(&w, &s0.e, STEPS + 10);
    let (got, n) = open(bob.clone(), b.clone()).await;
    assert_eq!(got, "ExitUnread", "{n} records read");
    assert!((STEPS..STEPS + 8).contains(&n), "{n} records read");
    let (got, n) = open(bob.clone(), b.clone()).await;
    assert_eq!(got, "ended at 0");
    assert!(n < 20, "the rest alone: {n} records");
    let (got, n) = open(bob.clone(), b.clone()).await;
    assert_eq!(got, "ended at 0");
    assert!(n < 5, "kept: {n} records");
    let head = rekeyed_without_bob(&w, &head, 3);
    let (got, n) = open(bob.clone(), b.clone()).await;
    assert_eq!(got, "ended at 0");
    assert!(n < 8, "down to the kept head alone: {n} records");
    let sent = bob.send_content(&sr, &b, &txt("x"), None, &opts(&w)).await;
    assert_eq!(code(sent), "SessionEnded");

    // one that never was in the session: kept too, and never "ended"
    let carol = device(&w, Arc::new(MemoryStore::new()));
    carol.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    let (got, _) = open(carol.clone(), me(&w.carol)).await;
    assert_eq!(got, "ExitUnread");
    let (got, _) = open(carol.clone(), me(&w.carol)).await;
    assert_eq!(got, "NotMember");
    let (got, n) = open(carol.clone(), me(&w.carol)).await;
    assert_eq!(got, "NotMember");
    assert!(n < 5, "kept: {n} records");

    // added again: in the session; taken out again: ended from the new exit on
    let both = [&w.alice, &w.bob];
    let i = info(vec![chain_entry(HOME)], &[]);
    let back = signed(&w, &w.alice, Some(&head), 2, &both, &[&w.alice], i).await;
    child(&w.net, HOME, &head.id, &back.e.id);
    at_home(&w, &s0.e, back.e.epoch + 1, &back.e.id);
    nothing_at(&w, HOME, &back.k);
    let o = bob.open_session(&sr, &b).await.unwrap();
    assert_eq!(o.ended, None, "added again");
    let sent = bob.send_content(&sr, &b, &txt("x"), None, &opts(&w)).await;
    assert_eq!(code(sent), "Ok", "added again");
    rekeyed_without_bob(&w, &back.e, 2);
    let (got, _) = open(bob.clone(), b.clone()).await;
    assert_eq!(got, format!("ended at {}", back.e.epoch));
}

/// The same walk over a record that does not read: `ExitUnread`, not "not a member" (session-ended 3), and it goes on once the
/// record reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_walk_that_does_not_read_is_not_a_missing_member() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
    let (bob, sr) = bob_accepted(&w, &s0).await;
    let head = rekeyed_without_bob(&w, &s0.e, 3);
    // below the head and its parent, which the open itself reads
    let gone = json!({"epochId": format!("0x{:064x}", 0xe0_0000 + 1)});
    let kept = w.net.answer_of(HOME, "IPqChat.epochOf", gone.clone());
    w.net
        .answer(HOME, "IPqChat.epochOf", gone.clone(), json!({}));
    let r = bob.open_session(&sr, &me(&w.bob)).await;
    assert_eq!(code(r), "ExitUnread", "a record of the walk not read");
    w.net.answer(HOME, "IPqChat.epochOf", gone, kept);
    let r = bob.open_session(&sr, &me(&w.bob)).await;
    assert_eq!(code(r), "SessionEnded", "read again (head {})", head.epoch);
}

/// The reader's half of a gone member's message (`pqchat-core.md#gone-member-post`: a reader drops nothing for its sender's exit):
/// one stored by a member that left or was removed under the head (`storeMessage` checks no sender), read by a member that stayed,
/// is shown as one of a sender that did not exit (the control).
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_message_of_a_member_that_exited_is_shown() {
    let _one = ONE.lock().await;
    for exit in [None, Some("IPqChat.removedIn"), Some("IPqChat.leftIn")] {
        let w = ready().await;
        let s = found_one(&w, vec![chain_entry(HOME)]).await;
        let text = r#"{"body":"after the exit","type":"text"}"#;
        let m = sealed(&w, &w.alice, &s.e, &s.k, 0, text).await;
        page_at(&w, HOME, &s.k, 0, vec![hex(&m.payload)]);
        if let Some(item) = exit {
            let at = json!({"epochId": s.e.id, "member": w.alice.ua});
            w.net.answer(HOME, item, at, json!({"0": true}));
        }
        let (bob, sr) = bob_accepted(&w, &s).await;
        let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
        assert_eq!(o.shown, 1, "the sender's exit {exit:?}");
    }
}

/// Review R-3: a read stopped by the page cap says so: 65 pages stored, the first open reads 64 and reports the store 16
/// payloads behind (`Opened.behind`), the next open reads the rest and reports nothing behind.
#[tokio::test(flavor = "multi_thread")]
async fn open_reports_a_store_behind_the_cap() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let hint = w.app.pqchat_hint(s.k.clone()).unwrap();
    let junk = common::sdk::empty_payload(&hint);
    let cap = pqchat_core::chain_store::READ_PAGES as u64;
    for p in 0..=cap {
        page_at(&w, HOME, &s.k, p * 16, vec![junk.clone(); 16]);
    }
    let (bob, sr) = bob_accepted(&w, &s).await;
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!((o.shown, o.skipped.len()), (0, 0));
    assert_eq!(o.behind, [(0, 16)]);
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert!(
        o.behind.is_empty() && o.skipped.is_empty(),
        "{:?} {:?}",
        o.behind,
        o.skipped
    );
}

/// Review R-7 (b), R-5: a read that fails after showing messages keeps their count: a full first page of 16 messages, then a
/// page shorter than the count promises (an endpoint behind): `shown` 16, the store skipped `StoreBehind`, 2 payloads behind;
/// the next open the same with a page read that fails (the fake's unanswered read, `Internal`).
#[tokio::test(flavor = "multi_thread")]
async fn open_keeps_the_shown_count_on_a_failure() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let mut first = vec![];
    for c in 0..16 {
        let m = sealed(&w, &w.alice, &s.e, &s.k, c, r#"{"body":"m","type":"text"}"#).await;
        first.push(hex(&m.payload));
    }
    page_at(&w, HOME, &s.k, 0, first);
    page_at(&w, HOME, &s.k, 16, vec![]);
    let hint = w.app.pqchat_hint(s.k.clone()).unwrap();
    w.net.answer(
        HOME,
        "IPqChat.storedCount",
        json!({"hint": hex(&hint)}),
        json!({"0": "18"}),
    );
    let (bob, sr) = bob_accepted(&w, &s).await;
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(o.shown, 16);
    assert_eq!(o.skipped, [(0, "StoreBehind".to_string())]);
    assert_eq!(o.behind, [(0, 2)]);
    // caught up, 16 more, then a page read that fails (never answered): those 16 counted too
    let mut next = vec![];
    for c in 16..32 {
        let m = sealed(&w, &w.alice, &s.e, &s.k, c, r#"{"body":"m","type":"text"}"#).await;
        next.push(hex(&m.payload));
    }
    page_at(&w, HOME, &s.k, 16, next);
    w.net.answer(
        HOME,
        "IPqChat.storedCount",
        json!({"hint": hex(&hint)}),
        json!({"0": "34"}),
    );
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(o.shown, 16);
    assert_eq!(o.skipped, [(0, "Internal".to_string())]);
    assert_eq!(o.behind, [(0, 2)]);
}

/// Reviews E-4, R-10 (d): through `open_session`, a payload whose signature check cannot run (the registry's endpoints down)
/// skips the store with the SDK's code, nothing dropped; the next open shows it.
#[tokio::test(flavor = "multi_thread")]
async fn open_retries_a_check_that_could_not_run() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let m = sealed(
        &w,
        &w.alice,
        &s.e,
        &s.k,
        0,
        r#"{"body":"later","type":"text"}"#,
    )
    .await;
    page_at(&w, HOME, &s.k, 0, vec![hex(&m.payload)]);
    let (bob, sr) = bob_accepted(&w, &s).await;
    w.chain.lock().unwrap().sim_down = true;
    let o = bob.open_session(&sr, &me(&w.bob)).await;
    w.chain.lock().unwrap().sim_down = false;
    let o = o.unwrap();
    assert_eq!(
        (o.shown, o.skipped.clone()),
        (0, vec![(0, "EndpointAllFailed".to_string())])
    );
    assert_eq!(o.behind, [(0, 1)]);
    assert!(
        bob.dropped(&sr.session_id).is_empty(),
        "{:?}",
        bob.dropped(&sr.session_id)
    );
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!((o.shown, o.skipped.len()), (1, 0));
}

/// Review R-10 (e): a served chain store whose read fails beside a readable one: the failing store skipped with its code, the
/// readable one's message shown.
#[tokio::test(flavor = "multi_thread")]
async fn open_reads_a_store_beside_a_failing_one() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME), chain_entry(REPLICA)]).await;
    let m = sealed(
        &w,
        &w.alice,
        &s.e,
        &s.k,
        0,
        r#"{"body":"home","type":"text"}"#,
    )
    .await;
    page_at(&w, HOME, &s.k, 0, vec![hex(&m.payload)]);
    // REPLICA's storedCount is never answered: its read fails
    let (bob, sr) = bob_accepted(&w, &s).await;
    let o = bob.open_session(&sr, &me(&w.bob)).await.unwrap();
    assert_eq!(o.shown, 1);
    assert_eq!(o.skipped, [(1, "Internal".to_string())]);
    assert!(o.behind.is_empty());
}

/// A session the UA left is declined on recovery (K11), never accepted; one it is still in is pending.
#[tokio::test(flavor = "multi_thread")]
async fn left_session_declined() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let bob = device(&w, Arc::new(MemoryStore::new()));
    assert_eq!(
        bob.sessions(&me(&w.bob)).await.unwrap()[0].consent,
        Consent::Pending
    );
    w.net.answer(
        HOME,
        "IPqChat.leftIn",
        json!({"epochId": s.e.id, "member": w.bob.ua}),
        json!({"0": true}),
    );
    let bob = device(&w, Arc::new(MemoryStore::new()));
    assert_eq!(
        bob.sessions(&me(&w.bob)).await.unwrap()[0].consent,
        Consent::Declined
    );
    assert_eq!(
        code(
            bob.send_content(&sref(&s.e), &me(&w.bob), &txt("x"), None, &opts(&w))
                .await
        ),
        "SessionPending"
    );
}

/// CLI-PQC-0008 with `pqchat-core.md#flat-session-ended`: the start of the app (`sessions()`) after an exit keeps a session
/// accepted on this device accepted, whichever way the UA went out and with or without a rekey after it: the open says ended, or
/// `SessionEnded` with the epoch of the exit, and the epochs it was in read from their stores. Control: on a device that never
/// accepted it, the same start declines it (K11); without a rekey a removal is not read there, so the session stays pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_after_an_exit_keeps_an_accepted_session() {
    let _one = ONE.lock().await;
    const LEFT: Option<&str> = Some("IPqChat.leftIn");
    const REMOVED: Option<&str> = Some("IPqChat.removedIn");
    for (exit, rekeyed, fresh) in [
        (LEFT, false, Consent::Declined),
        (REMOVED, false, Consent::Pending),
        (LEFT, true, Consent::Declined),
        (REMOVED, true, Consent::Declined),
        (None, true, Consent::Declined),
    ] {
        let case = format!("{exit:?}, rekeyed {rekeyed}");
        let w = ready().await;
        let s0 = found_one(&w, vec![chain_entry(HOME)]).await;
        let old = r#"{"body":"before","type":"text"}"#;
        let m = sealed(&w, &w.alice, &s0.e, &s0.k, 0, old).await;
        nothing_at(&w, HOME, &s0.k);
        let (bob, sr) = bob_accepted(&w, &s0).await;
        bob.open_session(&sr, &me(&w.bob)).await.unwrap();
        // a message of before the exit that this device did not read yet
        page_at(&w, HOME, &s0.k, 0, vec![hex(&m.payload)]);
        if let Some(item) = exit {
            let at = json!({"epochId": s0.e.id, "member": w.bob.ua});
            w.net.answer(HOME, item, at, json!({"0": true}));
        }
        if rekeyed {
            let i = info(vec![chain_entry(HOME)], &[]);
            let s1 = signed(&w, &w.alice, Some(&s0.e), 2, &[&w.alice], &[&w.alice], i).await;
            child(&w.net, HOME, &s0.e.id, &s1.e.id);
            at_home(&w, &s0.e, 2, &s1.e.id);
        }
        let other = device(&w, Arc::new(MemoryStore::new()));
        let seen = other.sessions(&me(&w.bob)).await.unwrap();
        assert_eq!(seen[0].consent, fresh, "{case}: never accepted there");
        let seen = bob.sessions(&me(&w.bob)).await.unwrap();
        assert_eq!(seen[0].consent, Consent::Accepted, "{case}: accepted here");
        let reason = match exit {
            LEFT => ExitReason::Left,
            _ => ExitReason::Removed,
        };
        let want = Some(Ended { epoch: 0, reason });
        let got = match bob.open_session(&sr, &me(&w.bob)).await {
            Ok(o) => o.ended,
            Err(PqChatError::SessionEnded(e)) => Some(e),
            Err(e) => panic!("{case}: {e:?}"),
        };
        assert_eq!(got, want, "{case}");
        let b = me(&w.bob);
        let ep = bob.open_epoch(&sr, &s0.e.id, &b.key, &b.ua, None).await;
        let ep = ep.expect("an epoch in its range opens");
        let store = serde_json::from_value(chain_entry(HOME)).unwrap();
        let read = bob.read_chain_store(&ep, &store).await;
        assert_eq!(code(read), "Ok", "{case}: the store of its epoch");
        assert_eq!(bob.timeline(&sr.session_id).len(), 1, "{case}: read");
    }
}

/// O6 (a): a fresh device asks again, even for a session the UA created; the device that accepted keeps its consent.
#[tokio::test(flavor = "multi_thread")]
async fn fresh_device_asks_again() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    w.pq.accept(&sref(&s.e), ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let kept = w.pq.sessions(&me(&w.alice)).await.unwrap();
    assert_eq!(
        (kept[0].consent, kept[0].info.as_deref().map(name_of)),
        (Consent::Accepted, Some("t8".to_string()))
    );
    let fresh = device(&w, Arc::new(MemoryStore::new()));
    let f = fresh.sessions(&me(&w.alice)).await.unwrap();
    assert_eq!(
        (f[0].consent, f[0].info.as_deref().map(name_of)),
        (Consent::Pending, None)
    );
}

/// The device id (K18): kept under the same anchor; a store copied to another instance with a different anchor, or no
/// anchor, makes a new one; a fresh store makes its own; no `(device, counter)` is used twice.
#[tokio::test(flavor = "multi_thread")]
async fn device_bound_to_its_anchor() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let d1 = w.pq.start_device(Some("anchor-a".into())).await.unwrap();
    assert_eq!(
        w.pq.start_device(Some("anchor-a".into())).await.unwrap(),
        d1
    );
    assert_eq!(w.pq.device().await.unwrap(), d1);
    let copied = device(&w, Arc::new(w.store.copy()));
    assert_eq!(
        copied.device().await.unwrap(),
        d1,
        "the copy holds the id until its start"
    );
    let d2 = copied.start_device(Some("anchor-b".into())).await.unwrap();
    assert_ne!(d2, d1);
    let missing = device(&w, Arc::new(w.store.copy()));
    let d3 = missing.start_device(None).await.unwrap();
    assert!(d3 != d1 && d3 != d2);
    assert_ne!(missing.start_device(None).await.unwrap(), d3);
    let fresh = device(&w, Arc::new(MemoryStore::new()));
    assert!(![d1.clone(), d2.clone()].contains(&fresh.device().await.unwrap()));
    // sends of the original and the copy under one epoch: distinct chains, counter 0 each
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let mut ids = vec![];
    for pq in [&w.pq, &copied] {
        pq.accept(&sref(&s.e), ChainSpend::YesWithFigure)
            .await
            .unwrap();
        pq.use_epoch(&sref(&s.e), s.open()).await.unwrap();
        let out = pq
            .seal(&sref(&s.e), &me(&w.alice), &txt("x"), None)
            .await
            .unwrap();
        ids.push((out.sealed.record.device.clone(), out.sealed.record.counter));
    }
    assert_eq!(ids, [(d1, 0), (d2, 0)]);
}

/// Events handed in while the seed is locked are kept (every one, an unbound room's too), across a locked restart, up to
/// the bound per room and then the room marked; nothing read, sent or answered; at unlock every one is read, the rest from
/// the room's history, none dropped.
#[tokio::test(flavor = "multi_thread")]
async fn locked_events_kept_and_read_at_unlock() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let server = Server::new();
    let room = server.ordinary(ALICE, &[], false);
    server
        .rooms
        .lock()
        .unwrap()
        .get_mut(&room)
        .unwrap()
        .invited
        .insert(BOB.into());
    let s = found_one(&w, vec![room_entry(&room)]).await;
    let store = Arc::new(MemoryStore::new());
    let bob = device(&w, store.clone());
    let c = Client::new(&server, BOB);
    bob.attach_matrix(c.clone());
    bob.sessions(&me(&w.bob)).await.unwrap();
    bob.accept(&sref(&s.e), ChainSpend::No).await.unwrap();
    assert_eq!(
        bob.open_session(&sref(&s.e), &me(&w.bob))
            .await
            .unwrap()
            .room,
        RoomUse::Bound
    );
    let total = LOCKED_MAX as u64 + 4;
    let mut evs = vec![];
    for n in 0..total {
        let e = ev(&w, &w.alice, &s, n).await;
        server.post_as(&room, ALICE, serde_json::from_slice(&e.content).unwrap());
        evs.push(e);
    }
    bob.locked();
    let (reads, calls) = (
        w.net.reads.lock().unwrap().len(),
        c.calls.lock().unwrap().len(),
    );
    for e in evs.iter().take(LOCKED_MAX - 1) {
        assert_eq!(
            bob.matrix_event(&room, e.clone()).await.unwrap(),
            MatrixIn::Kept
        );
    }
    let other = server.ordinary(ALICE, &[BOB], false);
    assert_eq!(
        bob.matrix_event(&other, evs[0].clone()).await.unwrap(),
        MatrixIn::Kept
    );
    // a restart with the seed still locked: the app tells the new crate, which keeps on
    drop(bob);
    let bob = device(&w, store.clone());
    bob.attach_matrix(c.clone());
    bob.locked();
    for e in evs.iter().skip(LOCKED_MAX - 1) {
        assert_eq!(
            bob.matrix_event(&room, e.clone()).await.unwrap(),
            MatrixIn::Kept
        );
    }
    assert_eq!(bob.kept(&room).await.unwrap(), (LOCKED_MAX, true));
    assert_eq!(bob.kept(&other).await.unwrap(), (1, false));
    assert_eq!(w.net.reads.lock().unwrap().len(), reads);
    assert_eq!(c.calls.lock().unwrap().len(), calls);
    assert_eq!(w.net.writes(), 0);
    let shown = bob.resume(&me(&w.bob)).await.unwrap();
    assert_eq!(shown as u64, total);
    assert_eq!(bob.timeline(&s.e.session_id).len() as u64, total);
    assert_eq!(bob.kept(&room).await.unwrap(), (0, false));
    assert!(c.calls_of("send_event").is_empty());
    assert_eq!(w.net.writes(), 0);
}

/// A trusted read (`latestEpoch`) is never answered by a discovered endpoint alone (CLI-PQC-0013): with a named one beside
/// it, the named one's answer; with the discovered one alone, refused; a plain read (`sessionCount`) is served by it.
#[tokio::test(flavor = "multi_thread")]
async fn stale_latest_epoch_from_a_discovered_endpoint_refused() {
    let _one = ONE.lock().await;
    let (stale, good) = (fake(), fake());
    let sid = [0x51u8; 32];
    for (c, latest) in [(&stale, [0x0du8; 32]), (&good, [0x0eu8; 32])] {
        answer(
            c,
            HOME,
            "latestEpoch(bytes32)",
            &sid,
            hex(&latest)[2..].to_string(),
        );
        answer(c, HOME, "sessionCount(bytes32)", &sid, w(3));
    }
    let (us, ug) = (serve(stale.clone()).await, serve(good.clone()).await);
    let genesis = stale.lock().unwrap().genesis.clone();
    let read = |sdk: Arc<scaas_sdk::Sdk>, item: &'static str| async move {
        let app = pqchat_core::scope(&sdk).unwrap();
        let net = SdkNet { sdk, app };
        net.read(CHAIN, HOME, item, json!({ "sessionId": hex(&sid) }))
            .await
    };
    let (both, _) = sdk_on(vec![discovered(us.clone()), named(ug)], genesis.clone()).await;
    let v = read(both, "IPqChat.latestEpoch").await.unwrap();
    assert_eq!(v["epochId"], hex(&[0x0e; 32]));
    let (alone, _) = sdk_on(vec![discovered(us)], genesis).await;
    let plain = SdkNet {
        sdk: alone.clone(),
        app: pqchat_core::scope(&alone).unwrap(),
    };
    let n = plain
        .read(
            CHAIN,
            HOME,
            "IPqChat.sessionCount",
            json!({ "ua": hex(&sid) }),
        )
        .await
        .unwrap();
    assert_eq!(n["0"], "3");
    drop(plain);
    assert_eq!(
        code(read(alone, "IPqChat.latestEpoch").await),
        "NoTrustedEndpoint"
    );
}

/// `from`'s message at `counter` under `s` as alice's Matrix event.
async fn ev(w: &World, from: &Acc, s: &Signed, counter: u64) -> RoomEvent {
    let m = sealed(
        w,
        from,
        &s.e,
        &s.k,
        counter,
        r#"{"body":"m","type":"text"}"#,
    )
    .await;
    RoomEvent {
        sender: ALICE.into(),
        content: matrix::event(&m.hint, &m.env).to_string().into_bytes(),
    }
}

/// A store whose item `key` fails with a fault while armed; the unread delete of it disarms and removes it: a rolled-back
/// item of the profile store (controller 2026-11-29 call 5).
#[derive(Default)]
struct Rolling {
    inner: MemoryStore,
    armed: std::sync::Mutex<Option<(String, pqchat_core::StoreFault)>>,
}

impl Rolling {
    fn arm(&self, key: &str, f: pqchat_core::StoreFault) {
        *self.armed.lock().unwrap() = Some((key.into(), f));
    }
    fn check(&self, key: &str) -> Result<(), pqchat_core::StoreFault> {
        match &*self.armed.lock().unwrap() {
            Some((k, f)) if k == key => Err(*f),
            _ => Ok(()),
        }
    }
}

impl pqchat_core::PqChatStore for Rolling {
    fn load(&self, key: &str) -> Result<Option<pqchat_core::Item>, pqchat_core::StoreFault> {
        self.check(key)?;
        self.inner.load(key)
    }
    fn replace(&self, key: &str, expected: u64, v: &[u8]) -> Result<bool, pqchat_core::StoreFault> {
        self.check(key)?;
        self.inner.replace(key, expected, v)
    }
    fn delete_unread(&self, key: &str) -> Result<(), pqchat_core::StoreFault> {
        let mut a = self.armed.lock().unwrap();
        if a.as_ref()
            .is_some_and(|(k, f)| k == key && *f == pqchat_core::StoreFault::ProfileRollback)
        {
            *a = None;
        }
        self.inner.delete_unread(key)
    }
}

/// Controller 2026-11-29 call 5 (CLI-PQC-0009, state-only recovery): a rolled-back `sessions` (the store's `ProfileRollback`) is
/// deleted unread, the app told (`ItemReset` with no session), read as absent, and rebuilt from the chain by recovery as on a
/// fresh device: the session found again and pending (asked again), never the rolled-back consent. A rolled-back
/// `prefs/<session>` read at the session's open is deleted unread, the app told (`ItemReset` with the session), the defaults
/// used (the stores confirmed again at that first open). Twin: another store fault on `sessions` (`ProfileLocked`) is
/// returned by its code, nothing deleted, no event.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_session_list_is_rebuilt_from_the_chain() {
    use pqchat_core::{PqChatStore, StoreFault};
    let _one = ONE.lock().await;
    let w = ready().await;
    let s = found_one(&w, vec![chain_entry(HOME)]).await;
    let store = Arc::new(Rolling::default());
    let bob = PqChat::with_net(w.app.clone(), w.net.clone(), store.clone(), conf());
    bob.sessions(&me(&w.bob)).await.unwrap();
    bob.accept(&sref(&s.e), ChainSpend::YesWithFigure)
        .await
        .unwrap();
    assert_eq!(bob.consent(&s.e.id).await.unwrap(), Some(Consent::Accepted));
    let reset = |b: &PqChat| {
        b.events()
            .into_iter()
            .filter(|e| matches!(e, Event::ItemReset { .. }))
            .collect::<Vec<_>>()
    };
    let prefs = format!("prefs/{}", s.e.id.to_ascii_lowercase());
    store.arm(&prefs, StoreFault::ProfileRollback);
    bob.open_session(&sref(&s.e), &me(&w.bob)).await.unwrap();
    assert_eq!(
        reset(&bob),
        [Event::ItemReset {
            session: Some(s.e.id.to_ascii_lowercase())
        }]
    );
    let p: Value =
        serde_json::from_slice(&store.inner.load(&prefs).unwrap().unwrap().value).unwrap();
    assert_eq!(p["confirmed"].as_array().map(Vec::len), Some(1), "{p}");
    store.arm("sessions", StoreFault::ProfileLocked);
    assert_eq!(code(bob.known().await), "ProfileLocked");
    assert!(
        store.inner.load("sessions").unwrap().is_some(),
        "nothing deleted"
    );
    assert!(reset(&bob).is_empty());
    store.arm("sessions", StoreFault::ProfileRollback);
    assert!(bob.known().await.unwrap().is_empty());
    assert_eq!(reset(&bob), [Event::ItemReset { session: None }]);
    assert!(store.inner.load("sessions").unwrap().is_none());
    let f = bob.sessions(&me(&w.bob)).await.unwrap();
    assert_eq!((f.len(), f[0].consent), (1, Consent::Pending));
    assert_eq!(bob.consent(&s.e.id).await.unwrap(), Some(Consent::Pending));
}
