// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T7 on the SDK's fake chain (CLI-PQC-0006; UA-7 P27, P29, P49, §6.5): one send to every listed store its type may use
//! with the same bytes, `typing` to the room only, `storedRange` paged 16 at a time with a stranger's and an empty envelope
//! dropped and paged past, the spend consent, receipts off with a chain store, `postMessage` on the user's choice and its
//! bucket, an unimplemented kind refused before anything is signed, the list rules, a store brought by a non-admin's rekey
//! used only once confirmed, a test-chain store warned about. Each negative beside its positive control; writes counted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod common;

use async_trait::async_trait;
use common::sdk::*;
use pqchat_core::content::{Content, BODY_MAX};
use pqchat_core::matrix::{MatrixTransport, TransportError};
use pqchat_core::message::OpenEpoch;
use pqchat_core::model::{hex, unhex, Epoch, Member, ZERO32};
use pqchat_core::reads::SessionRef;
use pqchat_core::session::{Me, StoreEntry};
use pqchat_core::stores::{ChainSpend, Delivery, SendOpts, StoreAdded, WaitingStore, ADDED_MAX};
use pqchat_core::{ChainConf, DropReason, Event, MemoryStore, PqChat, PqChatError};
use scaas_sdk::app_core::AppKey;
use scaas_sdk::op::KeyRef;
use scaas_sdk::pqchat_keys::{PqEpochNew, PqSessionNew};
use scaas_sdk::pqchat_records::{PqChatSigned, PqMemberKey};
use scaas_sdk::SecretBytes;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

fn me(a: &Acc) -> Me {
    Me {
        key: a.key.clone(),
        ua: a.ua.clone(),
    }
}

fn payer(w: &World) -> KeyRef {
    KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    }
}

fn opts(w: &World) -> SendOpts {
    SendOpts {
        payer: payer(w),
        post: false,
        post_cost_confirmed: false,
    }
}

fn txt(s: &str) -> Content {
    Content::Text {
        media_type: None,
        body: s.into(),
    }
}

fn code<T>(r: Result<T, PqChatError>) -> &'static str {
    match r {
        Ok(_) => "Ok",
        Err(e) => e.code(),
    }
}

fn chain(contract: &str) -> Value {
    json!({"kind": "chain", "chainId": "31337", "chainUid": uid(), "contract": contract})
}

/// `type(IPqChatStore).interfaceId`: its four selectors XORed (PqChatStore.t.sol `test_erc165`).
const STORE_ID: &str = "0xf33ad180";

/// A chain store on chain id `chain_id`: the fake's (31337) or the test chain profile's (43113), each with its word.
fn chainstore_on(chain_id: &str, contract: &str) -> Value {
    let u = if chain_id == "43113" {
        common::sdk::testnet_uid()
    } else {
        uid()
    };
    json!({"kind": "chainstore", "chainId": chain_id, "chainUid": u, "contract": contract})
}

fn chainstore(contract: &str) -> Value {
    chainstore_on("31337", contract)
}

/// `contract` holds the pinned `PqChatStore` code and answers `supportsInterface(IPqChatStore)` with `yes`.
fn store_at(w: &World, contract: &str, yes: bool) {
    w.net.code(contract, STORE_CODE);
    w.net.answer(
        contract,
        "PqChatStore.supportsInterface",
        json!({"id": STORE_ID}),
        json!({"0": yes}),
    );
}

/// The `storeMessage` writes prepared: (contract, arguments).
fn stored(w: &World) -> Vec<(String, Value)> {
    w.net
        .writes
        .lock()
        .unwrap()
        .iter()
        .filter(|x| x.1 == "IPqChat.storeMessage")
        .map(|x| (x.0.clone(), x.2.clone()))
        .collect()
}

fn entry(v: &Value) -> StoreEntry {
    serde_json::from_value(v.clone()).unwrap()
}

const ROOM: &str = "!room:example.org";

fn room() -> Value {
    json!({"kind": "matrix", "room": ROOM})
}

/// The app's Matrix client as a recording stub.
#[derive(Default)]
struct Room(Mutex<Vec<(String, Value)>>);

#[async_trait]
impl MatrixTransport for Room {
    fn user_id(&self) -> String {
        "@alice:example.org".into()
    }
    async fn create_room(&self) -> Result<String, TransportError> {
        Err(TransportError)
    }
    async fn joined(&self, _: &str) -> Result<bool, TransportError> {
        Ok(false)
    }
    async fn members(&self, _: &str) -> Result<Vec<String>, TransportError> {
        Ok(vec![])
    }
    async fn join(&self, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn invite(&self, _: &str, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn remove(&self, _: &str, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn set_admin(&self, _: &str, _: &str, _: bool) -> Result<(), TransportError> {
        Ok(())
    }
    async fn send_event(&self, room: &str, content: Value) -> Result<(), TransportError> {
        self.0.lock().unwrap().push((room.into(), content));
        Ok(())
    }
    async fn history(
        &self,
        _: &str,
        _: Option<String>,
    ) -> Result<pqchat_core::matrix::HistoryPage, TransportError> {
        Ok(Default::default())
    }
    async fn hold_invite(&self, _: &str, _: bool) -> Result<(), TransportError> {
        Ok(())
    }
}

fn review<'a>(s: &'a PqChatSigned, name: &str) -> &'a str {
    &s.review.iter().find(|f| f.name == name).unwrap().value
}

/// An epoch built by another client (the SDK's S1 / S2 directly: any store list), stored at HOME with every wrap landed.
struct Built {
    e: Epoch,
    k: Arc<AppKey>,
}

async fn signed_epoch(
    w: &World,
    by: &Acc,
    parent: Option<&Epoch>,
    nonce: u64,
    members: &[&Acc],
    stores: Vec<Value>,
) -> Built {
    let mut ms: Vec<&Acc> = members.to_vec();
    ms.sort_by(|a, b| a.ua.cmp(&b.ua));
    let sid = match parent {
        Some(p) => p.session_id.clone(),
        None => w.app.pqchat_session_id(by.ua.clone(), nonce).unwrap(),
    };
    let eid = match parent {
        Some(_) => w
            .app
            .pqchat_epoch_id(sid.clone(), by.ua.clone(), nonce)
            .unwrap(),
        None => sid.clone(),
    };
    let k = w.app.pqchat_epoch_key(&w.seed).unwrap();
    let mut wraps = vec![];
    for a in &ms {
        kem_at(&w.chain, &a.id, 1, &a.kem_pk);
        wraps.push(
            w.app
                .pqchat_wrap(
                    CHAIN.into(),
                    k.clone(),
                    sid.clone(),
                    eid.clone(),
                    a.ua.clone(),
                    1,
                )
                .await
                .unwrap(),
        );
    }
    let keys: Vec<PqMemberKey> = ms
        .iter()
        .map(|a| PqMemberKey {
            ua: a.ua.clone(),
            key_id: 1,
            via: ZERO32.into(),
        })
        .collect();
    let admins = vec![w.alice.ua.clone()];
    let info_json = json!({"stores": stores, "name": "t7", "topic": "plan T7"}).to_string();
    let signed = match parent {
        None => w
            .app
            .pqchat_prepare_session(
                by.key.clone(),
                k.clone(),
                PqSessionNew {
                    nonce,
                    home_chain: uid(),
                    home_chat_contract: HOME.into(),
                    admins: admins.clone(),
                    members: keys,
                    wraps: wraps.clone(),
                    info_json,
                },
            )
            .await
            .unwrap()
            .sign()
            .await
            .unwrap(),
        Some(p) => w
            .app
            .pqchat_prepare_epoch(
                by.key.clone(),
                k.clone(),
                PqEpochNew {
                    session_id: sid.clone(),
                    nonce,
                    epoch: p.epoch + 1,
                    parent_epoch_id: p.id.clone(),
                    admins: admins.clone(),
                    members: keys,
                    wraps: wraps.clone(),
                    info_json,
                },
            )
            .await
            .unwrap()
            .sign()
            .await
            .unwrap(),
    };
    let e = Epoch {
        id: eid.clone(),
        session_id: sid,
        author: by.ua.clone(),
        nonce,
        epoch: parent.map_or(0, |p| p.epoch + 1),
        parent: parent.map_or(ZERO32.into(), |p| p.id.clone()),
        admins,
        members: ms
            .iter()
            .map(|a| Member {
                ua: a.ua.clone(),
                key_id: 1,
                via: ZERO32.into(),
            })
            .collect(),
        wrap_hashes: signed.wrap_hashes.clone(),
        sealed_info: unhex(review(&signed, "message.sealedInfo")).unwrap(),
        sig_hash: hex(&[0x5e; 32]),
    };
    put_record(&w.net, HOME, &e);
    for (i, x) in wraps.iter().enumerate() {
        put_wrap(&w.net, HOME, &eid, i, x);
    }
    child(&w.net, HOME, &eid, ZERO32);
    w.net.answer(
        HOME,
        "IPqChat.epochComplete",
        json!({"epochId": eid}),
        json!({"0": true}),
    );
    Built { e, k }
}

fn sref(e: &Epoch) -> SessionRef {
    SessionRef {
        chain: CHAIN.into(),
        home: HOME.into(),
        session_id: e.session_id.clone(),
    }
}

/// The world: HOME and REPLICA listed, prepares and submits answered.
async fn ready() -> World {
    let w = world().await;
    list(&w.net, HOME, 3, 1);
    list(&w.net, REPLICA, 3, 1);
    w.net.accept.store(true, Ordering::SeqCst);
    w
}

/// Alice's session (alice, bob) over `stores`, in use on her crate, its stores confirmed and their spend consented.
async fn alice_sends(w: &World, stores: Vec<Value>) -> (Built, SessionRef) {
    alice_sends_on(w, &w.pq, stores).await
}

/// [`alice_sends`] on the crate `pq` (its own configuration) over the world's port.
async fn alice_sends_on(w: &World, pq: &PqChat, stores: Vec<Value>) -> (Built, SessionRef) {
    let b = signed_epoch(w, &w.alice, None, 1, &[&w.alice, &w.bob], stores).await;
    let s = sref(&b.e);
    let ep = pq
        .use_epoch(
            &s,
            OpenEpoch {
                chain: CHAIN.into(),
                epoch: b.e.clone(),
                k: b.k.clone(),
            },
        )
        .await
        .unwrap();
    pq.confirm_stores(&ep).await.unwrap();
    // accepted with the spend consent (CLI-PQC-0008)
    pq.accept(&s, ChainSpend::YesWithFigure).await.unwrap();
    // its room (if listed) joined through the session and bound (CLI-PQC-0005), then the client detached again
    pq.attach_matrix(Arc::new(Room::default()));
    pq.join_room(&ep).await.unwrap();
    pq.detach_matrix();
    (b, s)
}

fn sent(d: &Delivery) -> bool {
    matches!(d, Delivery::Sent(_))
}

/// One send reaches every listed store with the same bytes: the room's event and each `storeMessage` carry one envelope.
#[tokio::test(flavor = "multi_thread")]
async fn one_send_every_store_same_bytes() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (_, s) = alice_sends(&w, vec![room(), chain(HOME), chain(REPLICA)]).await;
    let r = Arc::new(Room::default());
    w.pq.attach_matrix(r.clone());
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("hi"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores.len(), 3);
    assert!(rep.stores.iter().all(|(_, d)| sent(d)), "{rep:?}");
    let st = w.net.writes_of("IPqChat.storeMessage");
    assert_eq!(st.len(), 2);
    assert_eq!(st[0], st[1]);
    assert_eq!(st[0]["v"], "1");
    let ev = r.0.lock().unwrap().clone();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].0, ROOM);
    let (hint, env) = pqchat_core::matrix::parse(ev[0].1.to_string().as_bytes()).unwrap();
    assert_eq!(
        (hex(&hint), hex(&env)),
        (
            st[0]["hint"].as_str().unwrap().into(),
            st[0]["env"].as_str().unwrap().into()
        )
    );
    assert!(rep.post.is_none() && w.net.writes_of("IPqChat.postMessage").is_empty());
}

/// `typing` goes to the room only, and with no room listed nothing is signed or sent.
#[tokio::test(flavor = "multi_thread")]
async fn typing_to_the_room_only() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (_, s) = alice_sends(&w, vec![room(), chain(HOME)]).await;
    let r = Arc::new(Room::default());
    w.pq.attach_matrix(r.clone());
    let t = Content::Typing { on: true };
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &t, None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores.len(), 1);
    assert_eq!(r.0.lock().unwrap().len(), 1);
    assert!(w.net.writes_of("IPqChat.storeMessage").is_empty());
    // twin: a text reaches the chain store too
    w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert_eq!(w.net.writes_of("IPqChat.storeMessage").len(), 1);
    // a session with no room: no typing at all, no counter taken
    drop(w);
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &t, None, &opts(&w))
            .await
            .unwrap();
    assert_eq!((rep.message_id, rep.stores.len()), (None, 0));
    let d = w.pq.device().await.unwrap();
    assert_eq!(w.pq.next_counter(&b.e, &d).await.unwrap(), 0);
    assert_eq!(w.net.writes(), 0);
}

/// `storedRange` paged 16 at a time from the kept position: a stranger's envelope under the hint dropped (`member`), an empty
/// one paged past (`decode`), an offset past the end empty.
#[tokio::test(flavor = "multi_thread")]
async fn stored_range_paged_sixteen() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let b = signed_epoch(
        &w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        vec![chain(HOME)],
    )
    .await;
    let s = sref(&b.e);
    let ep =
        w.pq.open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
            .await
            .unwrap();
    let ep = w.pq.use_epoch(&s, ep).await.unwrap();
    w.pq.confirm_stores(&ep).await.unwrap();
    w.pq.accept(&s, ChainSpend::No).await.unwrap();
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let mut payloads = vec![];
    for c in 0..16u64 {
        payloads.push(hex(&sealed(
            &w,
            &w.alice,
            &b.e,
            &b.k,
            c,
            r#"{"body":"m","type":"text"}"#,
        )
        .await
        .payload));
    }
    payloads[3] = hex(
        &sealed(&w, &w.carol, &b.e, &b.k, 0, r#"{"body":"c","type":"text"}"#)
            .await
            .payload,
    );
    payloads[9] = empty_payload(&hint);
    let page = |off: u64, v: &[String]| {
        w.net.answer(
            HOME,
            "IPqChat.storedRange",
            json!({"hint": hex(&hint), "offset": off.to_string(), "limit": "16"}),
            json!({"0": v}),
        )
    };
    page(0, &payloads);
    let last = vec![
        hex(&sealed(
            &w,
            &w.alice,
            &b.e,
            &b.k,
            16,
            r#"{"body":"m","type":"text"}"#,
        )
        .await
        .payload),
        hex(&sealed(
            &w,
            &w.alice,
            &b.e,
            &b.k,
            17,
            r#"{"body":"m","type":"text"}"#,
        )
        .await
        .payload),
    ];
    page(16, &last);
    page(18, &[]);
    let st = entry(&chain(HOME));
    assert_eq!(w.pq.read_chain_store(&ep, &st).await.unwrap(), 16);
    assert_eq!(
        w.pq.dropped(&s.session_id),
        BTreeMap::from([(DropReason::Member, 1), (DropReason::Decode, 1)])
    );
    // the kept position: the next read starts at the end `storedCount` names, and reads no page
    assert_eq!(w.pq.read_chain_store(&ep, &st).await.unwrap(), 0);
    let offs: Vec<String> = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.1 == "IPqChat.storedRange")
        .map(|r| r.2["offset"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(offs, ["0", "16"]);
    assert_eq!(w.net.writes(), 0);
}

/// A chain store without the session's spend consent refuses the send before anything is signed; consented, it is written.
#[tokio::test(flavor = "multi_thread")]
async fn chain_cost_unconfirmed() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::No)
        .await
        .unwrap();
    let e =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await;
    assert_eq!(code(e), "ChainCostUnconfirmed");
    let d = w.pq.device().await.unwrap();
    assert_eq!(
        (w.pq.next_counter(&b.e, &d).await.unwrap(), w.net.writes()),
        (0, 0)
    );
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1));
}

/// `receipt` is off by default while a chain store is listed (on when the user turns it on), on by default without one.
#[tokio::test(flavor = "multi_thread")]
async fn receipt_off_with_a_chain_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (_, s) = alice_sends(&w, vec![room(), chain(HOME)]).await;
    let r = Arc::new(Room::default());
    w.pq.attach_matrix(r.clone());
    let rc = Content::Receipt {
        target: hex(&[0x42; 32]),
    };
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &rc, None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.message_id, None);
    assert_eq!((w.net.writes(), r.0.lock().unwrap().len()), (0, 0));
    w.pq.set_receipts(&s.session_id, true).await.unwrap();
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &rc, None, &opts(&w))
            .await
            .unwrap();
    assert!(rep.message_id.is_some());
    // a session with the room only: on by default
    drop(w);
    let w = ready().await;
    let (_, s) = alice_sends(&w, vec![room()]).await;
    w.pq.attach_matrix(r.clone());
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &rc, None, &opts(&w))
            .await
            .unwrap();
    assert!(rep.message_id.is_some());
}

/// `postMessage` only on the user's choice, its arguments the envelope's; above the 1,024-B bucket only with the cost
/// confirmation (`ContentTooLarge`: nothing sent anywhere).
#[tokio::test(flavor = "multi_thread")]
async fn post_on_choice_within_the_bucket() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (_, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let mut o = opts(&w);
    w.pq.send_content(&s, &me(&w.alice), &txt("a"), None, &o)
        .await
        .unwrap();
    assert!(w.net.writes_of("IPqChat.postMessage").is_empty());
    o.post = true;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("b"), None, &o)
            .await
            .unwrap();
    assert!(sent(rep.post.as_ref().unwrap()));
    let p = w.net.writes_of("IPqChat.postMessage");
    let st = w.net.writes_of("IPqChat.storeMessage");
    assert_eq!(p.len(), 1);
    // review C-2-open: a stored and a posted message on the payer path name no signer (the estimate, whole)
    w.net
        .assert_signer_table(&["IPqChat.storeMessage", "IPqChat.postMessage"]);
    assert_eq!(
        (&p[0]["m"]["sender"], &p[0]["m"]["counter"]),
        (&json!(w.alice.ua), &json!("1"))
    );
    let tl = w.pq.timeline(&s.session_id);
    assert_eq!(tl.last().unwrap().id, rep.message_id.clone().unwrap());
    let big = txt(&"l".repeat(1100));
    let n = w.net.writes();
    let e = w.pq.send_content(&s, &me(&w.alice), &big, None, &o).await;
    assert_eq!(code(e), "ContentTooLarge");
    assert_eq!(w.net.writes(), n, "nothing sent anywhere");
    assert_eq!(w.pq.timeline(&s.session_id).len(), 2);
    o.post_cost_confirmed = true;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &big, None, &o)
            .await
            .unwrap();
    assert!(sent(rep.post.as_ref().unwrap()));
    assert_eq!(st.len(), 2);
}

/// A content's JSON in a handle, as a binding app writes it through the SDK's copy call.
fn handle(b: &[u8]) -> Arc<SecretBytes> {
    let h = SecretBytes::new(b.len()).unwrap();
    h.with_mut(|x| x.copy_from_slice(b));
    Arc::new(h)
}

/// Owner 2026-11-23 (plan T12): `send` takes the content's JSON as a `SecretBytes` handle, parsed and validated in Rust:
/// exactly a content of a type in scope in P49's form (`ts` is the call's argument); anything else is refused before a
/// counter is taken, nothing signed or sent. The twin: the same content well formed is sent and shown.
#[tokio::test(flavor = "multi_thread")]
async fn send_takes_the_content_json_as_a_handle() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![room(), chain(HOME)]).await;
    let r = Arc::new(Room::default());
    w.pq.attach_matrix(r.clone());
    let d = w.pq.device().await.unwrap();
    let n = w.net.writes();
    let long = format!(r#"{{"type":"text","body":"{}"}}"#, "a".repeat(BODY_MAX + 1));
    let obo = format!(
        r#"{{"type":"text","body":"hi","onBehalfOf":"0x{}"}}"#,
        "11".repeat(32)
    );
    // a `file` goes only through `send_file`, which enters its key (a content without one opens nowhere)
    let z = format!("0x{}", "00".repeat(32));
    let file = format!(
        r#"{{"type":"file","mediaType":"image/png","name":"a.png","size":1,"sha256":"{z}","ctSha256":"{z}","url":"ar://{}"}}"#,
        "A".repeat(43)
    );
    let refused: Vec<(&[u8], &str)> = vec![
        (b"hi", "ContentInvalid"),
        (br#""hi""#, "ContentInvalid"),
        (br#"{"type":"call"}"#, "ContentInvalid"),
        (br#"{"type":"text","body":""}"#, "ContentInvalid"),
        (
            br#"{"type":"text","body":"hi","mediaType":"text/html"}"#,
            "ContentInvalid",
        ),
        (br#"{"type":"text","body":"hi","x":1}"#, "ContentInvalid"),
        (
            br#"{"type":"text","body":"hi","mediaType":null}"#,
            "ContentInvalid",
        ),
        (br#"{"type":"text","body":"hi","ts":1}"#, "ContentInvalid"),
        (obo.as_bytes(), "ContentInvalid"),
        (file.as_bytes(), "ContentInvalid"),
        (long.as_bytes(), "ContentTooLarge"),
    ];
    for (j, want) in refused {
        let e =
            w.pq.send(&s, &me(&w.alice), handle(j), Some(1), &opts(&w))
                .await;
        let shown = String::from_utf8_lossy(&j[..j.len().min(70)]).into_owned();
        assert_eq!(code(e), want, "{shown}");
    }
    assert_eq!(w.net.writes(), n, "nothing sent to the chain store");
    assert!(r.0.lock().unwrap().is_empty(), "nothing sent to the room");
    assert_eq!(
        w.pq.next_counter(&b.e, &d).await.unwrap(),
        0,
        "no counter taken"
    );
    // the twin: well formed (keys in any order), sent to both stores and shown with its `ts`
    let rep =
        w.pq.send(
            &s,
            &me(&w.alice),
            handle(br#"{"body":"hi","type":"text"}"#),
            Some(1),
            &opts(&w),
        )
        .await
        .unwrap();
    assert!(rep.message_id.is_some());
    assert_eq!(r.0.lock().unwrap().len(), 1);
    assert_eq!(w.net.writes_of("IPqChat.storeMessage").len(), 1);
    let tl = w.pq.timeline(&s.session_id);
    let shown: Value = tl
        .last()
        .unwrap()
        .content
        .with(|b| serde_json::from_slice(b).unwrap());
    assert_eq!(shown, json!({"type": "text", "body": "hi", "ts": 1}));
}

/// A list naming HCS: the send refused before anything is signed (`StoreUnsupported`), the chain store still read.
#[tokio::test(flavor = "multi_thread")]
async fn hcs_listed_refused_before_signing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let hcs = json!({"kind": "hcs", "topic": "0.0.1234"});
    let (b, s) = alice_sends(&w, vec![chain(HOME), hcs]).await;
    let e =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await;
    assert_eq!(code(e), "StoreUnsupported");
    let d = w.pq.device().await.unwrap();
    assert_eq!(
        w.pq.next_counter(&b.e, &d).await.unwrap(),
        0,
        "nothing signed"
    );
    assert_eq!(w.net.writes(), 0);
    // bob reads the chain store
    let bob = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        conf(),
    );
    let ep = bob
        .open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .unwrap();
    let ep = bob.use_epoch(&s, ep).await.unwrap();
    bob.confirm_stores(&ep).await.unwrap();
    bob.accept(&s, ChainSpend::No).await.unwrap();
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"read","type":"text"}"#,
    )
    .await;
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [hex(&m.payload)]}),
    );
    assert_eq!(
        bob.read_chain_store(&ep, &entry(&chain(HOME)))
            .await
            .unwrap(),
        1
    );
}

/// UA-7 §4.2's list rules: no message store, two rooms, the same chain store twice: `StoreListInvalid`, nothing signed.
#[tokio::test(flavor = "multi_thread")]
async fn store_list_invalid() {
    let _one = ONE.lock().await;
    for stores in [
        vec![],
        vec![json!({"kind": "libp2p"})],
        vec![
            room(),
            json!({"kind": "matrix", "room": "!other:example.org"}),
        ],
        vec![chain(HOME), chain(HOME)],
        vec![chainstore(STORE), chainstore(STORE)],
    ] {
        let w = ready().await;
        let (b, s) = alice_sends(&w, stores.clone()).await;
        let e =
            w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
                .await;
        assert_eq!(code(e), "StoreListInvalid", "{stores:?}");
        let d = w.pq.device().await.unwrap();
        assert_eq!(w.pq.next_counter(&b.e, &d).await.unwrap(), 0);
        assert_eq!(w.net.writes(), 0);
    }
}

/// A non-admin's rekey adding a chain store: told (`StoresChanged`, not by an admin), not written to or read until the user
/// confirms it, the confirmed store still served; an admin's rekey told as by an admin.
#[tokio::test(flavor = "multi_thread")]
async fn rekey_by_a_member_adds_an_unconfirmed_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let e1 = signed_epoch(
        &w,
        &w.bob,
        Some(&b.e),
        2,
        &[&w.alice, &w.bob],
        vec![chain(HOME), chain(REPLICA)],
    )
    .await;
    child(&w.net, HOME, &b.e.id, &e1.e.id);
    let ep1 =
        w.pq.open_epoch(&s, &e1.e.id, &w.alice.key, &w.alice.ua, None)
            .await
            .unwrap();
    let ep1 = w.pq.use_epoch(&s, ep1).await.unwrap();
    assert_eq!(
        w.pq.events(),
        [Event::StoresChanged {
            session: s.session_id.clone(),
            author: w.bob.ua.clone(),
            by_admin: false
        }]
    );
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(
        rep.stores,
        [(0, rep.stores[0].1.clone()), (1, Delivery::Unconfirmed)]
    );
    assert!(sent(&rep.stores[0].1));
    let st = w.net.writes_of("IPqChat.storeMessage");
    assert_eq!(st.len(), 1);
    assert_eq!(
        code(w.pq.read_chain_store(&ep1, &entry(&chain(REPLICA))).await),
        "StoreUnconfirmed"
    );
    assert_eq!(w.net.reads_of("IPqChat.storedRange"), 0);
    // confirmed, the new chain store asks the spend consent again (E-3): refused before anything is signed, then sent
    w.pq.confirm_stores(&ep1).await.unwrap();
    let e =
        w.pq.send_content(&s, &me(&w.alice), &txt("y"), None, &opts(&w))
            .await;
    assert_eq!(code(e), "ChainCostUnconfirmed");
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("y"), None, &opts(&w))
            .await
            .unwrap();
    assert!(rep.stores.iter().all(|(_, d)| sent(d)));
    // an admin's rekey (alice) adding a store: told as by an admin
    let e2 = signed_epoch(
        &w,
        &w.alice,
        Some(&e1.e),
        3,
        &[&w.alice, &w.bob],
        vec![chain(HOME), chain(REPLICA), room()],
    )
    .await;
    let ep2 =
        w.pq.open_epoch(&s, &e2.e.id, &w.alice.key, &w.alice.ua, None)
            .await
            .unwrap();
    w.pq.use_epoch(&s, ep2).await.unwrap();
    assert_eq!(
        w.pq.events(),
        [Event::StoresChanged {
            session: s.session_id.clone(),
            author: w.alice.ua.clone(),
            by_admin: true
        }]
    );
}

/// #gas-answer-standing: a first open with no preview confirms the list; the gas question then stands until a yes.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_chain_store_asks_for_its_gas() {
    let _one = ONE.lock().await;
    let w = ready().await;
    // the first use on this device confirms the list: the question stands
    let b = signed_epoch(
        &w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        vec![chain(HOME)],
    )
    .await;
    let s = sref(&b.e);
    let first = OpenEpoch {
        chain: CHAIN.into(),
        epoch: b.e.clone(),
        k: b.k.clone(),
    };
    let ep = w.pq.use_epoch(&s, first).await.unwrap();
    assert!(
        !w.pq.chain_spend_asked(&ep).await.unwrap(),
        "none confirmed"
    );
    w.pq.confirm_first_stores(&ep).await.unwrap();
    assert!(w.pq.chain_spend_asked(&ep).await.unwrap(), "no answer yet");
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::YesWithoutFigure)
        .await
        .unwrap();
    assert!(!w.pq.chain_spend_asked(&ep).await.unwrap(), "after a yes");
}

/// #store-confirmed: a session whose preview showed an empty list, accepted, then opened under an epoch that lists a store: the
/// open confirms nothing (control: the same first open with no preview, the test above).
#[tokio::test(flavor = "multi_thread")]
async fn a_first_open_after_a_preview_confirms_nothing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let b = signed_epoch(
        &w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        vec![chain(HOME)],
    )
    .await;
    let s = sref(&b.e);
    w.pq.stores_shown(&s.session_id, &[]).await.unwrap();
    w.pq.accept(&s, ChainSpend::YesWithoutFigure).await.unwrap();
    let first = OpenEpoch {
        chain: CHAIN.into(),
        epoch: b.e.clone(),
        k: b.k.clone(),
    };
    let ep = w.pq.use_epoch(&s, first).await.unwrap();
    w.pq.confirm_first_stores(&ep).await.unwrap();
    let r = w.pq.read_chain_store(&ep, &entry(&chain(HOME))).await;
    assert_eq!(code(r), "StoreUnconfirmed");
    assert_eq!(w.net.reads_of("IPqChat.storedCount"), 0, "nothing asked");
}

/// #gas-answer-standing, #store-confirmed: a chain store a later epoch adds to a session of a room is confirmed neither by the
/// next open nor by the yes, and the gas question is asked only once the user confirms it.
#[tokio::test(flavor = "multi_thread")]
async fn the_gas_answer_never_confirms_a_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![room()]).await;
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::No)
        .await
        .unwrap();
    let stores = vec![room(), chain(HOME)];
    let e1 = signed_epoch(&w, &w.bob, Some(&b.e), 2, &[&w.alice, &w.bob], stores).await;
    child(&w.net, HOME, &b.e.id, &e1.e.id);
    let ep1 =
        w.pq.open_epoch(&s, &e1.e.id, &w.alice.key, &w.alice.ua, None)
            .await
            .unwrap();
    let ep1 = w.pq.use_epoch(&s, ep1).await.unwrap();
    w.pq.confirm_first_stores(&ep1).await.unwrap();
    let unread = || async { code(w.pq.read_chain_store(&ep1, &entry(&chain(HOME))).await) };
    assert_eq!(unread().await, "StoreUnconfirmed", "the next open");
    assert!(!w.pq.chain_spend_asked(&ep1).await.unwrap(), "not used yet");
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::YesWithoutFigure)
        .await
        .unwrap();
    assert_eq!(unread().await, "StoreUnconfirmed", "the yes");
    // confirmed by the user: the question is asked again
    w.pq.confirm_stores(&ep1).await.unwrap();
    assert!(w.pq.chain_spend_asked(&ep1).await.unwrap());
}

/// #store-confirmed points 2 and 4, a flat session: each store that waits is listed with the epoch that added it, its author
/// and whether an admin then, with no request to it; the confirmation takes the list as shown, refuses a changed one, and
/// asks the gas again.
#[tokio::test(flavor = "multi_thread")]
async fn the_stores_that_wait_are_confirmed_as_shown() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let alice = me(&w.alice);
    assert_eq!(w.pq.stores_waiting(&s, &alice, None).await.unwrap(), []);
    let two = vec![chain(HOME), chain(REPLICA)];
    let e1 = signed_epoch(&w, &w.bob, Some(&b.e), 2, &[&w.alice, &w.bob], two).await;
    child(&w.net, HOME, &b.e.id, &e1.e.id);
    let used = |id: String| {
        let (w, s) = (&w, &s);
        async move {
            let (key, ua) = (&w.alice.key, &w.alice.ua);
            let ep = w.pq.open_epoch(s, &id, key, ua, None).await.unwrap();
            w.pq.use_epoch(s, ep).await.unwrap()
        }
    };
    let ep1 = used(e1.e.id.clone()).await;
    let shown = w.pq.stores_waiting(&s, &alice, None).await.unwrap();
    let said = |v: &[WaitingStore]| {
        v.iter()
            .map(|x| {
                let StoreAdded::By {
                    epoch,
                    author,
                    by_admin,
                } = x.added.clone()
                else {
                    panic!("{x:?}")
                };
                (x.index, x.kind, epoch, author, by_admin)
            })
            .collect::<Vec<_>>()
    };
    let bobs = (1, "chain", 1, w.bob.ua.clone(), false);
    assert_eq!(said(&shown), std::slice::from_ref(&bobs));
    assert_eq!(shown[0].chain.as_deref(), Some(CHAIN));
    // an admin's rekey between the list and the confirmation: another list, nothing confirmed
    let three = vec![chain(HOME), chain(REPLICA), room()];
    let e2 = signed_epoch(&w, &w.alice, Some(&e1.e), 3, &[&w.alice, &w.bob], three).await;
    child(&w.net, HOME, &e1.e.id, &e2.e.id);
    let ep2 = used(e2.e.id.clone()).await;
    let r = w.pq.confirm_waiting(&s.session_id, &shown).await;
    assert_eq!(code(r), "StoreListChanged");
    for ep in [&ep1, &ep2] {
        let r = w.pq.read_chain_store(ep, &entry(&chain(REPLICA))).await;
        assert_eq!(code(r), "StoreUnconfirmed");
    }
    let shown = w.pq.stores_waiting(&s, &alice, None).await.unwrap();
    let alices = (2, "matrix", 2, w.alice.ua.clone(), true);
    assert_eq!(said(&shown), [bobs, alices]);
    assert_eq!(
        (
            w.net.reads_of("IPqChat.storedCount"),
            w.net.reads_of("IPqChat.storedRange")
        ),
        (0, 0),
        "nothing asked of a store that waits"
    );
    // left waiting, it stays out across a restart of the device
    let again = PqChat::with_net(w.app.clone(), w.net.clone(), w.store.clone(), conf());
    let ep = again
        .open_epoch(&s, &e2.e.id, &w.alice.key, &w.alice.ua, None)
        .await
        .unwrap();
    let ep = again.use_epoch(&s, ep).await.unwrap();
    let r = again.read_chain_store(&ep, &entry(&chain(REPLICA))).await;
    assert_eq!(code(r), "StoreUnconfirmed");
    // the list as shown now: confirmed, local, the gas asked again
    let before = w.net.writes();
    assert!(w.pq.confirm_waiting(&s.session_id, &shown).await.unwrap());
    assert_eq!(w.net.writes(), before);
    assert!(w.pq.chain_spend_asked(&ep2).await.unwrap());
    assert_eq!(w.pq.stores_waiting(&s, &alice, None).await.unwrap(), []);
    let hint = w.app.pqchat_hint(ep2.k.clone()).unwrap();
    w.net.answer(
        REPLICA,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({ "0": [] }),
    );
    w.pq.read_chain_store(&ep2, &entry(&chain(REPLICA)))
        .await
        .unwrap();
}

/// Controller call 2026-12-31: a store whose adding epoch this device cannot read is listed as such, never as a member's. The
/// device's user joined later, or was out of the session when it was added (a gap).
#[tokio::test(flavor = "multi_thread")]
async fn a_store_added_out_of_sight_says_so() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let both = || vec![chain(HOME), chain(REPLICA)];
    let (us, them) = ([&w.bob, &w.alice], [&w.alice, &w.carol]);
    // joined later: the session's epoch 0, not bob's, lists it already. A gap: epoch 1, not bob's, adds it
    for gap in [false, true] {
        let n = if gap { 10 } else { 20 };
        let e0 = match gap {
            true => signed_epoch(&w, &w.alice, None, n, &us, vec![chain(HOME)]).await,
            false => signed_epoch(&w, &w.alice, None, n, &them, both()).await,
        };
        let mut last = e0;
        if gap {
            let e1 = signed_epoch(&w, &w.alice, Some(&last.e), n + 1, &them, both()).await;
            child(&w.net, HOME, &last.e.id, &e1.e.id);
            last = e1;
        }
        let e = signed_epoch(&w, &w.alice, Some(&last.e), n + 2, &us, both()).await;
        child(&w.net, HOME, &last.e.id, &e.e.id);
        let s = sref(&e.e);
        w.pq.stores_shown(&s.session_id, &[entry(&chain(HOME))])
            .await
            .unwrap();
        w.pq.accept(&s, ChainSpend::No).await.unwrap();
        let (key, ua) = (&w.bob.key, &w.bob.ua);
        let ep = w.pq.open_epoch(&s, &e.e.id, key, ua, None).await.unwrap();
        w.pq.use_epoch(&s, ep).await.unwrap();
        let shown = w.pq.stores_waiting(&s, &me(&w.bob), None).await.unwrap();
        assert_eq!(shown.len(), 1, "gap {gap}");
        assert_eq!(
            (shown[0].index, &shown[0].added),
            (1, &StoreAdded::Unknown),
            "gap {gap}"
        );
        w.pq.confirm_waiting(&s.session_id, &shown).await.unwrap();
    }
    // a read at home that fails: not named, and not kept so: named once it answers, and from then on without it
    let e0 = signed_epoch(&w, &w.alice, None, 30, &us, vec![chain(HOME)]).await;
    let e = signed_epoch(&w, &w.alice, Some(&e0.e), 31, &us, both()).await;
    child(&w.net, HOME, &e0.e.id, &e.e.id);
    let s = sref(&e.e);
    w.pq.stores_shown(&s.session_id, &[entry(&chain(HOME))])
        .await
        .unwrap();
    w.pq.accept(&s, ChainSpend::No).await.unwrap();
    let (key, ua) = (&w.bob.key, &w.bob.ua);
    let ep = w.pq.open_epoch(&s, &e.e.id, key, ua, None).await.unwrap();
    w.pq.use_epoch(&s, ep).await.unwrap();
    for (step, down, known) in [(1, true, false), (2, false, true), (3, true, true)] {
        if down {
            w.net.forget("IPqChat.sessionOf");
        } else {
            put_record(&w.net, HOME, &e0.e);
        }
        let shown = w.pq.stores_waiting(&s, &me(&w.bob), None).await.unwrap();
        assert_eq!(shown.len(), 1, "step {step}");
        let named = shown[0].added != StoreAdded::Unknown;
        assert_eq!(named, known, "step {step}: {shown:?}");
    }
}

/// #store-confirmed point 2: who added a store is looked for once per session, epoch in use and UA, whatever the answer: the
/// second open asks the home for no ancestor. Looked for again: for another UA, under a later epoch, and after a lock.
#[tokio::test(flavor = "multi_thread")]
async fn who_added_a_store_is_asked_once() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (us, them) = ([&w.bob, &w.alice], [&w.alice, &w.carol]);
    let both = || vec![chain(HOME), chain(REPLICA)];
    let reads = || w.net.reads.lock().unwrap().len();
    // the epoch before was bob's too (who added it: epoch 1's author), or was not (not known, and no read will tell)
    for (n, before, known) in [(10, us, true), (20, them, false)] {
        let first = if known { vec![chain(HOME)] } else { both() };
        let e0 = signed_epoch(&w, &w.alice, None, n, &before, first).await;
        let mut last = signed_epoch(&w, &w.alice, Some(&e0.e), n + 1, &us, both()).await;
        child(&w.net, HOME, &e0.e.id, &last.e.id);
        let s = sref(&last.e);
        w.pq.stores_shown(&s.session_id, &[entry(&chain(HOME))])
            .await
            .unwrap();
        w.pq.accept(&s, ChainSpend::No).await.unwrap();
        // what one look costs, and that it names the store or not
        let look = |who: &Acc| {
            let (w, s, who) = (&w, &s, me(who));
            async move {
                let n = reads();
                let shown = w.pq.stores_waiting(s, &who, None).await.unwrap();
                assert_eq!(shown.len(), 1);
                (reads() - n, shown[0].added != StoreAdded::Unknown)
            }
        };
        let used = |id: String| {
            let (w, s) = (&w, &s);
            async move {
                let (key, ua) = (&w.bob.key, &w.bob.ua);
                let ep = w.pq.open_epoch(s, &id, key, ua, None).await.unwrap();
                w.pq.use_epoch(s, ep).await.unwrap();
            }
        };
        used(last.e.id.clone()).await;
        let (asked, named) = look(&w.bob).await;
        assert!(asked > 0 && named == known, "known {known}: the first open");
        assert_eq!(look(&w.bob).await, (0, known), "the second open");
        assert!(look(&w.alice).await.0 > 0, "another UA's own answer");
        look(&w.bob).await;
        let e2 = signed_epoch(&w, &w.alice, Some(&last.e), n + 2, &us, both()).await;
        child(&w.net, HOME, &last.e.id, &e2.e.id);
        last = e2;
        used(last.e.id.clone()).await;
        let (asked, named) = look(&w.bob).await;
        assert!(asked > 0 && named == known, "known {known}: a later epoch");
        assert_eq!(look(&w.bob).await, (0, known), "the later epoch again");
        w.pq.locked();
        used(last.e.id.clone()).await;
        for when in ["over a lock", "while locked"] {
            assert!(look(&w.bob).await.0 > 0, "nothing kept {when}");
        }
        // unlocked again, an answer is kept again
        let _ = w.pq.resume(&me(&w.bob)).await;
        used(last.e.id.clone()).await;
        look(&w.bob).await;
        assert_eq!(look(&w.bob).await, (0, known), "after the unlock");
    }
}

/// The same for a store added more than `ADDED_MAX` epochs ago (control: exactly that many, still named).
#[tokio::test(flavor = "multi_thread")]
async fn a_store_added_long_ago_says_so() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let mut last = b.e;
    for n in 1..=ADDED_MAX as u64 + 1 {
        let both = vec![chain(HOME), chain(REPLICA)];
        let e = signed_epoch(&w, &w.bob, Some(&last), 100 + n, &[&w.alice, &w.bob], both).await;
        child(&w.net, HOME, &last.id, &e.e.id);
        last = e.e;
        if n < ADDED_MAX as u64 {
            continue;
        }
        let (key, ua) = (&w.alice.key, &w.alice.ua);
        let ep = w.pq.open_epoch(&s, &last.id, key, ua, None).await.unwrap();
        w.pq.use_epoch(&s, ep).await.unwrap();
        let shown = w.pq.stores_waiting(&s, &me(&w.alice), None).await.unwrap();
        let want = match n == ADDED_MAX as u64 {
            true => StoreAdded::By {
                epoch: 1,
                author: w.bob.ua.clone(),
                by_admin: false,
            },
            false => StoreAdded::Unknown,
        };
        assert_eq!((shown.len(), &shown[0].added), (1, &want), "epoch {n}");
    }
}

/// Review B-12: a session accepted after a preview that listed no store: a rekey that adds one is told all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_added_to_an_empty_list_is_told() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let b = signed_epoch(&w, &w.alice, None, 1, &[&w.alice, &w.bob], vec![room()]).await;
    let s = sref(&b.e);
    w.pq.stores_shown(&s.session_id, &[]).await.unwrap();
    w.pq.accept(&s, ChainSpend::YesWithoutFigure).await.unwrap();
    let list = vec![room(), chain(HOME)];
    let e1 = signed_epoch(&w, &w.bob, Some(&b.e), 2, &[&w.alice, &w.bob], list).await;
    child(&w.net, HOME, &b.e.id, &e1.e.id);
    let (key, ua) = (&w.alice.key, &w.alice.ua);
    let ep = w.pq.open_epoch(&s, &e1.e.id, key, ua, None).await.unwrap();
    w.pq.use_epoch(&s, ep).await.unwrap();
    let told = w.pq.events();
    let is = |e: &Event| matches!(e, Event::StoresChanged { author, .. } if *author == w.bob.ua);
    assert!(told.iter().any(is), "{told:?}");
    // nor does its confirmation take the acceptance's yes for a store that was not listed then
    let shown = w.pq.stores_waiting(&s, &me(&w.alice), None).await.unwrap();
    assert_eq!(shown.len(), 2);
    w.pq.confirm_waiting(&s.session_id, &shown).await.unwrap();
    let ep = w.pq.open_epoch(&s, &e1.e.id, key, ua, None).await.unwrap();
    assert!(w.pq.chain_spend_asked(&ep).await.unwrap());
}

/// A Matrix room listed without an attached client: `MatrixDetached`, nothing signed.
#[tokio::test(flavor = "multi_thread")]
async fn matrix_detached() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![room(), chain(HOME)]).await;
    let e =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await;
    assert_eq!(code(e), "MatrixDetached");
    let d = w.pq.device().await.unwrap();
    assert_eq!(
        (w.pq.next_counter(&b.e, &d).await.unwrap(), w.net.writes()),
        (0, 0)
    );
}

/// A chain store on a chain the app serves as a test chain is warned about; one on another chain is not.
#[tokio::test(flavor = "multi_thread")]
async fn test_chain_store_warned() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let mut c = conf();
    c.chains.push(ChainConf {
        chain: TESTNET.into(),
        chain_uid: common::sdk::testnet_uid(),
        chainstore_code_hash: None,
        chainstore_address: None,
        registry: REGISTRY.into(),
        factory: FACTORY.into(),
        tree_gas: None,
    });
    let pq = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        c,
    );
    let test = json!({"kind": "chain", "chainId": "43113", "chainUid": common::sdk::testnet_uid(), "contract": HOME});
    let info: pqchat_core::session::Info =
        serde_json::from_value(json!({"stores": [chain(HOME), test], "name": "", "topic": ""}))
            .unwrap();
    assert_eq!(pq.test_chain_stores(&info), [entry(&test)]);
}

/// Plan T10b (owner 2026-11-22): alice sends a `file` content to a chain store; the sealed item comes back for the app to post
/// (nothing posted), its object padded to its bucket; her own timeline shows the content without a key; bob's client receives
/// the envelope, reads the file's public fields and opens the object, its length and `ctSha256` checked before any
/// decryption (a flipped byte `FileHashMismatch`, a short object `FileLength`, each beside the control), no write caused.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_is_sent_and_read() {
    use pqchat_core::file::FileToSend;
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let file: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    let f = FileToSend {
        file: file.clone(),
        media_type: "application/octet-stream".into(),
        name: "a.bin".into(),
        max_object: 1 << 30,
    };
    let (rep, up) =
        w.pq.send_file(&s, &me(&w.alice), &f, None, &opts(&w))
            .await
            .unwrap();
    assert!(rep.stores.iter().all(|(_, d)| sent(d)), "{rep:?}");
    assert!(up.url.starts_with("ar://") && up.size == 1000);
    // the object is the item's data: exactly bucket(1000) + 16 = 2^16 + 16 B
    let object = up.item[up.item.len() - ((1 << 16) + 16)..].to_vec();
    // her own timeline: a file, its content without a key
    let mine = w.pq.timeline(&s.session_id);
    let own = mine
        .iter()
        .find(|m| w.pq.file_info(m.content.clone()).is_ok())
        .unwrap();
    assert!(own.supported);
    let shown: Value = own.content.with(|c| serde_json::from_slice(c).unwrap());
    assert!(shown.get("key").is_none(), "{shown}");
    assert_eq!(shown["url"], up.url.as_str());
    // bob's client receives it from the store
    let st = w.net.writes_of("IPqChat.storeMessage");
    let env = unhex(st[0]["env"].as_str().unwrap()).unwrap();
    let bob = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        conf(),
    );
    let ep = OpenEpoch {
        chain: CHAIN.into(),
        epoch: b.e.clone(),
        k: b.k.clone(),
    };
    let got = bob.receive(&ep, env).await.unwrap();
    let info: Value = bob
        .file_info(got.content.clone())
        .unwrap()
        .with(|b| serde_json::from_slice(b).unwrap());
    assert_eq!(
        (
            &info["url"],
            &info["size"],
            &info["name"],
            &info["ctSha256"]
        ),
        (
            &json!(up.url),
            &json!(1000),
            &json!("a.bin"),
            &json!(up.ct_sha256)
        )
    );
    // the key stays in the content's own handle, never in what the app reads
    assert!(info.get("key").is_none(), "{info}");
    assert!(got
        .content
        .with(|b| serde_json::from_slice::<Value>(b).unwrap())["key"]
        .is_string());
    let writes = w.net.writes();
    let mut flip = object.clone();
    flip[1000] ^= 1;
    assert_eq!(
        code(bob.open_file(got.content.clone(), flip)),
        "FileHashMismatch"
    );
    assert_eq!(
        code(bob.open_file(got.content.clone(), object[..object.len() - 1].to_vec())),
        "FileLength"
    );
    let opened = bob.open_file(got.content.clone(), object).unwrap();
    assert_eq!(opened.with(|b| b.to_vec()), file, "control");
    assert_eq!(w.net.writes(), writes, "no write from a read");
    // a text content is no file
    assert!(bob.file_info(own.content.clone()).is_ok());
    // review T26 C-10: an own message's handle and a file's info handle are built sealed: no copy call overwrites them
    let info_h = bob.file_info(own.content.clone()).unwrap();
    for (what, h) in [("own", &own.content), ("file info", &info_h)] {
        let zeros = vec![0; h.len()];
        assert!(
            scaas_ua::wallet::secret_write(h.id(), &zeros).is_err(),
            "{what}"
        );
    }
    let twin = Arc::new(scaas_ua::wallet::SecretBytes::new(4).unwrap());
    assert!(
        scaas_ua::wallet::secret_write(twin.id(), &[1; 4]).is_ok(),
        "control: a secret made to be written"
    );
    let t =
        w.pq.send_content(&s, &me(&w.alice), &txt("hi"), None, &opts(&w))
            .await
            .unwrap();
    assert!(t.message_id.is_some());
    let text =
        w.pq.timeline(&s.session_id)
            .into_iter()
            .find(|m| m.id == t.message_id.clone().unwrap())
            .unwrap();
    assert_eq!(code(bob.file_info(text.content)), "ContentInvalid");
}

/// PqChat's scope carries its app id (owner 2026-11-22): `scaas-ua`'s `keccak256("scaas.pqchat.v1")`, the root
/// `seal_for_arweave` derives from.
#[test]
fn the_scope_has_pqchat_s_app_id() {
    assert_eq!(
        pqchat_core::APP_ID,
        hex(&scaas_ua::wallet::pqchat::app_id())
    );
}

/// Bob's crate over `w`'s port, `s`'s epoch `b` open and in use, accepted without the spend consent; its stores confirmed
/// only when `confirm`.
async fn bob_reads(
    w: &World,
    s: &SessionRef,
    b: &Built,
    confirm: bool,
) -> (Arc<PqChat>, Arc<OpenEpoch>) {
    let bob = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        conf(),
    );
    let ep = bob
        .open_epoch(s, &b.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .unwrap();
    let ep = bob.use_epoch(s, ep).await.unwrap();
    if confirm {
        bob.confirm_stores(&ep).await.unwrap();
    }
    bob.accept(s, ChainSpend::No).await.unwrap();
    (bob, ep)
}

/// The owner's ruling of 2026-11-28: a `chainstore` entry (a `PqChatStore`, CTR-CHAT-0022) is a message store this build serves.
/// One send writes the same bytes to the room, the `PqChat` chain store and the `PqChatStore` (`storeMessage` at the store's own
/// address, after its trusted `supportsInterface(IPqChatStore)` read); bob pages the store by `storedRange` at its address; the
/// largest text's envelope fits the store's 24,416 B.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_written_and_read() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![room(), chain(HOME), chainstore(STORE)]).await;
    let r = Arc::new(Room::default());
    w.pq.attach_matrix(r.clone());
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("hi"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores.len(), 3);
    assert!(rep.stores.iter().all(|(_, d)| sent(d)), "{rep:?}");
    let st = stored(&w);
    assert_eq!(
        st.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
        [HOME, STORE]
    );
    assert_eq!(st[0].1, st[1].1, "the same bytes to every store");
    let ev = r.0.lock().unwrap().clone();
    let (_, env) = pqchat_core::matrix::parse(ev[0].1.to_string().as_bytes()).unwrap();
    assert_eq!(st[1].1["env"], hex(&env));
    // the identity read, at the store, under the trusted mark
    let ids: Vec<_> = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|x| x.1 == "PqChatStore.supportsInterface")
        .map(|x| x.0.clone())
        .collect();
    assert_eq!(ids, [STORE]);
    assert_eq!(
        pqchat_core::net::trust("PqChatStore.supportsInterface").unwrap(),
        pqchat_core::net::Trust::Trusted
    );
    // bob reads the store at its own address
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"read","type":"text"}"#,
    )
    .await;
    w.net.answer(
        STORE,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [hex(&m.payload)]}),
    );
    assert_eq!(
        bob.read_chain_store(&ep, &entry(&chainstore(STORE)))
            .await
            .unwrap(),
        1
    );
    // the largest text: its envelope within `PqChatStore`'s bound (24,576 B blob, `env` at most 24,416 B)
    let n = stored(&w).len();
    let rep =
        w.pq.send_content(
            &s,
            &me(&w.alice),
            &txt(&"a".repeat(BODY_MAX)),
            None,
            &opts(&w),
        )
        .await
        .unwrap();
    assert!(rep.stores.iter().all(|(_, d)| sent(d)), "{rep:?}");
    let big = &stored(&w)[n + 1].1;
    let len = unhex(big["env"].as_str().unwrap()).unwrap().len();
    assert!(len <= 24_416, "{len}");
}

/// A `chainstore` contract that does not answer `supportsInterface(IPqChatStore)` true is neither written nor read
/// (`InstanceUnlisted`); the same store answering true is (the positive control, first).
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_identity_checked() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE)]).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    store_at(&w, STORE, false);
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores[0].1, Delivery::Failed("InstanceUnlisted"));
    assert_eq!(stored(&w).len(), 1);
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let e = bob.read_chain_store(&ep, &entry(&chainstore(STORE))).await;
    assert_eq!(code(e), "InstanceUnlisted");
    assert_eq!(w.net.reads_of("IPqChat.storedRange"), 0);
}

/// Review E-1 (3): a `chainstore` entry names the address the release data pins (CREATE2 binds the init code, so the store's
/// state started empty): another address with the pinned code that claims the interface (a constructor could have written
/// its lists) is neither written nor read, not even its code read; the pinned address beside it is written.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_address_pinned() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    store_at(&w, UNLISTED, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE), chainstore(UNLISTED)]).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    assert_eq!(rep.stores[1].1, Delivery::Failed("InstanceUnlisted"));
    assert_eq!(
        stored(&w).iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
        [STORE]
    );
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let e = bob
        .read_chain_store(&ep, &entry(&chainstore(UNLISTED)))
        .await;
    assert_eq!(code(e), "InstanceUnlisted");
    let at_other = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0 == UNLISTED)
        .count();
    assert_eq!(at_other, 0, "nothing read at the other address");
}

/// A `chainstore` entry names its chain by `chainId` too (C-Chain and Fuji share `chainUid`): an entry whose chain id the app's
/// chain does not state is neither written nor read (`InstanceUnlisted`, nothing read at the address); the entry with the chain's
/// id is written.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_names_its_chain_id() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let fuji = chainstore_on("43113", STORE);
    let (_, s) = alice_sends(&w, vec![chainstore(STORE), fuji.clone()]).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    assert!(
        matches!(&rep.stores[1].1, Delivery::Failed(c) if *c == "InstanceUnlisted"),
        "{rep:?}"
    );
    assert_eq!(stored(&w).len(), 1);
    assert_eq!(w.net.reads_of("PqChatStore.supportsInterface"), 1);
}

/// `chainstore` gas only under the session's spend consent: without it the send is refused before anything is signed
/// (`ChainCostUnconfirmed`); consented, the store is written.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_cost_unconfirmed() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE)]).await;
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::No)
        .await
        .unwrap();
    let e =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await;
    assert_eq!(code(e), "ChainCostUnconfirmed");
    let d = w.pq.device().await.unwrap();
    assert_eq!(
        (w.pq.next_counter(&b.e, &d).await.unwrap(), w.net.writes()),
        (0, 0)
    );
    w.pq.consent_chain_spend(&s.session_id, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    assert_eq!(stored(&w).len(), 1);
}

/// A `chainstore` the user has not confirmed is neither read nor written (`StoreUnconfirmed`): nothing read at its address,
/// nothing signed; once confirmed it is read.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_unconfirmed_neither_read_nor_written() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE)]).await;
    let (bob, ep) = bob_reads(&w, &s, &b, false).await;
    bob.consent_chain_spend(&s.session_id, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let st = entry(&chainstore(STORE));
    assert_eq!(
        code(bob.read_chain_store(&ep, &st).await),
        "StoreUnconfirmed"
    );
    let e = bob
        .send_content(&s, &me(&w.bob), &txt("x"), None, &opts(&w))
        .await;
    assert_eq!(code(e), "StoreUnconfirmed");
    assert_eq!(w.net.writes(), 0);
    assert_eq!(
        (
            w.net.reads_of("IPqChat.storedRange"),
            w.net.reads_of("PqChatStore.supportsInterface")
        ),
        (0, 0)
    );
    // the positive control: confirmed, it is read
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    w.net.answer(
        STORE,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": []}),
    );
    bob.confirm_stores(&ep).await.unwrap();
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 0);
    assert_eq!(w.net.reads_of("IPqChat.storedCount"), 1);
}

/// Spec 2026-11-21 §5.5 (C4): a `chainstore` contract is trusted only when its runtime code hash (a trusted read) equals the
/// one the chain pins: the store's address with other code that claims the interface is neither written nor read
/// (`InstanceUnlisted`, its interface not even asked), and a chain that pins no hash serves no `chainstore` entry; the pinned
/// code at that address is written first (the positive control).
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_code_hash_pinned() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE)]).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    w.net.code(STORE, &hex(&[0xbd; 32]));
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores[0].1, Delivery::Failed("InstanceUnlisted"));
    assert_eq!(stored(&w).len(), 1);
    assert_eq!(
        w.net.reads_of("PqChatStore.supportsInterface"),
        1,
        "the other code's interface not asked"
    );
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let e = bob.read_chain_store(&ep, &entry(&chainstore(STORE))).await;
    assert_eq!(code(e), "InstanceUnlisted");
    w.net.code(STORE, STORE_CODE);
    // a chain that pins no `PqChatStore` hash, or no address: the pinned code there is not trusted either
    for no_pin in [true, false] {
        let mut c = conf();
        if no_pin {
            c.chains[0].chainstore_code_hash = None;
        } else {
            c.chains[0].chainstore_address = None;
        }
        let carol = PqChat::with_net(
            w.app.clone(),
            w.net.clone(),
            Arc::new(MemoryStore::new()),
            c,
        );
        let ep = carol
            .open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
            .await
            .unwrap();
        let ep = carol.use_epoch(&s, ep).await.unwrap();
        carol.confirm_stores(&ep).await.unwrap();
        carol.accept(&s, ChainSpend::No).await.unwrap();
        let e = carol
            .read_chain_store(&ep, &entry(&chainstore(STORE)))
            .await;
        assert_eq!(code(e), "InstanceUnlisted", "no pin {no_pin}");
    }
    assert_eq!(w.net.reads_of("IPqChat.storedRange"), 0);
}

/// The crate over the world's port serving the test chain profile (`fuji-testnet`, chain id 43113) first and then `local` (31337),
/// one block 0 under two chain ids with the store pinned: two words (NET-ALL-0022: the chain id is in the word).
fn two_ids(w: &World) -> Arc<PqChat> {
    let mut c = conf();
    let mut t = c.chains[0].clone();
    t.chain = TESTNET.into();
    t.chain_uid = common::sdk::testnet_uid();
    c.chains.insert(0, t);
    PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        c,
    )
}

/// Reviews A-4, A-5, D-1, A-9 (a), (b): a `chain` or `chainstore` entry resolves by its `(chainId, chainUid)` pair, the chain id
/// the SDK chain profile's (no second copy): two served chains of one block 0, the first of another id, still serve the 31337
/// entry; a `chain` entry naming a chain id no served chain has is not written (its `chain_uid` alone no longer serves it); a
/// served chain without a chain profile, or whose `chain_uid` is not its chain profile's (R-8: neither an entry naming that
/// copy nor one naming the chain profile's own pair), serves no entry; and only the entry of the test chain's id is warned as a test store.
#[tokio::test(flavor = "multi_thread")]
async fn store_entries_resolve_by_the_chain_pair() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let pq = two_ids(&w);
    let fuji_home =
        json!({"kind": "chain", "chainId": "43114", "chainUid": uid(), "contract": HOME});
    let (_, s) = alice_sends_on(&w, &pq, vec![chainstore(STORE), chain(HOME), fuji_home]).await;
    let rep = pq
        .send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert!(sent(&rep.stores[0].1) && sent(&rep.stores[1].1), "{rep:?}");
    assert_eq!(rep.stores[2].1, Delivery::Failed("InstanceUnlisted"));
    // only the entry of the test chain's id is a test store
    let info: pqchat_core::session::Info = serde_json::from_value(
        json!({"stores": [chainstore(STORE), chainstore_on("43113", STORE)], "name": "", "topic": ""}),
    )
    .unwrap();
    assert_eq!(
        pq.test_chain_stores(&info),
        [entry(&chainstore_on("43113", STORE))]
    );
    // a served chain the SDK has no chain profile of names no entry, whatever its `chain_uid`
    let mut c = conf();
    let mut x = c.chains[0].clone();
    x.chain = "nowhere".into();
    x.chain_uid = hex(&[9; 32]);
    c.chains.push(x);
    // review R-8: a `ChainConf` whose `chain_uid` is not its chain profile's (a mis-set copy) serves nothing either
    let mut y = c.chains[0].clone();
    y.chain_uid = hex(&[9; 32]);
    c.chains.push(y);
    let pq = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        c,
    );
    let none = json!({"kind": "chainstore", "chainId": "31337", "chainUid": hex(&[9; 32]), "contract": STORE});
    let (_, s) = alice_sends_on(&w, &pq, vec![chainstore(STORE), none]).await;
    let rep = pq
        .send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    assert_eq!(rep.stores[1].1, Delivery::Failed("InstanceUnlisted"));
    // review R-8: the chain profile's only `ChainConf` with a mis-set `chain_uid`: the chain profile's own pair is not
    // served through it
    let mut c = conf();
    c.chains[0].chain_uid = hex(&[9; 32]);
    let pq = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        c,
    );
    let (_, s) = alice_sends_on(&w, &pq, vec![chainstore(STORE)]).await;
    let rep = pq
        .send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert_eq!(rep.stores[0].1, Delivery::Failed("InstanceUnlisted"));
}

/// Reviews A-3, D-2, E-5: the kept read position names the chain: the store at one address on two chains of one block 0
/// (each with its own word, NET-ALL-0022) is read from its own start on each.
#[tokio::test(flavor = "multi_thread")]
async fn read_position_per_chain() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (b, s) = alice_sends(&w, vec![chainstore(STORE), chainstore_on("43113", STORE)]).await;
    let bob = two_ids(&w);
    let ep = bob
        .open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .unwrap();
    let ep = bob.use_epoch(&s, ep).await.unwrap();
    bob.confirm_stores(&ep).await.unwrap();
    bob.accept(&s, ChainSpend::No).await.unwrap();
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"one","type":"text"}"#,
    )
    .await;
    w.net.answer(
        STORE,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [hex(&m.payload)]}),
    );
    for e in [chainstore(STORE), chainstore_on("43113", STORE)] {
        bob.read_chain_store(&ep, &entry(&e)).await.unwrap();
    }
    let offs: Vec<String> = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.1 == "IPqChat.storedRange")
        .map(|r| r.2["offset"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(offs, ["0", "0"], "each chain from its own start");
}

/// Reviews E-1 (2), R-4, R-5: `storedCount` read first, held to what a store can be: a count above `STORED_MAX` (a list no gas
/// paid for) refuses the store (`InstanceUnlisted`) before any page, though a full page waits at the position; a count below the
/// kept position or a page shorter than the count promises is an endpoint behind (`StoreBehind`), the position kept; the
/// honest count beside them read (the positive control, first, and last: nothing was skipped).
#[tokio::test(flavor = "multi_thread")]
async fn stored_count_checked() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let st = entry(&chain(HOME));
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = |c| {
        sealed(
            &w,
            &w.alice,
            &b.e,
            &b.k,
            c,
            r#"{"body":"one","type":"text"}"#,
        )
    };
    let m0 = m(0).await;
    let count = |n: u64| {
        w.net.answer(
            HOME,
            "IPqChat.storedCount",
            json!({"hint": hex(&hint)}),
            json!({"0": n.to_string()}),
        )
    };
    let page = |off: u64, v: Vec<String>| {
        w.net.answer(
            HOME,
            "IPqChat.storedRange",
            json!({"hint": hex(&hint), "offset": off.to_string(), "limit": "16"}),
            json!({ "0": v }),
        )
    };
    page(0, vec![hex(&m0.payload)]);
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 1);
    let pages = || w.net.reads_of("IPqChat.storedRange");
    // a count no store can hold, a full page of junk waiting at the position: refused before any page
    page(1, vec![empty_payload(&hint); 16]);
    count((1 << 40) + 1);
    let before = pages();
    assert_eq!(
        code(bob.read_chain_store(&ep, &st).await),
        "InstanceUnlisted"
    );
    assert_eq!(pages(), before, "no page read");
    // an endpoint behind: a page short of the count, a count below the position
    page(1, vec![]);
    count(3);
    assert_eq!(code(bob.read_chain_store(&ep, &st).await), "StoreBehind");
    count(0);
    assert_eq!(code(bob.read_chain_store(&ep, &st).await), "StoreBehind");
    // caught up: the next payload, from the kept position
    let m1 = m(1).await;
    page(1, vec![hex(&m1.payload)]);
    count(2);
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 1);
    assert!(
        bob.dropped(&s.session_id).is_empty(),
        "{:?}",
        bob.dropped(&s.session_id)
    );
}

/// Review E-1 (1): one read pages at most `READ_PAGES` pages (bounded work), keeps its position, and the next read resumes
/// there.
#[tokio::test(flavor = "multi_thread")]
async fn stored_range_pages_capped() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let junk = vec![empty_payload(&hint); 16];
    let cap = pqchat_core::chain_store::READ_PAGES as u64;
    for p in 0..=cap {
        w.net.answer(
            HOME,
            "IPqChat.storedRange",
            json!({"hint": hex(&hint), "offset": (p * 16).to_string(), "limit": "16"}),
            json!({"0": junk}),
        );
    }
    let st = entry(&chain(HOME));
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 0);
    assert_eq!(w.net.reads_of("IPqChat.storedRange") as u64, cap);
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 0);
    let last: Vec<String> = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.1 == "IPqChat.storedRange")
        .map(|r| r.2["offset"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        last[cap as usize],
        (cap * 16).to_string(),
        "resumed at the kept position"
    );
    assert_eq!(last.len() as u64, cap + 1);
}

/// Reviews E-4, R-10 (c): an RPC failure while checking a stored payload's signature (the registry read) is the read's failure
/// by the SDK's code, not a `signature` drop: the position stays at that payload, not the page's start (the junk before it is
/// dropped once), and the next read shows it.
#[tokio::test(flavor = "multi_thread")]
async fn verification_rpc_error_keeps_the_payload() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"later","type":"text"}"#,
    )
    .await;
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [empty_payload(&hint), hex(&m.payload)]}),
    );
    let st = entry(&chain(HOME));
    w.chain.lock().unwrap().sim_down = true;
    let e = bob.read_chain_store(&ep, &st).await;
    w.chain.lock().unwrap().sim_down = false;
    assert_eq!(code(e), RPC_DOWN);
    let decode = BTreeMap::from([(DropReason::Decode, 1)]);
    assert_eq!(bob.dropped(&s.session_id), decode);
    // the next read asks from the failing payload's index (1), not the page's start
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "1", "limit": "16"}),
        json!({"0": [hex(&m.payload)]}),
    );
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 1);
    assert_eq!(
        bob.dropped(&s.session_id),
        decode,
        "the junk before it not read again"
    );
}

/// The SDK's code of a registry read on the fake chain while its `eth_call`s fail (`sim_down`).
const RPC_DOWN: &str = "EndpointAllFailed";

/// Review R-2: a payload whose check fails at every read (its registry read never answers) holds the store for
/// `CHECK_TRIES` reads only, then is dropped (`signature`) and the payload after it shown; a non-member's envelope is dropped
/// (`member`) before any registry read, so it never holds the store; a payload whose registry read reverts is dropped
/// (`signature`) at the first read.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_check_does_not_hold_the_store() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let (bob, ep) = bob_reads(&w, &s, &b, true).await;
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let stranger = sealed(&w, &w.carol, &b.e, &b.k, 0, r#"{"body":"x","type":"text"}"#).await;
    let m0 = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"stuck","type":"text"}"#,
    )
    .await;
    let m1 = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        1,
        r#"{"body":"next","type":"text"}"#,
    )
    .await;
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({"0": [hex(&stranger.payload), hex(&m0.payload)]}),
    );
    // the reads after the first ask from the stuck payload's index (1)
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "1", "limit": "16"}),
        json!({"0": [hex(&m0.payload)]}),
    );
    let st = entry(&chain(HOME));
    w.chain.lock().unwrap().sim_down = true;
    let tries = pqchat_core::chain_store::CHECK_TRIES;
    for i in 1..tries {
        assert_eq!(
            code(bob.read_chain_store(&ep, &st).await),
            RPC_DOWN,
            "read {i}"
        );
    }
    // the stranger's envelope is dropped without a registry read, once
    assert_eq!(
        bob.dropped(&s.session_id),
        BTreeMap::from([(DropReason::Member, 1)])
    );
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 0);
    w.chain.lock().unwrap().sim_down = false;
    assert_eq!(
        bob.dropped(&s.session_id),
        BTreeMap::from([(DropReason::Member, 1), (DropReason::Signature, 1)])
    );
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "2", "limit": "16"}),
        json!({"0": [hex(&m1.payload)]}),
    );
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 1);
    // a revert is the registry's own answer: the check failed at the first read (`signature`), not retried
    let m2 = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        2,
        r#"{"body":"reverted","type":"text"}"#,
    )
    .await;
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "3", "limit": "16"}),
        json!({"0": [hex(&m2.payload)]}),
    );
    w.chain.lock().unwrap().call_revert = true;
    let r = bob.read_chain_store(&ep, &st).await;
    w.chain.lock().unwrap().call_revert = false;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(
        bob.dropped(&s.session_id),
        BTreeMap::from([(DropReason::Member, 1), (DropReason::Signature, 2)])
    );
}

/// Review R-7 (a): an envelope kept until its epoch is in use, whose check cannot run when the epoch comes into use (an RPC
/// failure), is kept again, not dropped as `signature`; the next use shows it.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_envelope_survives_an_rpc_failure() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (b, s) = alice_sends(&w, vec![chain(HOME)]).await;
    let bob = PqChat::with_net(
        w.app.clone(),
        w.net.clone(),
        Arc::new(MemoryStore::new()),
        conf(),
    );
    bob.accept(&s, ChainSpend::No).await.unwrap();
    let ep = bob
        .open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .unwrap();
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let m = sealed(
        &w,
        &w.alice,
        &b.e,
        &b.k,
        0,
        r#"{"body":"early","type":"text"}"#,
    )
    .await;
    let (_, env) = w
        .app
        .pqchat_decode_payload(m.payload.clone())
        .map(|p| (p.hint, p.env))
        .unwrap();
    assert_eq!(
        bob.incoming(&s.session_id, &hint, env).await.unwrap(),
        pqchat_core::message::Incoming::Buffered
    );
    w.chain.lock().unwrap().sim_down = true;
    let used = bob.use_epoch(&s, ep.clone()).await;
    w.chain.lock().unwrap().sim_down = false;
    assert!(used.is_ok(), "{:?}", used.err().map(|e| e.code()));
    assert!(
        bob.dropped(&s.session_id).is_empty(),
        "{:?}",
        bob.dropped(&s.session_id)
    );
    assert!(bob.timeline(&s.session_id).is_empty());
    bob.use_epoch(&s, ep).await.unwrap();
    assert_eq!(bob.timeline(&s.session_id).len(), 1);
}

/// Review A-2 (spec 2026-11-21 §5.5's smallest bound, `env` at most 24,416 B for a `chainstore`): a member holds a KEM key, so
/// the largest signature a sender of this build makes is `mldsa87`'s (`slhdsa128s` holds no KEM key: `KemHolder`, it is never a
/// member); its largest text (the 16,384-B bucket) fits the bound and goes to both stores. The crate refuses a larger
/// envelope for the `chainstore` alone (`ContentTooLarge`), a guard no envelope of this build reaches.
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_envelope_bound() {
    let _one = ONE.lock().await;
    let wl = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "").unwrap();
    let slh = wl.ua_key(0x0133, 3, 0).unwrap().kem_key(1).err();
    assert_eq!(slh.map(|e| e.code()), Some("KemHolder"));
    let mut w = ready().await;
    let big = acc_of(&w.seed, 3, 0x0134);
    register(&w.chain, &big, &big);
    not_msig(&w.net, &big.ua);
    w.alice = big;
    store_at(&w, STORE, true);
    let (_, s) = alice_sends(&w, vec![chain(HOME), chainstore(STORE)]).await;
    let rep =
        w.pq.send_content(
            &s,
            &me(&w.alice),
            &txt(&"a".repeat(BODY_MAX)),
            None,
            &opts(&w),
        )
        .await
        .unwrap();
    assert!(rep.stores.iter().all(|(_, d)| sent(d)), "{rep:?}");
    let st = stored(&w);
    assert_eq!(st[0].1, st[1].1, "the same bytes to both");
    let len = unhex(st[1].1["env"].as_str().unwrap()).unwrap().len();
    println!("[A-2] mldsa87, the 16,384-B bucket: env {len} B");
    assert!(len <= pqchat_core::chain_store::ENV_MAX, "{len}");
}

/// A port over the fake without `code_hash` (the trait's default).
struct NoCode(Arc<common::net::FakeNet>);

#[async_trait]
impl pqchat_core::net::Net for NoCode {
    async fn read(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        self.0.read(chain, contract, item, args).await
    }
    async fn prepare(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: Option<&KeyRef>,
    ) -> Result<scaas_sdk::app_core::AppCall, PqChatError> {
        self.0
            .prepare(chain, contract, item, args, payer, signer)
            .await
    }
    async fn submit(&self, call: scaas_sdk::app_core::AppCall) -> Result<String, PqChatError> {
        self.0.submit(call).await
    }
}

/// Review A-9 (c): the identity check's own failure is surfaced by its code, never taken for an answer: an RPC failure of the
/// code read is that store's failure by the SDK's code (not `InstanceUnlisted`), and a port without the code read answers
/// `Internal`; nothing is prepared at the store either way, the store written once the read answers (the positive control).
#[tokio::test(flavor = "multi_thread")]
async fn chainstore_check_failure_surfaced() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let (_, s) = alice_sends(&w, vec![chainstore(STORE)]).await;
    w.net.code_down.store(true, Ordering::SeqCst);
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert_eq!(rep.stores[0].1, Delivery::Failed("NoTrustedEndpoint"));
    w.net.code_down.store(false, Ordering::SeqCst);
    let pq = PqChat::with_net(
        w.app.clone(),
        Arc::new(NoCode(w.net.clone())),
        Arc::new(MemoryStore::new()),
        conf(),
    );
    let (_, s2) = alice_sends_on(&w, &pq, vec![chainstore(STORE)]).await;
    let rep = pq
        .send_content(&s2, &me(&w.alice), &txt("x"), None, &opts(&w))
        .await
        .unwrap();
    assert_eq!(rep.stores[0].1, Delivery::Failed("Internal"));
    assert!(stored(&w).is_empty());
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
}

/// Reviews A-8, E-6, D-7, A-9 (g): chain entries are distinct by what they resolve to, not their spelling (the contract or
/// `chainUid` in another case, `chainId` as a JSON number: `StoreListInvalid`); `chainId` is read as a JSON number or a decimal
/// string (the number form served); a non-canonical decimal (`"031337"`, `"0x7a69"`, `" 31337"`) names no chain.
#[tokio::test(flavor = "multi_thread")]
async fn chain_entries_by_identity() {
    let _one = ONE.lock().await;
    let w = ready().await;
    store_at(&w, STORE, true);
    let upper = json!({"kind": "chainstore", "chainId": "31337", "chainUid": uid().to_ascii_uppercase().replace("0X", "0x"), "contract": STORE.to_ascii_uppercase().replace("0X", "0x")});
    let number =
        json!({"kind": "chainstore", "chainId": 31337, "chainUid": uid(), "contract": STORE});
    for twin in [upper, number.clone()] {
        let i: pqchat_core::session::Info = serde_json::from_value(
            json!({"stores": [chainstore(STORE), twin], "name": "", "topic": ""}),
        )
        .unwrap();
        assert_eq!(
            code(pqchat_core::session::check_stores(&i)),
            "StoreListInvalid"
        );
    }
    assert_eq!(
        entry(&number),
        entry(&chainstore(STORE)),
        "the number form read as its decimal"
    );
    let bad: Vec<Value> = ["031337", "0x7a69", " 31337"]
        .iter()
        .map(|id| chainstore_on(id, STORE))
        .collect();
    let mut stores = vec![number];
    stores.extend(bad);
    let (_, s) = alice_sends(&w, stores).await;
    let rep =
        w.pq.send_content(&s, &me(&w.alice), &txt("x"), None, &opts(&w))
            .await
            .unwrap();
    assert!(sent(&rep.stores[0].1), "{rep:?}");
    for (i, d) in &rep.stores[1..] {
        assert_eq!(*d, Delivery::Failed("InstanceUnlisted"), "entry {i}");
    }
}

/// Review C-3 = F-2 (d) (CLI-PQC-0007, CLI-PQC-0009): a store fault while a chain store's payload is checked (the user profile locked
/// part-way: its `seen/` items refused) stops the read there by name (`ProfileLocked`): the kept position stays at that
/// payload, nothing is counted as a drop (no `counter`) and no try is spent (past `CHECK_TRIES` reads it is still not dropped
/// as `signature`). Control: the next read, the store answering, shows both from offset 0.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_fault_keeps_the_chain_store_position() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let b = signed_epoch(
        &w,
        &w.alice,
        None,
        1,
        &[&w.alice, &w.bob],
        vec![chain(HOME)],
    )
    .await;
    let s = sref(&b.e);
    let store = Arc::new(common::Locking::default());
    let bob = PqChat::with_net(w.app.clone(), w.net.clone(), store.clone(), conf());
    let ep = bob
        .open_epoch(&s, &b.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .unwrap();
    let ep = bob.use_epoch(&s, ep).await.unwrap();
    bob.confirm_stores(&ep).await.unwrap();
    bob.accept(&s, ChainSpend::No).await.unwrap();
    let hint = w.app.pqchat_hint(b.k.clone()).unwrap();
    let mut p = vec![];
    for c in 0..2u64 {
        let m = sealed(&w, &w.alice, &b.e, &b.k, c, r#"{"body":"m","type":"text"}"#).await;
        p.push(hex(&m.payload));
    }
    w.net.answer(
        HOME,
        "IPqChat.storedRange",
        json!({"hint": hex(&hint), "offset": "0", "limit": "16"}),
        json!({ "0": p }),
    );
    let st = entry(&chain(HOME));
    store.arm(Some("/seen/"));
    for _ in 0..pqchat_core::chain_store::CHECK_TRIES {
        assert_eq!(code(bob.read_chain_store(&ep, &st).await), "ProfileLocked");
    }
    assert!(
        bob.dropped(&s.session_id).is_empty(),
        "{:?}",
        bob.dropped(&s.session_id)
    );
    store.arm(None);
    assert_eq!(bob.read_chain_store(&ep, &st).await.unwrap(), 2);
    assert!(bob.dropped(&s.session_id).is_empty());
    let offs: Vec<String> = w
        .net
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.1 == "IPqChat.storedRange")
        .map(|r| r.2["offset"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(offs, ["0"; 4], "the position kept at the payload");
}
