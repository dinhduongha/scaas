// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T5 on the SDK's fake chain (real keys, real wraps and signatures; the crate's reads answered by a recording fake):
//! sessions, epochs, wraps and KEM versions, removal and leave, `msig` expansion, the send hold. Each negative beside its
//! positive control, its code or drop reason asserted, and the writes it caused counted (none).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod common;
use common::{called, confirmed};

use common::sdk::*;
use pqchat_core::message::OpenEpoch;
use pqchat_core::model::{hex, Epoch, ZERO32};
use pqchat_core::session::{Built, CreateSession, Info, Me, Rekey, Skipped, StoreEntry, MSIG};
use pqchat_core::{DropReason, Event, PqChatError};
use scaas_sdk::op::KeyRef;
use serde_json::json;
use std::sync::atomic::Ordering;

fn me(a: &Acc) -> Me {
    Me {
        key: a.key.clone(),
        ua: a.ua.clone(),
    }
}

fn info() -> Info {
    Info {
        stores: vec![StoreEntry::Chain {
            chain_id: "31337".into(),
            chain_uid: common::sdk::uid(),
            contract: HOME.into(),
        }],
        name: "t5".into(),
        topic: "plan T5".into(),
        matrix: Default::default(),
    }
}

fn payer(w: &World) -> KeyRef {
    KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    }
}

fn code<T>(r: Result<T, PqChatError>) -> &'static str {
    match r {
        Ok(_) => "Ok",
        Err(e) => e.code(),
    }
}

/// The world with HOME listed, prepares answered, alice, bob and carol at KEM version 1.
async fn ready() -> World {
    let w = world().await;
    list(&w.net, HOME, 3, 1);
    w.net.accept.store(true, Ordering::SeqCst);
    for a in [&w.alice, &w.bob, &w.carol] {
        kem(&w, a, 1);
    }
    w
}

async fn create(
    w: &World,
    members: &[&Acc],
    admins: &[&Acc],
    nonce: u64,
) -> Result<Built, PqChatError> {
    confirmed(
        &w.pq,
        w.pq.create(CreateSession {
            me: me(&w.alice),
            chain: CHAIN.into(),
            home: HOME.into(),
            nonce,
            members: members.iter().map(|a| a.ua.clone()).collect(),
            admins: admins.iter().map(|a| a.ua.clone()).collect(),
            info: info(),
            payer: payer(w),
        })
        .await,
    )
    .await
}

fn uas(e: &Epoch) -> Vec<String> {
    e.members.iter().map(|m| m.ua.clone()).collect()
}

fn sorted(v: &[&Acc]) -> Vec<String> {
    let mut v: Vec<String> = v.iter().map(|a| a.ua.clone()).collect();
    v.sort();
    v
}

fn review<'a>(b: &'a Built, name: &str) -> &'a str {
    b.signed
        .review
        .iter()
        .find(|f| f.name == name)
        .unwrap()
        .value
        .as_str()
}

/// The 2-member session: the creator added to `members` and `admins`, both strictly sorted, every wrap in the one write.
#[tokio::test(flavor = "multi_thread")]
async fn two_members_one_write() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let b = create(&w, &[&w.bob], &[], 1).await.unwrap();
    assert_eq!(uas(&b.epoch), sorted(&[&w.alice, &w.bob]));
    assert_eq!(b.epoch.admins, vec![w.alice.ua.clone()]);
    assert_eq!(review(&b, "message.admins[0]"), w.alice.ua);
    assert_eq!((b.epoch.epoch, b.sent, b.wraps.len()), (0, 2, 2));
    assert!(b.skipped.is_empty());
    let calls = w.net.writes_of("IPqChat.createSession");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["wraps"].as_array().unwrap().len(), 2);
    assert_eq!(calls[0]["s"]["admins"], json!([w.alice.ua]));
    // a duplicate member refused before anything is read or written
    let (r, wr) = (w.net.reads.lock().unwrap().len(), w.net.writes());
    let e = create(&w, &[&w.bob, &w.bob], &[], 2).await;
    assert_eq!(code(e), "MembersInvalid");
    assert_eq!((w.net.reads.lock().unwrap().len(), w.net.writes()), (r, wr));
}

/// Wraps in chunks sized by the quote: halved on its refusal, the rest by `addWraps` after the first write, nothing assumed
/// about a limit; the positive control, every wrap in one write.
#[tokio::test(flavor = "multi_thread")]
async fn chunks_sized_by_the_quote() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let all = create(&w, &[&w.bob, &w.carol], &[], 1).await.unwrap();
    assert_eq!(all.sent, 3);
    // the most that fit, not a halving: 2 of 3; the review of the write with every wrap, refused at its quote, comes back
    // with no quote (review R4-C-1), the confirm chunks
    *w.net.wrap_cap.lock().unwrap() = Some(2);
    let p =
        w.pq.create(CreateSession {
            me: me(&w.alice),
            chain: CHAIN.into(),
            home: HOME.into(),
            nonce: 9,
            members: vec![w.bob.ua.clone(), w.carol.ua.clone()],
            admins: vec![],
            info: info(),
            payer: payer(&w),
        })
        .await
        .unwrap();
    assert!(
        p.quote().is_some_and(|q| q.quote.is_none()),
        "reviewed, unquoted"
    );
    assert_eq!(
        create(&w, &[&w.bob, &w.carol], &[], 2).await.unwrap().sent,
        2
    );
    // not one wrap fits beside the record: the record alone (a write with no wrap, as the contract takes it), every wrap
    // by `addWraps` after it, whose own refusal stands when not one wrap fits there either
    *w.net.wrap_cap.lock().unwrap() = Some(0);
    let mut b0 = create(&w, &[&w.bob, &w.carol], &[], 3).await.unwrap();
    assert_eq!(b0.sent, 0, "the record alone");
    let s0 = pqchat_core::reads::SessionRef {
        chain: CHAIN.into(),
        home: HOME.into(),
        session_id: b0.session_id.clone(),
    };
    assert_eq!(
        code(w.pq.next_wraps(&s0, &mut b0, &payer(&w)).await),
        "GasAboveTxCap"
    );
    *w.net.wrap_cap.lock().unwrap() = Some(1);
    let mut b = create(&w, &[&w.bob, &w.carol], &[], 4).await.unwrap();
    assert_eq!(b.sent, 1);
    let s = pqchat_core::reads::SessionRef {
        chain: CHAIN.into(),
        home: HOME.into(),
        session_id: b.session_id.clone(),
    };
    let mut firsts = vec![];
    while w
        .pq
        .next_wraps(&s, &mut b, &payer(&w))
        .await
        .unwrap()
        .is_some()
    {
        let a = w.net.writes_of("IPqChat.addWraps").last().unwrap().clone();
        assert_eq!(a["wraps"].as_array().unwrap().len(), 1);
        firsts.push(a["first"].as_str().unwrap().to_string());
    }
    assert_eq!(firsts, ["1", "2"]);
    assert_eq!(b.sent, 3);
    // review C-2: a creation names its signer (the record is the creator's: its rows bound the regular gas), a chunk of
    // `addWraps` none (the estimate, whole)
    w.net
        .assert_signer_table(&["IPqChat.createSession", "IPqChat.addWraps"]);
}

/// Where the next `addWraps` starts is what is in state: a call built and never sent moves nothing, a wrap in the latest block
/// and not in the final one is waited for (`EpochNotFinal`), a gap counts from its first missing wrap.
#[tokio::test(flavor = "multi_thread")]
async fn wraps_landed_is_what_is_in_state() {
    let _one = ONE.lock().await;
    let w = ready().await;
    *w.net.wrap_cap.lock().unwrap() = Some(1);
    let mut b = create(&w, &[&w.bob, &w.carol], &[], 1).await.unwrap();
    let s = pqchat_core::reads::SessionRef {
        chain: CHAIN.into(),
        home: HOME.into(),
        session_id: b.session_id.clone(),
    };
    let put = |b: &pqchat_core::session::Built, n: &[usize]| {
        for i in 0..b.wraps.len() {
            let ct = if n.contains(&i) { "0xaa" } else { "0x" };
            w.net.answer(
                HOME,
                "IPqChat.wrapAt",
                json!({"epochId": b.epoch_id, "i": i.to_string()}),
                json!({"0": {"mlkemCt": ct}}),
            );
        }
    };
    put(&b, &[]);
    assert_eq!(
        w.pq.wraps_landed(&s, &b).await.unwrap(),
        0,
        "the record alone"
    );
    put(&b, &[0]);
    w.pq.next_wraps(&s, &mut b, &payer(&w)).await.unwrap();
    assert_eq!(b.sent, 2, "built");
    assert_eq!(w.pq.wraps_landed(&s, &b).await.unwrap(), 1, "not landed");
    put(&b, &[0, 2]);
    assert_eq!(w.pq.wraps_landed(&s, &b).await.unwrap(), 1);
    put(&b, &[0, 1, 2]);
    assert_eq!(w.pq.wraps_landed(&s, &b).await.unwrap(), 3);
    // the last one in the latest block only
    w.net.latest.lock().unwrap().insert(
        (
            HOME.to_ascii_lowercase(),
            "IPqChat.wrapAt".into(),
            json!({"epochId": b.epoch_id, "i": "2"}).to_string(),
        ),
        json!({"0": {"mlkemCt": "0xaa"}}),
    );
    put(&b, &[0, 1]);
    assert_eq!(code(w.pq.wraps_landed(&s, &b).await), "EpochNotFinal");
}

fn sref(o: &Opened) -> pqchat_core::reads::SessionRef {
    o.s.clone()
}

fn open(w: &World, o: &Opened) -> OpenEpoch {
    let _ = w;
    OpenEpoch {
        chain: CHAIN.into(),
        epoch: o.e.clone(),
        k: o.k.clone(),
    }
}

fn rk(w: &World, by: &Acc, nonce: u64, members: &[&Acc], admins: &[&Acc]) -> Rekey {
    Rekey {
        me: me(by),
        nonce,
        members: members.iter().map(|a| a.ua.clone()).collect(),
        admins: admins.iter().map(|a| a.ua.clone()).collect(),
        info: info(),
        payer: payer(w),
    }
}

/// An opened 2-member session (alice, bob) whose home slot is free.
async fn session2(w: &World) -> Opened {
    let o = opened(w, &[&w.alice, &w.bob]).await;
    child(&w.net, HOME, &o.e.id, ZERO32);
    o
}

async fn plain_rekey(w: &World, o: &Opened) -> Built {
    confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(o),
            &open(w, o),
            rk(w, &w.bob, 2, &[&w.alice, &w.bob], &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap()
}

/// A plain rekey by a member who is no admin: the parent's number plus one, under it, the same members.
#[tokio::test(flavor = "multi_thread")]
async fn plain_rekey_is_the_parents_number_plus_one() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    let b = plain_rekey(&w, &o).await;
    assert_eq!((b.epoch.epoch, review(&b, "message.epoch")), (1, "1"));
    assert_eq!(b.epoch.parent, o.e.id);
    assert_eq!(b.epoch.author, w.bob.ua);
    assert_eq!(uas(&b.epoch), uas(&o.e));
    assert_eq!(w.net.writes_of("IPqChat.rekey").len(), 1);
    // review C-2: a rekey names its signer (the author's record)
    w.net.assert_signer_table(&["IPqChat.rekey"]);
}

/// Every epoch draws its own `K`, never the parent's (their hints differ).
#[tokio::test(flavor = "multi_thread")]
async fn rekey_draws_a_fresh_k() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    let b = plain_rekey(&w, &o).await;
    let hint = |k| w.app.pqchat_hint(k).unwrap();
    assert_eq!(hint(o.k.clone()), hint(o.k.clone()));
    assert_ne!(
        hint(b.k.clone()),
        hint(o.k.clone()),
        "K reused from the parent"
    );
}

/// A membership change by a member who is no admin: `NotAdmin`, nothing written; the admin's own: built.
#[tokio::test(flavor = "multi_thread")]
async fn membership_change_needs_an_admin() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    let all = [&w.alice, &w.bob, &w.carol];
    let e = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.bob, 2, &all, &[&w.alice]),
        )
        .await,
    )
    .await;
    assert_eq!(code(e), "NotAdmin");
    assert_eq!(w.net.writes(), 0);
    let b = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.alice, 3, &all, &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!(uas(&b.epoch), sorted(&all));
}

/// `o.e` is the home's head (`latestEpoch`): what an exit is checked at (C9, D2-4).
fn latest(w: &World, o: &Opened) {
    w.net.answer(
        HOME,
        "IPqChat.latestEpoch",
        json!({"sessionId": o.e.session_id}),
        json!({"epochId": o.e.id}),
    );
}

fn flag(w: &World, o: &Opened, item: &str, a: &Acc) {
    w.net.answer(
        HOME,
        item,
        json!({"epochId": o.e.id, "member": a.ua}),
        json!({"0": true}),
    );
}

/// After `remove(bob)` the admin's next epoch leaves bob out though listed; bob authors no rekey (`SessionEnded`); a non-admin
/// removes no one (`NotAdmin`).
#[tokio::test(flavor = "multi_thread")]
async fn removed_member_dropped_and_authors_nothing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    latest(&w, &o);
    let e = called(
        &w.pq,
        w.pq.remove(
            &sref(&o),
            &o.e,
            &me(&w.bob),
            1,
            std::slice::from_ref(&w.alice.ua),
            &payer(&w),
        )
        .await,
    )
    .await
    .map(|x| x.1);
    assert_eq!(code(e), "NotAdmin");
    assert_eq!(w.net.writes(), 0);
    called(
        &w.pq,
        w.pq.remove(
            &sref(&o),
            &o.e,
            &me(&w.alice),
            2,
            std::slice::from_ref(&w.bob.ua),
            &payer(&w),
        )
        .await,
    )
    .await
    .map(|x| x.1)
    .unwrap();
    assert_eq!(
        w.net.writes_of("IPqChat.remove")[0]["r"]["members"],
        json!([w.bob.ua])
    );
    flag(&w, &o, "IPqChat.removedIn", &w.bob);
    let n = w.net.writes();
    let e = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.bob, 3, &[&w.alice, &w.bob], &[&w.alice]),
        )
        .await,
    )
    .await;
    assert_eq!(code(e), "SessionEnded");
    assert_eq!(w.net.writes(), n);
    let all = [&w.alice, &w.bob, &w.carol];
    let b = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.alice, 4, &all, &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!(
        uas(&b.epoch),
        sorted(&[&w.alice, &w.carol]),
        "a removed member kept"
    );
}

/// E-1 / D2-8 (the builder): dropping a removed member is a plain rekey (CTR-CHAT-0020), so a member who is no admin rekeys after
/// a removal; twin: dropping carol unflagged is a membership change (`NotAdmin`).
#[tokio::test(flavor = "multi_thread")]
async fn a_non_admin_drops_a_removed_member() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = opened(&w, &[&w.alice, &w.bob, &w.carol]).await;
    child(&w.net, HOME, &o.e.id, ZERO32);
    let two = [&w.alice, &w.bob];
    let e = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.bob, 2, &two, &[&w.alice]),
        )
        .await,
    )
    .await;
    assert_eq!(code(e), "NotAdmin");
    flag(&w, &o, "IPqChat.removedIn", &w.carol);
    let all = [&w.alice, &w.bob, &w.carol];
    let b = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.bob, 3, &all, &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!(uas(&b.epoch), sorted(&two));
}

/// D2-4: a leave or removal is checked where the contract checks it, at the home's head: an epoch named 17 below the head is
/// `ExitLag` before anything is signed (16: built); a UA removed at the head is `NotMember` (its own leave `SessionEnded`)
/// though the epoch named has no flag. Only the flags of the UAs concerned are read.
#[tokio::test(flavor = "multi_thread")]
async fn exits_are_checked_at_the_head() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    let mut h = o.e.clone();
    h.id = hex(&[0x71; 32]);
    h.parent = hex(&[0x70; 32]);
    h.epoch = 17;
    put_record(&w.net, HOME, &h);
    w.net.answer(
        HOME,
        "IPqChat.latestEpoch",
        json!({"sessionId": o.e.session_id}),
        json!({"epochId": h.id}),
    );
    macro_rules! leave {
        () => {
            called(
                &w.pq,
                w.pq.leave(&sref(&o), &o.e, &me(&w.bob), 1, &payer(&w))
                    .await,
            )
            .await
            .map(|x| x.1)
        };
    }
    macro_rules! remove {
        () => {
            called(
                &w.pq,
                w.pq.remove(
                    &sref(&o),
                    &o.e,
                    &me(&w.alice),
                    2,
                    std::slice::from_ref(&w.bob.ua),
                    &payer(&w),
                )
                .await,
            )
            .await
            .map(|x| x.1)
        };
    }
    assert_eq!(code(leave!()), "ExitLag");
    assert_eq!(code(remove!()), "ExitLag");
    assert_eq!(w.net.writes(), 0);
    h.epoch = 16;
    put_record(&w.net, HOME, &h);
    let flags = w.net.reads_of("IPqChat.leftIn") + w.net.reads_of("IPqChat.removedIn");
    assert_eq!(code(leave!()), "Ok");
    assert_eq!(
        w.net.reads_of("IPqChat.leftIn") + w.net.reads_of("IPqChat.removedIn") - flags,
        2,
        "the leaver's two flags only"
    );
    assert_eq!(code(remove!()), "Ok");
    // bob removed at the head (not at the epoch named): refused at the head as the contract does
    w.net.answer(
        HOME,
        "IPqChat.removedIn",
        json!({"epochId": h.id, "member": w.bob.ua}),
        json!({"0": true}),
    );
    assert_eq!(code(leave!()), "SessionEnded");
    assert_eq!(code(remove!()), "NotMember");
    // an admin that left there removes no one
    w.net.answer(
        HOME,
        "IPqChat.leftIn",
        json!({"epochId": h.id, "member": w.alice.ua}),
        json!({"0": true}),
    );
    assert_eq!(code(remove!()), "SessionEnded");
}

/// C-5 (E-2, the contract's `_namedLists`): an exit naming an epoch below the head is checked in the named epoch's lists too:
/// carol, a member and admin of the head who joined after the epoch named, cannot leave it (`NotMember`) nor remove from it
/// (`NotAdmin`), and an admin cannot remove her from it (`NotMember`); the twins naming bob, in both lists, are built.
#[tokio::test(flavor = "multi_thread")]
async fn exits_below_the_head_are_checked_in_the_named_lists() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    assert!(!o.e.has_member(&w.carol.ua) && !o.e.admins.contains(&w.carol.ua));
    let mut h = o.e.clone();
    h.id = hex(&[0x71; 32]);
    h.parent = hex(&[0x70; 32]);
    h.epoch = o.e.epoch + 1;
    h.members.push(pqchat_core::model::Member {
        ua: w.carol.ua.clone(),
        key_id: 1,
        via: ZERO32.into(),
    });
    h.members
        .sort_by(|x, y| (&x.ua, x.key_id).cmp(&(&y.ua, y.key_id)));
    h.wrap_hashes = vec![hex(&[0x72; 32]); h.members.len()];
    h.admins.push(w.carol.ua.clone());
    h.admins.sort();
    put_record(&w.net, HOME, &h);
    w.net.answer(
        HOME,
        "IPqChat.latestEpoch",
        json!({"sessionId": o.e.session_id}),
        json!({"epochId": h.id}),
    );
    macro_rules! remove {
        ($by:expr, $who:expr) => {
            called(
                &w.pq,
                w.pq.remove(
                    &sref(&o),
                    &o.e,
                    &me($by),
                    2,
                    std::slice::from_ref($who),
                    &payer(&w),
                )
                .await,
            )
            .await
            .map(|x| x.1)
        };
    }
    macro_rules! leave {
        ($a:expr) => {
            called(
                &w.pq,
                w.pq.leave(&sref(&o), &o.e, &me($a), 1, &payer(&w)).await,
            )
            .await
            .map(|x| x.1)
        };
    }
    assert_eq!(code(leave!(&w.carol)), "NotMember");
    assert_eq!(code(remove!(&w.carol, &w.bob.ua)), "NotAdmin");
    assert_eq!(code(remove!(&w.alice, &w.carol.ua)), "NotMember");
    assert_eq!(w.net.writes(), 0, "nothing signed or sent");
    assert_eq!(code(leave!(&w.bob)), "Ok");
    assert_eq!(code(remove!(&w.alice, &w.bob.ua)), "Ok");
}

/// A member who left authors no plain rekey (`SessionEnded`); the others' plain rekey drops them.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_left_authors_nothing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = opened(&w, &[&w.alice, &w.bob, &w.carol]).await;
    child(&w.net, HOME, &o.e.id, ZERO32);
    latest(&w, &o);
    called(
        &w.pq,
        w.pq.leave(&sref(&o), &o.e, &me(&w.carol), 1, &payer(&w))
            .await,
    )
    .await
    .map(|x| x.1)
    .unwrap();
    assert_eq!(
        w.net.writes_of("IPqChat.leave")[0]["l"]["member"],
        json!(w.carol.ua)
    );
    flag(&w, &o, "IPqChat.leftIn", &w.carol);
    let all = [&w.alice, &w.bob, &w.carol];
    let e = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.carol, 2, &all, &[&w.alice]),
        )
        .await,
    )
    .await;
    assert_eq!(code(e), "SessionEnded");
    let b = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.bob, 3, &all, &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!(uas(&b.epoch), sorted(&[&w.alice, &w.bob]));
}

/// A child of a parent whose home slot another child holds: `EpochTaken`, nothing written; rebuilt on the winner, opened from
/// its own wrap: the winner's number plus one, under it.
#[tokio::test(flavor = "multi_thread")]
async fn epoch_taken_rebuilt_from_the_winner() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = opened(&w, &[&w.alice, &w.bob]).await;
    // bob's child of e0 won the slot
    let kw = w.app.pqchat_epoch_key(&w.seed).unwrap();
    let wid = w
        .app
        .pqchat_epoch_id(o.e.session_id.clone(), w.bob.ua.clone(), 9)
        .unwrap();
    let mut win = o.e.clone();
    (win.id, win.author, win.nonce, win.epoch, win.parent) =
        (wid.clone(), w.bob.ua.clone(), 9, 1, o.e.id.clone());
    let i = win.index_of(&w.alice.ua).unwrap();
    let wrap = w
        .app
        .pqchat_wrap(
            CHAIN.into(),
            kw,
            win.session_id.clone(),
            wid.clone(),
            w.alice.ua.clone(),
            1,
        )
        .await
        .unwrap();
    win.wrap_hashes[i] = w.app.pqchat_wrap_hash(wrap.clone()).unwrap();
    put_record(&w.net, HOME, &win);
    put_wrap(&w.net, HOME, &wid, i, &wrap);
    child(&w.net, HOME, &o.e.id, &wid);
    child(&w.net, HOME, &wid, ZERO32);
    let e = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &open(&w, &o),
            rk(&w, &w.alice, 3, &[&w.alice, &w.bob], &[&w.alice]),
        )
        .await,
    )
    .await;
    assert_eq!(code(e), "EpochTaken");
    assert_eq!(w.net.writes(), 0);
    let winner = w.pq.child_of(&sref(&o), &o.e.id).await.unwrap().unwrap();
    let ep =
        w.pq.open_epoch(&sref(&o), &winner, &w.alice.key, &w.alice.ua, None)
            .await
            .unwrap();
    let b = confirmed(
        &w.pq,
        w.pq.rekey(
            &sref(&o),
            &ep,
            rk(&w, &w.alice, 4, &[&w.alice, &w.bob], &[&w.alice]),
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!((b.epoch.epoch, b.epoch.parent.as_str()), (2, wid.as_str()));
}

/// Sends held from a child's first sight until the home's final block holds it (`EpochNotFinal`, nothing written); then
/// under the child; with no child seen, under the epoch itself.
#[tokio::test(flavor = "multi_thread")]
async fn sends_held_until_the_child_is_final() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    let c = hex(&[0xc1; 32]);
    assert_eq!(w.pq.send_epoch(&sref(&o), &o.e.id).await.unwrap(), o.e.id);
    w.pq.saw_child(&o.e.id, &c);
    assert_eq!(
        code(w.pq.send_epoch(&sref(&o), &o.e.id).await),
        "EpochNotFinal"
    );
    assert_eq!(w.net.writes(), 0);
    child(&w.net, HOME, &o.e.id, &c);
    assert_eq!(w.pq.send_epoch(&sref(&o), &o.e.id).await.unwrap(), c);
}

/// Each member wrapped at the highest KEM version seen; a raised one is an event and starts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn wraps_at_the_highest_version() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let a = create(&w, &[&w.bob], &[], 1).await.unwrap();
    let key = |b: &Built| {
        b.epoch
            .members
            .iter()
            .find(|m| m.ua == w.bob.ua)
            .unwrap()
            .key_id
    };
    assert_eq!(key(&a), 1);
    assert!(w.pq.events().is_empty());
    kem(&w, &w.bob, 2);
    let b = create(&w, &[&w.bob], &[], 2).await.unwrap();
    assert_eq!(
        key(&b),
        2,
        "the highest KEM version replaced by the first seen"
    );
    assert_eq!(
        w.pq.events(),
        [Event::KemVersionRaised {
            session: b.session_id.clone(),
            member: w.bob.ua.clone()
        }]
    );
    assert_eq!(w.net.writes_of("IPqChat.createSession").len(), 2);
}

/// A member's raised version found by the check: the event, no write (the rekey is the user's choice); unchanged, nothing.
#[tokio::test(flavor = "multi_thread")]
async fn raised_version_starts_no_rekey() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    assert!(w.pq.kem_changes(&sref(&o), &o.e).await.unwrap().is_empty());
    assert!(w.pq.events().is_empty());
    kem(&w, &w.bob, 2);
    assert_eq!(
        w.pq.kem_changes(&sref(&o), &o.e).await.unwrap(),
        std::slice::from_ref(&w.bob.ua)
    );
    assert_eq!(
        w.pq.events(),
        [Event::KemVersionRaised {
            session: o.e.session_id.clone(),
            member: w.bob.ua.clone()
        }]
    );
    assert_eq!(w.net.writes(), 0, "a rekey started on a raised version");
}

/// An own wrap of the winning epoch whose hash holds but which does not open: dropped (`envelope`), shown only, nothing
/// written; the untouched wrap opens.
#[tokio::test(flavor = "multi_thread")]
async fn own_wrap_that_does_not_open_starts_nothing() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = session2(&w).await;
    assert!(w
        .pq
        .open_epoch(&o.s, &o.e.id, &w.bob.key, &w.bob.ua, None)
        .await
        .is_ok());
    let mut bad = o.wrap.clone();
    bad.sealed_key[0] ^= 1;
    let mut e = o.e.clone();
    let i = e.index_of(&w.bob.ua).unwrap();
    e.wrap_hashes[i] = w.app.pqchat_wrap_hash(bad.clone()).unwrap();
    put_record(&w.net, HOME, &e);
    put_wrap(&w.net, HOME, &e.id, i, &bad);
    let r =
        w.pq.open_epoch(&o.s, &e.id, &w.bob.key, &w.bob.ua, None)
            .await;
    assert_eq!(r.err(), Some(DropReason::Envelope));
    assert_eq!(
        w.pq.dropped(&e.session_id).get(&DropReason::Envelope),
        Some(&1)
    );
    assert_eq!(w.net.writes(), 0);
}

/// A UA with `checkedOf.kem` `NONE` skipped and named (`KemKeyMissing`); the creator's own: refused by that code.
#[tokio::test(flavor = "multi_thread")]
async fn kem_key_missing_skipped_and_named() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let dave = acc(&w.seed, 3);
    not_msig(&w.net, &dave.ua);
    kem(&w, &dave, 1);
    let b = create(&w, &[&w.bob, &dave], &[], 1).await.unwrap();
    assert_eq!(b.epoch.members.len(), 3);
    no_kem(&w, &dave);
    let b = create(&w, &[&w.bob, &dave], &[], 2).await.unwrap();
    assert_eq!(uas(&b.epoch), sorted(&[&w.alice, &w.bob]));
    let named = Skipped {
        ua: dave.ua.clone(),
        via: ZERO32.into(),
        code: "KemKeyMissing",
    };
    assert_eq!(b.skipped, [named]);
    no_kem(&w, &w.alice);
    assert_eq!(code(create(&w, &[&w.bob], &[], 3).await), "KemKeyMissing");
}

/// A member whose registered key P14 refuses (a vector row: the first coefficient equal to q) skipped and named
/// (`KemKeyInvalid`); a valid row's key wrapped.
#[tokio::test(flavor = "multi_thread")]
async fn kem_key_invalid_skipped_and_named() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let keys: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/pqchat/keys.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let row = |n: &str| {
        let r = keys["p14"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"].as_str().unwrap().contains(n))
            .unwrap();
        pqchat_core::model::unhex(r["kemPk"].as_str().unwrap()).unwrap()
    };
    kem_with(&w, &w.carol, 1, &row("q - 1 = 3328"));
    let b = create(&w, &[&w.bob, &w.carol], &[], 1).await.unwrap();
    assert_eq!(b.epoch.members.len(), 3);
    kem_with(&w, &w.carol, 1, &row("first coefficient q = 3329"));
    let b = create(&w, &[&w.bob, &w.carol], &[], 2).await.unwrap();
    assert_eq!(uas(&b.epoch), sorted(&[&w.alice, &w.bob]));
    assert_eq!(b.skipped.len(), 1);
    assert_eq!(
        (b.skipped[0].ua.as_str(), b.skipped[0].code),
        (w.carol.ua.as_str(), "KemKeyInvalid")
    );
}

/// An `msig` seat expanded into its accepted, KEM-holding leaves over two levels, each with `via` the seat; a leaf without a
/// KEM key named, one not accepted and a third level left out; a seat with no accepted leaf refused (`MembersInvalid`).
#[tokio::test(flavor = "multi_thread")]
async fn msig_seat_expanded() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let (dave, erin, frank) = (acc(&w.seed, 3), acc(&w.seed, 4), acc(&w.seed, 5));
    for a in [&dave, &erin, &frank] {
        not_msig(&w.net, &a.ua);
    }
    kem(&w, &frank, 1);
    no_kem(&w, &dave);
    let (seat, inner, deep) = (hex(&[0x5e; 32]), hex(&[0x5f; 32]), hex(&[0x60; 32]));
    msig(
        &w.net,
        &seat,
        &[
            (KIND, &w.carol.ua, true),
            (KIND, &dave.ua, true),
            (KIND, &erin.ua, false),
            (MSIG as u16, &inner, true),
        ],
    );
    msig(
        &w.net,
        &inner,
        &[(KIND, &frank.ua, true), (MSIG as u16, &deep, true)],
    );
    let b = confirmed(
        &w.pq,
        w.pq.create(CreateSession {
            me: me(&w.alice),
            chain: CHAIN.into(),
            home: HOME.into(),
            nonce: 1,
            members: vec![w.bob.ua.clone(), seat.clone()],
            admins: vec![],
            info: info(),
            payer: payer(&w),
        })
        .await,
    )
    .await
    .unwrap();
    assert_eq!(uas(&b.epoch), sorted(&[&w.alice, &w.bob, &w.carol, &frank]));
    for m in &b.epoch.members {
        let via = if m.ua == w.carol.ua || m.ua == frank.ua {
            seat.as_str()
        } else {
            ZERO32
        };
        assert_eq!(m.via, via, "via not set");
    }
    assert_eq!(review(&b, "message.members[0].via").len(), 66);
    assert_eq!(
        b.skipped,
        [Skipped {
            ua: dave.ua.clone(),
            via: seat.clone(),
            code: "KemKeyMissing"
        }]
    );
    let mut seats = b.epoch.seats();
    seats.sort();
    let mut want = vec![w.alice.ua.clone(), w.bob.ua.clone(), seat.clone()];
    want.sort();
    assert_eq!(seats, want);
    // no accepted leaf
    let empty = hex(&[0x61; 32]);
    msig(&w.net, &empty, &[(KIND, &erin.ua, false)]);
    let e = confirmed(
        &w.pq,
        w.pq.create(CreateSession {
            me: me(&w.alice),
            chain: CHAIN.into(),
            home: HOME.into(),
            nonce: 2,
            members: vec![w.bob.ua.clone(), empty],
            admins: vec![],
            info: info(),
            payer: payer(&w),
        })
        .await,
    )
    .await;
    assert_eq!(code(e), "MembersInvalid");
}

/// A record whose author is an `msig`: refused before any read (`MsigAuthorPlanned`, CLI-PQC-0002).
#[tokio::test(flavor = "multi_thread")]
async fn msig_author_planned() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let seat = hex(&[0x5e; 32]);
    let e = confirmed(
        &w.pq,
        w.pq.create(CreateSession {
            me: Me {
                key: KeyRef::Msig {
                    ua: seat.clone(),
                    slots: vec![],
                },
                ua: seat,
            },
            chain: CHAIN.into(),
            home: HOME.into(),
            nonce: 1,
            members: vec![w.bob.ua.clone()],
            admins: vec![],
            info: info(),
            payer: payer(&w),
        })
        .await,
    )
    .await;
    assert_eq!(code(e), "MsigAuthorPlanned");
    assert_eq!((w.net.reads.lock().unwrap().len(), w.net.writes()), (0, 0));
}

/// CLI-SDK-0036 (owner 2026-11-27): a session, an epoch, a leave and a removal are each built for the review with no signing
/// call and nothing sent (their quotes asked with the signature empty); a review dropped signs nothing, binds no room and
/// accepts no session; each confirm makes exactly one signing call. The control of each: its confirmed twin.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_signed_before_the_confirm() {
    let _one = ONE.lock().await;
    let w = ready().await;
    let o = opened(&w, &[&w.alice, &w.bob, &w.carol]).await;
    child(&w.net, HOME, &o.e.id, ZERO32);
    latest(&w, &o);
    let signs = || w.net.signs.load(Ordering::SeqCst);
    let req = |nonce| CreateSession {
        me: me(&w.alice),
        chain: CHAIN.into(),
        home: HOME.into(),
        nonce,
        members: vec![w.bob.ua.clone()],
        admins: vec![],
        info: info(),
        payer: payer(&w),
    };
    // a creation: reviewed and dropped, then confirmed
    let p = w.pq.create(req(1)).await.unwrap();
    let sid = p.facts().session_id.clone();
    assert!(p.review().iter().any(|f| f.name == "message.creator"));
    assert!(p.quote().is_some());
    let q = w.net.quotes.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (q.1.as_str(), &q.2["sig"]["signature"]),
        ("IPqChat.createSession", &json!("0x"))
    );
    drop(p);
    assert_eq!((signs(), w.net.writes()), (0, 0), "a creation dropped");
    assert_eq!(
        w.pq.consent(&sid).await.unwrap(),
        None,
        "no session accepted"
    );
    let b =
        w.pq.confirm(w.pq.create(req(2)).await.unwrap())
            .await
            .unwrap();
    assert_eq!(signs(), 1, "the creation's confirm");
    assert!(w.pq.consent(&b.out.session_id).await.unwrap().is_some());
    // an epoch
    let (so, oe, pay) = (sref(&o), open(&w, &o), payer(&w));
    let (alice, carol) = (me(&w.alice), me(&w.carol));
    macro_rules! rekey {
        () => {
            w.pq.rekey(
                &so,
                &oe,
                rk(&w, &w.bob, 3, &[&w.alice, &w.bob, &w.carol], &[&w.alice]),
            )
        };
    }
    let writes = w.net.writes();
    drop(rekey!().await.unwrap());
    assert_eq!((signs(), w.net.writes()), (1, writes), "an epoch dropped");
    // review A-6: a review whose parent slot another child took since is refused at the confirm, before the signature
    let stale = rekey!().await.unwrap();
    child(&w.net, HOME, &o.e.id, &hex(&[0x77; 32]));
    assert_eq!(code(w.pq.confirm(stale).await.map(|_| ())), "EpochTaken");
    assert_eq!(signs(), 1, "nothing signed");
    child(&w.net, HOME, &o.e.id, ZERO32);
    w.pq.confirm(rekey!().await.unwrap()).await.unwrap();
    assert_eq!(signs(), 2, "the epoch's confirm");
    // a leave and a removal: their confirm signs and sends nothing; `dispatch` prepares the call
    let bob = std::slice::from_ref(&w.bob.ua);
    macro_rules! leave {
        () => {
            w.pq.leave(&so, &o.e, &carol, 4, &pay)
        };
    }
    macro_rules! remove {
        () => {
            w.pq.remove(&so, &o.e, &alice, 5, bob, &pay)
        };
    }
    let writes = w.net.writes();
    drop(leave!().await.unwrap());
    drop(remove!().await.unwrap());
    assert_eq!((signs(), w.net.writes()), (2, writes), "exits dropped");
    let l = w.pq.confirm(leave!().await.unwrap()).await.unwrap();
    let r = w.pq.confirm(remove!().await.unwrap()).await.unwrap();
    assert_eq!(
        (signs(), w.net.writes()),
        (4, writes),
        "two confirms, nothing sent"
    );
    for x in [&l.out, &r.out] {
        assert!(matches!(
            w.pq.dispatch(x).await.unwrap(),
            pqchat_core::confirm::Sent::Call(_)
        ));
    }
    assert_eq!((signs(), w.net.writes()), (4, writes + 2));
}

/// Owner 2026-12-01 (the tree-creation ruling; review R3-C-1): a tree creation on a chain with tree rows is prepared with the
/// rows' figure (`creation_gas` of its keys, admins and signer kind), and so is its resume after a restart (the figure kept
/// beside the record); the control, a chain without rows: no figure (the estimate, whole).
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_creation_takes_the_rows_figure() {
    use pqchat_core::reads::SessionRef;
    use pqchat_core::tree::CreateTree;
    use scaas_sdk::pqchat_tree as pt;
    let _one = ONE.lock().await;
    let w = ready().await;
    // a tree home keeps its signatures (`sigStore` sstore2)
    w.net
        .answer(HOME, "IPqChat.sigStore", json!({}), json!({"0": "2"}));
    // the tree's reads of each member's KEM key at its version, through the crate's port
    for a in [&w.alice, &w.bob] {
        let pk = kem_pk(a, 1);
        w.net.answer(
            REGISTRY,
            "IUARegistry.kemKeyAt",
            json!({"ua": a.ua, "version": "1"}),
            json!({"kem": {"scheme": "1", "mlkemEk": hex(&pk[1..1 + 1568]), "x25519": hex(&pk[1 + 1568..])},
                "sig": hex(&kem_sig(a, 1))}),
        );
        let (kind, key_data) = key_data(a);
        w.net.answer(
            REGISTRY,
            "IUARegistry.registrationOf",
            json!({"ua": a.ua}),
            json!({"kind": kind.to_string(), "keyData": hex(&key_data), "attrs": {"pqzKey": "0x",
                "pqzPopHash": ZERO32, "kem": {"scheme": "0", "mlkemEk": "0x", "x25519": ZERO32}, "kemPkHash": ZERO32, "paymentKems": []},
                "pop": "0x", "pqzPop": "0x"}),
        );
    }
    let rows = include_str!("../../scaas-sdk/gas/pqchat-tree.json");
    let g: pt::PqTreeGas = serde_json::from_str(rows).unwrap();
    let KeyRef::Ua { kind, .. } = w.alice.key else {
        panic!()
    };
    let want = pt::creation_gas(&g, pt::signer_name(kind).unwrap(), 2, 1).unwrap();
    let tree = |c: Option<&str>| CreateTree {
        me: me(&w.alice),
        chain: CHAIN.into(),
        home: HOME.into(),
        nonce: if c.is_some() { 1 } else { 2 },
        admins: vec![],
        members: vec![w.bob.ua.clone()],
        info: info(),
        payer: payer(&w),
        path_refresh_bound: None,
        pathless_adds: false,
        tree_leaves: None,
    };
    let mut cf = conf();
    cf.chains[0].tree_gas = Some(rows.into());
    let pq = pqchat_core::PqChat::with_net(w.app.clone(), w.net.clone(), w.store.clone(), cf);
    let made = confirmed(&pq, pq.create_tree(tree(Some(rows))).await)
        .await
        .unwrap();
    assert_eq!(
        w.net.measured.lock().unwrap().clone(),
        vec![("IPqChat.createSession".to_string(), want)],
        "the creation quoted from the rows"
    );
    // a restart: the kept record prepared again with its kept figure
    let s = SessionRef {
        chain: CHAIN.into(),
        home: HOME.into(),
        session_id: made.session_id.clone(),
    };
    w.net.answer(
        HOME,
        "IPqChat.epochComplete",
        json!({ "epochId": made.session_id }),
        json!({"0": false}),
    );
    let again =
        pqchat_core::PqChat::with_net(w.app.clone(), w.net.clone(), w.store.clone(), conf());
    assert!(again
        .tree_resume_create(&s, &payer(&w))
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        w.net.measured.lock().unwrap().clone(),
        vec![("IPqChat.createSession".to_string(), want); 2],
        "the resume quoted from the kept figure"
    );
    // control: a chain without rows, no figure
    confirmed(&w.pq, w.pq.create_tree(tree(None)).await)
        .await
        .unwrap();
    assert_eq!(
        w.net.measured.lock().unwrap().len(),
        2,
        "no rows: the estimate"
    );
}
