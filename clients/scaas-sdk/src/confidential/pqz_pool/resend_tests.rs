// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payer's resend over the scripted pool (the L6 plan's Task 21): a payment whose delivery on chain does not open, its opening
//! sealed again by the payer's wallet and taken by the payee's. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::door::{Handle, Tier};
use super::super::public::{seal_keep, Keep, Outgoing};
use super::super::records::Kind;
use super::super::scan::{On, PqzAnonAmount, PqzAnonNoteId, PqzAnonNoteState as S};
use super::super::world::*;
use super::resend;
use crate::confidential::pool_shelf::Scope;
use crate::vault::MemoryStore;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::Elem;
use serde_json::Value;

const V: u64 = 1_000;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
fn words(e: &Elem) -> String {
    let b: Vec<u8> = e.iter().flat_map(|w| w.to_be_bytes()).collect();
    crate::text::hex(&b)
}
fn deposit(deposit_no: u64) -> PqzAnonNoteId {
    PqzAnonNoteId::Deposit { deposit_no }
}
fn leaf(index: u32) -> PqzAnonNoteId {
    PqzAnonNoteId::Leaf { index }
}

/// What the `submit` of a payment of `value` to the payee's request keeps, under its commitment or its change's leaf.
async fn keeps(w: &World, kind: Kind, value: u64, salt: [u8; 16], commitment: &Elem) {
    let of = Outgoing {
        request: serde_json::from_str(&w.request_of_the_payee()).unwrap(),
        value,
        salt: crate::text::hex(&salt),
        commitment: words(commitment),
        delivery: crate::text::hex(&[0; 32]),
    };
    let keep = Keep {
        seed: w.r.seed.clone(),
        scope: Scope::Pool {
            chain_uid: token().chain_uid,
            ua: OWNER_UA,
            token: token().token,
        },
        of: Some((kind, of)),
        choice: None,
    };
    seal_keep(&w.sdk, &keep, "").await.unwrap();
}
/// [`keeps`] of the last deposit.
async fn keeps_last(w: &World, value: u64) {
    let salt = w.sim.own.last().unwrap().salt;
    let d = w.sim.hist.deposits.last_key_value().unwrap().1;
    keeps(w, Kind::Outgoing, value, salt, &d.commitment).await;
}
async fn resent(w: &World, at: PqzAnonNoteId) -> Result<String, SdkError> {
    let c = w.sdk.confidential();
    c.pqz_anon_resend_opening(w.r.clone(), at).await
}
/// The same pool read by the payee's own wallet, its payment KEM record at `versions`.
async fn payee_of(w: World, versions: &[u64]) -> World {
    let kem = |v: &u64| (*v, w.sim.payee.payment_kem_key(*v).unwrap().kem_pk_hash());
    w.node.s.lock().unwrap().kems = versions.iter().map(kem).collect();
    let mem = MemoryStore::new();
    let sdk = sdk_on(mem.clone(), &[&w.node.url]).await;
    let seed = words_in(&sdk, PAYEE).await;
    World {
        r: request(&seed, PAYEE_UA),
        store: mem.clone(),
        mem,
        sdk,
        ..w
    }
}

/// A payment whose delivery does not open: the payer's resend, the payee's import, the note spendable with what it was paid. By its
/// leaf or its number, the same payment.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_round_trip() {
    let mut w = World::owner(false).await;
    let n = w.sim.paid(V, false, (1, 5));
    keeps_last(&w, V).await;
    w.garbled(0);
    w.land();
    w.scan().await;
    let opening = resent(&w, leaf(n.at)).await.unwrap();
    let place = |s: &str| {
        let v: Value = serde_json::from_str(s).unwrap();
        (v["depositNo"].clone(), v["leafIndex"].clone())
    };
    let by_number = resent(&w, deposit(0)).await.unwrap();
    assert_eq!(place(&by_number), place(&opening));
    let p = payee_of(w, &[1]).await;
    assert!(p.scan().await.notes.is_empty(), "the record does not open");
    let n = p.import_opening(opening).await.unwrap();
    let value = PqzAnonAmount::Value {
        amount: V.to_string(),
    };
    assert_eq!((n.id, n.state), (deposit(0), S::Spendable));
    assert_eq!((&n.live_value, n.k), (&value, Some(5)));
    assert_eq!(p.scan().await.notes, [n]);
}

/// The same for a hidden deposit still in the sink, by its number alone; its note is the payee's once its step 2 has landed.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_round_trip_in_the_sink() {
    let mut w = World::owner(false).await;
    let n = w.sim.sunk(V, false, (1, 5));
    keeps_last(&w, V).await;
    w.garbled(0);
    w.land();
    w.scan().await;
    assert_eq!(code(resent(&w, leaf(0)).await), "Argument");
    let opening = resent(&w, deposit(0)).await.unwrap();
    let mut p = payee_of(w, &[1]).await;
    let got = p.import_opening(opening).await.unwrap();
    assert_eq!(
        (got.id, got.state, got.position),
        (deposit(0), S::Pending, None)
    );
    p.sim.completed(&n);
    p.land();
    let got = p.scan().await;
    assert_eq!(
        (one(&got).state, one(&got).position),
        (S::Spendable, Some(0))
    );
}

/// A change passed on, at its leaf: under `CREATOR` the payee's import names the note, revocable as a delivered one is. Once its
/// payee has spent it, nothing is resent.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_round_trip_of_a_passed_change() {
    let mut w = World::owner(true).await;
    let a = w.sim.public(V);
    let b = w.sim.mine(&a, 300, How::Public, Change::Passed);
    let salt = w.sim.spends.last().unwrap().salt;
    let word = w.sim.hist.leaves[&b.at];
    keeps(&w, Kind::Passed, b.v, salt, &word).await;
    w.garbled(0);
    w.land();
    w.scan().await;
    let opening = resent(&w, leaf(b.at)).await;
    // the deposit it came from is the wallet's own
    assert_eq!(code(resent(&w, deposit(0)).await), "Argument");
    assert_eq!(code(resent(&w, leaf(a.at)).await), "Argument");
    // the memo of the delivery is the payer's alone: garbling its note does not hide it
    let opening = opening.unwrap();
    let p = payee_of(w, &[1]).await;
    let n = p.import_opening(opening).await.unwrap();
    assert_eq!((n.id, n.state), (leaf(b.at), S::Revocable));
    let mut w = World::owner(true).await;
    let a = w.sim.public(V);
    let b = w.sim.mine(&a, 300, How::Public, Change::Passed);
    keeps(&w, Kind::Passed, b.v, salt, &w.sim.hist.leaves[&b.at]).await;
    w.sim.theirs(&b, 100);
    w.land();
    w.scan().await;
    assert_eq!(code(resent(&w, leaf(b.at)).await), "Argument");
}

/// PQP-0039: sealed to the version the request named, after the payee published a later one; no node is asked anything.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_uses_the_kept_key() {
    let mut w = World::owner(false).await;
    w.sim.paid(V, false, (1, 5));
    keeps_last(&w, V).await;
    w.garbled(0);
    let later = w.sim.payee.payment_kem_key(2).unwrap().kem_pk_hash();
    w.node.s.lock().unwrap().kems.push((2, later));
    w.land();
    w.scan().await;
    traced(&w.node);
    let opening = resent(&w, deposit(0)).await.unwrap();
    assert_eq!(traced(&w.node), Vec::<Value>::new(), "a node was asked");
    let v: Value = serde_json::from_str(&opening).unwrap();
    assert_eq!(v["kemVersion"], "0x0000000000000001");
    let p = payee_of(w, &[1, 2]).await;
    let n = p.import_opening(opening).await.unwrap();
    assert_eq!((n.kem_version, n.state), (Some(1), S::Spendable));
}

/// None but a payment of this wallet that the last scan holds and whose request it kept.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_only_an_own_payment() {
    let mut w = World::owner(false).await;
    w.sim.paid(V, false, (1, 5));
    keeps_last(&w, V).await;
    w.land();
    assert_eq!(
        code(resent(&w, deposit(0)).await),
        "Argument",
        "no scan yet"
    );
    w.scan().await;
    assert_eq!(code(resent(&w, deposit(0)).await), "ok", "control");
    // paid with no request kept; its own; one whose kept terms are not its own
    w.sim.paid(V, false, (1, 5));
    let own = w.sim.public(7);
    w.sim.paid(V, false, (1, 5));
    keeps_last(&w, V + 1).await;
    w.land();
    w.scan().await;
    for (what, at) in [
        ("no request kept", deposit(1)),
        ("its own deposit", deposit(2)),
        ("its own leaf", leaf(own.at)),
        ("other terms", deposit(3)),
        ("no deposit", deposit(9)),
        ("no leaf", leaf(9)),
    ] {
        assert_eq!(code(resent(&w, at).await), "Argument", "{what}");
    }
    // a payment it received
    let p = payee_of(w, &[1]).await;
    p.scan().await;
    assert_eq!(code(resent(&p, deposit(0)).await), "Argument");
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_resend_view_handle_refused() {
    let mut w = World::owner(false).await;
    w.sim.paid(V, false, (1, 5));
    keeps_last(&w, V).await;
    w.land();
    w.scan().await;
    let me = wallet(OWNER);
    let of = |tier| {
        let s = me.pqz_pool_spend(OWNER_UA).unwrap();
        match tier {
            Tier::Full => Handle::Full(s.full_view().unwrap()),
            _ => Handle::Incoming(s.incoming_view(None).unwrap()),
        }
    };
    for tier in [Tier::Full, Tier::Incoming] {
        let h = of(tier);
        let on = On::of(&w.sdk, &w.r, &h, tier).unwrap();
        assert_eq!(code(resend(&on, &deposit(0)).await), "AnonTierRefused");
    }
}
