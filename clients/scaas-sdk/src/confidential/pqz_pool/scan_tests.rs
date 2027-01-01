// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Tasks 7, 8, 10, 11 and 12: `pqz_anon_scan`, `pqz_anon_notes` and `pqz_anon_import_opening` over the fake nodes of
//! [`super::super::world`]. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::super::records::keep;
use super::super::world::*;
use super::super::written;
use super::*;
use crate::confidential::pool_shelf::{put, testing::holds};
use crate::vault::MemoryStore;
use scaas_rpc::{Class, Policy};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use PqzAnonNoteState as S;

const V: u64 = 10_000_000_000_007;

fn value(v: u64) -> PqzAnonAmount {
    PqzAnonAmount::Value {
        amount: v.to_string(),
    }
}
fn deposit(deposit_no: u64) -> PqzAnonNoteId {
    PqzAnonNoteId::Deposit { deposit_no }
}
fn trials(w: &World) -> u32 {
    w.sdk.trials.swap(0, Ordering::SeqCst)
}
fn states(n: &PqzAnonNotes) -> Vec<(PqzAnonNoteId, S)> {
    n.notes.iter().map(|n| (n.id, n.state)).collect()
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

// ------------------------------------------------------------------ Task 7: the reads

/// A chain that serves no `finalized` block is scanned at its chain profile's depth, every request of it at that one block; a chain
/// younger than the depth at block 0.
#[tokio::test(flavor = "multi_thread")]
async fn scan_without_a_finalized_tag() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    w.by_depth().await;
    let head = std::mem::replace(&mut w.node.c.lock().unwrap().head, 1);
    let young = w.scan().await;
    assert_eq!((young.block, young.notes.len()), (Some(0), 1));
    w.node.c.lock().unwrap().head = head;
    w.sim.paid(V, false, (1, 6));
    w.onto(&mut w.node.s.clone().lock().unwrap());
    w.node.s.lock().unwrap().blocks.clear();
    let got = w.scan().await;
    assert_eq!((got.block, got.notes.len()), (Some(head - 2), 2));
    assert_eq!(w.node.s.lock().unwrap().blocks, BTreeSet::from([head - 2]));
}

/// PQP-0092 "Reads": two readers over one pool, one with matches and one with none, ask the same requests in the same order;
/// every page is whole, every named pointer is fetched, and every request names the final block.
#[tokio::test(flavor = "multi_thread")]
async fn two_wallets_with_different_matches_make_equal_reads() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(V, false, (1, 5));
    w.sim.hidden(70);
    w.sim.theirs(&a, 100);
    let b = w.sim.paid(V, false, (1, 6));
    w.sim.sunk(V, false, (1, 7));
    w.land();
    let got = w.scan().await;
    assert_eq!(got.notes.len(), 3);
    let first = w.asked();
    let fin = w.node.c.lock().unwrap().finalized;
    assert_eq!(w.node.s.lock().unwrap().blocks, BTreeSet::from([fin]));
    for page in [
        "leaves 0+4",
        "deposits 0+4",
        "deliveries 0+3",
        "spends 0+1",
        "completions 0+1",
    ] {
        assert_eq!(
            first.iter().filter(|l| *l == page).count(),
            1,
            "{page} in {first:?}"
        );
    }
    for no in [1, 3] {
        assert!(
            first.contains(&format!("code {}", low(blob_ptr(no)))),
            "{first:?}"
        );
    }
    // another wallet and UA, none of whose notes is there
    let sdk = sdk_on(MemoryStore::new(), &[&w.node.url]).await;
    let mut other = w.r.clone();
    other.seed = words_in(&sdk, OWNER).await;
    other.ua = crate::text::hex(&[0x77; 32]);
    let none = sdk.confidential().pqz_anon_scan(other).await.unwrap();
    assert_eq!(none.notes, []);
    // the requests of one unit run side by side, in no order
    let sorted = |mut l: Vec<String>| {
        l.sort();
        l
    };
    assert_eq!(sorted(w.asked()), sorted(first));
    // and once more, the spent note's line among what the first one holds
    w.sim.theirs(&b, 100);
    w.land();
    w.scan().await;
    let more = w.asked();
    assert_eq!(more, ["leaves 4+1", "spends 1+1"]);
}

/// PKR-0006, ARCH-POS-0015: a node that loses its state at any request of the read hands over to the next one, and the answer is
/// the whole read's. What a root proves is not asked again; the deliveries and the spends, which none does, are the last source's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_lost_at_any_request_hands_over() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(V, false, (1, 5));
    w.sim.hidden(70);
    w.sim.theirs(&a, 100);
    w.land();
    let want = w.scan().await;
    let whole = w.node.s.lock().unwrap().clone();
    let (first, second) = (w.second().await, w.second().await);
    let mut handed = 0;
    for left in (0..60).step_by(3) {
        *first.s.lock().unwrap() = Served {
            left: Some(left),
            ..whole.clone()
        };
        let sdk = sdk_on(MemoryStore::new(), &[&first.url, &second.url]).await;
        assert_eq!(w.by(&sdk, PAYEE).await.unwrap(), want, "lost after {left}");
        let (a, b) = [&first, &second]
            .map(|n| std::mem::take(&mut *n.log.lock().unwrap()))
            .into();
        let of = |l: &[String], page| l.iter().filter(|x| x.starts_with(page)).count();
        for page in ["leaves", "deposits"] {
            assert!(of(&b, page) <= 1, "{page} again after {left}: {b:?}");
            // read by the first, and the second finished without it
            handed += usize::from(!b.is_empty() && of(&a, page) == 1 && of(&b, page) == 0);
        }
        for page in ["deliveries", "spends"].iter().filter(|_| !b.is_empty()) {
            assert_eq!(of(&b, page), 1, "{page} after {left}: {b:?}");
        }
    }
    assert!(handed > 0, "no page of the first node was ever kept");
}

/// PQP-0092 Bounds: a pointer's code past its record's own length is the node's fault, refused before anything of it is kept; at the bound it is taken.
#[tokio::test(flavor = "multi_thread")]
async fn pointer_one_byte_over_refused_and_failed_over() {
    let mut w = World::payee(false).await;
    w.sim.hidden(70);
    w.sim.paid(V, false, (1, 5));
    w.land();
    // the pointer a step 1 credit's
    let origin = written::from_balance(&[0; 32], 0);
    let max = written::credit_blob(&origin, [0; 16], &[0; PKP], &[&[0; VP]], OTHER, &[1]).len();
    w.node.s.lock().unwrap().blob = Some(max + 1);
    assert_eq!(code(w.try_scan().await), "EndpointAllFailed");
    let good = w.second().await;
    good.s.lock().unwrap().blob = Some(max);
    let sdk = sdk_on(MemoryStore::new(), &[&w.node.url, &good.url]).await;
    assert_eq!(w.by(&sdk, PAYEE).await.unwrap().notes.len(), 1);
    assert_eq!(
        good.log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("code"))
            .count(),
        1
    );
    // at the bound, by the first node alone
    w.node.s.lock().unwrap().blob = Some(max);
    assert_eq!(w.scan().await.notes.len(), 1);
}

/// PQP-0092 Bounds: every pointer a scan follows is read within its own record's length, the largest code a chain runs refused at each;
/// and a page of records is no longer than its records, told before it is decoded.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_longer_than_its_records() {
    let mut w = World::payee(false).await;
    w.audited([0xa0; 32], None);
    w.keyed(1);
    w.sim.hidden(70);
    let n = w.sim.paid(V, false, (1, 5));
    w.land();
    w.sim.theirs(&n, 3);
    w.step_b();
    let link = super::super::pages::abi::PqzPoolLinkRecord {
        blob: Address::repeat_byte(0x1b),
        linked: true,
        keyVersion: 1,
        ..Default::default()
    };
    w.linked(w.sim.spends.last().unwrap().key, link);
    w.land();
    w.asked();
    let fresh = async || {
        let sdk = sdk_on(MemoryStore::new(), &[&w.node.url]).await;
        w.by(&sdk, PAYEE).await.map(drop).map_err(|e| e.code())
    };
    assert_eq!(fresh().await, Ok(()), "the control");
    let asked = w.asked();
    let codes: BTreeSet<&str> = asked
        .iter()
        .filter_map(|l| l.strip_prefix("code "))
        .collect();
    assert_eq!(
        codes.len(),
        4,
        "a sink's, a payout's, a link's, a key's: {codes:?}"
    );
    for at in codes {
        let long = crate::op::hex(&vec![0; crate::confidential::words::CODE_MAX]);
        let was = w.node.c.lock().unwrap().code.insert(at.into(), long);
        assert_eq!(fresh().await, Err("EndpointAllFailed"), "{at}");
        let mut c = w.node.c.lock().unwrap();
        match was {
            Some(was) => c.code.insert(at.into(), was),
            None => c.code.remove(at),
        };
    }
    for list in ["leaves", "deposits", "completions", "deliveries", "spends"] {
        assert!(
            asked.iter().any(|l| l.starts_with(list)),
            "{list}: {asked:?}"
        );
        w.node.s.lock().unwrap().padded = Some(list);
        assert_eq!(fresh().await, Err("EndpointAllFailed"), "{list}");
    }
    w.node.s.lock().unwrap().padded = None;
    assert_eq!(fresh().await, Ok(()), "the control again");
}

/// ARCH-POS-0015: discovered nodes feed no decryption but under the majority option of three, beside a trusted one.
#[tokio::test(flavor = "multi_thread")]
async fn discovered_nodes_need_a_majority_of_three() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    let (b, c) = (w.second().await, w.second().await);
    let urls = [&w.node.url[..], &b.url, &c.url];
    let all = [Class::Discovered];
    _ = [&w.node, &b, &c].map(traced);
    for policy in [Policy::Failover, Policy::StrictMajority] {
        let sdk = sdk_of(MemoryStore::new(), &urls, &all, policy).await;
        assert_eq!(code(w.by(&sdk, PAYEE).await), "NoTrustedEndpoint");
    }
    let asked = [&w.node, &b, &c].map(traced);
    assert_eq!(asked, [const { Vec::<Value>::new() }; 3]);
    let one = [Class::Named, Class::Discovered, Class::Discovered];
    let sdk = sdk_of(MemoryStore::new(), &urls, &one, Policy::StrictMajority).await;
    assert_eq!(w.by(&sdk, PAYEE).await.unwrap().notes.len(), 1);
}

// ------------------------------------------------------------------ Task 8: the kept read

/// ARCH-POS-0031: a later scan goes on from its positions, tries nothing again, and answers the same; an exclusion reads every
/// deposit page again, a completion its own page alone.
#[tokio::test(flavor = "multi_thread")]
async fn incremental_read_at_one_block() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    let sunk = w.sim.sunk(V + 1, false, (1, 6));
    w.land();
    let got = w.scan().await;
    assert_eq!(
        states(&got),
        [(deposit(0), S::Spendable), (deposit(1), S::Pending)]
    );
    assert_eq!(
        (got.notes[1].position, &got.notes[1].value),
        (None, &value(V + 1))
    );
    assert_eq!(trials(&w), 2);
    w.asked();
    w.later();
    let again = w.scan().await;
    assert_eq!(again.notes, got.notes);
    assert_eq!(
        (w.asked(), trials(&w)),
        (vec![], 0),
        "a quiet scan reads no page"
    );
    // step 2 lands: its deposit's page, one leaf, one completion
    let n = w.sim.completed(&sunk);
    w.land();
    let got = w.scan().await;
    assert_eq!(got.notes[1].position, Some(n.at));
    assert_eq!(got.notes[1].state, S::Spendable);
    assert_eq!(w.asked(), ["leaves 1+1", "completions 0+1", "deposits 0+2"]);
    // an exclusion behind the cursor
    w.excluded.insert(1);
    w.node.s.lock().unwrap().epoch = 1;
    w.land();
    let mut events = w.sdk.events.subscribe();
    let got = w.scan().await;
    let e = events.try_recv().unwrap();
    assert!(
        matches!(&e, crate::Event::PqzAnonNoteChanged { note, change: PqzAnonNoteChange::Excluded, .. } if *note == deposit(1)),
        "{e:?}"
    );
    assert_eq!(
        states(&got),
        [(deposit(0), S::Spendable), (deposit(1), S::Excluded)]
    );
    assert_eq!(got.notes[1].exit, Some(PqzAnonExit::Cooperative));
    assert_eq!(w.asked(), ["deposits 0+2"]);
}

/// PQP-0014: the association tree over a pool with pending, landed and excluded deposits, under both steps, is the block's.
#[tokio::test(flavor = "multi_thread")]
async fn the_association_tree_under_both_steps() {
    for step in [1, 2] {
        let mut w = World::payee(false).await;
        w.node.s.lock().unwrap().step = step;
        w.sim.paid(V, false, (1, 5));
        let (a, b) = (w.sim.sunk(V, false, (1, 6)), w.sim.sunk(V, false, (1, 7)));
        w.sim.paid(V, false, (1, 8));
        w.excluded.insert(1);
        w.node.s.lock().unwrap().epoch = 1;
        w.land();
        assert_eq!(w.scan().await.notes.len(), 4, "step {step}");
        for n in [&b, &a] {
            w.sim.completed(n);
            w.sim.public(9);
            w.land();
            assert_eq!(w.scan().await.notes.len(), 4, "step {step}");
        }
        w.excluded.insert(4);
        w.node.s.lock().unwrap().epoch = 2;
        w.land();
        w.scan().await;
    }
}

/// PQP-0092 (b): a pending deposit's page is read again once a day whatever the completions, and once in it.
#[tokio::test(flavor = "multi_thread")]
async fn pending_pages_swept_once_a_day() {
    let mut w = World::payee(false).await;
    for i in 0..201 {
        match i % 100 {
            0 => _ = w.sim.sunk(V, false, (1, 1 + i)),
            _ => _ = w.sim.other_leaf(),
        }
        if i % 100 != 0 {
            let c = [3; 8];
            let at = w.sim.hist.leaves.len() as u32 - 1;
            w.sim.hist.deposit(c, at, 2);
        }
    }
    w.node.s.lock().unwrap().association = 0;
    w.land();
    w.scan().await;
    w.asked();
    let pages = |w: &World| {
        let l = w.asked().into_iter();
        l.filter(|l| l.starts_with("deposits")).collect::<Vec<_>>()
    };
    for _ in 0..5 {
        w.later();
        w.node.c.lock().unwrap().timestamp += 86_399 / 5;
        w.scan().await;
        assert_eq!(pages(&w), [""; 0], "within the day");
    }
    w.later();
    w.node.c.lock().unwrap().timestamp += 5;
    w.scan().await;
    assert_eq!(
        pages(&w),
        ["deposits 0+100", "deposits 100+100", "deposits 200+1"]
    );
    w.later();
    w.scan().await;
    assert_eq!(pages(&w), [""; 0], "the next day has begun");
}

/// A node whose trees are not its roots': its read is dropped and the next node's taken; with no other, everything is read once
/// more from position 0, and then refused.
#[tokio::test(flavor = "multi_thread")]
async fn inconsistent_pages_discarded_and_failed_over() {
    for root in [1, 2] {
        let mut w = World::payee(false).await;
        w.sim.paid(V, false, (1, 5));
        w.land();
        let good = w.second().await;
        w.node.s.lock().unwrap().false_root = root;
        let sdk = sdk_on(MemoryStore::new(), &[&w.node.url, &good.url]).await;
        assert_eq!(w.by(&sdk, PAYEE).await.unwrap().notes.len(), 1);
        w.asked();
        assert_eq!(code(w.try_scan().await), "EndpointAllFailed");
        let of = |l: Vec<String>| l.iter().filter(|x| x.starts_with("leaves 0")).count();
        assert_eq!(of(w.asked()), 1, "nothing kept to doubt");
        // a kept read under a node that turned false: once from the kept state, once from 0
        w.node.s.lock().unwrap().false_root = 0;
        w.scan().await;
        w.node.s.lock().unwrap().false_root = root;
        w.later();
        w.asked();
        assert_eq!(code(w.try_scan().await), "EndpointAllFailed", "root {root}");
        assert_eq!(of(w.asked()), 1);
        w.node.s.lock().unwrap().false_root = 0;
        assert_eq!(w.scan().await.notes.len(), 1);
    }
}

/// The same leaves in another chain, one delivery other: no root tells it, the block's hash does.
#[tokio::test(flavor = "multi_thread")]
async fn reorged_delivery_read_again() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.garbled(0);
    w.land();
    assert_eq!(w.scan().await.notes, []);
    w.garbled(0);
    let last = w.node.c.lock().unwrap().finalized;
    w.node.s.lock().unwrap().reorged.insert(last);
    w.land();
    assert_eq!(w.scan().await.notes.len(), 1, "the other chain's delivery");
}

/// ARCH-POS-0031 "Delivery replay": the block of the last read is gone. Everything is read again from position 0, codes too, and
/// a note whose words are gone is not shown.
#[tokio::test(flavor = "multi_thread")]
async fn reorg_rereads_from_position_zero() {
    let mut w = World::payee(false).await;
    w.sim.hidden(5);
    w.sim.paid(V, false, (1, 5));
    w.land();
    let was = w.sim.hist.clone();
    w.sim.paid(V, false, (1, 6));
    w.land();
    assert_eq!(w.scan().await.notes.len(), 2);
    let code = format!("code {}", low(blob_ptr(0)));
    assert!(w.asked().contains(&code));
    w.sim.other_leaf();
    w.land();
    w.scan().await;
    assert!(
        !w.asked().contains(&code),
        "a canonical read keeps its codes"
    );
    let last = w.node.c.lock().unwrap().finalized;
    w.sim.hist = was;
    w.node.s.lock().unwrap().reorged.insert(last);
    w.land();
    let got = w.scan().await;
    assert_eq!(states(&got), [(deposit(1), S::Spendable)]);
    assert!(w.asked().contains(&code), "the pointer's bytes again");
    assert_eq!(w.notes().await, got);
}

/// The opening check (PKR-0003, ARCH-POS-0031): a kept answer the current policy would not take is not used, nor what rests on it.
#[tokio::test(flavor = "multi_thread")]
async fn kept_reads_of_another_policy_not_used() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    let got = w.scan().await;
    let (b, c) = (w.second().await, w.second().await);
    w.asked();
    let urls = [&w.node.url[..], &b.url, &c.url].map(str::to_owned);
    let urls: Vec<&str> = urls.iter().map(|u| &u[..]).collect();
    w.reopen(&urls, Policy::StrictMajority).await;
    assert_eq!(
        w.notes().await.block,
        None,
        "nothing shown on one node's word"
    );
    assert_eq!(w.scan().await.notes, got.notes);
    assert!(w.asked().contains(&"leaves 0+1".into()));
    // back under one node: the majority's answers stand
    w.reopen(&urls, Policy::Failover).await;
    assert_eq!(w.notes().await.notes, got.notes);
}

/// A write that fails at any point leaves the last scan as it was, and the next scan completes.
#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_survives_store_failure() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    let store = Arc::new(Failing {
        inner: MemoryStore::new(),
        left: Mutex::new(None),
    });
    let sdk = sdk_on(store.clone(), &[&w.node.url]).await;
    w.r.seed = words_in(&sdk, PAYEE).await;
    (w.sdk, w.store) = (sdk, store.clone());
    let mut before = w.scan().await;
    let mut failed = 0;
    for left in 0..40 {
        w.sim.paid(V, false, (1, 6 + left as u32));
        w.land();
        *store.left.lock().unwrap() = Some(left);
        let r = w.try_scan().await;
        let hit = store.left.lock().unwrap().take().is_none();
        if !hit {
            break;
        }
        // a write past the commit's own only leaves an item for a later scan to take away
        if r.is_err() {
            failed += 1;
            assert_eq!(w.notes().await.notes, before.notes, "after write {left}");
        }
        before = w.scan().await;
        assert_eq!(before.notes.len(), left + 2);
    }
    assert!((2..40).contains(&failed), "{failed} writes failed");
}

/// PKR-0006: a scan's pins are bounded; where they are spent, what was read stays and the next scan goes on from it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_read_keeps_its_place() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    let leaves = "leaves 0+1".to_owned();
    for left in 10.. {
        w.node.s.lock().unwrap().left = Some(left);
        assert_eq!(code(w.try_scan().await), "EndpointAllFailed", "{left}");
        if w.asked().contains(&leaves) {
            break;
        }
    }
    assert_eq!(w.notes().await.block, None, "a stopped read shows nothing");
    w.node.s.lock().unwrap().left = None;
    assert_eq!(w.scan().await.notes.len(), 1);
    assert!(!w.asked().contains(&leaves), "read twice");
}

/// PQP-0117: a read that stops commits nothing of what it found: the notes shown are the last whole scan's, an exclusion that only the
/// stopped read has seen among them; the next whole one tells of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_read_shows_no_exclusion() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.land();
    let was = w.scan().await;
    assert_ne!(was.notes[0].state, S::Excluded);
    w.excluded.insert(0);
    w.node.s.lock().unwrap().epoch = 1;
    w.land();
    w.asked();
    for left in 10.. {
        w.node.s.lock().unwrap().left = Some(left);
        assert_eq!(code(w.try_scan().await), "EndpointAllFailed", "{left}");
        assert_eq!(w.notes().await, was, "{left}");
        if w.asked().iter().any(|l| l.starts_with("deposits 0")) {
            break;
        }
    }
    // stopped again after it, the page not read a second time
    w.node.s.lock().unwrap().left = Some(10);
    assert_eq!(code(w.try_scan().await), "EndpointAllFailed");
    assert_eq!(w.notes().await, was, "stopped twice");
    w.node.s.lock().unwrap().left = None;
    assert_eq!(w.scan().await.notes[0].state, S::Excluded);
    assert_eq!(w.notes().await.notes[0].state, S::Excluded);
}

// ------------------------------------------------------------------ Task 10: the notes

/// PQP-0117's first row: a delivery to an issued request is found and shown, and `pqz_anon_notes` answers the same without a
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn delivered_note_found_and_shown() {
    let mut w = World::payee(false).await;
    let n = w.sim.paid(V, false, (1, 5));
    w.sim.other_leaf();
    w.land();
    let mut events = w.sdk.events.subscribe();
    let got = w.scan().await;
    let note = one(&got);
    assert_eq!(note.id, deposit(0));
    assert_eq!((note.state, note.position), (S::Spendable, Some(n.at)));
    assert_eq!((&note.value, &note.live_value), (&value(V), &value(V)));
    assert_eq!((note.kem_version, note.k), (Some(1), Some(5)));
    assert_eq!(note.depositor, crate::text::hex(&OWNER_UA));
    assert_eq!((note.apart, note.exit), (None, None));
    traced(&w.node);
    assert_eq!(w.notes().await, got);
    assert_eq!(traced(&w.node), Vec::<Value>::new(), "of what is kept");
    let e = events.try_recv().unwrap();
    assert!(
        matches!(&e, crate::Event::PqzAnonNoteChanged { note, change: PqzAnonNoteChange::Received, .. } if *note == deposit(0)),
        "{e:?}"
    );
    assert_eq!(w.restored(PAYEE).await.notes, got.notes);
    // the highest address number seen paid: none is issued again
    assert!(w.names().await.contains(&Name::Used { version: 1, k: 5 }));
}

/// ARCH-POS-0013: a record that opens to nothing leaves no trace: the answer, the events and the requests are those of a pool
/// whose record is another's.
#[tokio::test(flavor = "multi_thread")]
async fn unopenable_record_leaves_no_trace() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.garbled(0);
    w.sim.paid(V, false, (1, 6));
    w.land();
    let mut events = w.sdk.events.subscribe();
    let got = w.scan().await;
    assert_eq!(one(&got).id, deposit(1));
    let crate::Event::PqzAnonNoteChanged { note, .. } = events.try_recv().unwrap() else {
        panic!("another event");
    };
    assert_eq!(note, deposit(1));
    assert_eq!(trials(&w), 2);
    w.later();
    w.scan().await;
    assert_eq!(trials(&w), 0, "tried again");
}

/// PQP-0126: a record is tried under every listed version, and a version registered later over the records already read.
#[tokio::test(flavor = "multi_thread")]
async fn each_kem_version_tried() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (2, 5));
    w.sim.paid(V, false, (1, 5));
    w.land();
    assert_eq!(states(&w.scan().await), [(deposit(1), S::Spendable)]);
    trials(&w);
    let hash = w.sim.payee.payment_kem_key(2).unwrap().kem_pk_hash();
    w.node.s.lock().unwrap().kems.push((2, hash));
    w.later();
    let got = w.scan().await;
    assert_eq!((got.notes.len(), got.notes[0].kem_version), (2, Some(2)));
    assert_eq!(trials(&w), 1, "the matched one is not tried again");
    // a version whose listed key is not this wallet's opens nothing and stops nothing
    w.node.s.lock().unwrap().kems.push((3, [9; 32]));
    w.later();
    assert_eq!(w.scan().await.notes, got.notes);
}

/// ARCH-POS-0031 "Coverage": a record whose words changed is tried again, and all after it; none before it.
#[tokio::test(flavor = "multi_thread")]
async fn changed_words_tried_again_from_there() {
    let mut w = World::payee(false).await;
    for k in 0..4 {
        w.sim.paid(V, false, (1, 5 + k));
        w.garbled(k as usize);
    }
    w.land();
    assert_eq!(w.scan().await.notes, []);
    assert_eq!(trials(&w), 4);
    // the kept evidence of the third is of other words
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let (_, _, pool) = evm(&w.sdk, "local").unwrap();
    let (kept, mut st) = Kept::load(&on.at, &pool, true).await.unwrap();
    assert_eq!(st.held.evidence.len(), 4);
    st.held.evidence[2] = [1; 32];
    kept.commit(&on.at, &st, None, vec![], BTreeSet::new())
        .await
        .unwrap();
    w.later();
    w.scan().await;
    assert_eq!(trials(&w), 2);
}

/// A list of `labels` at `positions`, as a caller hands it, and its root.
fn asp_list(l: &[(u32, El)]) -> (String, El) {
    let b: Vec<u8> = l
        .iter()
        .flat_map(|(p, l)| [&p.to_be_bytes()[..], &l[..]].concat())
        .collect();
    let a = super::super::asp::parse(&token_words(), &b, u64::MAX).unwrap();
    (crate::text::hex(&b), a.root)
}
fn label(w: &World, no: u32) -> El {
    let l = w.sim.hist.hash().label(no);
    El::from_slice(&l.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>())
}
fn hand(w: &mut World, lists: &[&str]) {
    let lists = lists.iter().map(|l| (*l).to_owned()).collect();
    w.r.asp = Some(PqzAnonAspLists {
        limit: 1 << 20,
        lists,
    });
}
async fn named_asp() -> World {
    let mut w = World::payee(false).await;
    w.node.s.lock().unwrap().association = NAMED_ASP;
    for k in [5, 6] {
        w.sim.paid(V, false, (1, k));
    }
    w.land();
    w
}

/// PQP-0038, PQP-0092: a list is used where its records rebuild a root of the window, whatever it says of the wallet's notes; one
/// over the caller's limit, of no whole record, naming a position twice or of no root is refused, by its place, and used for
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn asp_lists_checked_against_the_window() {
    let mut w = named_asp().await;
    let (l0, l1) = (label(&w, 0), label(&w, 1));
    let (good, root) = asp_list(&[(3, l0), (u32::MAX, l1)]);
    let (other, _) = asp_list(&[(3, l0)]);
    let twice = format!("{good}{}", &good[2..138]);
    w.node.s.lock().unwrap().asp.push(root);
    assert_eq!(
        states(&w.scan().await),
        [
            (deposit(0), S::NoVerifiedWitness),
            (deposit(1), S::NoVerifiedWitness)
        ]
    );
    hand(
        &mut w,
        &[&other, &twice, &good[..good.len() - 2], "0x", "zz"],
    );
    let got = w.scan().await;
    assert_eq!(got.asp_refused, [0, 1, 2, 3, 4]);
    assert_eq!(got.notes[0].state, S::NoVerifiedWitness);
    // the limit, one byte under the list's length and at it
    let len = good.len() as u64 / 2 - 1;
    hand(&mut w, &[&good]);
    w.r.asp.as_mut().unwrap().limit = len - 1;
    assert_eq!(w.scan().await.asp_refused, [0]);
    w.r.asp.as_mut().unwrap().limit = len;
    let got = w.scan().await;
    assert_eq!(got.asp_refused, [0; 0]);
    let open = [(deposit(0), S::Spendable), (deposit(1), S::Spendable)];
    assert_eq!(states(&got), open);
    // kept, and used by a scan that hands none and by the stored notes
    w.r.asp = None;
    assert_eq!(states(&w.scan().await), open);
    assert_eq!(states(&w.notes().await), open);
}

/// PQP-0117: an older root's list includes the label and a newer one, held or not, does not: spendable by that root while it is in
/// the window. Every list held and none with it: excluded.
#[tokio::test(flavor = "multi_thread")]
async fn label_states_over_the_window() {
    let mut w = named_asp().await;
    let (l0, l1) = (label(&w, 0), label(&w, 1));
    let (both, r0) = asp_list(&[(0, l0), (1, l1)]);
    let (first, r1) = asp_list(&[(0, l0)]);
    w.node.s.lock().unwrap().asp = vec![r0, r1];
    hand(&mut w, &[&both]);
    let older = S::SpendableOlderRoot;
    assert_eq!(
        states(&w.scan().await),
        [(deposit(0), older), (deposit(1), older)]
    );
    hand(&mut w, &[&first]);
    assert_eq!(
        states(&w.scan().await),
        [(deposit(0), S::Spendable), (deposit(1), older)]
    );
    // thirty posts later the older root is out of the ring
    {
        let mut s = w.node.s.lock().unwrap();
        s.asp.extend([r1; 29]);
    }
    w.later();
    let got = w.scan().await;
    assert_eq!(
        states(&got),
        [(deposit(0), S::Spendable), (deposit(1), S::Excluded)]
    );
    assert_eq!(got.notes[1].exit, Some(PqzAnonExit::Cooperative));
}

/// PQP-0092: a list of a root only the head has is kept for a proof and changes no note's state; it goes once its root has left
/// both rings.
#[tokio::test(flavor = "multi_thread")]
async fn head_only_list_kept_for_the_proof_alone() {
    let mut w = named_asp().await;
    let (l0, l1) = (label(&w, 0), label(&w, 1));
    let (one, r0) = asp_list(&[(0, l0)]);
    let (both, r1) = asp_list(&[(0, l0), (1, l1)]);
    {
        let mut s = w.node.s.lock().unwrap();
        (s.asp, s.asp_head) = (vec![r0], vec![r1]);
    }
    hand(&mut w, &[&one, &both]);
    let got = w.scan().await;
    assert_eq!(got.asp_refused, [0; 0]);
    assert_eq!(
        states(&got),
        [(deposit(0), S::Spendable), (deposit(1), S::Excluded)]
    );
    let kept = async |w: &World| {
        let n = w.names().await;
        n.iter()
            .filter(|n| matches!(n, Name::AspList { .. }))
            .count()
    };
    assert_eq!(kept(&w).await, 2);
    // final now: the state follows with no list handed
    w.r.asp = None;
    {
        let mut s = w.node.s.lock().unwrap();
        (s.asp, s.asp_head) = (vec![r0, r1], vec![]);
    }
    w.later();
    assert_eq!(w.scan().await.notes[1].state, S::Spendable);
    w.node.s.lock().unwrap().asp = vec![r0];
    w.later();
    w.scan().await;
    assert_eq!(kept(&w).await, 1, "a root of neither ring");
}

// ------------------------------------------------------------------ Task 11: the lines

/// PQP-0091: 10 paid, 3 withdrawn: the live note is the change, in the same wallet and in one restored from its words, and the
/// spent note is shown at no value of its own.
#[tokio::test(flavor = "multi_thread")]
async fn payee_restore_finds_the_change_after_a_withdraw() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    let b = w.sim.theirs(&a, 300);
    w.land();
    let got = w.scan().await;
    let n = one(&got);
    assert_eq!(
        (&n.value, &n.live_value, n.position),
        (&value(1_000), &value(686), Some(b.at))
    );
    assert_eq!(n.spends.len(), 1);
    assert_eq!(
        (&n.spends[0].amount, n.spends[0].owes),
        (&value(300), Some(PqzAnonOwes::StepB))
    );
    assert_eq!(w.restored(PAYEE).await.notes, got.notes);
    w.step_b();
    w.land();
    let got = w.scan().await;
    assert_eq!(one(&got).spends[0].owes, None);
    assert_eq!(one(&got).live_value, value(686));
    assert_eq!(w.restored(PAYEE).await.notes, got.notes);
}

/// PQP-0091: an own deposit's line through public withdraws, a step A and a change of zero; what a step A owes outlives the zero
/// change and the ragequit after it.
#[tokio::test(flavor = "multi_thread")]
async fn obligation_kept_at_zero_change() {
    let mut w = World::owner(false).await;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::Kept);
    w.land();
    let got = w.scan().await;
    assert_eq!(
        (one(&got).state, &one(&got).live_value),
        (S::Spendable, &value(689))
    );
    assert_eq!(one(&got).kem_version, None);
    let c = w.sim.mine(&b, 689 - 14, How::StepA, Change::Kept);
    w.land();
    let got = w.scan().await;
    let n = one(&got);
    assert_eq!(
        (&n.live_value, n.position),
        (&value(0), Some(c.at)),
        "a zero change is the live note"
    );
    assert_eq!(
        n.spends.iter().map(|s| s.owes).collect::<Vec<_>>(),
        [None, Some(PqzAnonOwes::StepB)]
    );
    assert_eq!(n.spends[1].amount, value(675));
    assert_eq!(w.restored(OWNER).await.notes, got.notes);
    // the zero change ragequit: the line ends, the step B is still owed
    let ragequit = w.sim.spends.last().unwrap().key;
    w.sim.ragequit(&c);
    w.land();
    let got = w.scan().await;
    assert_eq!(
        (one(&got).state, one(&got).spends[1].owes),
        (S::Ended, Some(PqzAnonOwes::StepB))
    );
    assert_eq!(one(&got).live_value, PqzAnonAmount::Unknown);
    w.step_b_of(ragequit);
    w.land();
    assert_eq!(w.scan().await.notes, [], "nothing left to show");
}

/// PQP-0092: a merged hidden withdraw names its payee in the payout's blob alone. The line goes on through it, in this wallet and in one
/// restored from its words, and every later note is followed; the auditor's copy changes nothing of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_line_goes_on_after_a_merged_hidden_withdraw() {
    for audited in [false, true] {
        let mut w = World::owner(false).await;
        w.keyed(1);
        if audited {
            w.audited([0xa0; 32], None);
            w.audited_next([0xa1; 32]);
        }
        let own = wallet(OWNER);
        let me = own.pqz_pool_spend(OWNER_UA).unwrap();
        let a = w.sim.public(1_000);
        let b = w.merged(&a, 300, &me);
        w.land();
        let got = w.scan().await;
        let n = one(&got);
        assert_eq!((n.state, n.position), (S::Spendable, Some(b.at)));
        assert_eq!(n.live_value, value(689));
        let s = &n.spends[0];
        assert_eq!((&s.amount, s.hidden, s.owes), (&value(300), true, None));
        assert_eq!(w.restored(OWNER).await.notes, got.notes);
        let c = w.sim.mine(&b, 100, How::Public, Change::Kept);
        w.land();
        let got = w.scan().await;
        assert_eq!(
            (one(&got).position, &one(&got).live_value),
            (Some(c.at), &value(578))
        );
    }
}

/// One record whose words do not open stops its own line and no other: the note it spent is waited for, and what the seed can still
/// recover is shown and spendable. A payee swapped in the blob is such a record: the wallet's own encryption to it does not give the
/// ciphertext.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_payout_stops_its_own_line_alone() {
    // the payee, the version of its key, that version where no key is at it, and the key itself: an account without code
    // the count, a payout's origin (PFS-0003: the nullifier and its kind), the version, the own tag, the sender's `v`
    let version = 1 + 64 + 1 + 1;
    let payee = 1 + 64 + 1 + 8 + 32 + VP + 1;
    for (what, back) in [
        ("payee", payee),
        ("version", version),
        ("unkeyed", version),
        ("key", 0),
    ] {
        let mut w = World::owner(false).await;
        w.keyed(1);
        w.node.s.lock().unwrap().unkeyed = (what == "unkeyed").then_some(0);
        let own = wallet(OWNER);
        let me = own.pqz_pool_spend(OWNER_UA).unwrap();
        let (a, _) = (w.sim.public(1_000), w.sim.public(70));
        w.merged(&a, 300, &me);
        w.land();
        let ptr = match back {
            0 => low(KEY_PTR),
            _ => low(payout_ptr(&w.sim.spends[0].key)),
        };
        let good = w.node.c.lock().unwrap().code[&ptr].clone();
        let bad = match back {
            0 => "0x".to_owned(),
            _ => {
                let mut bad = crate::text::unhex(&good).unwrap();
                let at = bad.len() - back;
                bad[at] ^= 1;
                crate::text::hex(&bad)
            }
        };
        w.node.c.lock().unwrap().code.insert(ptr.clone(), bad);
        let got = w.scan().await;
        let two = [(deposit(0), S::Waiting), (deposit(1), S::Spendable)];
        assert_eq!(states(&got), two, "{what}");
        let live = [PqzAnonAmount::Unknown, value(70)];
        assert_eq!(
            [0, 1].map(|i| got.notes[i].live_value.clone()),
            live,
            "{what}"
        );
        w.node.c.lock().unwrap().code.insert(ptr, good);
        let good = w.restored(OWNER).await;
        assert_eq!(good.notes[0].live_value, value(689), "{what}: the control");
        // the same install, once a node answers right: a version without its key is public and asked for again, a payout that does not read
        // by the user's own reread alone
        w.later();
        let mut got = w.scan().await.notes;
        if ["payee", "version"].contains(&what) {
            assert_eq!(got[0].state, S::Waiting, "{what}");
            traced(&w.node);
            let c = w.sdk.confidential();
            got = c.pqz_anon_replay(w.r.clone()).await.unwrap().notes;
            // but the chain's own two words, which an open SDK has asked for once
            let lists = |l: Vec<serde_json::Value>| -> Vec<_> {
                let chain = |x: &serde_json::Value| x[0] == "eth_chainId" || x[1][0] == "0x0";
                let all = |r: &serde_json::Value| r.as_array().unwrap().iter().all(chain);
                l.into_iter().filter(|r| !all(r)).collect()
            };
            let reread = lists(traced(&w.node));
            w.restored(OWNER).await;
            let fresh = lists(traced(&w.node));
            assert!(
                reread == fresh,
                "{what}: a reread asks what a fresh wallet asks"
            );
        }
        assert_eq!(got, good.notes, "{what}: healed");
        w.asked();
        w.later();
        w.scan().await;
        assert!(!w.asked().contains(&"leaves 0+3".into()), "{what}: once");
    }
}

/// The code of a step 1 of `amount` into the pool of an opening token, without an auditor's copy, and the seed of its leg.
fn step_one_alone(amount: u64) -> (Vec<u8>, [u8; 32]) {
    use scaas_ua::facade::pqz_ffi::{opening as op, pqzl::keygen};
    let (uid, to) = (token().chain_uid, scaas_ua::pqz_pool_sink());
    let pool = scaas_ua::facade::pqz_pool::vectors_pqz_pool_sink_key(&uid).unwrap();
    let pk = pool.try_into().unwrap();
    let d = core::array::from_fn(|i| ((amount >> (4 * i)) & 15) as u8);
    let own = keygen(&[0x46; 32]).unwrap();
    let s = op::enc_split(&own.pk, [2; 16], &to, &pk, d, None, &[0x77; 32]);
    let s = s.unwrap().unwrap();
    let (u, v) = (op::pack(&s.leg.u[..]), op::pack(&s.leg.vs[0]));
    let none = vec![0; op::OPENING];
    let mut b = [
        &[0u8][..],
        &[0x5a; 16],
        &u,
        &v,
        &to,
        &u,
        &v,
        &none,
        &[0x0e; 32],
    ]
    .concat();
    b.extend(0u64.to_be_bytes());
    b.extend([&[0x0c; 32][..], &[0; 8], &[1]].concat()); // its origin (PFS-0003)
    b.push(1);
    (b, s.seed_leg)
}

/// A change of one word of what a node serves, by name.
type Altered = (String, Box<dyn Fn(&Node)>);

/// `code` at `ptr` with the byte `at` altered.
fn blob_byte(ptr: Address, (what, at): (&str, usize)) -> Altered {
    let f = move |n: &Node| {
        let mut c = n.c.lock().unwrap();
        let code = c.code.get_mut(&low(ptr)).unwrap();
        let mut b = crate::text::unhex(code).unwrap();
        b[at] ^= 1;
        *code = crate::text::hex(&b);
    };
    (format!("blob {what}"), Box::new(f))
}

/// Each word of the first records of `w`'s lists altered alone, to another and, of a field element, to one no field has.
fn altered(w: &World) -> Vec<Altered> {
    use alloy::primitives::U256;
    let mut out: Vec<Altered> = vec![];
    macro_rules! alter {
        ($list:ident: $($what:literal |$r:ident| $do:expr;)*) => {$(
            out.push((format!("{} {}", stringify!($list), $what), Box::new(|n: &Node| {
                let mut s = n.s.lock().unwrap();
                let $r = &mut s.$list[0];
                $do;
            })));
        )*};
    }
    let s = w.node.s.lock().unwrap();
    if !s.spends.is_empty() {
        alter!(spends:
            "kind" |r| r.nullifier.kind = 2;
            "w" |r| r.nullifier.w ^= 1;
            "salt" |r| r.nullifier.salt.0[0] ^= 1;
            "fee" |r| r.nullifier.fee ^= 1;
            "fee past u64" |r| (r.nullifier.fee, r.stepA.feeB) = (u64::MAX, 1);
            "change below" |r| r.nullifier.changeIndex = 0;
            "vMemo" |r| r.nullifier.vMemo[0] ^= 1;
            "vMemo no element" |r| r.nullifier.vMemo[0] = u64::MAX;
            "recipient" |r| r.nullifier.recipient.0[0] ^= 1;
            "step A cw" |r| r.stepA.cw.w0 ^= U256::from(1);
            "step A cw no element" |r| r.stepA.cw.w0 = U256::MAX;
            "step A wMemo" |r| r.stepA.wMemo.0[0] ^= 1;
            "step A recipient" |r| r.stepA.recipient.0[0] ^= 1;
            "step A feeB" |r| r.stepA.feeB ^= 1;
            "step A epoch" |r| r.stepA.auditorEpoch ^= 1;
            "step A consumed" |r| r.stepA.consumed ^= true;
            "link commit" |r| r.link.linkCommit.w0 ^= U256::from(1);
            "link feeL" |r| r.link.feeL ^= 1;
            "link epoch" |r| r.link.auditorEpoch ^= 1;
            "link linked" |r| r.link.linked ^= true;
            "link keyVersion" |r| r.link.keyVersion ^= 1;
        );
    }
    if !s.deliveries.is_empty() {
        fn first(b: &alloy::primitives::Bytes) -> alloy::primitives::Bytes {
            let mut b = b.to_vec();
            if let Some(x) = b.first_mut() {
                *x ^= 1;
            }
            b.into()
        }
        alter!(deliveries:
            "kemCt" |r| r.delivery.kemCt = first(&r.delivery.kemCt);
            "sealedNote" |r| r.delivery.sealedNote = first(&r.delivery.sealedNote);
            "creatorMemo" |r| r.delivery.creatorMemo = first(&r.delivery.creatorMemo);
            "depositNo" |r| r.depositNo ^= 1;
            "leafIndex" |r| r.leafIndex ^= 1;
            "a change's" |r| r.depositNo = u64::MAX;
        );
    }
    alter!(deposits:
        "commitment" |r| r.commitment.w0 ^= U256::from(1);
        "commitment no element" |r| r.commitment.w0 = U256::MAX;
        "salt" |r| r.salt.0[0] ^= 1;
        "denomination" |r| r.denomination ^= 1;
        "entryRef" |r| r.entryRef.0[0] ^= 1;
        "sendCounter" |r| r.sendCounter ^= 1;
        "keyVersion" |r| r.keyVersion ^= 1;
    );
    out
}

/// Where `a` and `b` differ, by scan and node: how many requests each has, and the first ones of either alone, or that their order is
/// another.
fn differs(a: &Asked, b: &Asked) -> String {
    let mut out = String::new();
    for (scan, (a, b)) in a.iter().zip(b).enumerate() {
        for (node, (a, b)) in a.iter().zip(b).enumerate().filter(|(_, (a, b))| a != b) {
            let alone = |a: &[serde_json::Value], b: &[serde_json::Value]| -> Vec<String> {
                let mut left = b.to_vec();
                let mut only = vec![];
                for x in a {
                    match left.iter().position(|y| y == x) {
                        Some(i) => drop(left.remove(i)),
                        None => only.push(x.to_string().chars().take(400).collect()),
                    }
                }
                only
            };
            let (one, two) = (alone(a, b), alone(b, a));
            let at = a.iter().zip(b).position(|(a, b)| a != b);
            out += &format!("scan {scan} node {node}: {} and {} requests, apart from {at:?}; alone {one:?} | {two:?}. ", a.len(), b.len());
        }
    }
    out
}

/// One a world, beside each other: [`reads_show_nothing`].
mod no_request_tells_whether_a_record_reads {
    macro_rules! of {
        ($($name:ident $world:literal),*) => { $(
            #[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                super::reads_show_nothing($world).await;
            }
        )* };
    }
    of!(payout "payout", step_a "step A", named "named", opening "opening", credited "credited", received "received");
}

/// PQP-0117's Change of 2026-12-27, point 6: of every handle, the requests of this scan and of the next one tell nothing of what its key
/// read. Each word of the records and of the payout's blob is altered in turn: whether it reads or not, a handle of other words for
/// the same UA, to which nothing of the pool opens, asks the same of each node, and so did this one before the word was altered.
async fn reads_show_nothing(world: &str) {
    let mut paid = World::owner(false).await;
    paid.keyed(1);
    let own = wallet(OWNER);
    let me = own.pqz_pool_spend(OWNER_UA).unwrap();
    let a = paid.sim.public(1_000);
    paid.merged(&a, 300, &me);
    paid.land();
    let ptr = payout_ptr(&paid.sim.spends[0].key);
    let (u, v, to) = (1 + 16, 1 + 16 + PKP, 1 + 16 + PKP + VP);
    let blob = [("salt", 1), ("u", u + 5), ("v_t", v + 5), ("payee", to)];

    let mut owed = World::owner(true).await;
    let a = owed.sim.public(1_000);
    owed.sim.mine(&a, 300, How::StepA, Change::Kept);
    owed.land();

    // the same with a list of its ASP's posted and none held
    let mut named = World::owner(false).await;
    let a = named.sim.public(1_000);
    named.sim.mine(&a, 300, How::StepA, Change::Kept);
    {
        let mut s = named.node.s.lock().unwrap();
        s.association = NAMED_ASP;
        s.asp.push(asp_list(&[(0, label(&named, 0))]).1);
    }
    named.land();

    let mut had = World::payee(false).await;
    let a = had.sim.paid(400, false, (1, 5));
    had.sim.theirs(&a, 100);
    had.sim.sunk(70, false, (1, 6));
    had.land();

    // on a token whose credits carry an opening: a public deposit's note, which no credit is read for
    let mut open = World::payee(false).await;
    open.audited([0xa0; 32], Some(Address::ZERO));
    let a = open.sim.paid(400, false, (1, 5));
    open.sim.theirs(&a, 100);
    open.land();

    // there too, a received hidden deposit's: its step-1 credit is read
    let (credit, seed_leg) = step_one_alone(70);
    let mut credited = World::payee(false).await;
    credited.audited([0xa0; 32], Some(Address::ZERO));
    let a = credited.sim.sunk_by(70, false, (1, 6), seed_leg);
    credited.sim.completed(&a);
    credited.land();
    let ptr_c = blob_ptr(a.no.into());
    let code = crate::op::hex(&credit);
    credited
        .node
        .c
        .lock()
        .unwrap()
        .code
        .insert(low(ptr_c), code);
    let (first, own) = (1 + 16, 1 + 16 + PKP + VP + 32);
    let parts = [
        ("credit salt", 1),
        ("credit u", first + 5),
        ("credit v_t", first + PKP + 5),
        ("credit to", first + PKP + VP),
        ("credit own part", own + 5),
        ("credit recipient's slot", own + PKP + VP),
        ("credit auditors", credit.len() - 1),
    ];

    // the public words that name whose keys are read, of every record alike: the payee's version in a blob, the UA a pending step A pays,
    // the epoch of a landed link, a hidden deposit's entry, whose auditor is asked for by it. Another word there asks for another key, by every reader: the comparison with another handle holds them
    const NAMES: [&str; 5] = [
        "blob payee",
        "deposits entryRef",
        "spends step A recipient",
        "spends step A consumed",
        "spends link linked",
    ];
    let (mut told, mut ran) = (vec![], false);
    for (name, w, words, tiers) in [
        ("payout", &paid, OWNER, &[Tier::Spend, Tier::Full][..]),
        ("step A", &owed, OWNER, &[Tier::Spend, Tier::Full]),
        ("named", &named, OWNER, &[Tier::Spend, Tier::Full]),
        ("opening", &open, PAYEE, &[Tier::Spend, Tier::Incoming]),
        (
            "credited",
            &credited,
            PAYEE,
            &[Tier::Spend, Tier::Full, Tier::Incoming],
        ),
        (
            "received",
            &had,
            PAYEE,
            &[Tier::Spend, Tier::Full, Tier::Incoming, Tier::Version(1)],
        ),
    ] {
        if name != world {
            continue;
        }
        ran = true;
        let other = [PAYEE, OWNER][usize::from(words == PAYEE)];
        let mut words_of = altered(w);
        if name == "payout" {
            words_of.extend(blob.map(|at| blob_byte(ptr, at)));
        }
        if name == "credited" {
            words_of.extend(parts.map(|at| blob_byte(ptr_c, at)));
            // `consumed`, `vOff`, `uOff`: the rest of the word is the blob's address
            words_of.extend([7, 9, 11].map(|at| -> Altered {
                let f = move |n: &Node| n.s.lock().unwrap().sink_byte = Some(at);
                (format!("sink word {at}"), Box::new(f))
            }));
        }
        for tier in tiers {
            let good = runs(w, (words, *tier), &|_| (), None).await;
            assert!(
                good.0.as_ref().is_ok_and(|n| !n.is_empty()),
                "{name} {tier:?}"
            );
            let mut unread = 0;
            for (what, bad) in &words_of {
                let own = runs(w, (words, *tier), bad, None).await;
                let none = runs(w, (other, *tier), bad, None).await;
                unread += usize::from(own.0 != good.0);
                if own.1 != none.1 {
                    let d = differs(&own.1, &none.1);
                    told.push(format!("{name} {tier:?} {what}: another handle: {d}"));
                }
                if own.1 != good.1 && !NAMES.contains(&what.as_str()) {
                    let d = differs(&own.1, &good.1);
                    told.push(format!("{name} {tier:?} {what}: before: {d}"));
                }
            }
            assert!(unread > 2, "{name} {tier:?}: {unread}");
        }
    }
    assert!(ran, "no world {world}");
    assert_eq!(told, Vec::<String>::new());
}

/// PQP-0117's Change of 2026-12-27, point 2: a received note kept by an earlier scan, whose words no longer check or give no answer at
/// all, is its line's state, with no amount, and no scan deletes it: it is itself again where the words are. The user's own reread alone
/// drops one proven unmatched, as a false source had made it up, and finds it again where it is the chain's.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_note_whose_check_fails_waits_and_is_kept() {
    for (what, bad) in [("another commitment", 1), ("no element", u64::MAX)] {
        for tier in [Tier::Spend, Tier::Incoming] {
            let mut w = World::payee(false).await;
            w.sim.paid(1_000, false, (1, 5));
            w.land();
            let own = spend_handle(&w.sdk, &w.r).unwrap();
            let h = match (tier, own) {
                (Tier::Incoming, Handle::Spend(h)) => {
                    Handle::Incoming(h.incoming_view(None).unwrap())
                }
                (_, h) => h,
            };
            let mut r = w.r.clone();
            if tier != Tier::Spend {
                r.signer = None;
            }
            let sdk = w.sdk.clone();
            let on = On::of(&sdk, &r, &h, tier).unwrap();
            let scan = async || super::scan(&on, &r, None).await.unwrap().0.notes;
            let good = scan().await;
            assert_eq!(good[0].value, value(1_000), "{what} {tier:?}");
            let was = w.sim.hist.clone();
            let reorg = |w: &mut World| {
                let last = w.node.c.lock().unwrap().finalized;
                w.node.s.lock().unwrap().reorged.insert(last);
                w.land();
            };
            let mut events = w.sdk.events.subscribe();
            w.sim.hist.deposits.get_mut(&0).unwrap().commitment[0] = bad;
            reorg(&mut w);
            for _ in 0..2 {
                w.later();
                let got = scan().await;
                assert_eq!(got.len(), 1, "{what} {tier:?}");
                let n = &got[0];
                assert_eq!((n.id, n.state), (deposit(0), S::Waiting));
                let none = (&PqzAnonAmount::Unknown, &PqzAnonAmount::Unknown);
                assert_eq!((&n.value, &n.live_value), none);
                assert_eq!((n.kem_version, n.k, n.position), (Some(1), Some(5), None));
                assert_eq!(super::notes(&on).await.unwrap().notes, got);
            }
            let bad_too = std::mem::replace(&mut w.sim.hist, was.clone());
            reorg(&mut w);
            assert_eq!(scan().await, good, "{what} {tier:?}: itself again");
            assert!(events.try_recv().is_err(), "received once");
            if tier != Tier::Spend {
                continue;
            }
            w.sim.hist = bad_too;
            reorg(&mut w);
            let got = sdk.confidential().pqz_anon_replay(w.r.clone()).await;
            let got = got.unwrap().notes;
            // no answer proves nothing
            assert_eq!(
                got.len(),
                usize::from(bad == u64::MAX),
                "{what}: the reread"
            );
            assert_eq!(scan().await, got, "{what}: and what it kept");
            w.sim.hist = was;
            reorg(&mut w);
            assert_eq!(scan().await, good, "{what}: found again");
        }
    }
}

/// The same of an import: an opening that is taken, and one that is refused.
#[tokio::test(flavor = "multi_thread")]
async fn no_request_tells_whether_an_opening_is_taken() {
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    let good = w.resend(0);
    w.garbled(0);
    w.land();
    let mut bad: serde_json::Value = serde_json::from_str(&good).unwrap();
    let ct = bad["sealedNote"].as_str().unwrap().to_owned();
    let last = if ct.ends_with('0') { "1" } else { "0" };
    bad["sealedNote"] = format!("{}{last}", &ct[..ct.len() - 1]).into();
    let me = (PAYEE, Tier::Spend);
    let taken = runs(&w, me, &|_| (), Some(&good)).await;
    let refused = runs(&w, me, &|_| (), Some(&bad.to_string())).await;
    assert_eq!(taken.0.unwrap().len(), 1);
    assert_eq!(refused.0, Ok(vec![]));
    assert_eq!(taken.1, refused.1);
}

/// A blob a record names has its code since the record's own transaction: a node that answers none is failed over, and its answer is
/// not kept for the next node's.
#[tokio::test(flavor = "multi_thread")]
async fn a_blob_without_code_is_the_nodes_fault() {
    for hidden in [false, true] {
        let mut w = World::owner(false).await;
        w.keyed(1);
        let own = wallet(OWNER);
        let me = own.pqz_pool_spend(OWNER_UA).unwrap();
        let a = w.sim.public(1_000);
        w.merged(&a, 300, &me);
        if hidden {
            w.sim.hidden(70);
        }
        w.land();
        let ptr = match hidden {
            true => low(blob_ptr(1)),
            false => low(payout_ptr(&w.sim.spends[0].key)),
        };
        let good = w.second().await;
        let was = w
            .node
            .c
            .lock()
            .unwrap()
            .code
            .insert(ptr.clone(), "0x".into());
        assert_eq!(code(w.try_scan().await), "EndpointAllFailed", "{hidden}");
        let sdk = sdk_on(MemoryStore::new(), &[&w.node.url, &good.url]).await;
        let got = w.by(&sdk, OWNER).await.unwrap();
        assert_eq!(got.notes[0].live_value, value(689), "{hidden}");
        {
            let mut c = w.node.c.lock().unwrap();
            match was {
                Some(code) => c.code.insert(ptr, code),
                None => c.code.remove(&ptr),
            };
        }
        w.later();
        assert_eq!(
            w.scan().await.notes,
            got.notes,
            "{hidden}: the same install"
        );
    }
}

/// A node that answers falsely and then stops answering: the next one is not judged on what it left, wherever it stopped. What is left
/// is a leaf no root is of, or a payout whose blob names a version without a key.
#[tokio::test(flavor = "multi_thread")]
async fn a_false_node_that_stops_answering_leaves_nothing_behind() {
    let mut w = World::owner(false).await;
    w.keyed(1);
    let own = wallet(OWNER);
    let me = own.pqz_pool_spend(OWNER_UA).unwrap();
    let a = w.sim.public(1_000);
    w.merged(&a, 300, &me);
    w.land();
    w.node.s.lock().unwrap().unkeyed = Some(0);
    let want = w.scan().await;
    assert_eq!(one(&want).live_value, value(689), "the control");
    let whole = w.node.s.lock().unwrap().clone();
    let (first, second) = (w.second().await, w.second().await);
    let ptr = low(payout_ptr(&w.sim.spends[0].key));
    for blob in [false, true] {
        let mut bad = whole.clone();
        match blob {
            false => bad.leaves[0].w1 = alloy::primitives::U256::from(5),
            true => {
                let mut c = first.c.lock().unwrap();
                let mut b = crate::text::unhex(&c.code[&ptr]).unwrap();
                // the payee's key version, the last word but the origin (PFS-0003) and the count: 0 for 1
                let at = b.len() - (1 + 64 + 1 + 1);
                b[at] ^= 1;
                c.code.insert(ptr.clone(), crate::text::hex(&b));
            }
        }
        let (mut twice, mut whole_at) = (0, None);
        for left in 0..80 {
            *first.s.lock().unwrap() = Served {
                left: Some(left),
                ..bad.clone()
            };
            let sdk = sdk_on(MemoryStore::new(), &[&first.url, &second.url]).await;
            let r = PqzAnonScanRequest {
                seed: words_in(&sdk, OWNER).await,
                ..w.r.clone()
            };
            let got = sdk.confidential().pqz_anon_scan(r.clone()).await;
            let (a, b) = [&first, &second]
                .map(|n| std::mem::take(&mut *n.log.lock().unwrap()))
                .into();
            let got = got.unwrap_or_else(|e| panic!("blob {blob}, stopped after {left}: {e:?}"));
            // the first node served the whole read alone: its roots are of its own leaves, and nothing was left to another
            if b.is_empty() {
                whole_at = Some(left);
                break;
            }
            assert_eq!(got, want, "blob {blob}, stopped after {left}");
            let of = |l: &[String]| l.iter().filter(|x| x.starts_with("leaves 0")).count();
            if of(&a) == 1 && of(&b) == 1 {
                twice += 1;
                let next = sdk.confidential().pqz_anon_scan(r).await.unwrap();
                assert_eq!(next, want, "blob {blob}, the next scan after {left}");
                let b = std::mem::take(&mut *second.log.lock().unwrap());
                assert_eq!(of(&b), 0, "blob {blob}, read whole after {left}: {b:?}");
            }
        }
        assert!(
            twice > 0,
            "blob {blob}: what the first node left was never read again"
        );
        assert!(
            whole_at.is_some(),
            "blob {blob}: stopped at every place of a read"
        );
    }
}

/// PQP-0117 under `CREATOR`: a change passed on is outgoing to its depositor and revocable to its payee, over the payee's own
/// hidden spend too, in both wallets and in restored ones.
#[tokio::test(flavor = "multi_thread")]
async fn creator_and_payee_after_a_hidden_spend_of_a_passed_note() {
    let mut w = World::payee(true).await;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::Passed);
    let c = w.sim.theirs(&b, 100);
    w.land();
    let got = w.scan().await;
    let n = one(&got);
    assert_eq!(
        (n.id, n.state),
        (PqzAnonNoteId::Leaf { index: b.at }, S::Revocable)
    );
    assert_eq!(
        (n.deposit_no, &n.depositor[..]),
        (0, &crate::text::hex(&OWNER_UA)[..])
    );
    assert_eq!(
        (&n.value, &n.live_value, n.position),
        (&value(689), &value(575), Some(c.at))
    );
    assert_eq!(w.restored(PAYEE).await.notes, got.notes);
    let creator = World {
        r: request("", OWNER_UA),
        ..w
    };
    let got = creator.restored(OWNER).await;
    let n = one(&got);
    assert_eq!(
        (n.id, n.state, n.exit),
        (deposit(0), S::Outgoing, Some(PqzAnonExit::Ragequit))
    );
    assert_eq!(n.value, value(1_000));
    assert_eq!(n.position, Some(c.at), "followed for the ragequit");
}

/// A deposit for another owner is outgoing, never a balance; under `CREATOR` with `β = 0` its payee sees it unpassed.
#[tokio::test(flavor = "multi_thread")]
async fn outgoing_and_unpassed() {
    let mut w = World::owner(true).await;
    w.sim.paid(V, true, (1, 5));
    w.sim.paid(V, false, (1, 6));
    w.land();
    let got = w.scan().await;
    assert_eq!(
        states(&got),
        [(deposit(0), S::Outgoing), (deposit(1), S::Outgoing)]
    );
    let payee = World {
        r: request("", PAYEE_UA),
        ..w
    };
    let hash = payee.sim.payee.payment_kem_key(1).unwrap().kem_pk_hash();
    payee.node.s.lock().unwrap().kems = vec![(1, hash)];
    let got = payee.restored(PAYEE).await;
    assert_eq!(
        states(&got),
        [(deposit(0), S::Revocable), (deposit(1), S::Unpassed)]
    );
}

/// PQP-0117: a hidden own deposit whose amount no handle here reads is `unknown`; the line goes on, no value is counted. The spend
/// handle holds a hidden amount spent from it to its commitment; to a full view handle it is `unverified`.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_own_deposit_unknown_and_its_spends_unverified() {
    let mut w = World::owner(false).await;
    let a = w.sim.hidden(1_000);
    let b = w.sim.mine(&a, 300, How::StepA, Change::Kept);
    w.land();
    let got = w.scan().await;
    let n = one(&got);
    assert_eq!(
        (&n.value, &n.live_value),
        (&PqzAnonAmount::Unknown, &PqzAnonAmount::Unknown)
    );
    assert_eq!(n.position, Some(b.at));
    assert_eq!(n.spends[0].amount, value(300));
    let h = Handle::Full(opened(&w, OWNER_UA).full_view().unwrap());
    let full = scan(&On::of(&w.sdk, &w.r, &h, Tier::Full).unwrap(), &w.r, None).await;
    let full = full.unwrap().0;
    let n = one(&full);
    let want = PqzAnonAmount::Unverified {
        amount: "300".into(),
    };
    assert_eq!(
        (&n.value, &n.live_value, &n.spends[0].amount),
        (&PqzAnonAmount::Unknown, &PqzAnonAmount::Unknown, &want)
    );
}

/// A full view handle shows the notes watched, never spendable; an incoming one shows a received note received and nothing else of
/// it: no position, no value past its root, no spend. Neither takes the wallet's key.
#[tokio::test(flavor = "multi_thread")]
async fn view_tiers_show_no_balance() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&a, 300);
    w.sim.public(7);
    w.land();
    let of = |tier| {
        let s = opened(&w, PAYEE_UA);
        match tier {
            Tier::Full => Handle::Full(s.full_view().unwrap()),
            _ => Handle::Incoming(s.incoming_view(None).unwrap()),
        }
    };
    let h = of(Tier::Full);
    let (full, _) = scan(&On::of(&w.sdk, &w.r, &h, Tier::Full).unwrap(), &w.r, None)
        .await
        .unwrap();
    assert_eq!(
        (one(&full).state, &one(&full).live_value),
        (S::Watched, &value(686))
    );
    let h = of(Tier::Incoming);
    let (inc, _) = scan(
        &On::of(&w.sdk, &w.r, &h, Tier::Incoming).unwrap(),
        &w.r,
        None,
    )
    .await
    .unwrap();
    let n = one(&inc);
    assert_eq!(
        (n.state, &n.value, &n.live_value),
        (S::Received, &value(1_000), &PqzAnonAmount::Unknown)
    );
    assert_eq!((n.position, n.spends.len()), (None, 0));
    // each tier its own items
    assert_eq!(one(&w.scan().await).state, S::Spendable);
    let r = PqzAnonScanRequest {
        signer: Some(KeyRef::Ua {
            seed: w.r.seed.clone(),
            kind: 0x0130,
            account: 0,
            index: 0,
        }),
        ..w.r.clone()
    };
    assert!(On::of(&w.sdk, &r, &h, Tier::Incoming).is_err());
}
fn opened(w: &World, ua: W) -> scaas_ua::facade::pqz_pool::PqzPoolSpend {
    let seed = w.sdk.open_seed(&w.r.seed).unwrap();
    seed.wallet.pqz_pool_spend(ua).unwrap()
}

// ------------------------------------------------------------------ Task 12: holding, importing

/// PQP-0093: once this wallet is known to have issued all it answers for, a note paid to an address it did not issue is held
/// apart; before that every delivery counts as asked for.
#[tokio::test(flavor = "multi_thread")]
async fn unrequested_note_held_apart() {
    let mut w = World::payee(false).await;
    w.sim.paid(V, false, (1, 5));
    w.sim.paid(V, false, (1, 6));
    w.land();
    let apart = |n: &PqzAnonNotes| n.notes.iter().map(|n| n.apart).collect::<Vec<_>>();
    assert_eq!(apart(&w.scan().await), [None, None]);
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let made = Dedications::first();
    let of = (Kind::Dedications, DEDICATIONS);
    let ua = on.of_ua.as_ref().unwrap();
    super::super::records::keep(ua, &h, &PqzPoolRecordScope::Ua, of, &made)
        .await
        .unwrap();
    let issued = super::super::records::record(Kind::Issued, "1-5");
    put(&on.at, &issued, "sealed").await.unwrap();
    assert_eq!(
        apart(&w.scan().await),
        [None, Some(PqzAnonApart::Unrequested)]
    );
    assert_eq!(
        apart(&w.notes().await),
        [None, Some(PqzAnonApart::Unrequested)]
    );
}

/// PQP-0093: one leaf opened twice, as its deposit's and as a change's, has one nullifier: one of the two is shown apart.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_nullifier_note_kept_apart() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    let again = w.sent_at_its_leaf(&a, (1, 5));
    w.land();
    assert_eq!(one(&w.scan().await).apart, None);
    let twice = Some(PqzAnonApart::DuplicateNullifier);
    let n = w.import_opening(again).await.unwrap();
    assert_eq!((n.id, n.apart), (PqzAnonNoteId::Leaf { index: 0 }, twice));
    w.sim.theirs(&a, 300);
    w.land();
    let got = w.scan().await;
    let of: Vec<_> = got
        .notes
        .iter()
        .map(|n| (n.apart, n.live_value.clone()))
        .collect();
    assert_eq!(
        of,
        [(None, value(686)), (twice, value(686))],
        "also once spent"
    );
}

/// A change passed to this wallet's own request: outgoing on its deposit's line, this wallet's on the received one.
#[tokio::test(flavor = "multi_thread")]
async fn change_passed_to_oneself_is_received() {
    let mut w = World::owner(true).await;
    let me = Box::leak(Box::new(wallet(OWNER)))
        .pqz_pool_spend(OWNER_UA)
        .unwrap();
    w.sim.payee = me;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::Passed);
    w.land();
    let got = w.scan().await;
    let of: Vec<_> = got.notes.iter().map(|n| (n.id, n.state, n.apart)).collect();
    let change = PqzAnonNoteId::Leaf { index: b.at };
    assert_eq!(
        of,
        [
            (deposit(0), S::Outgoing, None),
            (change, S::Spendable, None)
        ],
        "{got:?}"
    );
}

/// PQP-0092 "Importing a replacement opening": the payer's opening for a record that does not open is held to its place's words,
/// merged and followed to its change; it makes no request a scan does not make.
#[tokio::test(flavor = "multi_thread")]
async fn replacement_opening_merged() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    let resend = w.resend(0);
    w.garbled(0);
    let b = w.sim.theirs(&a, 300);
    w.sim.paid(V, false, (1, 6));
    w.land();
    let other = w.restored(PAYEE).await;
    let scan = w.asked();
    assert_eq!(states(&other), [(deposit(1), S::Spendable)]);
    let n = w.import_opening(resend.clone()).await.unwrap();
    assert_eq!(w.asked(), scan, "an import asks what a scan asks");
    assert_eq!(
        (n.id, &n.live_value, n.position),
        (deposit(0), &value(686), Some(b.at))
    );
    let got = w.scan().await;
    assert_eq!(got.notes.len(), 2);
    assert_eq!(got.notes[0], n);
    // a second time: the same note
    assert_eq!(w.import_opening(resend).await.unwrap(), n);
    assert_eq!(w.scan().await.notes, got.notes);
}

/// The import refuses, to its caller alone and keeping nothing, an opening of another place, another commitment, another pool, a
/// malformed or an oversized one (before any request).
#[tokio::test(flavor = "multi_thread")]
async fn import_refused_locally() {
    let mut w = World::payee(false).await;
    w.sim.paid(1_000, false, (1, 5));
    w.sim.paid(2_000, false, (1, 6));
    let (a, b) = (w.resend(0), w.resend(1));
    w.garbled(0);
    w.land();
    w.scan().await;
    w.asked();
    let long = format!("{a}{}", " ".repeat((8 << 10) + 1 - a.len()));
    for bad in ["{", "[]", &long] {
        assert_eq!(code(w.import_opening(bad.into()).await), "OpeningRefused");
    }
    let at = |s: &str, k: &str, x: &str| {
        let mut v: Value = serde_json::from_str(s).unwrap();
        v[k] = x.into();
        v.to_string()
    };
    let zero = "0x0000000000000000";
    let wrong = [
        at(&b, "depositNo", zero),
        at(&a, "depositNo", "0x0000000000000001"),
        at(&a, "leafIndex", "0x00000001"),
        at(&a, "token", &format!("0x{}", "22".repeat(20))),
        at(&a, "kemVersion", "0x0000000000000002"),
        at(&a, "depositNo", "0x0000000000000009"),
    ];
    let before = w.notes().await.notes;
    for bad in wrong {
        assert_eq!(
            code(w.import_opening(bad.clone()).await),
            "OpeningRefused",
            "{bad}"
        );
        assert_eq!(w.notes().await.notes, before);
    }
    assert_eq!(
        w.import_opening(long[..8 << 10].into())
            .await
            .unwrap()
            .value,
        value(1_000)
    );
}

/// An opening of a note the depositor has revoked: refused, and no entry of it kept.
#[tokio::test(flavor = "multi_thread")]
async fn import_of_a_revoked_note_refused() {
    let mut w = World::payee(true).await;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::PassedBare);
    let opening = w.sent_at_its_leaf(&b, (1, 5));
    w.sim.ragequit(&b);
    w.land();
    assert_eq!(code(w.import_opening(opening).await), "OpeningRefused");
    assert!(!w
        .names()
        .await
        .iter()
        .any(|n| matches!(n, Name::Entry { .. })));
}

/// Two deposits in the sink, their openings imported; step 2 of the later one first: each found at its own leaf by the entry of
/// its own number.
#[tokio::test(flavor = "multi_thread")]
async fn pending_imports_complete_in_reverse_order() {
    let mut w = World::payee(false).await;
    let (a, b) = (
        w.sim.sunk(1_000, false, (1, 5)),
        w.sim.sunk(2_000, false, (1, 6)),
    );
    let again = [w.resend(0), w.resend(1)];
    w.garbled(0);
    w.garbled(1);
    w.land();
    assert_eq!(w.scan().await.notes, []);
    for (no, r) in (0..).zip(again) {
        let n = w.import_opening(r).await.unwrap();
        assert_eq!((n.id, n.state), (deposit(no), S::Pending));
    }
    for n in [&b, &a] {
        w.sim.completed(n);
        w.land();
        w.scan().await;
    }
    let got = w.scan().await;
    let of: Vec<_> = got
        .notes
        .iter()
        .map(|n| (n.id, n.position, n.value.clone()))
        .collect();
    assert_eq!(
        of,
        [
            (deposit(0), Some(1), value(1_000)),
            (deposit(1), Some(0), value(2_000))
        ]
    );
}

/// The raw store holds nothing of a scan in clear but the pool's public words: no value, no address number, no position of a note.
#[tokio::test(flavor = "multi_thread")]
async fn raw_store_names_no_note() {
    let mut w = World::payee(false).await;
    let v = 7_654_321_987_654;
    w.sim.paid(v, false, (1, 77_123));
    w.land();
    w.scan().await;
    let names = w.mem.items().clone();
    assert!(names.len() > 5);
    // who reads and through which node (PQP-0117: never in clear): the hash of its payment KEM key, which the registry maps to its UA
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let (_, _, pool) = evm(&w.sdk, "local").unwrap();
    let st = Kept::load(&on.at, &pool, true).await.unwrap().1;
    let by = st.pos.source.unwrap();
    let of = |b: &[u8]| names.iter().find(|(_, i)| holds(i, b)).map(|i| i.0);
    assert_eq!(of(&st.pos.tried[0].1), None, "the KEM key's hash");
    assert_eq!(of(by.sources.first().unwrap().as_bytes()), None, "the node");
    for (name, bytes) in names {
        let text = String::from_utf8_lossy(&bytes);
        for secret in [
            v.to_string(),
            "77123".into(),
            crate::text::hex(&PAYEE_UA)[2..].into(),
        ] {
            assert!(
                !text.contains(&secret) && !name.contains(&secret),
                "{name}: {secret}"
            );
        }
    }
}

/// PQP-0117, PKR-0002: the followed keys are items of their own, each below the bound of a wallet's store, and one round's scan
/// follows on another's: 512 UAs, 2,000 at the largest key of any set, and 10,000 (the rest of an item's size is the set's). A UA
/// followed no more takes its items with it.
#[tokio::test(flavor = "multi_thread")]
async fn the_followed_keys_fit_the_store() {
    // `n2816-kmax65536`'s key and its code's first byte
    const LARGEST: usize = 22_529;
    let w = World::payee(false).await;
    w.scan().await;
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let (_, _, pool) = evm(&w.sdk, "local").unwrap();
    let least = w.mem.items().len();
    for (n, len) in [(512, LARGEST), (2_000, LARGEST), (10_000, 33), (1, 33)] {
        let (kept, mut st) = Kept::load(&on.at, &pool, true).await.unwrap();
        st.keys = super::super::keys::tests::filled(n, len, st.pos.source.as_ref().unwrap());
        let put = kept.commit(&on.at, &st, None, vec![], BTreeSet::new());
        put.await.unwrap();
        let (most, items) = {
            let i = w.mem.items();
            (i.values().map(Vec::len).max().unwrap(), i.len())
        };
        assert!(most <= 16 << 20, "{n} UAs: an item of {most} bytes");
        assert!(
            items <= least + 2 * n as usize + 30,
            "{n} UAs: {items} items"
        );
        let got = Kept::load(&on.at, &pool, true).await.unwrap().1;
        assert!(got.keys == st.keys, "{n} UAs");
    }
}

/// A followed UA's key (a pending step A's recipient) replaced in the registry: its old one leaves the store with the scan that reads the
/// new one. The controls: the old one was there, and the new one is.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_key_leaves_the_store() {
    let mut w = World::payee(false).await;
    w.keyed(1);
    let n = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&n, 300);
    w.land();
    let held = async |w: &World| {
        w.scan().await;
        let parts = w.names().await.into_iter().filter_map(|n| match n {
            Name::Part { of, .. } => Some((of.ua, of.version)),
            _ => None,
        });
        (parts.collect::<Vec<_>>(), w.mem.items().len())
    };
    let (first, items) = held(&w).await;
    assert!(
        !first.is_empty() && first.iter().all(|p| p.1 == 1),
        "{first:?}"
    );
    w.keyed(2);
    w.later();
    let (now, after) = held(&w).await;
    let renewed: Vec<_> = first.iter().map(|p| (p.0, 2)).collect();
    assert_eq!((now, after), (renewed, items));
}

/// PQP-0117's Change of 2026-12-27: whether a key read something decides no request, of a scan over a damaged store either. Each kept
/// item of the pool's public words lost or altered: this wallet, whose note needs it, and one of other words ask the same, on that scan
/// and on the next. An entry of this wallet's own, which the other has none of: it asks as the other does over a whole store, and shows
/// its note.
#[tokio::test(flavor = "multi_thread")]
async fn no_request_tells_whether_a_damaged_item_was_needed() {
    let mut paid = World::owner(false).await;
    paid.keyed(1);
    let own = wallet(OWNER);
    let me = own.pqz_pool_spend(OWNER_UA).unwrap();
    let a = paid.sim.public(1_000);
    paid.merged(&a, 300, &me);
    paid.land();
    let mut had = World::payee(false).await;
    let a = had.sim.paid(400, false, (1, 5));
    had.sim.theirs(&a, 100);
    had.sim.sunk(70, false, (1, 6));
    had.land();
    let mut told = vec![];
    for (w, me, other) in [(&paid, OWNER, PAYEE), (&had, PAYEE, OWNER)] {
        let (whole, asked, _) = damaged(w, other, None).await;
        let (names, _, good) = damaged(w, me, None).await;
        assert!(good.as_ref().is_ok_and(|n| !n.is_empty()));
        for n in names.iter().filter(|n| !n.starts_with("m.")) {
            for lost in [true, false] {
                let (_, own, said) = damaged(w, me, Some((n, lost))).await;
                let none = match whole.contains(n) {
                    true => damaged(w, other, Some((n, lost))).await.1,
                    false => asked.clone(),
                };
                if own != none {
                    told.push(format!("{n} lost {lost}"));
                }
                if lost {
                    assert_eq!(said, good, "{n}");
                }
            }
        }
        assert!(names.iter().any(|n| n.starts_with("b.")), "{names:?}");
    }
    assert_eq!(told, Vec::<String>::new());
}

/// The kept names of `w`'s UA (less the hash each ends with) after a scan of a new store by the handle `words` have, then the item of
/// one of them lost, or else altered, and what two more scans ask and the last one says.
async fn damaged(
    w: &World,
    words: &str,
    item: Option<(&str, bool)>,
) -> (BTreeSet<String>, Vec<Vec<Value>>, Said) {
    let node = w.second().await;
    let mem = MemoryStore::new();
    let sdk = sdk_on(mem.clone(), &[&node.url]).await;
    let mut r = w.r.clone();
    r.seed = words_in(&sdk, words).await;
    if let Some(crate::op::KeyRef::Ua { seed, .. }) = &mut r.signer {
        seed.clone_from(&r.seed);
    }
    let h = spend_handle(&sdk, &r).unwrap();
    let on = On::of(&sdk, &r, &h, Tier::Spend).unwrap();
    super::scan(&on, &r, None).await.unwrap();
    let names = short_names(&on).await.into_keys().collect();
    if let Some((n, lost)) = item {
        damage(&on, &mem, n, lost).await;
    }
    let mut asked = vec![];
    let mut said = Err("");
    traced(&node);
    for _ in 0..2 {
        grown(&node);
        let got = super::scan(&on, &r, None).await;
        said = got.map(|x| x.0.notes).map_err(|e| e.code());
        asked.push(traced(&node));
    }
    (names, asked, said)
}

/// PQP-0117: the depositor's ragequit of a passed note: the payee's note goes, and an event says so once.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_note_leaves_with_an_event() {
    let mut w = World::payee(true).await;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::Passed);
    w.land();
    let id = one(&w.scan().await).id;
    let mut events = w.sdk.events.subscribe();
    w.sim.ragequit(&b);
    w.land();
    assert_eq!(w.scan().await.notes, []);
    w.later();
    w.scan().await;
    let e = events.try_recv().unwrap();
    assert!(
        matches!(&e, crate::Event::PqzAnonNoteChanged { note, change: PqzAnonNoteChange::Revoked, .. } if *note == id),
        "{e:?}"
    );
    assert!(events.try_recv().is_err(), "said once");
}

/// PQP-0092: a passed change whose delivery never came, by the payer's opening for its leaf: its depositor is the label's, and the
/// label's exclusion is told.
#[tokio::test(flavor = "multi_thread")]
async fn imported_pass_names_its_depositor() {
    let mut w = World::payee(true).await;
    let a = w.sim.public(1_000);
    let b = w.sim.mine(&a, 300, How::Public, Change::PassedBare);
    let opening = w.sent_at_its_leaf(&b, (1, 5));
    w.land();
    assert_eq!(w.scan().await.notes, []);
    let n = w.import_opening(opening).await.unwrap();
    assert_eq!(
        (n.id, n.state),
        (PqzAnonNoteId::Leaf { index: b.at }, S::Revocable)
    );
    assert_eq!(
        (n.deposit_no, &n.depositor[..]),
        (0, &crate::text::hex(&OWNER_UA)[..])
    );
    w.excluded.insert(0);
    w.node.s.lock().unwrap().epoch = 1;
    w.land();
    let got = w.scan().await;
    assert_eq!(
        (one(&got).state, one(&got).exit),
        (S::Excluded, Some(PqzAnonExit::Depositor))
    );
}

/// An imported opening whose place a reorganisation gave to another note: not shown, that note is; it is kept, and shown again
/// where its own chain is back (owner 2026-12-22).
#[tokio::test(flavor = "multi_thread")]
async fn replacement_at_a_reused_position() {
    let mut w = World::payee(false).await;
    let empty = w.sim.hist.clone();
    w.sim.paid(1_000, false, (1, 5));
    let again = w.resend(0);
    w.garbled(0);
    w.land();
    w.scan().await;
    assert_eq!(w.import_opening(again).await.unwrap().value, value(1_000));
    let was = std::mem::replace(&mut w.sim.hist, empty.clone());
    let reorg = |w: &mut World| {
        let last = w.node.c.lock().unwrap().finalized;
        w.node.s.lock().unwrap().reorged.insert(last);
        w.land();
    };
    // a note no key here opens has the place first: nothing answers for it
    w.sim.paid(3_000, false, (1, 7));
    w.garbled(0);
    reorg(&mut w);
    assert!(w.scan().await.notes.is_empty());
    // the user's own reread does not lose it either
    let reread = w.sdk.confidential().pqz_anon_replay(w.r.clone()).await;
    assert!(reread.unwrap().notes.is_empty());
    w.sim.hist = empty;
    w.sim.paid(2_000, false, (1, 6));
    reorg(&mut w);
    let got = w.scan().await;
    assert_eq!(
        (one(&got).id, &one(&got).value),
        (deposit(0), &value(2_000))
    );
    w.sim.hist = was;
    reorg(&mut w);
    let got = w.scan().await;
    assert_eq!(
        (one(&got).id, &one(&got).value),
        (deposit(0), &value(1_000))
    );
}

/// A page shorter than its count is the node's fault, whatever list it is of: no root tells a delivery or a spend left out.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_page_is_the_nodes_fault() {
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&a, 300);
    w.land();
    w.node.s.lock().unwrap().short = true;
    assert_eq!(code(w.try_scan().await), "EndpointAllFailed");
    w.node.s.lock().unwrap().short = false;
    assert_eq!(one(&w.scan().await).live_value, value(686));
}

// ------------------------------------------------------------------ Task 16: the view keys

use super::super::viewkey::{PqzAnonTier, PqzAnonVersionUse, PqzAnonViewKey, PqzAnonViewScope};

fn view_scope(w: &World, tier: PqzAnonTier, version: Option<u64>) -> PqzAnonViewScope {
    PqzAnonViewScope {
        seed: w.r.seed.clone(),
        ua: w.r.ua.clone(),
        chain: "local".into(),
        tier,
        version,
    }
}
/// The wallet's own dedication list, as a publication of version 1 leaves it.
async fn knows(w: &World, d: &Dedications) {
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let at = (Kind::Dedications, DEDICATIONS);
    let of = &PqzPoolRecordScope::Ua;
    keep(on.of_ua.as_ref().unwrap(), &h, of, at, d)
        .await
        .unwrap();
}
fn list(versions: &[u64]) -> Dedications {
    let mut d = Dedications::first();
    for v in versions {
        d = d.publish(*v, None, false).unwrap();
    }
    d
}
/// How often the node was asked for the list since the last call.
fn kem_reads(w: &World) -> usize {
    let s = w.node.s.lock().unwrap();
    s.kem_reads.swap(0, Ordering::SeqCst)
}
fn hash_of(w: &World, v: u64) -> (u64, W) {
    let h = opened(w, PAYEE_UA);
    (v, h.payment_kem_key(v).unwrap().kem_pk_hash())
}

/// PQP-0116's view-key row, PQP-0126: each form exported for the confirmed `check` alone, imported on a device of another seed as
/// what it is, and scanned with; the reads each makes.
#[tokio::test(flavor = "multi_thread")]
async fn view_keys_exported_imported_and_scanned_with() {
    use PqzAnonTier::*;
    let mut w = World::payee(false).await;
    let a = w.sim.paid(1_000, false, (1, 5));
    w.sim.theirs(&a, 300);
    w.land();
    knows(&w, &list(&[1])).await;
    w.asked();
    let (c, token) = (w.sdk.confidential(), w.r.token.clone());
    let device = sdk_on(MemoryStore::new(), &[&w.node.url]).await;
    let theirs = words_in(&device, OWNER).await;
    let d = device.confidential();
    for (tier, version, state) in [
        (Full, None, S::Watched),
        (Incoming, None, S::Received),
        (Incoming, Some(1), S::Received),
    ] {
        let s = view_scope(&w, tier, version);
        kem_reads(&w);
        let t = c.pqz_anon_view_key_terms(s.clone(), None).await.unwrap();
        assert_eq!(t.lines.len(), 1, "version 1 is known");
        let reads = kem_reads(&w);
        assert_eq!(reads > 0, version.is_none(), "{version:?}: {reads}");
        let other = c.pqz_anon_view_key_export(s.clone(), None, hex(&[9; 32]));
        assert_eq!(code(other.await), "Argument");
        let get = c.pqz_anon_view_key_export(s.clone(), None, t.check.clone());
        let bytes = get.await.unwrap();
        let there = PqzAnonViewScope {
            seed: theirs.clone(),
            ..s.clone()
        };
        kem_reads(&w);
        let untold = d.pqz_anon_view_key_import(bytes.clone(), there.clone(), false);
        assert_eq!(code(untold.await), "ConfirmationMissing");
        assert_eq!(kem_reads(&w), 0);
        // another key's name for these bytes
        let (tier, version) = match (tier, version) {
            (Incoming, None) => (Incoming, Some(1)),
            _ => (Incoming, None),
        };
        let wrong = PqzAnonViewScope {
            tier,
            version,
            ..there.clone()
        };
        let wrong = d.pqz_anon_view_key_import(bytes.clone(), wrong, true);
        assert_eq!(code(wrong.await), "Argument");
        let v = d
            .pqz_anon_view_key_import(bytes, there, true)
            .await
            .unwrap();
        let shown = v.shown();
        assert_eq!((&shown.check, shown.confirmed), (&t.check, false));
        assert_eq!(shown.versions.len(), usize::from(s.version.is_none()));
        assert!(!shown.issues_nothing_here && shown.pools.is_empty());
        let got = d.pqz_anon_view_scan(v.clone(), token.clone(), None);
        let got = got.await.unwrap();
        assert_eq!(one(&got).state, state);
        let again = d.pqz_anon_view_notes(v.clone(), token.clone()).await;
        assert_eq!(again.unwrap().notes, got.notes);
        let taken = d.pqz_anon_view_import_opening(v, token.clone(), w.resend(0));
        assert_eq!(taken.await.unwrap().state, state);
    }
    assert!(d
        .pqz_anon_view_key_import_notice(view_scope(&w, Full, None))
        .unwrap()
        .contains(&w.r.ua));
}

/// PQP-0126: a view key's own export waits for its compared `check`, kept for the same bytes imported again after a restart; its list
/// is its import's, so a version its exporter did not know refuses it, before a confirmation and after.
#[tokio::test(flavor = "multi_thread")]
async fn a_view_keys_export_waits_for_its_check_and_its_versions() {
    use PqzAnonTier::*;
    let mut w = World::payee(false).await;
    let s = view_scope(&w, Full, None);
    let shared = view_scope(&w, Incoming, None);
    let one_version = view_scope(&w, Incoming, Some(1));
    // a restored wallet confirms its list first: no read
    let c = w.sdk.confidential();
    for s in [&s, &shared, &one_version] {
        let e = c.pqz_anon_view_key_terms(s.clone(), None).await;
        assert_eq!(code(e), "KemDedicationsUnconfirmed");
    }
    assert_eq!(kem_reads(&w), 0);
    // the publish notice, by what the store knows
    knows(&w, &list(&[])).await;
    let e = c.pqz_anon_view_key_terms(one_version.clone(), None).await;
    assert_eq!(e.unwrap().lines.len(), 2);
    knows(&w, &list(&[1])).await;

    let t = c.pqz_anon_view_key_terms(s.clone(), None).await.unwrap();
    let get = c.pqz_anon_view_key_export(s.clone(), None, t.check.clone());
    let bytes = get.await.unwrap();
    let import = || {
        let (c, bytes, s) = (w.sdk.confidential(), bytes.clone(), s.clone());
        async move { c.pqz_anon_view_key_import(bytes, s, true).await.unwrap() }
    };
    let v = import().await;
    let from = |s: &PqzAnonViewScope, v: &Arc<PqzAnonViewKey>| {
        let (c, s, v) = (w.sdk.confidential(), s.clone(), v.clone());
        async move { c.pqz_anon_view_key_terms(s, Some(v)).await }
    };
    assert_eq!(code(from(&s, &v).await), "AnonTierRefused");
    assert_eq!(code(from(&shared, &v).await), "ViewKeyCheckUnconfirmed");
    let other = c.pqz_anon_view_key_check_confirm(v.clone(), hex(&[9; 32]));
    assert_eq!(code(other.await), "Argument");
    assert_eq!(code(from(&shared, &v).await), "ViewKeyCheckUnconfirmed");
    assert!(!import().await.shown().confirmed);
    let ok = c.pqz_anon_view_key_check_confirm(v.clone(), t.check.clone());
    ok.await.unwrap();
    // the full key's shared one is the wallet's own
    let own = c.pqz_anon_view_key_terms(shared.clone(), None).await;
    assert_eq!(from(&shared, &v).await.unwrap(), own.unwrap());
    let mut elsewhere = shared.clone();
    elsewhere.ua = hex(&[0x77; 32]);
    assert_eq!(code(from(&elsewhere, &v).await), "Argument");
    // nothing of the confirmation in clear
    let check = t.check.trim_start_matches("0x");
    for (name, bytes) in w.mem.items().clone() {
        assert!(!name.contains(check) && !String::from_utf8_lossy(&bytes).contains(check));
    }

    drop(v);
    let url = w.node.url.clone();
    w.reopen(&[&url], Policy::Failover).await;
    let c = w.sdk.confidential();
    let v = c.pqz_anon_view_key_import(bytes.clone(), s.clone(), true);
    let v = v.await.unwrap();
    assert!(v.shown().confirmed);
    let go = |s: &PqzAnonViewScope| c.pqz_anon_view_key_terms(s.clone(), Some(v.clone()));
    assert_eq!(code(go(&shared).await), "Ok");
    // version 2 published by another device
    let second = hash_of(&w, 2);
    w.node.s.lock().unwrap().kems.push(second);
    assert_eq!(code(go(&shared).await), "KemDedicationsUnconfirmed");
    assert_eq!(code(go(&one_version).await), "Ok", "it reads no list");
    let own = c.pqz_anon_view_key_terms(shared.clone(), None).await;
    assert_eq!(code(own), "KemDedicationsUnconfirmed");
    let (bytes2, s2) = (bytes.clone(), s.clone());
    let later = c.pqz_anon_view_key_import(bytes, s, true).await.unwrap();
    let shown = later.shown();
    assert!(shown.issues_nothing_here);
    assert_eq!(shown.versions[1].used, PqzAnonVersionUse::Unconfirmed);
    // the third another seed's of the same UA (an `msig`'s): confirmed or not, this key opens nothing sent under it
    w.node.s.lock().unwrap().kems.push((3, [9; 32]));
    let v = c.pqz_anon_view_key_import(bytes2, s2, true).await.unwrap();
    let outside: Vec<bool> = v.shown().versions.iter().map(|v| v.outside).collect();
    assert_eq!(outside, [false, false, true]);
    w.node.s.lock().unwrap().kems.pop();
    // known to the wallet, its new export says so
    knows(&w, &list(&[1, 2])).await;
    assert_eq!(code(c.pqz_anon_view_key_terms(shared, None).await), "Ok");
}

/// CLI-SDK-0002: an amount, a note and what names a payment print as their type alone.
#[test]
fn debug_prints_no_amount_and_no_note() {
    let spend = PqzAnonSpend {
        nullifier: "0x11".into(),
        amount: PqzAnonAmount::Value {
            amount: "98765".into(),
        },
        hidden: true,
        owes: None,
        tax: None,
    };
    assert_eq!(format!("{spend:?}"), "PqzAnonSpend");
    assert_eq!(format!("{:?}", spend.amount), "PqzAnonAmount");
    let link = crate::confidential::pqz_pool::audit::Link::Read {
        no: 98_765,
        replacement: false,
    };
    assert_eq!(format!("{link:?}"), "Link");
    // which records are the wallet's
    let id = PqzAnonNoteId::Deposit { deposit_no: 7 };
    assert_eq!(format!("{id:?}"), "PqzAnonNoteId");
    let id = PqzAnonNoteId::Leaf { index: 7 };
    assert_eq!(format!("{id:?}"), "PqzAnonNoteId");
    let received = Received(false, 7, 1, 1);
    assert_eq!(format!("{received:?}"), "Received");
    let name = crate::confidential::pqz_pool::records::Name::Entry {
        of: scaas_ua::facade::pqz_pool::PqzPoolIdentity::Deposit(7),
        mark: 1,
    };
    assert_eq!(format!("{name:?}"), "Name");
}

/// PQP-0117: a kept item that is lost or altered is read from the chain again by the very next scan, and is kept again.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_or_altered_item_is_read_again() {
    let mut w = World::owner(false).await;
    w.keyed(1);
    let own = wallet(OWNER);
    let me = own.pqz_pool_spend(OWNER_UA).unwrap();
    let a = w.sim.public(1_000);
    w.merged(&a, 300, &me);
    w.land();
    each_item_lost(&w, value(689), 8).await;
    // a received note's entry too
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    each_item_lost(&w, value(400), 8).await;
}

/// Each kept item of `w` altered, then lost: the note worth `v` is shown all the same, and the next scan reads no page again. Of an
/// entry of this wallet's that is altered no scan asks anything (PQP-0117's Change of 2026-12-27): its note waits for the user's own
/// reread.
async fn each_item_lost(w: &World, v: PqzAnonAmount, least: usize) {
    let want = w.scan().await.notes;
    assert_eq!(want[0].live_value, v);
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let kept = short_names(&on).await;
    let (mut met, mut waited) = (0, 0);
    // an address number's name is all of it
    for t in kept.keys().filter(|t| !t.starts_with("m.")) {
        for lost in [false, true] {
            damage(&on, &w.mem, t, lost).await;
            met += 1;
            let what = format!("lost {lost}: {t}");
            w.later();
            let mut got = w.scan().await.notes;
            if t.starts_with("e.") && !lost {
                assert_eq!(got[0].state, S::Waiting, "{what}");
                waited += 1;
                w.later();
                let c = w.sdk.confidential();
                let again = c.pqz_anon_replay(w.r.clone());
                got = again.await.unwrap().notes;
            }
            assert_eq!(got, want, "{what}");
            w.asked();
            w.later();
            w.scan().await;
            let again = w.asked();
            assert!(
                !again.iter().any(|l| l.starts_with("leaves 0")),
                "{what}: {again:?}"
            );
        }
    }
    assert!(met >= least, "{met} of {}", kept.len());
    println!("{waited} entries");
}

/// The kept names of `on`'s scope, each less the hash it ends with.
async fn short_names(on: &On<'_>) -> BTreeMap<String, String> {
    let of = crate::confidential::pool_shelf::stored(&on.at).await;
    let short = |(t, i): (&String, &String)| (t.rsplit_once('.').unwrap().0.to_owned(), i.clone());
    of.unwrap().items.iter().map(short).collect()
}

/// The item of `on` in `mem` whose short name is `n`: lost, or else altered.
async fn damage(on: &On<'_>, mem: &MemoryStore, n: &str, lost: bool) {
    let at = &short_names(on).await[n];
    let mut i = mem.items();
    let mut v: Value = serde_json::from_slice(&i[at]).unwrap();
    let text: String = v["v"].as_str().unwrap().chars().rev().collect();
    v["v"] = text.into();
    match lost {
        true => _ = i.remove(at),
        false => _ = i.insert(at.clone(), serde_json::to_vec(&v).unwrap()),
    }
}
