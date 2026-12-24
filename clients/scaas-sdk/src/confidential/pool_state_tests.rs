// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a scan holds against its evidence, when it reads its store, and what it says of a note (L4 fix round, rows 3, 7, 13,
//! 20, 23, 24): ARCH-POS-0031 "Delivery coverage", ZAP-0053, ZAP-0059, ZAP-0078. UNAUDITED.

use super::long::{crowd, pay, slot, token, with_field};
use super::*;
use crate::confidential::pool_read::pause_slots;
use crate::confidential::words::be;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A ragequit of the live note `nf` of value `v`: its spend record (kind 2, no leaf), the last one.
fn ragequit(w: &W1, nf: &W, v: u64) {
    let t = token(w);
    let counters = get_word(&w.c, &t, &slot("spendCount"));
    let (_, _, byte, width) = pin_row("spendCount");
    let n = &counters[32 - (byte + width) as usize..32 - byte as usize];
    let n = n.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let mut record = [0u8; 32];
    record[19..27].copy_from_slice(&v.to_be_bytes());
    record[31] = 2;
    put_word(&w.c, &t, &keyed("spends[U]", &be(n)), nf);
    put_word(&w.c, &t, &keyed("nullifiers[V]", nf), &record);
    let c = with_field(counters, "spendCount", n + 1);
    put_word(&w.c, &t, &slot("spendCount"), &c);
}

/// The amount, 1 for one the handle lacks: a ragequit record's own is then taken for it, and ends the line all the same.
fn amount_of(a: &ZetherAnonAmount) -> u64 {
    match a {
        ZetherAnonAmount::Value { amount } => amount.parse().unwrap(),
        _ => 1,
    }
}

/// `w`'s live lines, received or own, with their nullifier and value.
async fn live(w: &W1, received: bool) -> Vec<(u64, W, u64)> {
    let (st, notes) = (w.state().await, notes(&w.s, &w.r).await.unwrap().notes);
    let n = notes.iter().filter(|n| n.position.is_some());
    n.filter(|n| n.kem_version.is_some() == received)
        .map(|n| {
            let nf = st.lines[&n.root].nullifier().expect("a live nullifier");
            (n.root, nf, amount_of(&n.live_value))
        })
        .collect()
}

/// ARCH-POS-0031 "compare against that evidence before skipping any trial": a node once served other bytes for a delivery,
/// so its note was missed and the prefix counted as covered. The genuine bytes, read again because another version is
/// listed, contradict the evidence: version 1 is tried on them and the note found; also when version 1 was not listed at
/// that read, and is again later. The control: nothing read again, the note stays missed.
#[tokio::test(flavor = "multi_thread")]
async fn changed_delivery_bytes_are_tried_again() {
    for lists in [&[&[1u64, 2][..]][..], &[&[2], &[1, 2]]] {
        let w = W1::over("import_lines", "unspent").await;
        let (ptr, root, _) = delivery(&w, 0);
        let genuine = w.c.lock().unwrap().code[&ptr].clone();
        lost(&w, 0);
        let missed = w.scan().await.notes;
        assert!(missed.iter().all(|n| n.root != root), "missed");
        let was = w.ckpt().await.0.evidence;
        w.c.lock().unwrap().code.insert(ptr, genuine);
        advance(&w.c, 2);
        forget(&w.c);
        assert_eq!(w.scan().await.notes, missed, "the control");
        assert!(!w.read("deliveries[U].leafIndex", 0), "the control");
        for (i, versions) in lists.iter().enumerate() {
            published(&w.s, &w.c, &w.r, versions);
            advance(&w.c, 4 + 2 * i as u64);
            w.scan().await;
        }
        let want = fresh("import_lines", "unspent").await;
        assert!(want.iter().any(|n| n.root == root));
        let got = notes(&w.s, &w.r).await.unwrap().notes;
        assert_eq!(got, want, "{lists:?}");
        let (c, _) = w.ckpt().await;
        assert_ne!(c.evidence, was, "the evidence is the genuine records'");
        assert!(c.coverage.values().all(|n| *n == c.delivery), "{c:?}");
    }
}

/// ZAP-0078 "What a scan may read": the first request leaves before the store gives any line, entry, label or kept page, so
/// its moment says nothing of how many a wallet holds. The control: they are read, after it.
#[tokio::test(flavor = "multi_thread")]
async fn first_request_leaves_before_any_line_is_read() {
    let store = Faulty::over(crate::vault::store::MemoryStore::new());
    let w = W1::pq_kat_in(store.clone(), "import_lines", "full", Some(0)).await;
    let want = w.scan().await.notes;
    assert!(!w.state().await.lines.is_empty());
    advance(&w.c, 2);
    forget(&w.c);
    let (c, sent) = (w.c.clone(), Arc::new(AtomicUsize::new(usize::MAX)));
    let at = sent.clone();
    let hook = move |name: &str| {
        let item = [".r.", ".e.", ".l.", ".s.", ".d.", ".x."];
        if name.contains("zether-pool.") && item.iter().any(|i| name.contains(i)) {
            let slots = log(&c)
                .iter()
                .filter(|r| r["method"] == "eth_getStorageAt")
                .count();
            at.fetch_min(slots, Ordering::SeqCst);
        }
    };
    *store.on_get.lock().unwrap() = Some(Box::new(hook));
    assert_eq!(w.scan().await.notes, want);
    let sent = sent.load(Ordering::SeqCst);
    assert_ne!(sent, usize::MAX, "the control: no item was read");
    assert!(sent > 0, "an item was read before the first request");
}

/// ZAP-0078 "an imported opening is never deleted": after a reorganisation the note of another opening stands at the position
/// of one imported before. In the very scan that proves the first stale, the second is refused as in every later one, and
/// the first keeps its bytes, marked.
#[tokio::test(flavor = "multi_thread")]
async fn second_opening_at_a_stale_import_is_refused_in_the_same_scan() {
    let w = W1::over("replaced_leaf", "first").await;
    let i = ordinal_of(&w, 1);
    let r = lost(&w, i);
    w.scan().await;
    advance(&w.c, 2);
    take(&w, &r).await.unwrap();
    let named = Name::Entry {
        root: 1,
        position: 1,
        mark: POOL_MARK_IMPORTED,
    };
    let first = get(&w.s, &w.set, &w.scope(), &named).await.unwrap();
    assert!(first.is_some(), "imported");
    let (c, _) = w.ckpt().await;
    reorganise(&w.c, c.number);
    w.moves_to("second");
    let there = (0..8).any(|i| delivery_leaf(&w, i) == Some(1));
    if !there {
        crowd(&w, 1, 2);
    }
    let t = token(&w);
    let c = with_field(get_word(&w.c, &t, &slot("nextIndex")), "rootCount", 1);
    put_word(&w.c, &t, &slot("nextIndex"), &c);
    pay(&w, 1, 1);
    let i = (0..16).find(|i| delivery_leaf(&w, *i) == Some(1)).unwrap();
    let r = lost(&w, i);
    // the control: a wallet that imported nothing there takes it
    let other = W1::over("replaced_leaf", "first").await;
    {
        let from = w.c.lock().unwrap();
        let mut to = other.c.lock().unwrap();
        (to.storage, to.code) = (from.storage.clone(), from.code.clone());
    }
    assert_eq!(take(&other, &r).await.unwrap().root, 1);
    for n in 0..2 {
        let e = take(&w, &r).await.unwrap_err();
        assert!(matches!(e, SdkError::OpeningRefused), "{n}: {e:?}");
        let now = get(&w.s, &w.set, &w.scope(), &named).await.unwrap();
        assert_eq!(now, first, "{n}: the first opening's bytes");
        assert!(w.names().await.contains(&unused(&named).unwrap()), "{n}");
        advance(&w.c, 20 + 2 * n);
    }
}

/// The leaf the `i`-th delivery record names; none past the count.
fn delivery_leaf(w: &W1, i: u64) -> Option<u64> {
    let word = get_word(&w.c, &w.r.token, &keyed("deliveries[U].leafIndex", &be(i)));
    let leaf = u32::from_be_bytes(word[28..].try_into().unwrap());
    (word[8..28] != [0; 20]).then_some(leaf.into())
}

/// A ragequit ends its line (it leaves no note): an own note and a received one are shown no more, whether the record comes in
/// the next scan or a reread from position 0, and stay so; every other note is unchanged (the control).
#[tokio::test(flavor = "multi_thread")]
async fn ragequit_note_is_shown_no_more() {
    for received in [false, true] {
        let over = || async {
            match received {
                true => W1::over("import_lines", "unspent").await,
                false => W1::pq_kat("import_lines", "full", Some(0)).await,
            }
        };
        let w = over().await;
        let shown = w.scan().await.notes;
        let all = live(&w, received).await;
        let (root, nf, v) = *all.first().expect("a live note");
        let rest: Vec<ZetherAnonNote> = shown.iter().filter(|n| n.root != root).cloned().collect();
        assert_eq!(rest.len() + 1, shown.len());
        ragequit(&w, &nf, v);
        for n in 1..=2 {
            advance(&w.c, 2 * n);
            forget(&w.c);
            assert_eq!(w.scan().await.notes, rest, "received {received}, scan {n}");
            assert!(!w.read("leaves[U]", 0), "from the checkpoint");
            assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, rest);
            let entry = |x: &Name| matches!(x, Name::Entry { root: r, .. } if *r == root);
            assert!(!w.names().await.iter().any(entry), "an entry of it left");
        }
        let new = over().await;
        ragequit(&new, &nf, v);
        assert_eq!(new.scan().await.notes, rest, "from position 0");
    }
}

/// The opening of a note its ragequit has ended is refused, nothing of it kept; before the ragequit it is taken (the control).
#[tokio::test(flavor = "multi_thread")]
async fn opening_of_a_ragequit_note_is_refused() {
    let seen = W1::over("import_lines", "unspent").await;
    seen.scan().await;
    let root = delivery(&seen, 0).1;
    let all = live(&seen, true).await;
    let (_, nf, v) = *all.iter().find(|(r, ..)| *r == root).unwrap();
    for ended in [false, true] {
        let w = W1::over("import_lines", "unspent").await;
        let r = lost(&w, 0);
        let missed = w.scan().await.notes;
        advance(&w.c, 2);
        if ended {
            ragequit(&w, &nf, v);
        }
        let got = take(&w, &r).await;
        let imported =
            |n: &Name| matches!(n, Name::Entry { mark, .. } if *mark == POOL_MARK_IMPORTED);
        let kept = w.names().await.iter().any(imported);
        if ended {
            let e = got.unwrap_err();
            assert!(matches!(e, SdkError::OpeningRefused), "{e:?}");
            assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, missed);
        } else {
            assert_eq!(got.unwrap().root, root);
        }
        assert_eq!(kept, !ended);
    }
}

/// ZAP-0053 "a group UA's deposit this seed neither rebuilds nor holds a record of": unattributed on a UA the registry holds as
/// an `msig` or a group key, outgoing on any other kind (the control), the requests the same.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_of_another_member_is_unattributed() {
    use ZetherAnonNoteState as S;
    let mut traces = vec![];
    for (kind, want) in [
        (None, S::Outgoing),
        (Some(0x0001), S::Outgoing),
        (Some(0x0106), S::Outgoing),
        (Some(0x0114), S::Outgoing),
        (Some(0x0110), S::Unattributed),
        (Some(0x0111), S::Unattributed),
        (Some(0x0112), S::Unattributed),
        (Some(0x0113), S::Unattributed),
        (Some(0x0120), S::Unattributed),
        (Some(0x0121), S::Unattributed),
    ] {
        let w = W1::pq_kat("import_lines", "full", Some(0)).await;
        let (_, ua, _) = scope_of(&w.s, &w.r).unwrap();
        if let Some(k) = kind {
            register(&w.c, &ua, k);
        }
        forget(&w.c);
        let got = w.scan().await.notes;
        let of = |s: S| got.iter().filter(|n| n.state == s).count();
        assert!(of(want) > 0, "{kind:?}: {got:?}");
        assert_eq!(of(S::Outgoing) + of(S::Unattributed), of(want), "{kind:?}");
        traces.push(sends(&w));
    }
    assert!(
        traces.iter().all(|t| *t == traces[0]),
        "the kind is in the reads"
    );
}

/// ZAP-0059: a received note names its label's depositor as the deposit records have it, from the pages of its own scan and,
/// found under a version listed later, from the kept ones; and the pause's end is said while the token is paused, as the
/// last scan read it.
#[tokio::test(flavor = "multi_thread")]
async fn received_note_names_its_depositor_and_the_pause() {
    for name in ["import_lines", "creator_lines"] {
        let w = W1::over(name, "full").await;
        let t = token(&w);
        let depositor = |label: &str| {
            let label: W = hex_of(label).unwrap();
            crate::text::hex(&get_word(&w.c, &t, &keyed("deposits[V].depositor", &label)))
        };
        let named = |n: &ZetherAnonNotes| {
            let r: Vec<_> = n.notes.iter().filter(|n| n.kem_version.is_some()).collect();
            assert!(!r.is_empty(), "{name}: a received note");
            for n in r {
                let want = depositor(&n.label);
                assert_ne!(want, crate::text::hex(&[0; 32]));
                assert_eq!(n.depositor.as_ref(), Some(&want), "{name}: {n:?}");
            }
        };
        published(&w.s, &w.c, &w.r, &[]);
        assert!(received(&w.scan().await).is_empty());
        published(&w.s, &w.c, &w.r, &[1]);
        advance(&w.c, 2);
        forget(&w.c);
        let got = w.scan().await;
        assert!(!w.read("leaves[U]", 0), "from the checkpoint");
        named(&got);
        assert_eq!(got.paused_until, None, "{name}: not paused");
        named(&W1::over(name, "full").await.scan().await);
        // the token paused
        let mut word = [0u8; 32];
        word[31 - 20] = 4;
        word[32 - 21 - 8..32 - 21].copy_from_slice(&1_900_000_000u64.to_be_bytes());
        let mut roots = [0u8; 32];
        roots[31 - 16] = 1;
        let [control, counts] = pause_slots();
        put_word(&w.c, &t, &control, &word);
        put_word(&w.c, &t, &counts, &roots);
        advance(&w.c, 4);
        let got = w.scan().await;
        assert_eq!(got.paused_until, Some(1_900_000_000), "{name}");
        assert_eq!(notes(&w.s, &w.r).await.unwrap(), got, "{name}: as kept");
    }
}

/// A hidden set's scans emit no event of the pool: not of a note received, nor of one ended by a ragequit.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_set_scan_emits_nothing() {
    let w = W1::over("import_lines", "unspent").await;
    let mut rx = w.s.events.subscribe();
    w.scan().await;
    let (root, nf, v) = live(&w, true).await[0];
    ragequit(&w, &nf, v);
    advance(&w.c, 2);
    assert!(w.scan().await.notes.iter().all(|n| n.root != root));
    let told = std::iter::from_fn(|| rx.try_recv().ok());
    let told: Vec<_> = told
        .filter(|e| matches!(e, crate::Event::ZetherAnonNoteChanged { .. }))
        .collect();
    assert!(told.is_empty(), "a hidden set's: {told:?}");
}
