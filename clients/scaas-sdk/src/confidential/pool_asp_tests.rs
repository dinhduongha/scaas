// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 8: `NAMED_ASP` lists (ZAP-0026, ZAP-0056 "`NAMED_ASP` lists") over the fake chain of the scan's
//! tests, `lineage_bundle` made a `NAMED_ASP` pool. UNAUDITED.
use super::*;
use crate::confidential::pool_asp::parse;
use crate::confidential::pool_read::tests::{number_of_hash, pin_slot};
use scaas_ua::facade::zether_pool::tree::{asp_tree, AspEntry, PAGE_MAX, RUN_MAX_PAGES};

/// A list's bytes and its root.
fn list(entries: &[(u32, W)]) -> (Vec<u8>, W) {
    let mut b = vec![];
    for (p, l) in entries {
        b.extend_from_slice(&p.to_be_bytes());
        b.extend_from_slice(l);
    }
    let e: Vec<AspEntry> = entries
        .iter()
        .map(|(position, label)| AspEntry {
            position: *position,
            label: *label,
        })
        .collect();
    (b, asp_tree(&e, None).unwrap().0)
}

/// `n` as a label.
fn small(n: u8) -> W {
    let mut w = [0; 32];
    w[31] = n;
    w
}

/// The slot of the ring's place of post `seq`, and `aspSeq`'s word after it.
fn post(seq: u64) -> (W, W) {
    let at = crate::confidential::words::add(&pin_slot("aspRoots[0]"), (seq - 1) % 30);
    let mut w = [0; 32];
    w[16..24].copy_from_slice(&seq.to_be_bytes());
    (at, w)
}

/// `w`'s pool as a `NAMED_ASP` one whose ASP posted `roots`, oldest first.
fn posted(w: &W1, roots: &[W]) {
    let m = pin_slot("associationMode");
    let mut x = get_word(&w.c, &w.r.token, &m);
    x[31 - pin_row("associationMode").2 as usize] = 2;
    put_word(&w.c, &w.r.token, &m, &x);
    for (i, r) in roots.iter().enumerate() {
        let (at, seq) = post(i as u64 + 1);
        put_word(&w.c, &w.r.token, &at, r);
        put_word(&w.c, &w.r.token, &pin_slot("aspSeq"), &seq);
    }
}

/// `w` as a fresh wallet over the first final block, its pool's ASP having posted `roots`: the unlocked wallet kept (its
/// key derivation is what a new one costs).
fn restart(w: &mut W1, roots: &[W]) {
    w.put_back(Default::default());
    set_words(&w.c, w.h, "final");
    {
        let mut c = w.c.lock().unwrap();
        (c.finalized, c.head) = (FINAL, crate::confidential::pool_read::tests::HEAD);
        c.on_rpc = None;
    }
    w.r.asp = None;
    posted(w, roots);
}

/// A wallet of `lineage_bundle` and a received live note's root and label.
async fn pool() -> (W1, u64, W) {
    let w = W1::over("lineage_bundle", "final").await;
    let all = w.scan().await.notes;
    let n = all
        .iter()
        .find(|n| n.kem_version.is_some() && n.state == ZetherAnonNoteState::Spendable)
        .unwrap();
    let label = hex_of(&n.label).unwrap();
    (w, n.root, label)
}

fn hand(w: &mut W1, limit: u64, lists: &[&[u8]]) {
    w.r.asp = Some(ZetherAnonAspLists {
        limit,
        lists: lists.iter().map(|b| crate::text::hex(b)).collect(),
    });
}

/// ZAP-0026's states over the window: the newest root's list with the label, an older one's with the newer omitting it,
/// malformed or not handed, every list held and none with it, one missing; each kept for the next scan and for the notes,
/// with no list handed again; and the same requests whatever is handed.
#[tokio::test(flavor = "multi_thread")]
async fn label_classified_over_the_window() {
    use ZetherAnonNoteState as S;
    let (mut w, root, label) = pool().await;
    let with = list(&[(0, small(1)), (7, label)]);
    let without = list(&[(0, small(1)), (1, small(2))]);
    let bad: &[u8] = &with.0[..35];
    let mut traces = vec![];
    for (what, roots, lists, state, refused) in [
        (
            "newest with it",
            vec![without.1, with.1],
            vec![&with.0[..]],
            S::Spendable,
            vec![],
        ),
        (
            "newest omits it",
            vec![with.1, without.1],
            vec![&with.0[..], &without.0[..]],
            S::SpendableOlderRoot,
            vec![],
        ),
        (
            "newest malformed",
            vec![with.1, without.1],
            vec![bad, &with.0[..]],
            S::SpendableOlderRoot,
            vec![0],
        ),
        (
            "newest not handed",
            vec![with.1, without.1],
            vec![&with.0[..]],
            S::SpendableOlderRoot,
            vec![],
        ),
        (
            "older omits it, newest malformed",
            vec![without.1, with.1],
            vec![&without.0[..], bad],
            S::NoVerifiedWitness,
            vec![1],
        ),
        (
            "every list held, none with it",
            vec![without.1],
            vec![&without.0[..]],
            S::LockedForAnotherOwner,
            vec![],
        ),
        (
            "none handed",
            vec![with.1],
            vec![],
            S::NoVerifiedWitness,
            vec![],
        ),
        (
            "nothing posted",
            vec![],
            vec![&with.0[..]],
            S::NoVerifiedWitness,
            vec![0],
        ),
    ] {
        restart(&mut w, &roots);
        hand(&mut w, 1 << 20, &lists);
        traces.push((roots.len(), w.trace(&[1]).await));
        let kept = notes(&w.s, &w.r).await.unwrap().notes;
        let state_of = |n: &[ZetherAnonNote]| n.iter().find(|n| n.root == root).unwrap().state;
        assert_eq!(state_of(&kept), state, "{what}");
        let exit = kept.iter().find(|n| n.root == root).unwrap().exit;
        let open = matches!(state, S::Spendable | S::SpendableOlderRoot);
        assert_eq!(exit.is_none(), open, "{what}: its exit");
        advance(&w.c, 2);
        let again = w.scan().await;
        assert_eq!(again.asp_refused, refused, "{what}");
        assert_eq!(state_of(&again.notes), state, "{what}: handed again");
        w.r.asp = None;
        advance(&w.c, 4);
        let again = w.scan().await;
        assert_eq!(state_of(&again.notes), state, "{what}: from the kept lists");
        assert!(again.asp_refused.is_empty());
    }
    for (n, t) in &traces {
        let (_, first) = traces.iter().find(|(m, _)| m == n).unwrap();
        assert_eq!(t, first, "the requests tell the lists");
    }
}

/// `AspListRefused` alone and in turn, each beside its accept twin: over the caller's limit by a byte (at it: used), a
/// length one byte off a multiple of 36, no record, a label at or above `r`, a position named twice, more records than a
/// tree call takes, a root the ASP did not post; a list naming the last position used, within a sparse tree's work.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_lists_refused() {
    let (mut w, root, label) = pool().await;
    let good = list(&[(3, label), (u32::MAX, small(9))]);
    let len = good.0.len() as u64;
    let mut r = good.0.clone();
    r[4..36].copy_from_slice(&[0xff; 32]);
    let mut twice = good.0.clone();
    twice[36..40].copy_from_slice(&3u32.to_be_bytes());
    // `twice` with its second record left out, and a list of no posted root
    let once = list(&[(3, label)]);
    let other = list(&[(4, label)]);
    for (what, limit, b, ok) in [
        ("at the limit", len, good.0.clone(), true),
        ("over the limit", len - 1, good.0.clone(), false),
        (
            "a byte short",
            len,
            good.0[..len as usize - 1].to_vec(),
            false,
        ),
        ("a byte more", len + 1, [&good.0[..], &[0]].concat(), false),
        ("empty", len, vec![], false),
        ("a label not below r", len, r, false),
        ("a position twice", len, twice, false),
        ("a root not posted", len, other.0, false),
    ] {
        let twice = what == "a position twice";
        restart(&mut w, &[if twice { once.1 } else { good.1 }]);
        hand(&mut w, limit, &[&b]);
        let got = w.scan().await;
        assert_eq!(got.asp_refused, if ok { vec![] } else { vec![0] }, "{what}");
        let n = got.notes.iter().find(|n| n.root == root).unwrap();
        assert_eq!(n.state == ZetherAnonNoteState::Spendable, ok, "{what}");
    }
    // one record over the count a tree call takes, each at its own position: refused for the count alone
    let max = PAGE_MAX * RUN_MAX_PAGES;
    let of = |n: usize| -> Vec<u8> {
        (0..n as u32)
            .flat_map(|p| [&p.to_be_bytes()[..], &[0; 32]].concat())
            .collect()
    };
    assert!(parse(&of(max + 1), u64::MAX).is_none(), "over the count");
    assert!(parse(&of(3), u64::MAX).is_some(), "the control");
}

/// The token's words above the final block, in place of the stored ones.
fn head_words(c: &Fake, words: std::collections::HashMap<String, W>) {
    c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        if r["method"] != "eth_getStorageAt" {
            return None;
        }
        let p = &r["params"];
        let n = p[2]["blockHash"].as_str().and_then(number_of_hash)?;
        let slot = format!("0x{:0>64}", p[1].as_str()?.trim_start_matches("0x"));
        let x = words
            .get(&slot.to_ascii_lowercase())
            .filter(|_| n > cc.finalized)?;
        Some(json!({"result": crate::text::hex(x)}))
    }));
}

/// ZAP-0056 (round-2 review Z-7): with more posts between the final block and the head than a window holds, a list whose
/// root is in the head's window alone is kept for proving, the note's state unchanged by it, and dropped once its root
/// left both windows. The control: the same root in the final window makes the note spendable.
#[tokio::test(flavor = "multi_thread")]
async fn list_of_a_head_root_kept_for_proving_alone() {
    use ZetherAnonNoteState as S;
    let (mut w, root, label) = pool().await;
    let old = list(&[(0, small(1))]);
    let new = list(&[(0, label)]);
    restart(&mut w, &[old.1]);
    // the head: 31 posts later, the window holds other roots and, newest, `new`'s
    let ring: std::collections::HashMap<String, W> = (3..=32u64)
        .map(|i| {
            (
                crate::text::hex(&post(i).0),
                if i == 32 { new.1 } else { small(100 + i as u8) },
            )
        })
        .chain([(crate::text::hex(&pin_slot("aspSeq")), post(32).1)])
        .collect();
    head_words(&w.c, ring.clone());
    hand(&mut w, 1 << 20, &[&old.0, &new.0]);
    let kept = |all: &BTreeSet<Name>, r: W| {
        all.iter()
            .any(|n| matches!(n, Name::AspList { root, .. } if *root == r))
    };
    let state = |n: &ZetherAnonNotes| n.notes.iter().find(|n| n.root == root).unwrap().state;
    let got = w.scan().await;
    assert!(got.asp_refused.is_empty(), "{:?}", got.asp_refused);
    assert_eq!(
        state(&got),
        S::LockedForAnotherOwner,
        "the final window alone"
    );
    let all = w.names().await;
    assert!(kept(&all, new.1) && kept(&all, old.1));
    // the root out of the head's window, never in the final one: dropped
    let mut later = ring;
    later.insert(crate::text::hex(&post(32).0), small(200));
    head_words(&w.c, later);
    w.r.asp = None;
    advance(&w.c, 2);
    let got = w.scan().await;
    assert_eq!(state(&got), S::LockedForAnotherOwner);
    let all = w.names().await;
    assert!(!kept(&all, new.1) && kept(&all, old.1), "left both windows");
    // the control
    restart(&mut w, &[old.1, new.1]);
    hand(&mut w, 1 << 20, &[&old.0, &new.0]);
    assert_eq!(state(&w.scan().await), S::Spendable);
}
