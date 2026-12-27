// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 12: the dedications (ZAP-0087, ZAP-0077's dedication row) over the fixture seed of the store's
//! tests, the registry's facts supplied. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool::spend;
use crate::confidential::pool_receive::tests::code;
use crate::confidential::pool_store::by_id::shelf;
use crate::confidential::pool_store::tests::{pool_of, with_seed, Recording};
use crate::confidential::pool_store::Scope;
use std::sync::Arc;

const A: W = [0xa1; 32];
const B: W = [0xb2; 32];
const T: [u8; 20] = [0x11; 20];
const U: [u8; 20] = [0x22; 20];

fn e(chain: &W, token: &[u8; 20], version: u64) -> ZetherAnonDedication {
    ZetherAnonDedication {
        chain_uid: hex(chain),
        token: hex(token),
        version,
    }
}

fn on(chains: &[(W, &[u64])]) -> BTreeMap<W, Listed> {
    chains
        .iter()
        .map(|(c, v)| {
            let l = Listed {
                versions: v.to_vec(),
                points: BTreeMap::new(),
            };
            (*c, l)
        })
        .collect()
}

/// `f` within a minute, else a failure that names `what`: a store with one lock for every name (`MemoryStore`) stops a caller
/// that takes a second one while it holds the first.
async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    let limit = std::time::Duration::from_secs(60);
    match tokio::time::timeout(limit, f).await {
        Ok(x) => x,
        Err(_) => panic!("{what}: no answer, a lock taken twice"),
    }
}

/// Two confirmations at once both stay, and neither waits for a lock the other
/// or it itself holds.
#[tokio::test(flavor = "multi_thread")]
async fn two_confirmations_at_once_both_stay() {
    let (ua, uid, token) = pool_of();
    let listed = on(&[(uid, &[1, 2, 5])]);
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let (_set, h) = spend(&sdk, &seed, ua, uid, token).unwrap();
    let at = shelf(&sdk, &seed, &Scope::Ua { ua }).await;
    // each names its own version alone, so neither confirms the other's as shared
    let (l2, l5) = (on(&[(uid, &[2])]), on(&[(uid, &[5])]));
    let (e2, e5) = ([e(&uid, &token, 2)], [e(&uid, &U, 5)]);
    let both = async {
        let a = confirm(&at, &h, &e2, &l2);
        let b = confirm(&at, &h, &e5, &l5);
        tokio::join!(a, b)
    };
    let (a, b) = within("two confirmations at once", both).await;
    a.unwrap();
    b.unwrap();
    let kept = held(&at, &h).await.unwrap();
    kept.may_issue(&uid, &token, 2).unwrap();
    kept.may_issue(&uid, &U, 5).unwrap();
    assert_eq!(kept.uses(&uid, &listed[&uid]).len(), 3);
}

/// Kept sealed and read back after a reopen; another device of the seed holds nothing until its own confirmation; two
/// confirmations keep both; an empty list is an answer.
#[tokio::test(flavor = "multi_thread")]
async fn dedications_confirmed_and_kept() {
    let (ua, uid, token) = pool_of();
    let listed = on(&[(uid, &[1, 2])]);
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let (_set, h) = spend(&sdk, &seed, ua, uid, token).unwrap();
    let at = shelf(&sdk, &seed, &Scope::Ua { ua }).await;
    // restored from the seed: no request before the confirmation, none sent to the store
    let before = held(&at, &h).await.unwrap();
    for v in [1, 2] {
        let r = before.may_issue(&uid, &token, v);
        assert_eq!(
            code(r),
            "KemDedicationsUnconfirmed",
            "before the confirmation"
        );
    }
    let third = [e(&uid, &token, 3)];
    let bad = within("a refused list", confirm(&at, &h, &third, &listed));
    assert_eq!(code(bad.await), "Argument");
    assert_eq!(held(&at, &h).await.unwrap(), Held::default());
    let first = [e(&uid, &token, 2)];
    let got = within("a confirmation", confirm(&at, &h, &first, &listed));
    let got = got.await.unwrap();
    assert_eq!(held(&at, &h).await.unwrap(), got, "kept");
    got.may_issue(&uid, &token, 2).unwrap();
    // a further version, confirmed beside the first; not the token of the first in clear in the store
    let more = on(&[(uid, &[1, 2, 5])]);
    let two = confirm(&at, &h, &[e(&uid, &U, 5)], &more).await.unwrap();
    two.may_issue(&uid, &token, 2).unwrap();
    two.may_issue(&uid, &U, 5).unwrap();
    // a token with no version of its own: `U` is refused under 2 for its 5 alone
    let r = two.may_issue(&uid, &T, 2);
    assert_eq!(code(r), "KemVersionDedicated", "the first entry kept");
    assert!(!store.holds_in_clear(&U), "the list sealed");
    // an empty list on another device of the seed
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let (_set, h) = spend(&sdk, &seed, ua, uid, token).unwrap();
    let at = shelf(&sdk, &seed, &Scope::Ua { ua }).await;
    assert_eq!(held(&at, &h).await.unwrap(), Held::default());
    let none = confirm(&at, &h, &[], &listed).await.unwrap();
    for v in [1, 2] {
        none.may_issue(&uid, &token, v).unwrap();
    }
    assert_eq!(
        none.uses(&uid, &listed[&uid]),
        [
            is(1, ZetherAnonVersionUse::Shared),
            is(2, ZetherAnonVersionUse::Shared)
        ]
    );
}

/// ZAP-0077's `Argument` cases, each beside a list accepted; nothing of a refused list kept.
#[test]
fn dedication_lists_refused() {
    let listed = on(&[(A, &[1, 2, 3]), (B, &[2, 4])]);
    let held = Held::default().confirm(&[e(&A, &T, 2)], &listed).unwrap();
    let ok: [&[ZetherAnonDedication]; 5] = [
        &[],
        &[e(&A, &T, 2)],
        // one token on each of two chains under one version: its explicit choice
        &[e(&A, &T, 2), e(&B, &T, 2)],
        &[e(&B, &T, 4)],
        &[e(&A, &T, 2), e(&A, &T, 2)],
    ];
    for (i, l) in ok.iter().enumerate() {
        assert!(held.confirm(l, &listed).is_ok(), "accepted {i}");
        assert!(
            confirm_view(&held, l, &listed, None).is_ok(),
            "accepted {i}"
        );
    }
    let twice = held.confirm(ok[4], &listed).unwrap();
    assert_eq!(twice, held, "an entry held already is kept once");
    let many = vec![e(&A, &T, 2); POOL_DEDICATIONS_MAX + 1];
    assert!(held.confirm(&many[1..], &listed).is_ok(), "1,024 entries");
    let mut short = e(&A, &T, 2);
    short.token.pop();
    let bad: [(&str, &[ZetherAnonDedication]); 8] = [
        ("an unlisted version", &[e(&A, &U, 4)]),
        ("a chain with no list read", &[e(&[9; 32], &U, 1)]),
        ("the held token under another version", &[e(&A, &T, 3)]),
        ("the held version for another token", &[e(&A, &U, 2)]),
        ("two versions of one token", &[e(&B, &T, 2), e(&B, &T, 4)]),
        ("one version of two tokens", &[e(&B, &T, 4), e(&B, &U, 4)]),
        ("1,025 entries", &many),
        ("a token of 19 and a half bytes", &[short]),
    ];
    for (what, l) in bad {
        assert_eq!(code(held.confirm(l, &listed)), "Argument", "{what}");
        assert_eq!(
            code(confirm_view(&held, l, &listed, None)),
            "Argument",
            "{what}"
        );
    }
    // a handle of one version names no other
    let none = Held::default();
    assert!(confirm_view(&none, &[e(&A, &T, 2)], &listed, Some(2)).is_ok());
    let r = confirm_view(&none, &[e(&A, &T, 3)], &listed, Some(2));
    assert_eq!(
        code(r),
        "Argument",
        "another version on a per-version handle"
    );
}

/// The refusals of an issuance: `KemVersionDedicated` in both directions and across chains, `KemDedicationsUnconfirmed` for
/// a version first seen since, lifted by its own confirmation; a version confirmed as shared is not dedicated afterwards.
#[test]
fn dedication_decides_the_issuance() {
    let listed = on(&[(A, &[1, 2]), (B, &[1, 2])]);
    let h = Held::default().confirm(&[e(&A, &T, 2)], &listed).unwrap();
    h.may_issue(&A, &T, 2).unwrap();
    h.may_issue(&A, &U, 1).unwrap();
    for (what, chain, token, v) in [
        ("the token under a shared version", &A, &T, 1),
        ("another token under its version", &A, &U, 2),
        ("another chain under its version", &B, &T, 2),
    ] {
        let r = h.may_issue(chain, token, v);
        assert_eq!(code(r), "KemVersionDedicated", "{what}");
    }
    // a version known by this wallet's own publication, the list never confirmed: the token may have one elsewhere
    let published = Held {
        known: [1].into(),
        ..Held::default()
    };
    let r = published.may_issue(&A, &U, 1);
    assert_eq!(code(r), "KemDedicationsUnconfirmed", "known, not confirmed");
    // the same token on another chain, by the user's choice
    let both = h.confirm(&[e(&B, &T, 2)], &listed).unwrap();
    both.may_issue(&B, &T, 2).unwrap();
    both.may_issue(&A, &T, 2).unwrap();
    assert_eq!(code(both.may_issue(&B, &U, 2)), "KemVersionDedicated");
    // version 7 seen since
    let later = on(&[(A, &[1, 2, 7])]);
    assert_eq!(code(h.may_issue(&A, &U, 7)), "KemDedicationsUnconfirmed");
    h.may_issue(&A, &U, 1).unwrap();
    use ZetherAnonVersionUse as Use;
    let dedicated = |token: &[u8; 20], point, earlier: &[u64]| Use::Dedicated {
        token: hex(token),
        point,
        earlier: earlier.to_vec(),
    };
    assert_eq!(
        h.uses(&A, &later[&A]),
        [
            is(1, Use::Shared),
            is(2, dedicated(&T, None, &[1])),
            is(7, Use::Unconfirmed)
        ]
    );
    assert_eq!(h.uses(&B, &listed[&B])[1], is(2, Use::DedicatedElsewhere));
    let seen = h.confirm(&[e(&A, &U, 7)], &later).unwrap();
    seen.may_issue(&A, &U, 7).unwrap();
    assert_eq!(code(seen.may_issue(&A, &U, 1)), "KemVersionDedicated");
    // version 1 is confirmed as shared: an entry for it later is not added
    let same = h.confirm(&[e(&A, &U, 1)], &listed).unwrap();
    assert_eq!(same.uses(&A, &listed[&A])[0], is(1, Use::Shared));
    same.may_issue(&A, &[0x33; 20], 1).unwrap();
}

/// The dedication point is display data: named where the logs are served, absent where they are not, the issuance the same;
/// the earlier versions are the shared ones listed before.
#[test]
fn dedication_point_is_display_data() {
    let bare = on(&[(A, &[3, 1, 2, 4])]);
    let mut logged = bare.clone();
    logged.get_mut(&A).unwrap().points = [(2, 900), (1, 800)].into();
    let list = [e(&A, &T, 2), e(&A, &U, 3)];
    let with = Held::default().confirm(&list, &logged).unwrap();
    let without = Held::default().confirm(&list, &bare).unwrap();
    for (h, l, point) in [(&with, &logged, Some(900)), (&without, &bare, None)] {
        assert_eq!(
            h.uses(&A, &l[&A])[2],
            is(
                2,
                ZetherAnonVersionUse::Dedicated {
                    token: hex(&T),
                    point,
                    earlier: vec![1]
                }
            )
        );
    }
    for (token, v) in [
        (T, 1),
        (T, 2),
        (U, 2),
        (U, 3),
        ([0x33; 20], 1),
        ([0x33; 20], 3),
    ] {
        let r = |h: &Held| h.may_issue(&A, &token, v).map_err(|e| e.code());
        assert_eq!(r(&with), r(&without), "{v}");
    }
}

/// The payment notice follows the published count and the signed requests: a pending one at count zero is no published
/// request, and is pending until the count passes its `seq`.
#[test]
fn payment_notice_follows_the_count() {
    let n = |published, pending| ZetherAnonPaymentNotice { published, pending };
    for (what, count, latest, signed, want) in [
        ("nothing", 0, None, &[][..], n(None, false)),
        ("signed, not landed", 0, None, &[0][..], n(None, true)),
        ("landed", 1, Some(4), &[0][..], n(Some(4), false)),
        (
            "republication signed",
            1,
            Some(4),
            &[0, 1][..],
            n(Some(4), true),
        ),
        (
            "the republication landed",
            2,
            Some(6),
            &[1][..],
            n(Some(6), false),
        ),
    ] {
        assert_eq!(payment_notice(count, latest, signed), want, "{what}");
    }
}

/// ZAP-0078: a version this wallet dedicates keeps the shared ones its chain listed before it, each chain its own; one
/// dedicated already is no shared one.
#[test]
fn dedicated_version_keeps_the_earlier_shared_ones() {
    let held = Held::default()
        .confirm(&[e(&A, &U, 2)], &on(&[(A, &[1, 2, 3])]))
        .unwrap();
    let orders = BTreeMap::from([(A, vec![1, 2, 3]), (B, vec![3])]);
    let pairs = [(A, T), (B, U)];
    let got = held.dedicate(7, &pairs, false, &orders).unwrap();
    for (chain, listed, want) in [(A, &[1, 2, 3, 7][..], vec![1, 3]), (B, &[3, 7], vec![3])] {
        let uses = got.uses(&chain, &on(&[(chain, listed)])[&chain]);
        let Some(ZetherAnonVersion {
            version: 7,
            used: ZetherAnonVersionUse::Dedicated { earlier, .. },
        }) = uses.last()
        else {
            panic!("{uses:?}");
        };
        assert_eq!(*earlier, want);
    }
}

fn is(version: u64, used: ZetherAnonVersionUse) -> ZetherAnonVersion {
    ZetherAnonVersion { version, used }
}

/// A version and what it is for are shown under their names, never as a pair by position.
#[test]
fn a_version_is_shown_by_named_fields() {
    let held = Held::default()
        .confirm(&[e(&A, &T, 2)], &on(&[(A, &[1, 2])]))
        .unwrap();
    let shown = serde_json::to_value(held.uses(&A, &on(&[(A, &[1, 2])])[&A])).unwrap();
    let dedicated = json!({"token": hex(&T), "point": null, "earlier": [1]});
    assert_eq!(
        shown,
        json!([{"version": 1, "used": "Shared"}, {"version": 2, "used": {"Dedicated": dedicated}}])
    );
}
