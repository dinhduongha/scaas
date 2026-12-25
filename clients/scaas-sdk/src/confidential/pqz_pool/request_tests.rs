// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 13, 14 and 15's rules: every refusal beside its accepted twin, one change at a time. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::fixture::{
    arr, row, spend, token, vectors, view, wallet, watched, CHAIN, SET, TOKEN,
};
use super::*;

const A: Pool = (CHAIN, TOKEN);
const B: Pool = (CHAIN, [0x22; 20]);
const FAR: Pool = ([8; 32], TOKEN);

fn d(pool: Pool, version: u64) -> Dedicated {
    Dedicated { pool, version }
}
fn listed(v: &[u64]) -> BTreeMap<W, Vec<u64>> {
    BTreeMap::from([(CHAIN, v.to_vec()), ([8; 32], v.to_vec())])
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

#[test]
fn a_confirmation_adds_once_and_never_contradicts() {
    let restored = Dedications::default();
    let ok = restored
        .confirm(Tier::Spend, &[d(A, 2)], &listed(&[1, 2, 3]))
        .unwrap();
    assert_eq!(ok.what(2), VersionUse::Dedicated(A));
    assert_eq!(
        (ok.what(1), ok.what(3)),
        (VersionUse::Shared, VersionUse::Shared)
    );
    assert_eq!(ok.what(4), VersionUse::Unconfirmed);
    // the empty list is a confirmation too
    assert!(
        restored
            .confirm(Tier::Spend, &[], &listed(&[1]))
            .unwrap()
            .confirmed
    );
    // a version confirmed as shared stays shared, and a held entry repeated is no second one
    let again = ok
        .confirm(Tier::Spend, &[d(A, 2), d(B, 3)], &listed(&[1, 2, 3]))
        .unwrap();
    assert_eq!(
        (again.what(3), again.entries.len()),
        (VersionUse::Shared, 1)
    );
    let refused = |held: &Dedications, l: &[Dedicated]| {
        assert_eq!(
            code(held.confirm(Tier::Spend, l, &listed(&[1, 2, 3]))),
            "Argument",
            "{l:?}"
        );
    };
    refused(&restored, &[d(A, 9)]);
    refused(&restored, &[d(([9; 32], TOKEN), 2)]);
    refused(&restored, &[d(A, 2), d(A, 3)]);
    refused(&restored, &[d(A, 2), d(B, 2)]);
    // over all chains together: the same address on another chain is another pool
    refused(&restored, &[d(A, 2), d(FAR, 2)]);
    refused(&ok, &[d(A, 3)]);
    refused(&ok, &[d(B, 2)]);
    let many = |n: u64| {
        let l: Vec<_> = (1..=n)
            .map(|v| {
                let mut t = [0; 20];
                t[12..].copy_from_slice(&v.to_be_bytes());
                d((CHAIN, t), v)
            })
            .collect();
        let on: Vec<u64> = (1..=n).collect();
        code(restored.confirm(Tier::Spend, &l, &listed(&on)))
    };
    assert_eq!((many(1_024), many(1_025)), ("ok", "Argument"));
}

#[test]
fn a_view_handle_keeps_no_confirmation() {
    let held = Dedications::default();
    for t in [Tier::Full, Tier::Incoming, Tier::Version(2)] {
        assert_eq!(held.confirm(t, &[d(A, 2)], &listed(&[1, 2])).unwrap(), held);
    }
    assert_eq!(
        code(held.confirm(Tier::Version(3), &[d(A, 2)], &listed(&[1, 2, 3]))),
        "Argument"
    );
}

#[test]
fn a_used_version_is_dedicated_only_to_what_it_already_is() {
    let own = Dedications::of_new_seed();
    let one = own.publish(2, Some(A), false).unwrap();
    // the same call again, landed or not
    assert_eq!(one.publish(2, Some(A), true).unwrap(), one);
    // for another chain's registry too: the same key, the same dedication
    assert_eq!(code(one.publish(2, Some(FAR), true)), "KemVersionDedicated");
    for (v, pool, used) in [
        (2, Some(B), false),
        (3, Some(A), false),
        (3, Some(B), true),
        (1, Some(B), false),
        (2, None, true),
    ] {
        assert_eq!(
            code(one.publish(v, pool, used)),
            "KemVersionDedicated",
            "{v} {used}"
        );
    }
    assert_eq!(code(one.publish(3, Some(B), false)), "ok");
    assert_eq!(
        one.publish(1, None, true).unwrap().what(1),
        VersionUse::Shared
    );
}

#[test]
fn the_issue_gate_of_each_tier() {
    let mut own = Dedications::of_new_seed().publish(1, None, false).unwrap();
    own = own.publish(2, Some(A), false).unwrap();
    let gate = |d: &Dedications, t, p: Pool, v, l: &[u64]| code(d.may_issue(t, &p, v, l));
    assert_eq!(gate(&own, Tier::Spend, A, 2, &[1, 2, 9]), "ok");
    assert_eq!(gate(&own, Tier::Spend, B, 1, &[1, 2]), "ok");
    assert_eq!(
        gate(&own, Tier::Spend, B, 2, &[1, 2]),
        "KemVersionDedicated"
    );
    assert_eq!(
        gate(&own, Tier::Spend, A, 1, &[1, 2]),
        "KemVersionDedicated"
    );
    assert_eq!(
        gate(&own, Tier::Spend, FAR, 2, &[1, 2]),
        "KemVersionDedicated"
    );
    assert_eq!(
        gate(&own, Tier::Spend, B, 9, &[9]),
        "KemDedicationsUnconfirmed"
    );
    assert_eq!(
        gate(&Dedications::default(), Tier::Spend, A, 1, &[1]),
        "KemDedicationsUnconfirmed"
    );
    // a restored store that published one itself: the versions of before are still unknown to it
    let restored = Dedications::default().publish(7, Some(A), false).unwrap();
    assert_eq!(
        gate(&restored, Tier::Spend, A, 7, &[7]),
        "KemDedicationsUnconfirmed"
    );
    // a view handle that covers every version: one the chain lists and it does not know refuses every pool there
    for t in [Tier::Full, Tier::Incoming] {
        assert_eq!(gate(&own, t, B, 1, &[1, 2]), "ok");
        assert_eq!(gate(&own, t, B, 1, &[1, 2, 3]), "KemDedicationsUnconfirmed");
        assert_eq!(gate(&own, t, B, 2, &[1, 2]), "KemVersionDedicated");
    }
    // one version's key: from its entries alone
    let mut one = Dedications::of_new_seed();
    one.entries.push(d(A, 2));
    assert_eq!(code(one.before_reads(Tier::Version(2), &A, 2)), "ok");
    assert_eq!(gate(&one, Tier::Version(2), A, 2, &[7, 8]), "ok");
    assert_eq!(
        code(one.before_reads(Tier::Version(2), &B, 2)),
        "KemVersionDedicated"
    );
    assert_eq!(
        code(one.before_reads(Tier::Version(2), &A, 1)),
        "KemVersionDedicated"
    );
    assert_eq!(
        code(Dedications::default().before_reads(Tier::Version(2), &A, 2)),
        "KemVersionDedicated"
    );
}

#[test]
fn the_next_address_number_passes_every_one_seen() {
    assert_eq!(next_k(1, []).unwrap(), 1);
    assert_eq!(next_k(1, [(1, 4), (2, 90), (1, 3)]).unwrap(), 5);
    assert_eq!(code(next_k(1, [(1, u32::MAX)])), "Argument");
}

fn issue_read(v: u64) -> IssueRead {
    let r = watched().1;
    IssueRead {
        kem_pk_hash: r.iter().find(|(n, _)| *n == v).unwrap().1,
        record: None,
        reads_agreed: true,
    }
}

#[test]
fn a_request_is_issued_under_the_registered_key_and_the_current_bundle() {
    let want = vectors(&format!("pqz-pool/{SET}/requests.json"));
    let f = |n: &str| row(&want["requests"], n)["fields"].clone();
    let (h, t) = (spend(), token());
    let ok = issue(&h, &t, 1, 1, &issue_read(1), None).unwrap();
    assert_eq!(ok, f("genuine/note-only"));
    // a view handle issues the same
    for n in ["full/default", "shared/default"] {
        let v = view(n, &watched().1[..1]).0;
        assert_eq!(issue(&v, &t, 1, 1, &issue_read(1), None).unwrap(), ok);
    }
    // the registered key of the version is another seed's
    let mut r = issue_read(1);
    r.kem_pk_hash[0] ^= 1;
    assert_eq!(code(issue(&h, &t, 1, 1, &r, None)), "KemKeyNotOwn");
    let mut r = issue_read(1);
    r.reads_agreed = false;
    assert_ne!(code(issue(&h, &t, 1, 1, &r, None)), "ok");

    let with = f("genuine/hidden-payout");
    let b = &with["bundle"];
    let rec = KeyRecord {
        scope: 2,
        version: 1,
        pqz_key_hash: arr(&b["pqzKeyHash"]),
        open_kem_hash: arr(&b["openKemHash"]),
    };
    let at = |record| IssueRead {
        record,
        ..issue_read(1)
    };
    assert_eq!(issue(&h, &t, 1, 1, &at(Some(rec)), Some(b)).unwrap(), with);
    assert_eq!(code(issue(&h, &t, 1, 1, &at(None), Some(b))), "Argument");
    for bad in [
        KeyRecord { version: 2, ..rec },
        KeyRecord { scope: 3, ..rec },
        KeyRecord {
            pqz_key_hash: [1; 32],
            ..rec
        },
        KeyRecord {
            open_kem_hash: [1; 32],
            ..rec
        },
        KeyRecord {
            open_kem_hash: [0; 32],
            ..rec
        },
    ] {
        let r = issue(&h, &t, 1, 1, &at(Some(bad)), Some(b));
        assert_eq!(code(r), "PayoutBundleNotCurrent", "{bad:?}");
    }
    let mut bare = b.clone();
    let o = bare.as_object_mut().unwrap();
    o.remove("openKem");
    o.remove("openKemHash");
    assert_eq!(
        code(issue(&h, &t, 1, 1, &at(Some(rec)), Some(&bare))),
        "PayoutBundleNotCurrent"
    );
}

#[test]
fn a_published_request_is_signed_by_its_own_ua_at_the_count() {
    let (w, t) = (wallet("pq_kat"), token());
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = scaas_ua::derive_ua(0x0108, &key.key_data(), false).unwrap();
    let own = w.pqz_pool_spend(ua).unwrap();
    let r = IssueRead {
        kem_pk_hash: own.payment_kem_key(1).unwrap().kem_pk_hash(),
        ..issue_read(1)
    };
    let h = Handle::Spend(own);
    let request = issue(&h, &t, 1, 1, &r, None).unwrap();
    let p = Publish {
        ua: &ua,
        token: &t,
        request: &request,
        version: 1,
        k: 1,
        count: 4,
        kem_pk_hash: r.kem_pk_hash,
        unnamed_key: false,
        reads_agreed: true,
    };
    let (rec, sig) = sign_published(&h, Tier::Spend, &key, &p).unwrap();
    assert_eq!(
        (rec["seq"].clone(), rec["kemPkHash"].clone()),
        (json!(4), json!(hex(&r.kem_pk_hash)))
    );
    assert!(sig.len() > 2);
    // the user's option: the key's word left zero
    let bare = Publish {
        unnamed_key: true,
        ..p
    };
    let (rec, _) = sign_published(&h, Tier::Spend, &key, &bare).unwrap();
    assert_eq!(rec["kemPkHash"], json!(hex(&[0; 32])));
    // nothing is signed: a view tier, a registered key that is not this seed's, reads that did not agree, another address
    assert_eq!(
        code(sign_published(&h, Tier::Full, &key, &p)),
        "AnonTierRefused"
    );
    let bad = Publish {
        kem_pk_hash: [3; 32],
        ..p
    };
    assert_eq!(
        code(sign_published(&h, Tier::Spend, &key, &bad)),
        "KemKeyNotOwn"
    );
    let bad = Publish {
        reads_agreed: false,
        ..p
    };
    assert_ne!(code(sign_published(&h, Tier::Spend, &key, &bad)), "ok");
    let bad = Publish { k: 2, ..p };
    assert_ne!(code(sign_published(&h, Tier::Spend, &key, &bad)), "ok");
}

#[test]
fn the_notice_names_the_published_version_and_a_request_that_may_still_land() {
    let n = |published, pending| Notice { published, pending };
    assert_eq!(notice(0, None, &[]), n(None, false));
    assert_eq!(notice(0, Some(1), &[0]), n(None, true));
    assert_eq!(notice(3, Some(2), &[2]), n(Some(2), false));
    assert_eq!(notice(3, Some(2), &[2, 3]), n(Some(2), true));
}

#[test]
fn a_first_receive_owes_only_the_versions_not_held() {
    use Step::{Kem, Request};
    let d = Dedications::of_new_seed();
    let s = |held: &'static [u64], v, r| steps(&d, v, |x| held.contains(&x), r).unwrap();
    assert_eq!(s(&[], 1, true), [Kem(1), Request(1)]);
    assert_eq!(s(&[1], 1, true), [Request(1)]);
    assert_eq!(s(&[1], 1, false), []);
    assert_eq!(s(&[], 2, true), [Kem(1), Kem(2), Request(2)]);
    // a dedicated version published first does not stand for version 1
    assert_eq!(s(&[2], 2, true), [Kem(1), Request(2)]);
    let mut own = d.clone();
    own.entries.push(Dedicated {
        pool: A,
        version: 1,
    });
    assert_eq!(code(steps(&own, 2, |_| false, true)), "KemVersionDedicated");
    assert_eq!(code(steps(&own, 1, |_| true, true)), "ok");
}
