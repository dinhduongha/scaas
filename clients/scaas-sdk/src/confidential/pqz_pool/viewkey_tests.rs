// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 16's rules: the tier gate, an export's gate and its bytes against `viewkeys.json`, an import's checks,
//! displays and carried list. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::door::Restricted;
use super::super::fixture::{row, spend, vectors, view, wallet, watched, CHAIN, TOKEN};
use super::super::request::Dedicated;
use super::*;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
/// Version 1 known, nothing dedicated.
fn known() -> Kept {
    let d = Dedications::first().publish(1, None, false).unwrap();
    Kept::spend(d)
}

#[test]
fn a_view_handle_makes_none_of_the_restricted_calls() {
    use Restricted::*;
    let all = [
        DepositHidden,
        DepositComplete,
        RequestAuth,
        RequestReview,
        PayoutReview,
        DepositPublic,
        Withdraw,
        Ragequit,
        RagequitProve,
        RagequitSign,
        ResendOpening,
        PublishKem,
        PublishRequest,
        CustodyAttest,
        LinkProof,
    ];
    for c in all {
        assert_eq!(code(Tier::Spend.may(c)), "ok");
        for t in [Tier::Full, Tier::Incoming, Tier::Version(1)] {
            assert_eq!(code(t.may(c)), "AnonTierRefused", "{t:?} {c:?}");
        }
    }
}

#[test]
fn an_export_is_always_strictly_below_its_handle() {
    let forms = [Tier::Spend, Tier::Full, Tier::Incoming, Tier::Version(1)];
    for (t, want) in [
        (Tier::Spend, [false, true, true, true]),
        (Tier::Full, [false, false, true, true]),
        (Tier::Incoming, [false, false, false, true]),
        (Tier::Version(1), [false, false, false, false]),
    ] {
        for (f, ok) in forms.iter().zip(want) {
            assert_eq!(t.may_export(*f).is_ok(), ok, "{t:?} {f:?}");
        }
    }
    // before the check and the read of the list
    let mut k = known();
    k.tier = Tier::Incoming;
    k.check = Some(([1; 32], false));
    assert_eq!(code(export(&k, Tier::Full, None)), "AnonTierRefused");
    assert_eq!(
        code(export(&k, Tier::Version(1), None)),
        "ViewKeyCheckUnconfirmed"
    );
}

#[test]
fn an_export_waits_for_the_list_and_every_listed_version() {
    let k = known();
    for f in [Tier::Full, Tier::Incoming] {
        assert_eq!(code(export(&k, f, Some(&[1]))), "ok");
        assert_eq!(
            code(export(&k, f, Some(&[1, 2]))),
            "KemDedicationsUnconfirmed"
        );
        assert_eq!(code(export(&k, f, None)), "KemDedicationsUnconfirmed");
    }
    assert!(!reads_versions(Tier::Version(1)) && reads_versions(Tier::Full));
    assert_eq!(code(export(&k, Tier::Version(1), None)), "ok");
    let restored = Kept::spend(Dedications::default());
    assert_eq!(
        code(export(&restored, Tier::Version(1), None)),
        "KemDedicationsUnconfirmed"
    );
    // the publish notice, from the store alone: never a refusal
    assert_eq!(
        export(&k, Tier::Full, Some(&[1])).unwrap().lines,
        [PUBLISH_CONDITION]
    );
    // one version's key issues by its own entries, whenever it was exported
    let one = export(&k, Tier::Version(1), None).unwrap().lines;
    assert_eq!(one, [PUBLISH_CONDITION_VERSION]);
    assert!(!PUBLISH_CONDITION_VERSION.contains("until a new export"));
    let fresh = Kept::spend(Dedications::first());
    let e = export(&fresh, Tier::Full, Some(&[])).unwrap();
    assert_eq!(e.lines, [PUBLISH_CONDITION, NONE_REGISTERED]);
}

#[test]
fn the_bytes_are_the_vectors_and_leave_on_confirmed_terms_alone() {
    let v = vectors("pqz-pool/viewkeys.json");
    let h = spend();
    for (name, form) in [
        ("full/default", Tier::Full),
        ("shared/default", Tier::Incoming),
        ("version/1", Tier::Version(1)),
    ] {
        let r = row(&v["viewKeys"], name);
        let e = export(&known(), form, Some(&[1])).unwrap();
        let t = e.terms(&h).unwrap();
        assert_eq!(t["check"], r["check"], "{name}");
        assert!(t.get("bytes").is_none());
        assert_eq!(
            hex(&e.bytes(&h, &t).unwrap()),
            r["bytes"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(code(e.bytes(&h, &Value::Null)), "Argument");
        let mut other = t.clone();
        other["check"] = hex(&[9; 32]).into();
        assert_eq!(code(e.bytes(&h, &other)), "PolicyRefused");
    }
}

#[test]
fn an_import_carries_its_exporters_list_and_shows_each_version() {
    let all = watched().1;
    let (_, kept, shown) = view("shared/default", &all[..1]);
    assert_eq!(
        (kept.tier, kept.dedications.confirmed),
        (Tier::Incoming, true)
    );
    assert_eq!(shown.versions, [(1, VersionUse::Shared)]);
    assert!(!shown.issues_nothing_here);
    assert!(shown.pools.is_empty());
    // a version registered after its export: unconfirmed, and nothing is issued on this chain
    let (_, kept, shown) = view("shared/default", &all);
    assert_eq!(shown.versions[1], (all[1].0, VersionUse::Unconfirmed));
    assert!(shown.issues_nothing_here);
    let on: Vec<u64> = all.iter().map(|r| r.0).collect();
    let g = kept
        .dedications
        .may_issue(kept.tier, &(CHAIN, TOKEN), 1, &on);
    assert_eq!(code(g), "KemDedicationsUnconfirmed");
    // another seed of an `msig` published the second: this key opens nothing sent under it, whatever its bytes know of it
    assert!(shown.outside.is_empty());
    let two_seeds = [all[0], (all[1].0, [9; 32])];
    let (_, _, shown) = view("shared/default", &two_seeds);
    assert_eq!(shown.outside, [all[1].0].into());
    // a per-version key: the pools of its entries, no version list
    let (_, kept, shown) = view("version/258", &all);
    assert_eq!(kept.tier, Tier::Version(258));
    assert!(shown.versions.is_empty());
    assert_eq!(shown.pools.len(), 1);
    let (_, _, shown) = view("version/1", &all);
    assert!(shown.pools.is_empty(), "it watches only");
    // another UA, a registry without the key, reads that did not agree
    let (ua, v) = (watched().0, vectors("pqz-pool/viewkeys.json"));
    let b = crate::text::unhex(
        row(&v["viewKeys"], "shared/default")["bytes"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let w = wallet("pq_kat");
    let go = |ua: &W, r: &[(u64, W)], a| code(import(w, &b, ua, &CHAIN, r, a));
    assert_eq!(go(&ua, &all[..1], true), "ok");
    assert_eq!(go(&[1; 32], &all[..1], true), "Argument");
    assert_eq!(go(&ua, &[(1, [1; 32])], true), "Argument");
    assert_ne!(go(&ua, &all[..1], false), "ok");
    assert!(before_import(&ua).contains(&hex(&ua)));
}

#[test]
fn an_imported_handle_exports_nothing_until_its_check_was_compared() {
    let (h, mut kept, shown) = view("full/default", &watched().1[..1]);
    assert_eq!(
        code(export(&kept, Tier::Incoming, Some(&[1]))),
        "ViewKeyCheckUnconfirmed"
    );
    assert_eq!(code(kept.confirm_check(&[1; 32])), "Argument");
    assert_eq!(code(kept.compared()), "ViewKeyCheckUnconfirmed");
    let v: W = crate::text::unhex(&shown.check)
        .unwrap()
        .try_into()
        .unwrap();
    kept.confirm_check(&v).unwrap();
    // the full handle's shared key is the spend handle's, byte for byte
    let e = export(&kept, Tier::Incoming, Some(&[1])).unwrap();
    let t = e.terms(&h).unwrap();
    let want = vectors("pqz-pool/viewkeys.json");
    let want = row(&want["viewKeys"], "shared/default")["bytes"].clone();
    assert_eq!(hex(&e.bytes(&h, &t).unwrap()), want.as_str().unwrap());
    // a version its exporter did not know: a confirm call here changes nothing
    let on = std::collections::BTreeMap::from([(CHAIN, vec![1, 2])]);
    let one = [Dedicated {
        pool: (CHAIN, TOKEN),
        version: 2,
    }];
    kept.dedications = kept.dedications.confirm(kept.tier, &one, &on).unwrap();
    assert_eq!(
        code(export(&kept, Tier::Incoming, Some(&[1, 2]))),
        "KemDedicationsUnconfirmed"
    );
    // the wallet's own handle has nothing to compare
    assert_eq!(code(known().compared()), "ok");
    assert_eq!(code(known().confirm_check(&v)), "Argument");
}
