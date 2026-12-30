// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 16: view keys over the fake chain of the receive calls' tests. Every refusal beside its
//! control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_read::tests::{forget, log, publish};
use crate::confidential::pool_receive::tests::{code, R};
use crate::confidential::Confidential;

fn scope(t: &R, tier: ZetherAnonTier, version: Option<u64>) -> ZetherAnonViewScope {
    ZetherAnonViewScope {
        seed: t.seed.clone(),
        ua: hex(&t.ua),
        chain: "local".into(),
        token: t.token.clone(),
        tier,
        version,
    }
}

type Key = Arc<ZetherAnonViewKey>;

/// The key `s` exported (by the spend handle, or by `from`) and imported again, its check confirmed when `compared`.
async fn carried(
    api: &Confidential,
    s: ZetherAnonViewScope,
    from: Option<Key>,
    compared: bool,
) -> Result<Key, SdkError> {
    let t = api
        .zether_anon_view_key_terms(s.clone(), from.clone())
        .await?;
    let b = api
        .zether_anon_view_key_export(s.clone(), from, t.check.clone())
        .await?;
    let k = api.zether_anon_view_key_import(b, s, true).await?;
    assert_eq!(k.shown().check, t.check, "both devices show one value");
    assert_eq!(k.shown().issues, t.issues);
    if compared {
        api.zether_anon_view_key_check_confirm(k.clone(), t.check)?;
    }
    Ok(k)
}

async fn ask(api: &Confidential, k: &Key, v: u64) -> &'static str {
    code(
        api.zether_anon_view_request(k.clone(), v, None, false)
            .await,
    )
}

const FULL: ZetherAnonTier = ZetherAnonTier::Full;
const IN: ZetherAnonTier = ZetherAnonTier::Incoming;

/// ZAP-0077's last row by tier: what each handle exports, and what is refused as above it; the spend handle's exports are the
/// controls. No byte leaves without the confirmed `check`.
#[tokio::test(flavor = "multi_thread")]
async fn view_handle_call_table() {
    let t = R::new().await;
    let api = t.api();
    // no version of this seed registered: nothing to export
    let r = api.zether_anon_view_key_terms(scope(&t, FULL, None), None);
    assert_eq!(code(r.await), "KemKeyNotOwn");
    t.lists(&t.c, &[1, 7]);
    let r = api.zether_anon_view_key_terms(scope(&t, FULL, None), None);
    assert_eq!(code(r.await), "KemDedicationsUnconfirmed");
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    let r = api.zether_anon_view_key_export(scope(&t, FULL, None), None, hex(&[1; 32]));
    assert_eq!(code(r.await), "PolicyRefused", "another check");
    let full = carried(&api, scope(&t, FULL, None), None, true)
        .await
        .unwrap();
    let shared = carried(&api, scope(&t, IN, None), None, true)
        .await
        .unwrap();
    let seven = carried(&api, scope(&t, IN, Some(7)), None, true)
        .await
        .unwrap();
    for (from, to, want) in [
        (&full, (FULL, None), "AnonTierRefused"),
        (&full, (IN, None), "Ok"),
        (&full, (IN, Some(7)), "Ok"),
        (&shared, (FULL, None), "AnonTierRefused"),
        (&shared, (IN, None), "AnonTierRefused"),
        (&shared, (IN, Some(7)), "Ok"),
        (&seven, (FULL, None), "AnonTierRefused"),
        (&seven, (IN, None), "AnonTierRefused"),
        (&seven, (IN, Some(7)), "AnonTierRefused"),
        (&seven, (IN, Some(1)), "AnonTierRefused"),
    ] {
        let r = carried(&api, scope(&t, to.0, to.1), Some((*from).clone()), false).await;
        assert_eq!(code(r), want, "{:?} to {to:?}", from.scope());
    }
    // the scan of each runs, checked or not
    for k in [&full, &shared, &seven] {
        api.zether_anon_view_scan(k.clone()).await.unwrap();
    }
    // the token's own version is 7
    for k in [&full, &shared, &seven] {
        assert_eq!(ask(&api, k, 7).await, "Ok");
        assert_eq!(ask(&api, k, 1).await, "KemVersionDedicated");
    }
    assert!(t.sent(0).await.is_empty());
}

/// ZTX-0004: a version dedicated to a token and published last also opens the envelopes of taxed payments on every other token:
/// the seller is told so where it dedicates it and where it exports its key; a version published after it ends that.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_dedicated_version_notice() {
    let t = R::new().await;
    let api = t.api();
    let notice = |v| {
        let api = api.clone();
        let s = scope(&t, IN, Some(v));
        async move {
            let r = api.zether_anon_view_key_terms(s, None).await;
            r.unwrap().taxed_envelopes
        }
    };
    t.lists(&t.c, &[1, 7]);
    let req = || t.req(1);
    let v = api.zether_anon_dedications_confirm(req(), vec![t.entry(7)]);
    assert_eq!(v.await.unwrap().taxed_envelopes, Some(7));
    assert_eq!((notice(7).await, notice(1).await), (true, false));
    t.lists(&t.c, &[1, 7, 9]);
    let v = api.zether_anon_dedications_confirm(req(), vec![]);
    assert_eq!(v.await.unwrap().taxed_envelopes, None, "9 is shared");
    assert_eq!((notice(7).await, notice(9).await), (false, true));
}

/// ZAP-0087 (verdict Z-1): without the comparison of `check` a handle scans, and neither issues nor exports; another
/// value confirms nothing. The nodes' notice comes before the first read.
#[tokio::test(flavor = "multi_thread")]
async fn unconfirmed_check_issues_nothing() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let s = scope(&t, FULL, None);
    let k = carried(&api, s.clone(), None, false).await.unwrap();
    assert!(k.shown().issues && k.shown().own_seed);
    assert!(k.shown().outside.is_empty());
    // another seed of the same UA (an `msig`'s) published version 7: this key opens nothing sent under it
    let b = api.zether_anon_view_key_export(s.clone(), None, k.shown().check);
    let b = b.await.unwrap();
    let own = t.h().kem_pk_hash(1).unwrap();
    publish(&t.c, &t.ua, &[(1, own), (7, [9; 32])]);
    let two = api.zether_anon_view_key_import(b, s.clone(), true).await;
    assert_eq!(two.unwrap().shown().outside, [7]);
    t.lists(&t.c, &[1]);
    assert_eq!(ask(&api, &k, 1).await, "ViewKeyCheckUnconfirmed");
    let r = carried(&api, scope(&t, IN, None), Some(k.clone()), false).await;
    assert_eq!(code(r), "ViewKeyCheckUnconfirmed");
    api.zether_anon_view_scan(k.clone()).await.unwrap();
    let r = api.zether_anon_view_key_check_confirm(k.clone(), hex(&[2; 32]));
    assert_eq!(code(r), "Argument");
    assert_eq!(ask(&api, &k, 1).await, "ViewKeyCheckUnconfirmed");
    api.zether_anon_view_key_check_confirm(k.clone(), k.shown().check)
        .unwrap();
    assert_eq!(ask(&api, &k, 1).await, "Ok");
    let b = api
        .zether_anon_view_key_export(s.clone(), None, k.shown().check)
        .await
        .unwrap();
    forget(&t.c);
    let told = |s| api.zether_anon_view_key_import_notice(s);
    let said = told(s.clone()).unwrap();
    for q in [scope(&t, IN, None), scope(&t, IN, Some(1))] {
        assert_eq!(told(q).unwrap(), said, "one notice, whatever the scope");
    }
    for word in ["this device watches", &s.ua, "every later scan"] {
        assert!(said.contains(word), "{word}: {said}");
    }
    assert_eq!(code(told(scope(&t, FULL, Some(1)))), "Argument");
    let r = api.zether_anon_view_key_import(b.clone(), s.clone(), false);
    assert_eq!(code(r.await.map(|_| ())), "ConfirmationMissing");
    assert!(log(&t.c).is_empty(), "a read before the notice");
    let r = api.zether_anon_view_key_import(b, s, true).await;
    assert_eq!(code(r.map(|_| ())), "Ok", "control");
    assert!(!log(&t.c).is_empty(), "control: the import reads");
}

/// ZAP-0087's Changes of 2026-12-14: a version published after the export refuses every request and every shared export of
/// a shared or a full handle, a confirmation on it lifting nothing, until a new export; a per-version handle reads no
/// list, issues for the token it carries and only watches without an entry.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_version_refuses_a_view_handle() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    for tier in [FULL, IN] {
        let k = carried(&api, scope(&t, tier, None), None, true)
            .await
            .unwrap();
        assert_eq!(ask(&api, &k, 1).await, "Ok", "{tier:?}");
        let watch = carried(&api, scope(&t, IN, Some(1)), None, true)
            .await
            .unwrap();
        assert!(!watch.shown().issues && watch.shown().versions.is_empty());
        t.lists(&t.c, &[1, 2]);
        assert_eq!(ask(&api, &k, 1).await, "KemDedicationsUnconfirmed");
        let two = vec![t.entry(2)];
        let r = api.zether_anon_view_dedications_confirm(k.clone(), two);
        r.await.unwrap();
        assert_eq!(ask(&api, &k, 1).await, "KemDedicationsUnconfirmed");
        if tier == FULL {
            let r = carried(&api, scope(&t, IN, None), Some(k.clone()), true).await;
            assert_eq!(code(r), "KemDedicationsUnconfirmed");
        }
        forget(&t.c);
        assert_eq!(ask(&api, &watch, 1).await, "KemVersionDedicated");
        assert!(log(&t.c).is_empty(), "decided from the entries");
        // the spend handle's exports: refused until the version is confirmed there, a per-version one free of it
        let r = api.zether_anon_view_key_terms(scope(&t, tier, None), None);
        assert_eq!(code(r.await), "KemDedicationsUnconfirmed");
        let r = api.zether_anon_view_key_terms(scope(&t, IN, Some(1)), None);
        assert_eq!(code(r.await), "Ok");
        t.lists(&t.c, &[1]);
    }
    t.lists(&t.c, &[1, 2]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = carried(&api, scope(&t, FULL, None), None, true).await;
    assert_eq!(ask(&api, &k.unwrap(), 1).await, "Ok", "a new export");
}

/// ZAP-0077's first receive on a view handle: it signs no registry record, so a version not registered yet is
/// `AnonTierRefused`, nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn first_receive_on_a_view_handle_refused() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[7]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = carried(&api, scope(&t, FULL, None), None, true)
        .await
        .unwrap();
    assert_eq!(ask(&api, &k, 7).await, "AnonTierRefused");
    t.lists(&t.c, &[1, 7]);
    // version 1 is known by its publication here alone: another export
    assert_eq!(ask(&api, &k, 7).await, "KemDedicationsUnconfirmed");
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = carried(&api, scope(&t, FULL, None), None, true)
        .await
        .unwrap();
    assert_eq!(ask(&api, &k, 7).await, "Ok");
    assert!(t.sent(0).await.is_empty());
}
