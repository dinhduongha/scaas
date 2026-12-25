// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 14 (ZAP-0087; ZAP-0074's box per handle): the view keys' three tiers, the export after its
//! confirmation, the import's five checks, what each handle opens, against `smartcontracts/vectors/zether-pool/
//! derivations.json` (`viewKeys`, `viewKeyMalformed`, `viewKeyImport`, `box`; clientkeys
//! `scripts/zether-pool-derive-vectors.mjs`). Product calls in every cell; the parse alone, the handle count and the
//! box known answers under feature `vectors`. That a view handle has no seal, no dummy and no clone is the
//! `compile_fail` doc tests on `ZetherPoolView` (`cargo test --doc`). UNAUDITED.
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::{
    zether_pool_view_import, Dedication, KemRecordPair, ViewFull, ViewIncoming, ViewKeyImported,
    ViewKeyNamed, Wallet, ZetherPoolSpend, ZetherPoolView, ZetherPoolViewHandle,
    POOL_DEDICATIONS_MAX,
};
use serde_json::{json, Value};

type Word = [u8; 32];

fn vec_dir(f: &str) -> String {
    format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    )
}
fn load(f: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(vec_dir(f)).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn code<T>(r: scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
fn rows() -> Value {
    load("zether-pool/derivations.json")
}
fn row(list: &str, name: &str) -> Value {
    rows()[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("{list} {name}"))
        .clone()
}
/// Seed A's spend handle on the rows' pool (the view keys' issuer).
fn spend(w: &Wallet) -> ZetherPoolSpend {
    let d = rows();
    w.zether_pool_spend(
        b32(&d["seeds"][0]["ua"]),
        b32(&d["fixture"]["chainUid"]),
        b20(&d["fixture"]["token"]),
    )
    .unwrap()
}
fn deds(v: &Value) -> Vec<Dedication> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| Dedication {
            chain_uid: b32(&e["chainUid"]),
            token: b20(&e["token"]),
            version: num(&e["version"]),
        })
        .collect()
}
fn nums(v: &Value) -> Vec<u64> {
    v.as_array().unwrap().iter().map(num).collect()
}
fn known(r: &Value) -> Option<Vec<u64>> {
    r.get("knownVersions").map(nums)
}
fn named(v: &Value) -> ViewKeyNamed {
    ViewKeyNamed {
        ua: b32(&v["ua"]),
        chain_uid: b32(&v["chainUid"]),
        token: b20(&v["token"]),
        tier: v["tier"].as_u64().unwrap() as u8,
        scope: v["scope"].as_u64().unwrap() as u8,
        version: (!v["version"].is_null()).then(|| num(&v["version"])),
    }
}
fn recs(v: &Value) -> Vec<KemRecordPair> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| KemRecordPair {
            version: num(&r["version"]),
            kem_pk_hash: b32(&r["kemPkHash"]),
        })
        .collect()
}
/// The import of a `viewKeyImport` row, as the row names it. Unlocks the `vectors` build's handles itself, so a test
/// that makes no wallet runs alone too.
fn import(r: &Value) -> scaas_ua::wallet::Result<ViewKeyImported> {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    zether_pool_view_import(
        &bytes(&r["bytes"]),
        &named(&r["named"]),
        &recs(&r["kemRecords"]),
    )
}
fn full_of(i: ViewKeyImported) -> ZetherPoolView<ViewFull> {
    match i.handle {
        ZetherPoolViewHandle::Full(h) => h,
        ZetherPoolViewHandle::Incoming(_) => panic!("an incoming handle"),
    }
}
fn incoming_of(i: ViewKeyImported) -> ZetherPoolView<ViewIncoming> {
    match i.handle {
        ZetherPoolViewHandle::Incoming(h) => h,
        ZetherPoolViewHandle::Full(_) => panic!("a full handle"),
    }
}
fn full() -> ZetherPoolView<ViewFull> {
    full_of(import(&row("viewKeyImport", "genuine/full")).unwrap())
}
fn shared() -> ZetherPoolView<ViewIncoming> {
    incoming_of(import(&row("viewKeyImport", "genuine/shared")).unwrap())
}
/// The per-version handle of `version`, exported by the spend handle and imported against its own record.
fn per_version(w: &Wallet, h: &ZetherPoolSpend, version: u64) -> ZetherPoolView<ViewIncoming> {
    let b = confirmed(
        h.view_key_export(1, Some(version), &[], None, None)
            .unwrap(),
        |c| h.view_key_export(1, Some(version), &[], None, Some(c)),
    );
    let rec = KemRecordPair {
        version,
        kem_pk_hash: w.payment_kem_key(h.ua(), 1, version).unwrap().kem_pk_hash(),
    };
    incoming_of(zether_pool_view_import(&b, &name_of(h, 1, Some(version)), &[rec]).unwrap())
}
fn name_of(h: &ZetherPoolSpend, tier: u8, version: Option<u64>) -> ViewKeyNamed {
    ViewKeyNamed {
        ua: h.ua(),
        chain_uid: h.chain_uid(),
        token: h.token(),
        tier,
        scope: u8::from(version.is_some()),
        version,
    }
}
/// The bytes of an export once the check it showed is confirmed.
fn confirmed(
    shown: scaas_ua::wallet::ViewKeyExport,
    again: impl FnOnce(&Word) -> scaas_ua::wallet::Result<scaas_ua::wallet::ViewKeyExport>,
) -> Vec<u8> {
    assert!(shown.bytes.is_none());
    again(&shown.terms.check).unwrap().bytes.unwrap().to_vec()
}
/// A spend export of the `viewKeys` row `r`, confirmed with the row's check.
fn spend_export(h: &ZetherPoolSpend, r: &Value) -> scaas_ua::wallet::Result<Vec<u8>> {
    let version = (r["scope"] == 1).then(|| num(&r["version"]));
    let kv = known(r);
    let e = h.view_key_export(
        r["tier"].as_u64().unwrap() as u8,
        version,
        &deds(&r["dedications"]),
        kv.as_deref(),
        Some(&b32(&r["check"])),
    )?;
    Ok(e.bytes.unwrap().to_vec())
}

/// `view_key_fields_by_tier`: every `viewKeys` row exported by the spend handle byte for byte; the full handle's two
/// incoming exports and the shared incoming handle's per-version export equal the spend handle's rows (no field of a
/// higher tier, no signing key: the bytes are the rows'); every shown term the export's own.
#[test]
fn view_key_fields_by_tier() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let keys = rows()["viewKeys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 8);
    for r in &keys {
        assert_eq!(
            hx(&spend_export(&h, r).unwrap()),
            r["bytes"].as_str().unwrap(),
            "{}",
            r["name"]
        );
    }
    let s = row("viewKeys", "incoming/shared");
    let v = row("viewKeys", "incoming/version");
    let f = full();
    let e = f
        .view_key_export(
            None,
            &deds(&s["dedications"]),
            known(&s).as_deref(),
            Some(&b32(&s["check"])),
        )
        .unwrap();
    assert_eq!(
        hx(&e.bytes.unwrap()),
        s["bytes"].as_str().unwrap(),
        "full -> shared"
    );
    assert_eq!((e.terms.tier, e.terms.scope, e.terms.version), (1, 0, None));
    let e = f
        .view_key_export(
            Some(1),
            &deds(&v["dedications"]),
            None,
            Some(&b32(&v["check"])),
        )
        .unwrap();
    assert_eq!(
        hx(&e.bytes.unwrap()),
        v["bytes"].as_str().unwrap(),
        "full -> version"
    );
    let e = shared()
        .view_key_export(1, &deds(&v["dedications"]), Some(&b32(&v["check"])))
        .unwrap();
    assert_eq!(
        hx(&e.bytes.unwrap()),
        v["bytes"].as_str().unwrap(),
        "shared -> version"
    );
    assert_eq!(
        (e.terms.tier, e.terms.scope, e.terms.version),
        (1, 1, Some(1))
    );
    assert_eq!(
        (e.terms.ua, e.terms.chain_uid, e.terms.token),
        (h.ua(), h.chain_uid(), h.token())
    );
}

/// An export refused unconfirmed: no confirmation, no bytes (the terms and the `check` shown); another `check` confirmed:
/// `PolicyRefused`; the shown `check` confirmed: the row's bytes (the control).
#[test]
fn export_refused_unconfirmed() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let r = row("viewKeys", "full");
    let kv = known(&r);
    let ex =
        |c: Option<&Word>| h.view_key_export(2, None, &deds(&r["dedications"]), kv.as_deref(), c);
    let shown = ex(None).unwrap();
    assert!(shown.bytes.is_none(), "bytes before the confirmation");
    assert_eq!(hx(&shown.terms.check), r["check"].as_str().unwrap());
    let mut other = shown.terms.check;
    other[31] ^= 1;
    assert_eq!(code(ex(Some(&other))), "PolicyRefused");
    assert_eq!(
        hx(&ex(Some(&shown.terms.check)).unwrap().bytes.unwrap()),
        r["bytes"].as_str().unwrap()
    );
}

/// No export above the handle's own tier or scope: a per-version handle exports nothing, the spend handle refuses a
/// tier other than 1 and 2 and a full key of one version (`Argument`); the shared handle's export the control.
#[test]
fn export_above_tier_refused() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let v = per_version(&w, &h, 1);
    assert_eq!(
        code(v.view_key_export(1, &[], None)),
        "Argument",
        "per-version exports"
    );
    assert_eq!(
        code(v.view_key_export(7, &[], None)),
        "Argument",
        "per-version exports another"
    );
    assert_eq!(
        code(h.view_key_export(3, None, &[], Some(&[]), None)),
        "Argument"
    );
    assert_eq!(
        code(h.view_key_export(0, None, &[], Some(&[]), None)),
        "Argument"
    );
    assert_eq!(
        code(h.view_key_export(2, Some(1), &[], None, None)),
        "Argument"
    );
    assert_eq!(code(shared().view_key_export(1, &[], None)), "accept");
}

/// `viewKeyImport`: each row's outcome, its `check`, the versions rebuilt and outside and `knownVersions`; a substituted
/// key's `check` differs from the genuine export's.
#[test]
fn import_rows() {
    let all = rows()["viewKeyImport"].as_array().unwrap().clone();
    assert_eq!(all.len(), 16);
    let mut refused = 0;
    for r in &all {
        let name = r["name"].as_str().unwrap();
        #[cfg(feature = "vectors")]
        let before = scaas_ua::wallet::vectors_pool_views();
        match r.get("error") {
            Some(e) => {
                assert_eq!(code(import(r)), e.as_str().unwrap(), "{name}");
                #[cfg(feature = "vectors")]
                assert_eq!(
                    scaas_ua::wallet::vectors_pool_views(),
                    before,
                    "{name}: a handle made"
                );
                refused += 1;
            }
            None => {
                let i = import(r).unwrap_or_else(|e| panic!("{name}: {}", e.code()));
                #[cfg(feature = "vectors")]
                assert_eq!(scaas_ua::wallet::vectors_pool_views(), before + 1, "{name}");
                assert_eq!(hx(&i.check), r["check"].as_str().unwrap(), "{name} check");
                assert_eq!(i.rebuilt, nums(&r["rebuilt"]), "{name} rebuilt");
                assert_eq!(i.outside, nums(&r["outside"]), "{name} outside");
                assert_eq!(i.known_versions, known(r), "{name} knownVersions");
                if let Some(g) = r.get("genuineCheck") {
                    assert_ne!(
                        hx(&i.check),
                        g.as_str().unwrap(),
                        "{name}: the genuine check"
                    );
                }
            }
        }
    }
    assert_eq!(refused, 11);
}

/// `viewKeyMalformed`: each row through the import's parse: refused `Argument` or accepted, as the row says.
#[cfg(feature = "vectors")]
#[test]
fn malformed_rows() {
    let all = rows()["viewKeyMalformed"].as_array().unwrap().clone();
    assert_eq!(all.len(), 61);
    let mut accepted = 0;
    for r in &all {
        let got = code(scaas_ua::wallet::vectors_view_key_parse(&bytes(
            &r["bytes"],
        )));
        let want = if r.get("accept").is_some() {
            accepted += 1;
            "accept"
        } else {
            r["error"].as_str().unwrap()
        };
        assert_eq!(got, want, "{}", r["name"]);
    }
    assert_eq!(accepted, 10);
}

/// `known_versions_rows`: the genuine rows with `knownVersions` import and return the list; the spend handle's export of
/// the same fields equals the row's bytes.
#[test]
fn known_versions_rows() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let recs = recs(&row("viewKeyImport", "genuine/full")["kemRecords"]);
    for name in [
        "full",
        "incoming/shared",
        "full/default-wallet",
        "full/known-300",
    ] {
        let r = row("viewKeys", name);
        let tier = r["tier"].as_u64().unwrap() as u8;
        let kv = known(&r);
        let shown = h
            .view_key_export(tier, None, &deds(&r["dedications"]), kv.as_deref(), None)
            .unwrap();
        assert_eq!(
            hx(&shown.terms.check),
            r["check"].as_str().unwrap(),
            "{name}: the export's check"
        );
        assert_eq!(
            hx(&spend_export(&h, &r).unwrap()),
            r["bytes"].as_str().unwrap(),
            "{name}"
        );
        let i =
            zether_pool_view_import(&bytes(&r["bytes"]), &name_of(&h, tier, None), &recs).unwrap();
        assert_eq!(i.known_versions, known(&r), "{name}");
        assert_eq!(hx(&i.check), r["check"].as_str().unwrap(), "{name}");
    }
}

/// `known_versions_refusals`: a list out of order, with a duplicate, one over 2,048 (`Argument` at export, nothing
/// returned); 2,048 ascending the control.
#[test]
fn known_versions_refusals() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let ex = |kv: &[u64]| code(h.view_key_export(2, None, &[], Some(kv), None));
    assert_eq!(ex(&[7, 1]), "Argument", "out of order");
    assert_eq!(ex(&[1, 1]), "Argument", "a duplicate");
    let over: Vec<u64> = (1..=2049).collect();
    assert_eq!(ex(&over), "Argument", "2,049");
    assert_eq!(ex(&over[..2048]), "accept", "2,048");
    assert_eq!(
        code(h.view_key_export(2, None, &[], None, None)),
        "Argument",
        "no list on a shared or full key"
    );
}

/// `import_returns_the_known_versions`: the list an export carried comes back from the import as it went in.
#[test]
fn import_returns_the_known_versions() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let kv = [1u64, 7, 99, 1 << 40];
    let b = confirmed(
        h.view_key_export(1, None, &[], Some(&kv), None).unwrap(),
        |c| h.view_key_export(1, None, &[], Some(&kv), Some(c)),
    );
    let recs = recs(&row("viewKeyImport", "genuine/shared")["kemRecords"]);
    let i = zether_pool_view_import(&b, &name_of(&h, 1, None), &recs).unwrap();
    assert_eq!(i.known_versions.as_deref(), Some(&kv[..]));
}

/// `scope_1_export_carries_no_known_versions`: a per-version export handed a list is refused; without one its import
/// returns none.
#[test]
fn scope_1_export_carries_no_known_versions() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    assert_eq!(
        code(h.view_key_export(1, Some(1), &[], Some(&[1]), None)),
        "Argument"
    );
    let r = row("viewKeyImport", "genuine/version");
    assert_eq!(import(&r).unwrap().known_versions, None);
}

/// `per_version_import_returns_scope_version_and_entries`: an export of version 2 with the entry T → 2, and one with
/// no entry: the import returns scope 1, version 2 and the entries as exported.
#[test]
fn per_version_import_returns_scope_version_and_entries() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let entry = Dedication {
        chain_uid: h.chain_uid(),
        token: h.token(),
        version: 2,
    };
    let rec = KemRecordPair {
        version: 2,
        kem_pk_hash: w.payment_kem_key(h.ua(), 1, 2).unwrap().kem_pk_hash(),
    };
    for entries in [vec![entry], vec![]] {
        let b = confirmed(
            h.view_key_export(1, Some(2), &entries, None, None).unwrap(),
            |c| h.view_key_export(1, Some(2), &entries, None, Some(c)),
        );
        let i = zether_pool_view_import(&b, &name_of(&h, 1, Some(2)), &[rec]).unwrap();
        assert_eq!(i.dedications, entries);
        let v = incoming_of(i);
        assert_eq!((v.tier(), v.scope(), v.version()), (1, 1, Some(2)));
    }
}

/// `secondary_export_shows_point_and_versions_unknown`: a per-version export from a full handle imported on a fresh
/// device says the dedication point and the earlier versions are not known there; the spend wallet's says they are.
#[test]
fn secondary_export_shows_point_and_versions_unknown() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let e = full().view_key_export(Some(1), &[], None, None).unwrap();
    assert!(!e.terms.point_and_versions_known);
    let e = h.view_key_export(1, Some(1), &[], None, None).unwrap();
    assert!(e.terms.point_and_versions_known);
}

/// ZAP-0075's export row (ZAP-0087's Change of 2026-12-14): a per-version key's terms say that the importing device issues only
/// when the bytes dedicate its token to its version, on this chain; with no entry, or another token's or another chain's, that
/// it watches only. The shared and the full key issue. From each handle that exports one.
#[test]
fn per_version_export_terms_say_issues_or_watch_only() {
    let w = wallet("pq_kat");
    let (h, f, sh) = (spend(&w), full(), shared());
    let cases = |chain_uid: [u8; 32], token: [u8; 20]| {
        let own = Dedication {
            chain_uid,
            token,
            version: 2,
        };
        let (mut other, mut chain) = (own, own);
        other.token[0] ^= 1;
        chain.chain_uid[0] ^= 1;
        [
            ("its token", vec![own], true),
            ("no entry", vec![], false),
            ("another token", vec![other], false),
            ("another chain", vec![chain], false),
            ("its token beside another chain's", vec![chain, own], true),
        ]
    };
    for (what, entries, issues) in cases(h.chain_uid(), h.token()) {
        let e = h.view_key_export(1, Some(2), &entries, None, None).unwrap();
        assert_eq!(e.terms.issues, issues, "the spend handle: {what}");
    }
    for (what, entries, issues) in cases(f.chain_uid(), f.token()) {
        let e = f.view_key_export(Some(2), &entries, None, None).unwrap();
        assert_eq!(e.terms.issues, issues, "the full handle: {what}");
    }
    for (what, entries, issues) in cases(sh.chain_uid(), sh.token()) {
        let e = sh.view_key_export(2, &entries, None).unwrap();
        assert_eq!(e.terms.issues, issues, "the shared handle: {what}");
    }
    for tier in [1, 2] {
        let e = h.view_key_export(tier, None, &[], Some(&[1]), None);
        assert!(
            e.unwrap().terms.issues,
            "the shared or full key of tier {tier}"
        );
    }
}

/// The entries carried through an export and an import byte for byte (258 of them).
#[test]
fn entries_carried_byte_for_byte() {
    let r = row("viewKeys", "full/dedications-258");
    let recs = recs(&row("viewKeyImport", "genuine/full")["kemRecords"]);
    let w = wallet("pq_kat");
    let h = spend(&w);
    let i = zether_pool_view_import(&bytes(&r["bytes"]), &name_of(&h, 2, None), &recs).unwrap();
    assert_eq!(i.dedications, deds(&r["dedications"]));
    assert_eq!(i.dedications.len(), 258);
}

/// The list's count and form at export: a scope-1 entry of another version, 1,025 entries, two versions for one
/// `(chainUid, token)`, one version for two tokens refused (`Argument`); 1,024 well-formed entries and the same entry
/// twice accepted.
#[test]
fn dedication_list_bounds() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let e = |token: u8, version: u64| Dedication {
        chain_uid: h.chain_uid(),
        token: [token; 20],
        version,
    };
    let ex = |l: &[Dedication]| code(h.view_key_export(2, None, l, Some(&[]), None));
    assert_eq!(
        code(h.view_key_export(1, Some(1), &[e(1, 2)], None, None)),
        "Argument"
    );
    assert_eq!(
        code(h.view_key_export(1, Some(1), &[e(1, 1)], None, None)),
        "accept"
    );
    let many = |n: usize| -> Vec<Dedication> {
        (0..n)
            .map(|i| Dedication {
                chain_uid: h.chain_uid(),
                token: {
                    let mut t = [0u8; 20];
                    t[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    t
                },
                version: i as u64 + 1,
            })
            .collect()
    };
    assert_eq!(ex(&many(POOL_DEDICATIONS_MAX + 1)), "Argument", "1,025");
    assert_eq!(ex(&many(POOL_DEDICATIONS_MAX)), "accept", "1,024");
    assert_eq!(
        ex(&[e(1, 1), e(1, 2)]),
        "Argument",
        "two versions for one token"
    );
    assert_eq!(
        ex(&[e(1, 1), e(2, 1)]),
        "Argument",
        "one version for two tokens"
    );
    assert_eq!(ex(&[e(1, 1), e(1, 1)]), "accept", "one entry twice");
}

/// ZAP-0053's two-seed `msig`: A's shared key of the group UA imported against both members' versions: A's version
/// rebuilt, B's outside; B's alone: refused.
#[test]
fn msig_two_seeds_shared_key() {
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let d = rows();
    let msig = [0x4d; 32];
    let (c, t) = (b32(&d["fixture"]["chainUid"]), b20(&d["fixture"]["token"]));
    let h = a.zether_pool_spend(msig, c, t).unwrap();
    let bytes = confirmed(
        h.view_key_export(1, None, &[], Some(&[1]), None).unwrap(),
        |k| h.view_key_export(1, None, &[], Some(&[1]), Some(k)),
    );
    let rec = |w: &Wallet, v: u64| KemRecordPair {
        version: v,
        kem_pk_hash: w.payment_kem_key(msig, 1, v).unwrap().kem_pk_hash(),
    };
    let i =
        zether_pool_view_import(&bytes, &name_of(&h, 1, None), &[rec(&a, 1), rec(&b, 5)]).unwrap();
    assert_eq!((i.rebuilt, i.outside), (vec![1], vec![5]));
    assert_eq!(
        code(zether_pool_view_import(
            &bytes,
            &name_of(&h, 1, None),
            &[rec(&b, 5)]
        )),
        "Argument"
    );
}

/// The KEM branch against the records: a per-version key whose seed is off its version's record, a shared key whose
/// root rebuilds no listed version, no pair: refused (`Argument`, no handle); the genuine pair the control.
#[test]
fn kem_record_refusals() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let r = row("viewKeyImport", "genuine/version");
    let b = bytes(&r["bytes"]);
    let other = w.payment_kem_key(h.ua(), 1, 7).unwrap().kem_pk_hash();
    let off = KemRecordPair {
        version: 1,
        kem_pk_hash: other,
    };
    assert_eq!(
        code(zether_pool_view_import(&b, &named(&r["named"]), &[off])),
        "Argument"
    );
    assert_eq!(
        code(zether_pool_view_import(&b, &named(&r["named"]), &[])),
        "Argument"
    );
    assert_eq!(code(import(&r)), "accept");
    let s = row("viewKeyImport", "genuine/shared");
    let foreign = [KemRecordPair {
        version: 1,
        kem_pk_hash: [0x99; 32],
    }];
    assert_eq!(
        code(zether_pool_view_import(
            &bytes(&s["bytes"]),
            &named(&s["named"]),
            &foreign
        )),
        "Argument"
    );
}

/// A key for another token refused for this token's pool; named for its own token, it imports (the control).
#[test]
fn other_token_key_refused() {
    let w = wallet("pq_kat");
    let d = rows();
    let h = spend(&w);
    let t2 = b20(&d["fixture"]["token2"]);
    let h2 = w.zether_pool_spend(h.ua(), h.chain_uid(), t2).unwrap();
    let b = confirmed(
        h2.view_key_export(1, None, &[], Some(&[1]), None).unwrap(),
        |c| h2.view_key_export(1, None, &[], Some(&[1]), Some(c)),
    );
    let recs = recs(&row("viewKeyImport", "genuine/shared")["kemRecords"]);
    assert_eq!(
        code(zether_pool_view_import(&b, &name_of(&h, 1, None), &recs)),
        "Argument"
    );
    assert_eq!(
        code(zether_pool_view_import(&b, &name_of(&h2, 1, None), &recs)),
        "accept"
    );
}

/// A request of `w`'s own payment KEM key of `version`, paying to address `k` of that version.
fn own_request(w: &Wallet, h: &ZetherPoolSpend, version: u64, k: u32) -> PaymentRequest {
    let key = w.payment_kem_key(h.ua(), 1, version).unwrap();
    let f = json!({
        "chainUid": hx(&h.chain_uid()),
        "token": hx(&h.token()),
        "recipient": hx(&h.ua()),
        "family": "0x01",
        "kemVersion": hx(&version.to_be_bytes()),
        "kemPkHash": hx(&key.kem_pk_hash()),
        "kemPk": hx(&key.kem_pk()),
        "k": hx(&k.to_be_bytes()),
        "aK": hx(&h.address(version, k).unwrap()),
    });
    request_check(&f, &h.chain_uid(), &h.token()).unwrap()
}

/// The control delivery of `delivery.json` (version 1, at position 3) and one of version 7 sealed by the spend handle.
fn deliveries(w: &Wallet, h: &ZetherPoolSpend) -> (Value, scaas_ua::wallet::SealedDelivery) {
    let c = load("zether-pool/delivery.json")["sealing"]["control"].clone();
    let s = h
        .seal_delivery(&own_request(w, h, 7, 2), 5, &[0x11; 32], false, 1, 9, false)
        .unwrap();
    (c, s)
}

/// A per-version key opens nothing delivered under another version (`Argument` for the version named, `Aead` for a
/// delivery of another version opened under its own), the shared and the full key open both, each note's outputs the
/// control's.
#[test]
fn per_version_opens_its_version_only() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let (c, s) = deliveries(&w, &h);
    let (leaf, ct, sn) = (b32(&c["leaf"]), bytes(&c["kemCt"]), bytes(&c["sealedNote"]));
    let d7 = &s.delivery;
    let v1 = per_version(&w, &h, 1);
    let v7 = per_version(&w, &h, 7);
    let (sh, f) = (shared(), full());
    let v = num(&c["note"]["v"]);
    assert_eq!(v1.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().v, v);
    assert_eq!(sh.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().v, v);
    assert_eq!(f.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().v, v);
    assert_eq!(
        sh.open_delivery(7, 4, &s.leaf, &d7.kem_ct, &d7.sealed_note)
            .unwrap()
            .v,
        5
    );
    assert_eq!(
        f.open_delivery(7, 4, &s.leaf, &d7.kem_ct, &d7.sealed_note)
            .unwrap()
            .k,
        2
    );
    assert_eq!(
        v7.open_delivery(7, 4, &s.leaf, &d7.kem_ct, &d7.sealed_note)
            .unwrap()
            .v,
        5
    );
    assert_eq!(
        code(v1.open_delivery(7, 4, &s.leaf, &d7.kem_ct, &d7.sealed_note)),
        "Argument"
    );
    assert_eq!(
        code(v1.open_delivery(1, 4, &s.leaf, &d7.kem_ct, &d7.sealed_note)),
        "Aead"
    );
    assert_eq!(code(v7.open_delivery(1, 3, &leaf, &ct, &sn)), "Argument");
    // the addresses a view handle derives are the spend handle's
    assert_eq!(sh.address(0, 0).unwrap(), h.address(0, 0).unwrap());
    assert_eq!(f.address(7, 2).unwrap(), h.address(7, 2).unwrap());
    assert_eq!(v7.address(7, 2).unwrap(), h.address(7, 2).unwrap());
    assert_eq!(
        code(v7.address(0, 0)),
        "Argument",
        "a per-version key has no d_0"
    );
}

/// The box across handles: the shared incoming handle's entry refused by a per-version handle and the reverse, the
/// spend handle's refused by a full and an incoming handle of the same UA and token (`Aead`); each handle reads its own.
#[test]
fn box_refused_across_tiers() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let c = load("zether-pool/delivery.json")["sealing"]["control"].clone();
    let (leaf, ct, sn) = (b32(&c["leaf"]), bytes(&c["kemCt"]), bytes(&c["sealedNote"]));
    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    let (sh, v1, f) = (shared(), per_version(&w, &h, 1), full());
    let e_sh = sh.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().entry;
    let e_v1 = v1.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().entry;
    let e_sp = h.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().entry;
    let read = |e: &String| [e.clone()];
    assert_eq!(
        sh.kept_read(&[3], &read(&e_sh), 0, &leaves, Some(4))
            .unwrap()
            .notes
            .len(),
        1
    );
    assert_eq!(
        v1.kept_read(&[3], &read(&e_v1), 0, &leaves, Some(4))
            .unwrap()
            .notes
            .len(),
        1
    );
    assert_eq!(
        h.kept_read(&[3], &read(&e_sp), 0, &leaves, Some(4))
            .unwrap()
            .notes
            .len(),
        1
    );
    assert_eq!(
        code(v1.kept_read(&[3], &read(&e_sh), 0, &leaves, Some(4))),
        "Aead",
        "shared -> version"
    );
    assert_eq!(
        code(sh.kept_read(&[3], &read(&e_v1), 0, &leaves, Some(4))),
        "Aead",
        "version -> shared"
    );
    assert_eq!(
        code(f.kept_read(&[3], &read(&e_sp), 0, &leaves, Some(4))),
        "Aead",
        "spend -> full"
    );
    assert_eq!(
        code(sh.kept_read(&[3], &read(&e_sp), 0, &leaves, Some(4))),
        "Aead",
        "spend -> incoming"
    );
    let e_f = f.open_delivery(1, 3, &leaf, &ct, &sn).unwrap().entry;
    assert_eq!(
        f.kept_read(&[3], &read(&e_f), 0, &leaves, Some(4))
            .unwrap()
            .notes
            .len(),
        1
    );
}

/// `record_refused_under_another_tier`: a record sealed by the spend handle refused by a full and an incoming handle of
/// the same UA and token (`Aead`, nothing returned); the spend handle's open the control; a view handle refuses the UA's
/// scope (`Argument`).
#[test]
fn record_refused_under_another_tier() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let rec = h.seal_record(2, false, b"a paid request").unwrap();
    assert_eq!(
        &h.open_record(2, false, &rec).unwrap()[..],
        b"a paid request"
    );
    let (f, sh) = (full(), shared());
    assert_eq!(code(f.open_record(2, false, &rec)), "Aead");
    assert_eq!(code(sh.open_record(2, false, &rec)), "Aead");
    let own = f.seal_record(7, false, b"confirmed").unwrap();
    assert_eq!(&f.open_record(7, false, &own).unwrap()[..], b"confirmed");
    assert_eq!(code(f.seal_record(4, true, b"x")), "Argument");
    assert_eq!(code(sh.open_record(4, true, &own)), "Argument");
}

/// Task 10's `box_key_and_aad_known_answers` for the full, the shared incoming and a per-version (7) handle: each
/// handle's own key and AAD equal derivations.json's row.
#[cfg(feature = "vectors")]
#[test]
fn box_key_and_aad_known_answers_per_handle() {
    let w = wallet("pq_kat");
    let h = spend(&w);
    let b = rows()["box"]["handles"].clone();
    let check = |i: usize, (k, a): (Word, Vec<u8>)| {
        let r = &b[i];
        assert_eq!(hx(&k), r["key"].as_str().unwrap(), "{} box key", r["name"]);
        assert_eq!(hx(&a), r["aad"].as_str().unwrap(), "{} box AAD", r["name"]);
    };
    assert_eq!(b[3]["name"], "incoming/version");
    check(1, full().vectors_box_key_aad().unwrap());
    check(2, shared().vectors_box_key_aad().unwrap());
    check(3, per_version(&w, &h, 7).vectors_box_key_aad().unwrap());
}
