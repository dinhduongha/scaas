// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! User profiles (spec docs/superpowers/specs/2026-11-27-user-profiles.md, plan docs/superpowers/plans/2026-11-27-user-profiles.md),
//! UP8: hidden profiles (§6 planted rows and hints, §7.1 the name hint, §8, §10; §17 G7, name hint R3-B-1, the lock row "the
//! hidden search locks only the match"). Argon2id runs at the test set (feature `test-hooks`), dummy runs too; runs are
//! counted with `ProfileKeys::kdf_runs()` (process-wide), so every test holds [`KDF`].
#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use scaas_profile::{
    uuid7, Error, KdfParams, OpenProfile, ProfileEvent, ProfileKeychain, Profiles, ProfilesConfig,
    Step,
};
use scaas_ua::wallet::ProfileKeys;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

const PASS: &[u8] = b"correct horse battery staple";
const PASS2: &[u8] = b"another passphrase, longer";
const PASS3: &[u8] = b"a third passphrase, at last";
const TEST: KdfParams = KdfParams { m_kib: 8192, t: 1 };

static KDF: Mutex<()> = Mutex::new(());

fn kdf_lock() -> MutexGuard<'static, ()> {
    KDF.lock().unwrap_or_else(|e| e.into_inner())
}

fn rnd(n: u8) -> [u8; 10] {
    use std::hash::{BuildHasher, RandomState};
    let s = RandomState::new();
    let mut r = [0u8; 10];
    r[..8].copy_from_slice(&s.hash_one(n).to_le_bytes());
    r[8..].copy_from_slice(&s.hash_one(n ^ 0xff).to_le_bytes()[..2]);
    r
}

/// A fresh root (its first run's "default", unprotected and visible).
fn fresh() -> (Profiles, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "scaas-profile-up8-{}-{}",
        std::process::id(),
        uuid7(0, &rnd(1))
    ));
    (
        Profiles::new(ProfilesConfig::new(root.clone())).unwrap(),
        root,
    )
}

fn code<T>(r: Result<T, Error>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "ok")
}

/// `f`'s result and the Argon2id runs it made.
fn runs<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = ProfileKeys::kdf_runs();
    let r = f();
    (r, ProfileKeys::kdf_runs() - before)
}

fn index(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(root.join("profiles.json")).ok()
}

/// A UUID-named directory without a usable envelope, created at `ms` (0 sorts it before every other candidate).
fn damaged(root: &Path, ms: u64, n: u8) {
    let d = root.join("p").join(uuid7(ms, &rnd(n)));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("profile.envelope"), b"{not an envelope").unwrap();
}

fn envelope(o: &OpenProfile) -> Value {
    serde_json::from_slice(&std::fs::read(o.core().dir().join("profile.envelope")).unwrap())
        .unwrap()
}

fn names(p: &Profiles) -> Vec<String> {
    let mut v: Vec<String> = p.list().unwrap().into_iter().map(|i| i.name).collect();
    v.sort();
    v
}

fn hidden(p: &Profiles, name: &str, pass: &[u8]) -> OpenProfile {
    p.create_hidden(name.as_bytes(), pass, Some(TEST)).unwrap()
}

/// A visible profile `name` protected under `pass`, open.
fn visible(p: &Profiles, name: &str, pass: &[u8]) -> OpenProfile {
    let id = p.create(name).unwrap().id;
    let o = p.open(&id, None).unwrap();
    o.set_passphrase(pass, Some(TEST), None, None).unwrap();
    o
}

/// G7 runs counted: max(candidates, 4) for 0, 1, 4 and 5 candidates, wrong passphrase or not; a corrupt candidate costs one
/// run and ends nothing, wherever it sorts; no early stop at the match; `create_hidden` and the hidden opens write no index
/// byte (`last` included). Controls: the one match opens, as itself.
#[test]
fn g7_runs_counted() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let ix = index(&root);
    assert!(ix.is_some());
    assert_eq!(
        runs(|| code(p.open_hidden(b"Nobody", PASS))),
        ("ProfileOpen", 4)
    );
    let (o, n) = runs(|| hidden(&p, "Alice", PASS));
    assert_eq!(n, 5, "the search (4) and the wrap (1)");
    assert_eq!(o.info().name, "Alice");
    assert!(o.info().protected);
    o.lock();
    assert_eq!(index(&root), ix, "create_hidden writes no index byte");
    assert_eq!(names(&p), ["default"]);
    let (o, n) = runs(|| p.open_hidden("aLICE".as_bytes(), PASS).unwrap());
    assert_eq!((o.info().name.as_str(), n), ("Alice", 4));
    o.lock();
    assert_eq!(
        runs(|| code(p.open_hidden(b"Alice", PASS2))),
        ("ProfileOpen", 4)
    );
    for name in ["Bea", "Cy", "Dee"] {
        hidden(&p, name, PASS).lock();
    }
    let (o, n) = runs(|| p.open_hidden(b"Alice", PASS).unwrap());
    assert_eq!((o.info().name.as_str(), n), ("Alice", 4));
    o.lock();
    assert_eq!(
        runs(|| code(p.open_hidden(b"Eve", PASS))),
        ("ProfileOpen", 4)
    );
    // a corrupt candidate sorted first: one run, and the search goes on (the match is the next, not the last)
    damaged(&root, 0, 2);
    for name in ["Alice", "Dee"] {
        let (o, n) = runs(|| p.open_hidden(name.as_bytes(), PASS).unwrap());
        assert_eq!((o.info().name.as_str(), n), (name, 5));
        o.lock();
    }
    assert_eq!(
        runs(|| code(p.open_hidden(b"Alice", PASS3))),
        ("ProfileOpen", 5)
    );
    damaged(&root, 1, 3);
    let (o, n) = runs(|| p.open_hidden(b"Cy", PASS).unwrap());
    assert_eq!((o.info().name.as_str(), n), ("Cy", 6));
    o.lock();
    assert_eq!(
        index(&root),
        ix,
        "a hidden open writes no index byte, `last` neither"
    );

    // one hidden and one corrupt candidate: two runs and two dummy runs
    let (p, root) = fresh();
    hidden(&p, "Solo", PASS).lock();
    damaged(&root, 0, 4);
    let (o, n) = runs(|| p.open_hidden(b"Solo", PASS).unwrap());
    assert_eq!((o.info().name.as_str(), n), ("Solo", 4));
}

/// G7 limits: the 17th `create_hidden` and a `hide()` at 16 hidden are `ProfileHiddenLimit` before any KDF; 16 hidden plus 16
/// damaged directories (32 candidates) each still open, at 32 runs; 33 candidates `ProfileSearchTooLarge` before any run; a
/// create past 32 directories `ProfileLimit` before any run.
#[test]
fn g7_limits() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let vis = visible(&p, "Vis", PASS2);
    for i in 0..16 {
        hidden(&p, &format!("h{i}"), PASS).lock();
    }
    assert_eq!(
        runs(|| code(p.create_hidden(b"h16", PASS, Some(TEST)))),
        ("ProfileHiddenLimit", 0)
    );
    assert_eq!(
        runs(|| code(p.hide(&vis, PASS2))),
        ("ProfileHiddenLimit", 0)
    );
    vis.lock();
    for i in 0..16 {
        damaged(&root, u64::from(i), 10 + i);
    }
    for i in 0..16 {
        let name = format!("h{i}");
        let (o, n) = runs(|| p.open_hidden(name.as_bytes(), PASS).unwrap());
        assert_eq!((o.info().name, n), (name, 32));
        o.lock();
    }
    damaged(&root, 99, 50);
    assert_eq!(
        runs(|| code(p.open_hidden(b"h0", PASS))),
        ("ProfileSearchTooLarge", 0)
    );
    assert_eq!(
        runs(|| code(p.create_hidden(b"x", PASS, Some(TEST)))),
        ("ProfileLimit", 0)
    );
}

/// G7 duplicates: a (name, passphrase) a hidden profile has is `ProfileNameTaken` at `create_hidden`, `hide()`, a hidden
/// rename and a hidden passphrase change; the same name under another passphrase, a raise of the profile's own parameters and
/// a free name are the controls. `hide()` and a hidden rename check the typed passphrase first (`ProfileOpen`); a hidden rename
/// without one is `Argument`.
#[test]
fn g7_duplicates() {
    let _k = kdf_lock();
    let (p, _root) = fresh();
    hidden(&p, "Alice", PASS).lock();
    assert_eq!(
        code(p.create_hidden(b"ALICE", PASS, Some(TEST))),
        "ProfileNameTaken"
    );
    let a2 = hidden(&p, "alice", PASS2);
    // a hidden passphrase change onto a taken pair; the raise of its own parameters is no duplicate
    assert_eq!(
        code(a2.change_passphrase(PASS2, PASS, Some(TEST))),
        "ProfileNameTaken"
    );
    a2.change_passphrase(PASS2, PASS2, Some(TEST)).unwrap();
    a2.change_passphrase(PASS2, PASS3, None).unwrap();
    a2.lock();
    assert_eq!(p.open_hidden(b"alice", PASS3).unwrap().info().name, "alice");

    // hide(): the visible "Bob" under PASS beside a hidden "bob" under PASS
    let bob = visible(&p, "Bob", PASS);
    let hb = hidden(&p, "bob", PASS);
    assert_eq!(code(p.hide(&bob, PASS2)), "ProfileOpen");
    assert_eq!(code(p.hide(&bob, PASS)), "ProfileNameTaken");
    assert_eq!(names(&p), ["Bob", "default"]);
    hb.change_passphrase(PASS, PASS2, None).unwrap();
    p.hide(&bob, PASS).unwrap();
    assert_eq!(names(&p), ["default"]);
    bob.lock();
    hb.lock();

    // a hidden rename
    hidden(&p, "Carol", PASS).lock();
    let dave = hidden(&p, "Dave", PASS);
    assert_eq!(
        code(p.rename(&dave, b"carol", Some(PASS))),
        "ProfileNameTaken"
    );
    assert_eq!(code(p.rename(&dave, b"Dave2", None)), "Argument");
    assert_eq!(code(p.rename(&dave, b"Dave2", Some(PASS2))), "ProfileOpen");
    p.rename(&dave, b"Dave2", Some(PASS)).unwrap();
    assert_eq!(dave.info().name, "Dave2");
    dave.lock();
    assert_eq!(code(p.open_hidden(b"Dave", PASS)), "ProfileOpen");
    assert_eq!(p.open_hidden(b"dave2", PASS).unwrap().info().name, "Dave2");
}

/// §6 / G7: a planted row on a hidden profile: not listed; the open through it `ProfileOpen` before any KDF, the row dropped,
/// nothing else written; the hidden prompt still finds the profile.
#[test]
fn g7_planted_row() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let h = hidden(&p, "Hid", PASS);
    let id = h.info().id;
    let env = std::fs::read(h.core().dir().join("profile.envelope")).unwrap();
    h.lock();
    let def = p.list().unwrap()[0].id.clone();
    std::fs::write(
        root.join("profiles.json"),
        format!(
            r#"{{"format":"scaas.profiles","v":1,"rev":9,"last":null,"profiles":[{{"id":"{def}","name":"default"}},{{"id":"{id}","name":"Planted"}}]}}"#
        ),
    )
    .unwrap();
    assert_eq!(names(&p), ["default"]);
    assert_eq!(runs(|| code(p.open(&id, Some(PASS)))), ("ProfileOpen", 0));
    let ix = String::from_utf8(index(&root).unwrap()).unwrap();
    assert!(!ix.contains(&id) && ix.contains(&def));
    let dir = root.join("p").join(&id);
    assert_eq!(std::fs::read(dir.join("profile.envelope")).unwrap(), env);
    assert_eq!(p.open_hidden(b"Hid", PASS).unwrap().info().id, id);
}

/// Name hint (R3-B-1): `rename`, `hide()` and `show()` re-seal only the label: `pass` stays byte-identical and the profile
/// opens after each (the wraps' AD holds no name); a hint changed on disk opens with `ProfileIndexMismatch` and is rewritten
/// from the label (the hint unchanged opens with no event); a hint planted on a hidden envelope takes it out of the prompt,
/// the open through the list is refused and removes the hint, and the prompt finds it again.
#[test]
fn name_hint() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let eve = visible(&p, "Eve", PASS);
    let id = eve.info().id;
    let pass = envelope(&eve)["pass"].clone();
    p.rename(&eve, b"Eve2", None).unwrap();
    assert_eq!(envelope(&eve)["pass"], pass);
    assert_eq!(envelope(&eve)["name"], "Eve2");
    assert_eq!(names(&p), ["Eve2", "default"]);
    eve.lock();
    let eve = p.open(&id, Some(PASS)).unwrap();
    assert_eq!(eve.info().name, "Eve2");
    assert!(p.drain_events().is_empty());
    p.hide(&eve, PASS).unwrap();
    let e = envelope(&eve);
    assert_eq!((e["pass"].clone(), e.get("name")), (pass.clone(), None));
    assert_eq!(names(&p), ["default"]);
    eve.lock();
    assert_eq!(code(p.open(&id, Some(PASS))), "ProfileOpen");
    let eve = p.open_hidden(b"eve2", PASS).unwrap();
    p.show(&eve).unwrap();
    assert_eq!(envelope(&eve)["pass"], pass);
    assert_eq!(names(&p), ["Eve2", "default"]);
    eve.lock();
    let eve = p.open(&id, Some(PASS)).unwrap();
    assert!(p.drain_events().is_empty());
    eve.lock();

    // a hint changed on disk: at the anchored rev another hash is a rollback (pinned format 8); with the rev raised the
    // label does not open at that rev, a rollback too (owner 2026-11-28, review F-2: it opened before); with the file
    // anchor removed as well (an anchor file and what it covers put back together, spec §14) it opens, the label wins
    let f = root.join("p").join(&id).join("profile.envelope");
    let s = std::fs::read_to_string(&f).unwrap();
    let rev = serde_json::from_str::<Value>(&s).unwrap()["rev"]
        .as_u64()
        .unwrap();
    let s = s.replace(r#""name":"Eve2""#, r#""name":"Mallory""#);
    std::fs::write(&f, &s).unwrap();
    assert_eq!(code(p.open(&id, Some(PASS))), "ProfileRollback");
    let raised = format!(r#""rev":{},"#, rev + 1);
    std::fs::write(&f, s.replace(&format!(r#""rev":{rev},"#), &raised)).unwrap();
    assert_eq!(code(p.open(&id, Some(PASS))), "ProfileRollback");
    std::fs::write(&f, &s).unwrap();
    std::fs::remove_file(f.with_file_name("profile.head")).unwrap();
    p.drain_events();
    let eve = p.open(&id, Some(PASS)).unwrap();
    assert_eq!(eve.info().name, "Eve2");
    assert_eq!(p.drain_events(), [ProfileEvent::ProfileIndexMismatch]);
    assert_eq!(envelope(&eve)["name"], "Eve2");
    eve.lock();

    // a hint planted on a hidden envelope
    let h = hidden(&p, "Hid", PASS);
    let hid = h.info().id;
    h.lock();
    let f = root.join("p").join(&hid).join("profile.envelope");
    let s = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, s.replace(r#""gen":1,"#, r#""gen":1,"name":"Planted","#)).unwrap();
    assert_eq!(code(p.open_hidden(b"Hid", PASS)), "ProfileOpen");
    std::fs::remove_file(root.join("profiles.json")).unwrap();
    assert_eq!(names(&p), ["Eve2", "Planted", "default"]);
    assert_eq!(code(p.open(&hid, Some(PASS))), "ProfileOpen");
    assert!(!std::fs::read_to_string(&f).unwrap().contains("Planted"));
    assert_eq!(names(&p), ["Eve2", "default"]);
    assert_eq!(p.open_hidden(b"Hid", PASS).unwrap().info().id, hid);
}

/// The lock row: the hidden search reads every candidate without its lock and locks only the match: with another hidden
/// profile open (its instance lock held), the search still finds the match; the held one is `ProfileInUse`, and opens once
/// it is locked.
#[test]
fn search_locks_only_the_match() {
    let _k = kdf_lock();
    let (p, _root) = fresh();
    let a = hidden(&p, "Ann", PASS);
    hidden(&p, "Ben", PASS).lock();
    let b = p.open_hidden(b"Ben", PASS).unwrap();
    assert_eq!(b.info().name, "Ben");
    assert_eq!(code(p.open_hidden(b"Ann", PASS)), "ProfileInUse");
    a.lock();
    assert_eq!(p.open_hidden(b"Ann", PASS).unwrap().info().name, "Ann");
}

/// A keychain whose deletes fail (`VaultIo`).
struct NoDelete;

impl ProfileKeychain for NoDelete {
    /// a platform key there (`…unlock`), so its delete is tried and fails (review R2-D-3-reopen: an absent item is not
    /// deleted)
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(name.ends_with(".unlock").then(|| b"k".to_vec()))
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn delete(&self, _: &str) -> Result<(), Error> {
        Err(Error::VaultIo)
    }
}

/// Review A-2 (spec §7.6, §8, CLI-UPR-0013): a `hide()` whose keychain delete fails returns that error after its envelope
/// write, and the open profile says hidden: `rename` then takes the hidden arm (no row, no hint) and `enable_platform` is
/// `Argument`. Twin: before the hide it is visible and listed.
#[test]
fn hide_with_a_failing_keychain_delete_is_hidden() {
    let _k = kdf_lock();
    let (_, root) = fresh();
    let mut c = ProfilesConfig::new(root);
    c.keychain = Some(Arc::new(NoDelete));
    let p = Profiles::new(c).unwrap();
    let o = visible(&p, "Vera", PASS);
    assert_eq!(names(&p), ["Vera", "default"], "control");
    assert_eq!(code(p.hide(&o, PASS)), "VaultIo");
    assert!(o.info().hidden);
    p.rename(&o, b"Wren", Some(PASS)).unwrap();
    assert_eq!(names(&p), ["default"]);
    assert!(envelope(&o).get("name").is_none(), "no hint");
    assert_eq!(
        code(o.enable_platform(PASS, &[1; 32], &[2; 32])),
        "Argument"
    );
}

/// Review A-5 (spec §7.1): a rename that commits between `disable_platform`'s start and its store write lock (the hook) is
/// kept: the label carries the new name, and the next open reports no `ProfileIndexMismatch`. Twin: `enable_platform` there
/// is refused (`StoreConflict`: its envelope was read before), the newer name kept.
#[test]
fn platform_after_a_rename_keeps_the_new_name() {
    let _k = kdf_lock();
    let (p, _root) = fresh();
    let p = Arc::new(p);
    // `f` on `o` with a rename of `o` to `name` at the hook; then `o` locked and opened again
    let renamed_at = |o: OpenProfile, name: &'static [u8], f: &dyn Fn(&OpenProfile)| {
        let o = Arc::new(o);
        let (p2, o2) = (p.clone(), o.clone());
        let mut once = true;
        o.reseal_hook(Box::new(move |s| {
            if s == Step::PlatformLocking && std::mem::take(&mut once) {
                p2.rename(&o2, name, None).unwrap();
            }
            false
        }));
        f(&o);
        // the hook's handle of `o` dropped
        o.reseal_hook(Box::new(|_| false));
        let o = Arc::into_inner(o).unwrap();
        let id = o.info().id;
        o.lock();
        p.drain_events();
        let o = p.open(&id, Some(PASS)).unwrap();
        assert_eq!(o.info().name.as_bytes(), name);
        assert!(p.drain_events().is_empty(), "no ProfileIndexMismatch");
        o
    };
    let o = visible(&p, "Old", PASS);
    o.enable_platform(PASS, &[1; 32], &[2; 32]).unwrap();
    let o = renamed_at(o, b"New", &|o| o.disable_platform().unwrap());
    renamed_at(o, b"Newer", &|o| {
        assert_eq!(
            code(o.enable_platform(PASS, &[1; 32], &[2; 32])),
            "StoreConflict"
        )
    });
}

/// The envelope file's text of profile `id` under `root`, and its `,"platform":{…}` part (empty without one).
fn platform_text(root: &Path, id: &str) -> (PathBuf, String, String) {
    let f = root.join("p").join(id).join("profile.envelope");
    let t = std::fs::read_to_string(&f).unwrap();
    let pl = match (t.find(r#","platform":"#), t.find(r#","label":"#)) {
        (Some(a), Some(b)) => t[a..b].to_string(),
        _ => String::new(),
    };
    (f, t, pl)
}

/// `old` (a `,"platform":{…}` part) put back into the envelope file `f` in place of its own, and the file anchor removed
/// with it (an anchor file and what it covers written back together, spec §14: no keychain).
fn put_back(f: &Path, old: &str) {
    let t = std::fs::read_to_string(f).unwrap();
    let t = match (t.find(r#","platform":"#), t.find(r#","label":"#)) {
        (Some(a), Some(b)) => format!("{}{old}{}", &t[..a], &t[b..]),
        (None, Some(b)) => format!("{}{old}{}", &t[..b], &t[b..]),
        _ => panic!("no label"),
    };
    std::fs::write(f, t).unwrap();
    let _ = std::fs::remove_file(f.with_file_name("profile.head"));
}

/// Review H-8 = G-2 = B-6 (controller 2026-11-28 call 1, owner: no; spec §7.1, §7.6): with no keychain nothing removes the
/// platform key, so the label names the wrap it allows (`platform`, the wrap's id, also in the wrap's AD) and
/// `disable_platform` takes it out. An old `platform` put back after a disable is refused (`ProfileFormat`, by the platform
/// secret and by the passphrase); after a new enable, the old wrap is refused, and so is the old wrap under the new id (its
/// AD names the old one). Positive controls: the enabled wrap opens; the passphrase opens once the put-back is gone.
#[test]
fn platform_wrap_put_back_after_disable_is_refused() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let o = visible(&p, "Vera", PASS);
    let id = o.info().id;
    let (salt, secret) = ([1u8; 32], [2u8; 32]);
    o.enable_platform(PASS, &salt, &secret).unwrap();
    o.lock();
    let (f, _, old) = platform_text(&root, &id);
    assert!(!old.is_empty());
    let o = p.open_platform(&id, &secret).unwrap();
    assert_eq!(o.info().name, "Vera", "control: the enabled wrap opens");
    o.disable_platform().unwrap();
    o.lock();
    let (_, clean, _) = platform_text(&root, &id);
    put_back(&f, &old);
    assert_eq!(code(p.open_platform(&id, &secret)), "ProfileFormat");
    assert_eq!(code(p.open(&id, Some(PASS))), "ProfileFormat");
    std::fs::write(&f, &clean).unwrap();
    let o = p.open(&id, Some(PASS)).unwrap();
    o.enable_platform(PASS, &[3; 32], &[4; 32]).unwrap();
    o.lock();
    let (_, _, new) = platform_text(&root, &id);
    put_back(&f, &old);
    assert_eq!(code(p.open_platform(&id, &secret)), "ProfileFormat");
    // the old wrap and salt under the new wrap's id: the label matches, the wrap's AD does not
    let wid = |pl: &str| {
        serde_json::from_str::<Value>(&pl[r#","platform":"#.len()..]).unwrap()["id"].clone()
    };
    let relabeled = old.replace(wid(&old).as_str().unwrap(), wid(&new).as_str().unwrap());
    put_back(&f, &relabeled);
    assert_eq!(code(p.open_platform(&id, &secret)), "ProfileOpen");
    put_back(&f, &new);
    assert_eq!(p.open_platform(&id, &[4; 32]).unwrap().info().name, "Vera");
}

/// Review H-8 (spec §7.1 the label re-sealed at every envelope write): on a visible profile with platform unlock, `rename`
/// keeps the wrap and the label's `platform` (the platform secret still opens it, under the new name); `hide()` drops both,
/// and after `show()` the profile has no platform wrap until it is enabled again, which then opens it.
#[test]
fn platform_survives_a_rename_not_a_hide() {
    let _k = kdf_lock();
    let (p, _root) = fresh();
    let o = visible(&p, "Rhea", PASS);
    let id = o.info().id;
    o.enable_platform(PASS, &[1; 32], &[2; 32]).unwrap();
    p.rename(&o, b"Rhea2", None).unwrap();
    o.lock();
    let o = p.open_platform(&id, &[2; 32]).unwrap();
    assert_eq!(o.info().name, "Rhea2");
    p.hide(&o, PASS).unwrap();
    assert!(envelope(&o).get("platform").is_none());
    p.show(&o).unwrap();
    o.lock();
    assert_eq!(code(p.open_platform(&id, &[2; 32])), "ProfileOpen");
    let o = p.open(&id, Some(PASS)).unwrap();
    o.enable_platform(PASS, &[1; 32], &[2; 32]).unwrap();
    o.lock();
    assert_eq!(p.open_platform(&id, &[2; 32]).unwrap().info().name, "Rhea2");
}

/// Review A-4 = G-4 (+ H-14's salt half; spec §7.1, AGENTS bound decode): `platform` is checked at parse: a salt that is not
/// 32 bytes, a wrap that is not 60, a wrap id that is not 16, or a `platform` on an envelope without a name (hidden) is
/// `ProfileFormat` (`platform_salt` and the opens), so no salt of another length reaches the app. Control: the file as
/// written gives its 32-byte salt.
#[test]
fn platform_checked_at_parse() {
    let _k = kdf_lock();
    let (p, root) = fresh();
    let o = visible(&p, "Ivo", PASS);
    let id = o.info().id;
    o.enable_platform(PASS, &[1; 32], &[2; 32]).unwrap();
    o.lock();
    let (f, good, pl) = platform_text(&root, &id);
    assert_eq!(p.platform_salt(&id).unwrap(), Some(vec![1; 32]), "control");
    let v: Value = serde_json::from_str(&pl[r#","platform":"#.len()..]).unwrap();
    let b64 = |n: usize| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(vec![7u8; n])
    };
    let field = |k: &str| v[k].as_str().unwrap().to_string();
    for (k, n) in [
        ("salt", 31),
        ("salt", 33),
        ("wrap", 59),
        ("wrap", 61),
        ("id", 15),
        ("id", 17),
    ] {
        std::fs::write(&f, good.replace(&field(k), &b64(n))).unwrap();
        assert_eq!(code(p.platform_salt(&id)), "ProfileFormat", "{k} {n}");
        assert_eq!(
            code(p.open_platform(&id, &[2; 32])),
            "ProfileFormat",
            "{k} {n}"
        );
    }
    let name = r#""name":"Ivo","#;
    assert!(good.contains(name));
    std::fs::write(&f, good.replace(name, "")).unwrap();
    assert_eq!(code(p.platform_salt(&id)), "ProfileFormat", "no name");
    std::fs::write(&f, &good).unwrap();
    assert_eq!(p.open_platform(&id, &[2; 32]).unwrap().info().name, "Ivo");
}

/// Carry-over of review A-5 (spec §8, §10 "rename"): `rename` takes the hidden flag under the store write lock: a `hide()`
/// that commits between `rename`'s start and its lock (the hook) is not undone (`StoreConflict`, the profile stays hidden:
/// no row, no hint). Control: with no hide between, the rename lands.
#[test]
fn rename_after_a_hide_keeps_it_hidden() {
    type Then = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
    let _k = kdf_lock();
    let (_, root) = fresh();
    // `Profiles`' hook runs what `then` holds, once, at `Step::Renaming`
    let then: Then = Arc::default();
    let t = then.clone();
    let mut c = ProfilesConfig::new(root);
    c.hook = Some(Box::new(move |s| {
        if s == Step::Renaming {
            if let Some(f) = t.lock().unwrap().take() {
                f();
            }
        }
        false
    }));
    let p = Arc::new(Profiles::new(c).unwrap());
    let o = Arc::new(visible(&p, "Hal", PASS));
    p.rename(&o, b"Hal2", None).unwrap();
    assert_eq!(names(&p), ["Hal2", "default"], "control");
    let (p2, o2) = (p.clone(), o.clone());
    *then.lock().unwrap() = Some(Box::new(move || p2.hide(&o2, PASS).unwrap()));
    assert_eq!(code(p.rename(&o, b"Hal3", None)), "StoreConflict");
    assert!(o.info().hidden);
    assert_eq!(names(&p), ["default"]);
    assert!(envelope(&o).get("name").is_none(), "no hint");
}

/// What a hook runs once.
type Then = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// Profiles whose hook runs what the returned slot holds, once, at `step`.
fn hooked(root: PathBuf, step: Step) -> (Arc<Profiles>, Then) {
    let then: Then = Arc::default();
    let t = then.clone();
    let mut c = ProfilesConfig::new(root);
    c.hook = Some(Box::new(move |s| {
        if s == step {
            if let Some(f) = t.lock().unwrap().take() {
                f();
            }
        }
        false
    }));
    (Arc::new(Profiles::new(c).unwrap()), then)
}

/// Carry-over of review A-5 (spec §8 "show"): `show` reads the profile's name under the store write lock: a hidden rename
/// that commits between `show`'s start and its lock (the hook) is not undone (the new name is shown). Control: a show with
/// nothing between.
#[test]
fn show_after_a_rename_keeps_the_new_name() {
    let _k = kdf_lock();
    let (_, root) = fresh();
    let (p, then) = hooked(root, Step::Showing);
    let o = Arc::new(hidden(&p, "Ina", PASS));
    p.show(&o).unwrap();
    assert_eq!(names(&p), ["Ina", "default"], "control");
    p.hide(&o, PASS).unwrap();
    let (p2, o2) = (p.clone(), o.clone());
    *then.lock().unwrap() = Some(Box::new(move || {
        p2.rename(&o2, b"Ina2", Some(PASS)).unwrap()
    }));
    p.show(&o).unwrap();
    assert_eq!(names(&p), ["Ina2", "default"]);
    assert_eq!(envelope(&o)["name"], "Ina2");
}

/// Carry-over of review A-5 (spec §8 "hide"): `hide` takes the profile's name again under the store write lock: a rename
/// that commits between `hide`'s read of the name and its read of the envelope (the hook) is not undone (`StoreConflict`,
/// the profile stays visible under the new name). Control: with nothing between, the hide lands.
#[test]
fn hide_after_a_rename_keeps_the_new_name() {
    let _k = kdf_lock();
    let (_, root) = fresh();
    let (p, then) = hooked(root, Step::Hiding);
    let o = Arc::new(visible(&p, "Jo", PASS));
    p.hide(&o, PASS).unwrap();
    assert_eq!(names(&p), ["default"], "control");
    p.show(&o).unwrap();
    let (p2, o2) = (p.clone(), o.clone());
    *then.lock().unwrap() = Some(Box::new(move || p2.rename(&o2, b"Jo2", None).unwrap()));
    assert_eq!(code(p.hide(&o, PASS)), "StoreConflict");
    assert!(!o.info().hidden);
    assert_eq!(names(&p), ["Jo2", "default"]);
    assert_eq!(envelope(&o)["name"], "Jo2");
}
