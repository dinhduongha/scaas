// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! User profiles (spec docs/superpowers/specs/2026-11-27-user-profiles.md, plan docs/superpowers/plans/2026-11-27-user-profiles.md).
//! The store of `scaas-profile` (owner 2026-11-27: its own crate). UP5, the sealed store core (§5, §7.1 "Refusals by state", §7.2, §7.3 step 1; §17 G1, store files, G5, anchor, re-created
//! items, re-seal writes, G11): each negative test with its positive control; the manifest and anchor rows of
//! smartcontracts/vectors/profile/items.json. Profiles are built by hand: a generation directory and a `ProfileKeys` with a
//! fresh `DEK_p` (`create_dek`, no Argon2id).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::Engine;
use scaas_profile::{
    Anchor, Core, CoreOpen, Error, Head, Manifest, PoolPage, PoolTree, ProfileKeychain,
    ProfilePart, Verdict,
};
use scaas_ua::wallet::ProfileKeys;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(feature = "test-hooks")]
use std::time::Duration;

const ID: &str = "01a21ce0-6e7b-7e63-9b1d-f667cc7d8daa";
const SDK: ProfilePart = ProfilePart::Sdk;
const PQCHAT: ProfilePart = ProfilePart::PqChat;
const PQVAULT: ProfilePart = ProfilePart::PqVault;
/// A pqchat-core key holding a UA and a Matrix room id (spec §7.2 "File name").
const SESSION: &str =
    "session:0x1b10fe0ecad6db2b08f128756e79939f5b6139551516e48fcc1cdde88b8be4d1:!AbCdEf:matrix.org";

fn tmp() -> PathBuf {
    use std::hash::{BuildHasher, RandomState};
    let d = std::env::temp_dir().join(format!(
        "scaas-profile-{}-{:x}",
        std::process::id(),
        RandomState::new().hash_one(0u8)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn keys() -> Arc<ProfileKeys> {
    let k = ProfileKeys::new();
    k.create_dek().unwrap();
    Arc::new(k)
}

fn at(dir: &Path, keys: &Arc<ProfileKeys>, envelope: Head) -> CoreOpen {
    CoreOpen {
        dir: dir.to_path_buf(),
        id: ID.into(),
        gen: 1,
        keys: Some(keys.clone()),
        keychain: None,
        envelope,
        migration_pending: false,
    }
}

fn env1() -> Head {
    Head::of(1, b"profile.envelope at rev 1")
}

fn open(dir: &Path, keys: &Arc<ProfileKeys>) -> Result<Core, Error> {
    Core::open(at(dir, keys, env1()))
}

fn item(rev: u64, body: &str) -> Vec<u8> {
    format!(r#"{{"rev":{rev},"body":"{body}"}}"#).into_bytes()
}

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

fn file_of(dir: &Path, keys: &ProfileKeys, part: &str, name: &str) -> PathBuf {
    dir.join("g1").join(keys.item_file(part, name).unwrap())
}

fn manifest_file(dir: &Path, keys: &ProfileKeys, part: &str) -> PathBuf {
    file_of(dir, keys, "profile", &format!("manifest:{part}"))
}

fn names(m: &BTreeMap<String, u64>) -> Vec<&str> {
    m.keys().map(String::as_str).collect()
}

/// G1: no item or part name in any file name of the generation nor in any byte of it; control: the opened manifests list them.
#[test]
fn g1_no_name_on_disk() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "endpoints"))
        .unwrap();
    c.put_if(SDK, "keystore", None, &item(1, "seeds")).unwrap();
    c.put_raw(PQCHAT, SESSION, 0, &item(1, "state")).unwrap();
    drop(c.lock_item(SDK, "keystore").unwrap());
    let words = [
        "settings",
        "keystore",
        "pqchat",
        "manifest",
        "profile",
        SESSION,
        "0x1b10fe0ecad6db2b08f128756e79939f5b6139551516e48fcc1cdde88b8be4d1",
        "!AbCdEf:matrix.org",
        "endpoints",
    ];
    let mut files = 0;
    for e in std::fs::read_dir(d.join("g1")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        let hex = name.strip_suffix(".lock").unwrap_or(&name);
        assert!(
            hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "file name {name}"
        );
        let bytes = std::fs::read(e.path()).unwrap();
        for w in words {
            assert!(!name.contains(w), "{w} in a file name");
            assert!(
                !bytes.windows(w.len()).any(|x| x == w.as_bytes()),
                "{w} in the bytes of {name}"
            );
        }
        files += 1;
    }
    // three items, two manifests, one lock
    assert_eq!(files, 6);
    // control: the manifests, opened, list every name
    assert_eq!(
        names(&c.manifest(SDK).unwrap().items),
        ["keystore", "settings"]
    );
    assert_eq!(names(&c.manifest(PQCHAT).unwrap().items), [SESSION]);
}

/// Store files (R2-A-1): a FileStore temporary a kill left is removed at the next open; `.lock` files are accepted; any other
/// file is `VaultFormat`. Control: a clean generation opens.
#[test]
fn store_files_temporaries_locks_others() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    drop(c.lock_item(SDK, "settings").unwrap());
    drop(c);
    assert_eq!(code(open(&d, &k)), "ok", "control: a clean generation");
    // what a process killed between a FileStore write and its rename leaves
    let f = file_of(&d, &k, "sdk", "settings");
    let tmp = d.join("g1").join(format!(
        "{}.tmp.4242.7",
        f.file_name().unwrap().to_str().unwrap()
    ));
    std::fs::write(&tmp, b"partial").unwrap();
    let c = open(&d, &k).unwrap();
    assert!(!tmp.exists(), "the temporary removed at open");
    assert!(
        d.join("g1")
            .join(format!("{}.lock", f.file_name().unwrap().to_str().unwrap()))
            .exists(),
        "the lock file kept"
    );
    assert_eq!(c.get(SDK, "settings").unwrap().unwrap().1, 1);
    drop(c);
    for other in ["notes.txt", "keystore", "settings.tmp.1.2"] {
        let p = d.join("g1").join(other);
        std::fs::write(&p, b"x").unwrap();
        assert_eq!(code(open(&d, &k)), "VaultFormat", "{other}");
        std::fs::remove_file(&p).unwrap();
    }
    std::fs::create_dir(d.join("g1").join("0".repeat(64))).unwrap();
    assert_eq!(code(open(&d, &k)), "VaultFormat", "a directory");
}

/// G5: an old copy of an item put back reads (rolled back, spec §7.2, review C-3) and refuses writes (`ProfileRollback`) until
/// `accept_rollback`; control: the current copy reads.
#[test]
fn g5_old_item_put_back() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "old")).unwrap();
    let f = file_of(&d, &k, "sdk", "settings");
    let old = std::fs::read(&f).unwrap();
    c.put_if(SDK, "settings", Some(1), &item(2, "new")).unwrap();
    let (pt, rev) = c.get(SDK, "settings").unwrap().unwrap();
    assert_eq!((&pt[..], rev), (&item(2, "new")[..], 2), "control");
    std::fs::write(&f, &old).unwrap();
    assert_eq!(
        &c.get(SDK, "settings").unwrap().unwrap().0[..],
        &item(1, "old")[..]
    );
    assert_eq!(
        code(c.put_if(SDK, "settings", Some(1), &item(2, "again"))),
        "ProfileRollback"
    );
    c.accept_rollback(SDK, "settings").unwrap();
    c.put_if(SDK, "settings", Some(1), &item(2, "again"))
        .unwrap();
}

/// G5: a deleted item put back (at its tombstone) reads as rolled back and refuses writes (`ProfileRollback`; spec §7.2,
/// review C-3; the next open removes it, review A-9); control: after the delete it reads as absent.
#[test]
fn g5_deleted_item_put_back() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    let f = file_of(&d, &k, "sdk", "settings");
    let old = std::fs::read(&f).unwrap();
    c.delete(SDK, "settings").unwrap();
    assert!(!f.exists());
    assert!(c.get(SDK, "settings").unwrap().is_none(), "control");
    assert_eq!(
        c.manifest(SDK).unwrap().tombstones.get("settings"),
        Some(&1)
    );
    std::fs::write(&f, &old).unwrap();
    assert_eq!(
        &c.get(SDK, "settings").unwrap().unwrap().0[..],
        &item(1, "a")[..]
    );
    assert_eq!(
        code(c.put_if(SDK, "settings", None, &item(1, "b"))),
        "ProfileRollback"
    );
}

/// G5: an item its manifest lists whose file is missing is `ProfileDamaged`; control: it reads before.
#[test]
fn g5_listed_item_removed() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    assert!(c.get(SDK, "settings").unwrap().is_some(), "control");
    std::fs::remove_file(file_of(&d, &k, "sdk", "settings")).unwrap();
    assert_eq!(code(c.get(SDK, "settings")), "ProfileDamaged");
    assert_eq!(
        code(c.put_if(SDK, "settings", None, &item(1, "b"))),
        "ProfileDamaged"
    );
}

/// G5, anchor: an old manifest under the anchor is `ProfileRollback`, and so is another manifest at the anchor's rev; control:
/// the current one opens.
#[test]
fn g5_old_manifest_under_anchor() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    let m = manifest_file(&d, &k, "sdk");
    let old = std::fs::read(&m).unwrap();
    c.put_if(SDK, "keystore", None, &item(1, "b")).unwrap();
    let now = std::fs::read(&m).unwrap();
    drop(c);
    assert_eq!(code(open(&d, &k)), "ok", "control");
    std::fs::write(&m, &old).unwrap();
    assert_eq!(code(open(&d, &k)), "ProfileRollback", "an old manifest");
    std::fs::write(&m, &now).unwrap();
    assert_eq!(code(open(&d, &k)), "ok", "control: put back");
    // another profile directory under the same keys: its manifest at the same rev opens, its hash differs
    let d2 = tmp();
    let c2 = open(&d2, &k).unwrap();
    c2.put_if(SDK, "sdk.state", None, &item(1, "c")).unwrap();
    c2.put_if(SDK, "keystore", None, &item(1, "d")).unwrap();
    std::fs::copy(manifest_file(&d2, &k, "sdk"), &m).unwrap();
    assert_eq!(
        code(open(&d, &k)),
        "ProfileRollback",
        "another hash at the same rev"
    );
}

/// G5: two writers of two items of one part both land in its manifest, though the second's manifest write lands between the
/// first's manifest read and its write (two cores over one directory, as two processes).
#[cfg(feature = "test-hooks")]
#[test]
fn g5_two_writers_both_land() {
    let (d, k) = (tmp(), keys());
    let a = open(&d, &k).unwrap();
    let b = Arc::new(open(&d, &k).unwrap());
    let b2 = b.clone();
    a.before_manifest_write(Box::new(move || {
        b2.put_if(SDK, "sdk.state", None, &item(1, "b")).unwrap();
    }));
    a.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    let m = a.manifest(SDK).unwrap();
    assert_eq!(names(&m.items), ["sdk.state", "settings"]);
    assert_eq!(m.rev, 2);
    assert!(b.get(SDK, "settings").unwrap().is_some());
    assert!(a.get(SDK, "sdk.state").unwrap().is_some());
}

/// Anchor (R3-A-1): a kill between a manifest write and its anchor, or between an envelope write and its anchor, opens with no
/// event and the anchor follows; an envelope below the anchor, or another hash at its rev, is `ProfileRollback`.
#[test]
fn anchor_follows_a_crash_refuses_a_rollback() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    let head = d.join("profile.head");
    let old = std::fs::read(&head).unwrap();
    c.put_if(SDK, "settings", Some(1), &item(2, "b")).unwrap();
    let now = std::fs::read(&head).unwrap();
    assert_ne!(old, now);
    drop(c);
    // the manifest's write landed, its anchor's did not
    std::fs::write(&head, &old).unwrap();
    let c = open(&d, &k).unwrap();
    assert_eq!(std::fs::read(&head).unwrap(), now, "the anchor followed");
    assert_eq!(c.get(SDK, "settings").unwrap().unwrap().1, 2);
    drop(c);
    // the envelope's write landed (rev 2), its anchor's did not
    let env2 = Head::of(2, b"profile.envelope at rev 2");
    let c = Core::open(at(&d, &k, env2.clone())).unwrap();
    let a: Value = serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
    assert_eq!(a["envelope"]["rev"], 2, "the anchor followed the envelope");
    drop(c);
    assert_eq!(
        code(Core::open(at(&d, &k, env1()))),
        "ProfileRollback",
        "an envelope below the anchor"
    );
    assert_eq!(
        code(Core::open(at(&d, &k, Head::of(2, b"another envelope")))),
        "ProfileRollback",
        "another envelope at the anchor's rev"
    );
    let c = Core::open(at(&d, &k, env2)).unwrap();
    // an envelope write through the core: the anchor follows at once
    c.set_envelope(Head::of(3, b"profile.envelope at rev 3"))
        .unwrap();
    let a: Value = serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
    assert_eq!(a["envelope"]["rev"], 3);
}

/// Re-created items (N-2, N-3): an item deleted then created again continues above its tombstone and reads with no event; the
/// face shows the caller its own revision. Control: an item never deleted is stored at the caller's revision.
#[test]
fn recreated_item_above_its_tombstone() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    c.put_if(SDK, "settings", Some(1), &item(2, "a")).unwrap();
    c.put_if(SDK, "keystore", None, &item(1, "k")).unwrap();
    c.delete(SDK, "settings").unwrap();
    c.put_if(SDK, "settings", None, &item(1, "again")).unwrap();
    drop(c);
    let c = open(&d, &k).unwrap();
    let (pt, rev) = c.get(SDK, "settings").unwrap().unwrap();
    assert_eq!((&pt[..], rev), (&item(1, "again")[..], 1));
    let m = c.manifest(SDK).unwrap();
    assert_eq!(m.items.get("settings"), Some(&3), "above the tombstone (2)");
    assert!(m.tombstones.is_empty());
    assert_eq!(m.items.get("keystore"), Some(&1), "control");
    c.put_if(SDK, "settings", Some(1), &item(2, "next"))
        .unwrap();
    assert_eq!(c.get(SDK, "settings").unwrap().unwrap().1, 2);
    assert_eq!(c.manifest(SDK).unwrap().items.get("settings"), Some(&4));
    // the caller's own revision is what put_if compares
    assert_eq!(
        code(c.put_if(SDK, "settings", Some(4), &item(5, "x"))),
        "StoreConflict"
    );
}

/// Re-seal writes (R2-A-2, §7.3 step 1): a writer waits for the store write lock (never `StoreConflict`) and lands after its
/// release; one held past the (shortened) wait is `ProfileBusy` and writes nothing.
#[cfg(feature = "test-hooks")]
#[test]
fn writer_waits_then_busy() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let g = c.write_lock().unwrap();
    let c2 = c.clone();
    let t = std::thread::spawn(move || c2.put_if(SDK, "settings", None, &item(1, "waited")));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!t.is_finished(), "the writer waits");
    drop(g);
    t.join().unwrap().unwrap();
    assert_eq!(c.get(SDK, "settings").unwrap().unwrap().1, 1, "it landed");
    // a stalled re-seal: held past the wait
    c.set_write_wait(Duration::from_millis(100));
    let g = c.write_lock().unwrap();
    let c2 = c.clone();
    let r = std::thread::spawn(move || c2.put_if(SDK, "keystore", None, &item(1, "k")))
        .join()
        .unwrap();
    assert_eq!(code(r), "ProfileBusy");
    drop(g);
    assert!(c.get(SDK, "keystore").unwrap().is_none(), "nothing written");
    assert!(!file_of(&d, &k, "sdk", "keystore").exists());
}

/// G11: a sealed item that does not open is `VaultFormat` (not `VaultIo`); control: it reads before.
#[test]
fn sealed_item_not_opening_is_vault_format() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    assert!(c.get(SDK, "settings").unwrap().is_some(), "control");
    let f = file_of(&d, &k, "sdk", "settings");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut sealed = b64.decode(v["sealed"].as_str().unwrap()).unwrap();
    sealed[20] ^= 1;
    v["sealed"] = b64.encode(&sealed).into();
    std::fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(code(c.get(SDK, "settings")), "VaultFormat");
    std::fs::write(&f, b"{\"rev\":1,\"sealed\":\"not base64\"}").unwrap();
    assert_eq!(code(c.get(SDK, "settings")), "VaultFormat");
    std::fs::write(&f, b"{\"rev\":1,\"plain\":true}").unwrap();
    assert_eq!(code(c.get(SDK, "settings")), "VaultFormat", "a plain item");
}

/// Bounds: 65,536 manifest entries per part, tombstones included (`ProfilePartFull`, nothing written); the 16 MiB plain bound.
#[test]
fn part_and_item_bounds() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    // a manifest of 65,534 items and one tombstone, sealed in place by hand
    let items: Vec<(String, u64)> = (0..65_534).map(|i| (format!("i{i}"), 1)).collect();
    let m = Manifest::from_lists(1, items, vec![("t".into(), 1)]).unwrap();
    let json = m.json("pqvault").unwrap();
    let sealed = k
        .seal_item("profile", "manifest:pqvault", 1, &json)
        .unwrap();
    let file = format!(
        r#"{{"rev":1,"sealed":"{}"}}"#,
        base64::engine::general_purpose::STANDARD.encode(sealed)
    );
    std::fs::write(manifest_file(&d, &k, "pqvault"), file).unwrap();
    // the 65,536th entry (control), a re-creation over the tombstone (no new entry), then one more refused
    c.put_if(PQVAULT, "new", None, &item(1, "x")).unwrap();
    c.put_if(PQVAULT, "t", None, &item(1, "x")).unwrap();
    assert_eq!(
        code(c.put_if(PQVAULT, "one-more", None, &item(1, "x"))),
        "ProfilePartFull"
    );
    assert!(
        !file_of(&d, &k, "pqvault", "one-more").exists(),
        "nothing written"
    );
    assert_eq!(
        code(Manifest::from_lists(
            1,
            (0..65_537).map(|i| (format!("i{i}"), 1)).collect(),
            vec![]
        )),
        "ProfilePartFull"
    );
    // the plain bound: 16 MiB round-trips, one byte more is refused
    let mut big = br#"{"rev":1,"b":""#.to_vec();
    big.resize((16 << 20) - 2, b'A');
    big.extend_from_slice(br#""}"#);
    c.put_if(SDK, "sdk.state", None, &big).unwrap();
    let (pt, rev) = c.get(SDK, "sdk.state").unwrap().unwrap();
    assert_eq!((pt.len(), rev), (16 << 20, 1));
    big.insert(10, b' ');
    assert_eq!(code(c.put_if(SDK, "sdk.state", Some(1), &big)), "Argument");
    assert_eq!(
        code(c.put_if(SDK, "settings", None, b"{}")),
        "Argument",
        "no rev"
    );
}

/// §7.1 "Refusals by state", §5: the unprotected `g0` has plain names, part `sdk` and `settings` only (the legacy items only
/// under `migration: pending`), no manifest; a sealed item in it is `ProfileFormat`; a generation other than `g0` is refused.
#[test]
fn unprotected_g0() {
    let d = tmp();
    let o = |gen, migration_pending| CoreOpen {
        dir: d.clone(),
        id: ID.into(),
        gen,
        keys: None,
        keychain: None,
        envelope: Head::of(1, b"unprotected envelope"),
        migration_pending,
    };
    assert_eq!(
        code(Core::open(o(1, false))),
        "ProfileFormat",
        "g1 unprotected"
    );
    let mut protected = at(&d, &keys(), env1());
    protected.gen = 0;
    assert_eq!(code(Core::open(protected)), "ProfileFormat", "g0 protected");
    let c = Core::open(o(0, false)).unwrap();
    c.put_if(SDK, "settings", None, &item(1, "plain")).unwrap();
    assert_eq!(
        std::fs::read(d.join("g0/settings")).unwrap(),
        item(1, "plain")
    );
    assert_eq!(c.get(SDK, "settings").unwrap().unwrap().1, 1);
    for (part, name) in [(SDK, "keystore"), (SDK, "sdk.state"), (PQVAULT, "x")] {
        assert_eq!(
            code(c.put_if(part, name, None, &item(1, "secret"))),
            "ProfilePassphraseRequired",
            "{name}"
        );
    }
    assert!(c.get(SDK, "keystore").unwrap().is_none());
    // a sealed item in an unprotected profile: refused to read and to write
    let sealed = br#"{"rev":2,"sealed":"AAAA"}"#;
    assert_eq!(
        code(c.put_if(SDK, "settings", Some(1), sealed)),
        "ProfileFormat"
    );
    std::fs::write(d.join("g0/settings"), sealed).unwrap();
    assert_eq!(code(c.get(SDK, "settings")), "ProfileFormat");
    std::fs::write(d.join("g0/settings"), item(1, "plain")).unwrap();
    // a keystore item without `migration: pending`
    std::fs::write(d.join("g0/keystore"), item(3, "legacy")).unwrap();
    assert_eq!(code(c.get(SDK, "keystore")), "ProfileFormat");
    drop(c);
    // control: a migrated "default" holds them
    let c = Core::open(o(0, true)).unwrap();
    assert_eq!(c.get(SDK, "keystore").unwrap().unwrap().1, 3);
    c.put_if(SDK, "keystore", Some(3), &item(4, "legacy"))
        .unwrap();
    assert!(!d.join("g0").read_dir().unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_str()
        .unwrap()
        .starts_with("manifest")));
}

/// A test keychain (spec §11 `ProfileKeychain`).
#[derive(Default)]
struct Keychain(Mutex<HashMap<String, Vec<u8>>>);

impl ProfileKeychain for Keychain {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.0.lock().unwrap().get(name).cloned())
    }
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        self.0.lock().unwrap().insert(name.into(), bytes.to_vec());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<(), Error> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

/// Anchor (R3-A-1): with a keychain both anchors are written and compared by one rule. A client without a keychain taking a
/// turn leaves the keychain's anchor behind: the next open follows, no event. A manifest and `profile.head` put back together
/// pass the file (the residual of §14) and are `ProfileRollback` by the keychain's anchor.
#[test]
fn keychain_anchor() {
    let (d, k) = (tmp(), keys());
    let kc = Arc::new(Keychain::default());
    let with = || {
        let mut o = at(&d, &k, env1());
        o.keychain = Some(kc.clone() as Arc<dyn ProfileKeychain>);
        Core::open(o)
    };
    let name = format!("scaas.profile.{ID}.head");
    let c = with().unwrap();
    c.put_if(SDK, "settings", None, &item(1, "a")).unwrap();
    let file = std::fs::read(d.join("profile.head")).unwrap();
    assert_eq!(kc.0.lock().unwrap().get(&name), Some(&file));
    drop(c);
    // the CLI's turn (no keychain)
    let c = open(&d, &k).unwrap();
    c.put_if(SDK, "settings", Some(1), &item(2, "b")).unwrap();
    let m = manifest_file(&d, &k, "sdk");
    let (old_m, old_head) = (
        std::fs::read(&m).unwrap(),
        std::fs::read(d.join("profile.head")).unwrap(),
    );
    drop(c);
    let c = with().unwrap();
    let file = std::fs::read(d.join("profile.head")).unwrap();
    assert_eq!(kc.0.lock().unwrap().get(&name), Some(&file), "followed");
    c.put_if(SDK, "settings", Some(2), &item(3, "c")).unwrap();
    drop(c);
    // the manifest and the anchor file put back together
    std::fs::write(&m, old_m).unwrap();
    std::fs::write(d.join("profile.head"), old_head).unwrap();
    assert_eq!(code(open(&d, &k)), "ok", "the file alone does not see it");
    assert_eq!(code(with()), "ProfileRollback");
}

fn rows() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../smartcontracts/vectors/profile/items.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn list(v: &Value) -> Vec<(String, u64)> {
    serde_json::from_value(v.clone()).unwrap()
}

/// A row's pruned-epoch watermarks (absent: none).
fn pruned(r: &Value) -> Vec<(String, u64)> {
    r.get("pruned").map(list).unwrap_or_default()
}

/// Pinned format 7: every manifest row serialises to its bytes and parses back; the refusals (`ProfileFormat`, `VaultFormat`
/// at the store) refused.
#[test]
fn manifest_rows() {
    let v = rows();
    let ok = v["manifests"].as_array().unwrap();
    assert!(ok.len() >= 5);
    for r in ok {
        let (part, rev) = (r["part"].as_str().unwrap(), r["rev"].as_u64().unwrap());
        let m = Manifest::from_lists(rev, list(&r["items"]), list(&r["tombstones"]))
            .and_then(|m| m.with_pruned(pruned(r)))
            .unwrap();
        let json = r["json"].as_str().unwrap();
        assert_eq!(
            String::from_utf8(m.json(part).unwrap().to_vec()).unwrap(),
            json,
            "{}",
            r["case"]
        );
        let back = Manifest::parse(part, rev, json.as_bytes()).unwrap();
        assert_eq!(&back.json(part).unwrap()[..], json.as_bytes());
        assert_eq!(
            code(Manifest::parse("other", rev, json.as_bytes())),
            "VaultFormat"
        );
        assert_eq!(
            code(Manifest::parse(part, rev + 1, json.as_bytes())),
            "VaultFormat"
        );
    }
    let bad = v["manifest_refusals"].as_array().unwrap();
    assert!(!bad.is_empty());
    for r in bad {
        assert_eq!(r["error"], "ProfileFormat");
        let m = Manifest::from_lists(
            r["rev"].as_u64().unwrap(),
            list(&r["items"]),
            list(&r["tombstones"]),
        )
        .and_then(|m| m.with_pruned(pruned(r)));
        assert_eq!(code(m), "ProfileFormat", "{}", r["case"]);
    }
}

fn tree(v: &Value) -> PoolTree {
    match v.as_str().unwrap() {
        "zether" => PoolTree::Zether,
        "pqz" => PoolTree::Pqz,
        o => panic!("{o}"),
    }
}

/// CLI-UPR-0019's pinned forms: every pool page row serialises to its bytes, parses back at its id and rev (another id or
/// rev `VaultFormat`) and has its item name; part `sdk`'s manifest with its roots (without roots: the rows of
/// [`manifest_rows`], byte-identical); the records' part labels; every refused page `VaultFormat`.
#[test]
fn pool_rows() {
    let v = rows();
    let pages = v["pool_pages"].as_array().unwrap();
    assert!(pages.len() >= 6);
    for r in pages {
        let (t, id, rev) = (
            tree(&r["tree"]),
            r["id"].as_str().unwrap(),
            r["rev"].as_u64().unwrap(),
        );
        let children: Vec<(String, u64, String)> =
            serde_json::from_value(r["children"].clone()).unwrap();
        let page = PoolPage {
            id: id.into(),
            leaf: Manifest::from_lists(rev, list(&r["items"]), list(&r["tombstones"])).unwrap(),
            children: children
                .into_iter()
                .map(|(c, rev, sha256)| (c, Head { rev, sha256 }))
                .collect(),
        };
        let json = r["json"].as_str().unwrap();
        assert_eq!(&page.json(t).unwrap()[..], json.as_bytes(), "{}", r["case"]);
        assert!(PoolPage::parse(t, id, rev, json.as_bytes()).unwrap() == page);
        assert_eq!(
            code(PoolPage::parse(t, "f", rev, json.as_bytes())),
            "VaultFormat"
        );
        assert_eq!(
            code(PoolPage::parse(t, id, rev + 1, json.as_bytes())),
            "VaultFormat"
        );
        assert_eq!(t.page_name(id, rev), r["item"].as_str().unwrap());
        let file = r["file_json"].as_str().unwrap().as_bytes();
        assert_eq!(
            Head::of(scaas_profile::rev_of(file), file),
            anchor_head(&r["head"])
        );
    }
    for r in v["pool_manifests"].as_array().unwrap() {
        let mut m =
            Manifest::from_lists(r["rev"].as_u64().unwrap(), list(&r["items"]), vec![]).unwrap();
        m.pool = serde_json::from_value(r["pool"].clone()).unwrap();
        let json = r["json"].as_str().unwrap();
        assert_eq!(
            &m.json("sdk").unwrap()[..],
            json.as_bytes(),
            "{}",
            r["case"]
        );
        assert!(Manifest::parse("sdk", m.rev, json.as_bytes()).unwrap() == m);
        assert_eq!(
            code(Manifest::parse("pqvault", m.rev, json.as_bytes())),
            "VaultFormat"
        );
    }
    for r in v["pool_records"].as_array().unwrap() {
        assert_eq!(tree(&r["tree"]).label(), r["part"].as_str().unwrap());
    }
    let bad = v["pool_page_refusals"].as_array().unwrap();
    assert!(bad.len() >= 13);
    for r in bad {
        assert_eq!(r["error"], "VaultFormat");
        let (t, id, rev) = (
            tree(&r["tree"]),
            r["id"].as_str().unwrap(),
            r["rev"].as_u64().unwrap(),
        );
        assert_eq!(
            code(PoolPage::parse(
                t,
                id,
                rev,
                r["json"].as_str().unwrap().as_bytes()
            )),
            "VaultFormat",
            "{}",
            r["case"]
        );
    }
}

fn anchor_head(v: &Value) -> Head {
    serde_json::from_value(v.clone()).unwrap()
}

fn anchor(v: &Value) -> Anchor {
    serde_json::from_value(v.clone()).unwrap()
}

/// Pinned format 8: the anchor row built from its files equals its bytes; every compare row (CLI-UPR-0028) gives its verdict.
#[test]
fn anchor_rows() {
    let v = rows();
    for r in v["anchors"].as_array().unwrap() {
        let env = r["envelope_file"].as_str().unwrap();
        let env_v: Value = serde_json::from_str(env).unwrap();
        let parts = r["manifest_files"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(p, f)| {
                let f = f.as_str().unwrap().as_bytes();
                (p.clone(), Head::of(scaas_profile::rev_of(f), f))
            })
            .collect();
        let a = Anchor {
            gen: env_v["gen"].as_u64().unwrap(),
            envelope: Head::of(env_v["rev"].as_u64().unwrap(), env.as_bytes()),
            parts,
        };
        assert_eq!(a, anchor(&r["anchor"]));
        assert_eq!(
            String::from_utf8(a.json().unwrap()).unwrap(),
            r["json"].as_str().unwrap()
        );
        assert_eq!(
            Anchor::parse(r["json"].as_str().unwrap().as_bytes()),
            Some(a)
        );
    }
    let cmp = v["anchor_compare"].as_array().unwrap();
    assert!(cmp.len() >= 14);
    for r in cmp {
        let want = match r["verdict"].as_str().unwrap() {
            "same" => Verdict::Same,
            "follow" => Verdict::Follow,
            "rollback" => Verdict::Rollback,
            o => panic!("{o}"),
        };
        assert_eq!(
            anchor(&r["stored"]).compare(&anchor(&r["anchor"])),
            want,
            "{}",
            r["case"]
        );
    }
}

/// Wave 2 W1 (review E-1): the raw face keeps the caller's revision as the stored rev (`expected` 0: absent, then +1), never
/// one read from the bytes; a stale `expected` writes nothing (`StoreConflict`); an unprotected profile holds no raw item.
/// Positive control: the round trip itself.
#[test]
fn raw_round_trip_keeps_the_callers_revision() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    assert!(c.get_raw(PQCHAT, SESSION).unwrap().is_none());
    // no JSON `rev` in pqchat-core's values
    c.put_raw(PQCHAT, SESSION, 0, b"[1,2]").unwrap();
    let (pt, rev) = c.get_raw(PQCHAT, SESSION).unwrap().unwrap();
    assert_eq!((pt.as_slice(), rev), (&b"[1,2]"[..], 1));
    // a JSON `rev` in the bytes is a value like any other: the stored rev is `expected + 1`
    c.put_raw(PQCHAT, SESSION, 1, br#"{"rev":7}"#).unwrap();
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 2);
    assert_eq!(c.manifest(PQCHAT).unwrap().items.get(SESSION), Some(&2));
    // a stale or a future revision: nothing written
    for stale in [0, 1, 3] {
        assert_eq!(
            code(c.put_raw(PQCHAT, SESSION, stale, b"x")),
            "StoreConflict"
        );
    }
    let (pt, rev) = c.get_raw(PQCHAT, SESSION).unwrap().unwrap();
    assert_eq!((pt.as_slice(), rev), (&br#"{"rev":7}"#[..], 2));
    // another instance reads the same revision
    drop(c);
    let c = open(&d, &k).unwrap();
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 2);
    // an unprotected profile (`g0`): no raw item
    let u = Core::open(CoreOpen {
        dir: tmp(),
        id: ID.into(),
        gen: 0,
        keys: None,
        keychain: None,
        envelope: env1(),
        migration_pending: false,
    })
    .unwrap();
    assert_eq!(
        code(u.put_raw(PQCHAT, SESSION, 0, b"x")),
        "ProfilePassphraseRequired"
    );
    assert_eq!(
        code(u.get_raw(PQCHAT, SESSION)),
        "ProfilePassphraseRequired"
    );
}

/// W1: two writers of one item at the same `expected`: one lands, the other is `StoreConflict`; the manifest lists one rev.
#[test]
fn raw_two_writers_one_refused() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let go = Arc::new(std::sync::Barrier::new(2));
    let writers: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|v| {
            let (c, go) = (c.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait();
                code(c.put_raw(PQCHAT, SESSION, 0, v.as_bytes()))
            })
        })
        .collect();
    let mut got: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
    got.sort();
    assert_eq!(got, ["StoreConflict", "ok"]);
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 1);
    let m = c.manifest(PQCHAT).unwrap();
    assert_eq!((m.items.get(SESSION), m.items.len()), (Some(&1), 1));
}

/// W1: a `RawPart` reads and writes its own part only; review A-6: the raw face is part `pqchat`'s alone, so a `RawPart`
/// of another part is refused (`Argument`), nothing written.
#[test]
fn raw_part_bound_to_its_part() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    assert_eq!(p.part(), PQCHAT);
    p.put(SESSION, 0, b"chat").unwrap();
    assert_eq!(p.get(SESSION).unwrap().unwrap().0.as_slice(), b"chat");
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 1);
    let v = scaas_profile::RawPart::new(c.clone(), PQVAULT);
    assert_eq!(code(v.put(SESSION, 0, b"vault")), "Argument");
    assert_eq!(code(v.get(SESSION)), "Argument");
    assert!(
        c.get(PQVAULT, SESSION).unwrap().is_none(),
        "nothing written"
    );
    assert_eq!(p.get(SESSION).unwrap().unwrap().0.as_slice(), b"chat");
}

/// Review F-3 (spec §7.2, CLI-PQC-0009): an older raw item put back fails closed on read as on write (`ProfileRollback`):
/// pqchat-core holds no other source of truth, so a put-back consent or counter is never served. Review H-2 (CTR-CHAT-0012):
/// `accept_rollback` refuses part `pqchat` (`Argument`), so a counter is never re-anchored below what was used; the item
/// stays refused and its manifest entry unchanged. Twins: the untouched item reads; part `sdk`'s face reads its old copy
/// and accepts (`g5_old_item_put_back`).
#[test]
fn raw_old_item_put_back_fails_closed() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_raw(PQCHAT, SESSION, 0, b"5").unwrap();
    c.put_raw(PQCHAT, "twin", 0, b"t").unwrap();
    let f = file_of(&d, &k, "pqchat", SESSION);
    let old = std::fs::read(&f).unwrap();
    c.put_raw(PQCHAT, SESSION, 1, b"9").unwrap();
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 2, "control");
    std::fs::write(&f, &old).unwrap();
    assert_eq!(code(c.get_raw(PQCHAT, SESSION)), "ProfileRollback");
    for expected in [1, 2] {
        assert_eq!(
            code(c.put_raw(PQCHAT, SESSION, expected, b"6")),
            "ProfileRollback"
        );
    }
    assert_eq!(code(c.accept_rollback(PQCHAT, SESSION)), "Argument");
    assert_eq!(code(c.get_raw(PQCHAT, SESSION)), "ProfileRollback");
    assert_eq!(
        c.manifest(PQCHAT).unwrap().items.get(SESSION),
        Some(&2),
        "not re-anchored"
    );
    assert_eq!(&c.get_raw(PQCHAT, "twin").unwrap().unwrap().0[..], b"t");
}

/// Review A-6 = F-12 (plan W1 call 1, CLI-UPR-0019): one face per part. Part `pqchat` is the raw face's alone: `put_if` and
/// `delete` there are `Argument`, nothing written; the raw face reaches no other part (`Argument`); a name with a tombstone
/// (a manifest sealed by hand, as `delete_raw_unread` leaves one; controller 2026-11-29 call 5) is absent: a raw write at its
/// tombstone's rev is `StoreConflict`, nothing written, and its first write (`expected` 0) is stored above it.
/// Review A-9 (a): `expected` at 2^53 and a value above 16 MiB are `Argument`. Twins: each face on its own part, a raw write
/// of a name without a tombstone, `expected` 2^53 − 1 refused only as a conflict.
#[test]
fn raw_face_one_part_one_face() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    let m =
        Manifest::from_lists(1, vec![], vec![("t".into(), 3), ("max".into(), 1 << 53)]).unwrap();
    let sealed = k
        .seal_item("profile", "manifest:pqchat", 1, &m.json("pqchat").unwrap())
        .unwrap();
    std::fs::write(
        manifest_file(&d, &k, "pqchat"),
        format!(
            r#"{{"rev":1,"sealed":"{}"}}"#,
            base64::engine::general_purpose::STANDARD.encode(sealed)
        ),
    )
    .unwrap();
    assert_eq!(code(c.put_raw(PQCHAT, "t", 3, b"x")), "StoreConflict");
    assert!(!file_of(&d, &k, "pqchat", "t").exists(), "nothing written");
    c.put_raw(PQCHAT, "t", 0, b"x").unwrap();
    assert_eq!(
        c.get_raw(PQCHAT, "t").unwrap().unwrap().1,
        4,
        "above the tombstone"
    );
    assert_eq!(
        code(c.put_raw(PQCHAT, "max", 0, b"x")),
        "Argument",
        "2^53 + 1"
    );
    c.put_raw(PQCHAT, SESSION, 0, b"x").unwrap();
    assert_eq!(
        code(c.put_if(PQCHAT, "new", None, &item(1, "x"))),
        "Argument"
    );
    assert_eq!(code(c.delete(PQCHAT, SESSION)), "Argument");
    assert!(!file_of(&d, &k, "pqchat", "new").exists());
    assert_eq!(&c.get_raw(PQCHAT, SESSION).unwrap().unwrap().0[..], b"x");
    for part in [SDK, ProfilePart::PqVault] {
        assert_eq!(code(c.put_raw(part, "x", 0, b"x")), "Argument");
        assert_eq!(code(c.get_raw(part, "x")), "Argument");
        c.put_if(part, "x", None, &item(1, "x")).unwrap();
        c.delete(part, "x").unwrap();
    }
    assert_eq!(code(c.put_raw(PQCHAT, SESSION, 1 << 53, b"y")), "Argument");
    assert_eq!(
        code(c.put_raw(PQCHAT, SESSION, (1 << 53) - 1, b"y")),
        "StoreConflict"
    );
    let big = vec![b'a'; 16 * 1024 * 1024 + 1];
    assert_eq!(code(c.put_raw(PQCHAT, SESSION, 1, &big)), "Argument");
    assert_eq!(c.get_raw(PQCHAT, SESSION).unwrap().unwrap().1, 1);
}

/// Review A-9 (a): a raw item above its manifest (a stop between the item's write and the manifest's, the anchor at the
/// manifest) reads at its own rev and brings the manifest forward, with no rollback; the next raw write takes that rev.
#[test]
fn raw_item_above_its_manifest_is_brought_forward() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    c.put_raw(PQCHAT, SESSION, 0, b"a").unwrap();
    let (mf, head) = (manifest_file(&d, &k, "pqchat"), d.join("profile.head"));
    let (m1, a1) = (std::fs::read(&mf).unwrap(), std::fs::read(&head).unwrap());
    c.put_raw(PQCHAT, SESSION, 1, b"b").unwrap();
    drop(c);
    std::fs::write(&mf, &m1).unwrap();
    std::fs::write(&head, &a1).unwrap();
    let c = open(&d, &k).unwrap();
    assert_eq!(
        c.manifest(PQCHAT).unwrap().items.get(SESSION),
        Some(&1),
        "control"
    );
    let (pt, rev) = c.get_raw(PQCHAT, SESSION).unwrap().unwrap();
    assert_eq!((&pt[..], rev), (&b"b"[..], 2));
    assert_eq!(c.manifest(PQCHAT).unwrap().items.get(SESSION), Some(&2));
    c.put_raw(PQCHAT, SESSION, 2, b"c").unwrap();
}

/// Review A-9 (b): the store write lock decides two raw writers: a second writer that comes while the first is between its
/// item's write and its manifest's (the hook) waits for the lock and is `ProfileBusy`, nothing written; the first lands.
#[cfg(feature = "test-hooks")]
#[test]
fn raw_writer_inside_another_waits_for_the_lock() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    c.set_write_wait(Duration::from_millis(50));
    let (c2, got) = (c.clone(), Arc::new(Mutex::new(None)));
    let g2 = got.clone();
    c.before_manifest_write(Box::new(move || {
        *g2.lock().unwrap() = Some(code(c2.put_raw(PQCHAT, SESSION, 0, b"b")));
    }));
    c.put_raw(PQCHAT, SESSION, 0, b"a").unwrap();
    assert_eq!(*got.lock().unwrap(), Some("ProfileBusy"));
    let (pt, rev) = c.get_raw(PQCHAT, SESSION).unwrap().unwrap();
    assert_eq!((&pt[..], rev), (&b"a"[..], 1));
}

/// Review C-1 = F-1 (controller 2026-11-28 call 3; spec §7.2, CLI-UPR-0019): the raw face's delete removes an item at its
/// stored rev (else `StoreConflict`, nothing removed) and leaves no tombstone (part `pqchat` holds none): the name leaves the
/// manifest and its file goes; a name written again starts at 1. An absent item at 0: nothing. Another part: `Argument`.
#[test]
fn raw_delete_leaves_no_tombstone() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    p.put("draft:a", 0, b"one").unwrap();
    p.put("draft:a", 1, b"two").unwrap();
    p.put("draft:b", 0, b"twin").unwrap();
    for stale in [0, 1, 3] {
        assert_eq!(code(p.delete("draft:a", stale)), "StoreConflict");
    }
    assert_eq!(
        &p.get("draft:a").unwrap().unwrap().0[..],
        b"two",
        "nothing removed"
    );
    p.delete("draft:a", 2).unwrap();
    assert!(p.get("draft:a").unwrap().is_none());
    let m = c.manifest(PQCHAT).unwrap();
    assert_eq!(names(&m.items), ["draft:b"]);
    assert!(m.tombstones.is_empty());
    assert!(!file_of(&d, &k, "pqchat", "draft:a").exists());
    p.delete("draft:a", 0).unwrap();
    p.put("draft:a", 0, b"again").unwrap();
    assert_eq!(p.get("draft:a").unwrap().unwrap().1, 1);
    assert_eq!(code(c.delete_raw(SDK, "settings", 0)), "Argument");
    assert_eq!(&p.get("draft:b").unwrap().unwrap().0[..], b"twin");
}

/// Review C-1 = F-1 (controller 2026-11-28 call 3; spec §7.2, CLI-UPR-0019): part `pqchat`'s per-session pruned-epoch
/// watermark. `prune(session, epoch)` removes every item `e/<session>/<n>/…` with `n` at or below `epoch` (manifest entry and
/// file), keeps the watermark in the sealed manifest, and refuses those names from then on (`Argument` on read, write and
/// delete): an old file of a pruned item put back is refused, never read as live. The watermark only rises, is one entry per
/// session, survives a reopen, and frees a full part. Twins: a later epoch, another session and a plain name stay; a name of
/// the form badly written is `Argument`.
#[test]
fn pruned_epochs_are_gone_and_refused() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    let s = "0xab";
    for n in [
        "e/0xab/1/seen",
        "e/0xab/2/seen",
        "e/0xab/3/seen",
        "e/0xcd/1/seen",
        "plain",
    ] {
        p.put(n, 0, b"x").unwrap();
    }
    let old = std::fs::read(file_of(&d, &k, "pqchat", "e/0xab/2/seen")).unwrap();
    assert_eq!(p.pruned(s).unwrap(), None);
    p.prune(s, 2).unwrap();
    assert_eq!(p.pruned(s).unwrap(), Some(2));
    let m = c.manifest(PQCHAT).unwrap();
    assert_eq!(names(&m.items), ["e/0xab/3/seen", "e/0xcd/1/seen", "plain"]);
    assert_eq!(names(&m.pruned), [s]);
    assert!(!file_of(&d, &k, "pqchat", "e/0xab/1/seen").exists());
    for n in ["e/0xab/1/seen", "e/0xab/2/seen", "e/0xab/2/other"] {
        assert_eq!(code(p.get(n)), "Argument", "{n}");
        assert_eq!(code(p.put(n, 0, b"y")), "Argument", "{n}");
        assert_eq!(code(p.delete(n, 0)), "Argument", "{n}");
    }
    // an old copy put back: refused, never live
    std::fs::write(file_of(&d, &k, "pqchat", "e/0xab/2/seen"), &old).unwrap();
    assert_eq!(code(p.get("e/0xab/2/seen")), "Argument");
    assert_eq!(code(p.put("e/0xab/2/seen", 1, b"y")), "Argument");
    // only rises; a later epoch and the twins stay
    p.prune(s, 1).unwrap();
    assert_eq!(p.pruned(s).unwrap(), Some(2));
    p.put("e/0xab/3/seen", 1, b"z").unwrap();
    for n in ["e/0xcd/1/seen", "plain"] {
        assert_eq!(&p.get(n).unwrap().unwrap().0[..], b"x", "{n}");
    }
    for bad in [
        "e/0xab/02/x",
        "e/0xab/x/y",
        "e/0xab/3",
        "e//3/x",
        "e/0xab/9007199254740992/x",
    ] {
        assert_eq!(code(p.put(bad, 0, b"x")), "Argument", "{bad}");
    }
    for (bad, n) in [("", 1), ("a/b", 1), (s, 1 << 53)] {
        assert_eq!(code(p.prune(bad, n)), "Argument", "{bad}");
    }
    assert_eq!(code(c.prune_raw(SDK, s, 1)), "Argument");
    drop((p, c));
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    assert_eq!(p.pruned(s).unwrap(), Some(2), "kept across a reopen");
    assert_eq!(code(p.get("e/0xab/2/seen")), "Argument");
    // a full part freed by a prune: 65,536 entries sealed in place by hand, epoch items of one session
    let mut m = c.manifest(PQCHAT).unwrap();
    let mut i = 0;
    while m.items.len() + m.pruned.len() < scaas_profile::PART_MAX {
        m.items.insert(format!("e/0xef/{}/f{i}", i % 8), 1);
        i += 1;
    }
    m.rev += 1;
    let sealed = k
        .seal_item(
            "profile",
            "manifest:pqchat",
            m.rev,
            &m.json("pqchat").unwrap(),
        )
        .unwrap();
    std::fs::write(
        manifest_file(&d, &k, "pqchat"),
        format!(
            r#"{{"rev":{},"sealed":"{}"}}"#,
            m.rev,
            base64::engine::general_purpose::STANDARD.encode(sealed)
        ),
    )
    .unwrap();
    assert_eq!(code(p.put("one-more", 0, b"x")), "ProfilePartFull");
    p.prune("0xef", 3).unwrap();
    p.put("one-more", 0, b"x").unwrap();
}

/// Controller 2026-11-29 call 5 (spec §7.2, CLI-UPR-0019): the raw face's unread delete. A rolled-back `prefs/x` (an older copy
/// put back) is removed without being opened and leaves a tombstone at its last rev, so the old bytes put back read as rolled
/// back (`ProfileRollback`), before and after the rebuild; the rebuilt item (`expected` 0) is stored above the tombstone and
/// takes its place (the part keeps one entry per name). A rolled-back `sessions` the same; an item only on disk (above its
/// manifest: a stop) tombstoned at its file's rev. Refused: an epoch item's name (`Argument`, nothing removed), another part
/// (`Argument`). Twins: an untouched item reads; a name neither listed nor on disk leaves no tombstone.
#[test]
fn raw_unread_delete_moves_the_store_forward() {
    let (d, k) = (tmp(), keys());
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    for name in ["prefs/x", "sessions"] {
        p.put(name, 0, b"one").unwrap();
        let f = file_of(&d, &k, "pqchat", name);
        let old = std::fs::read(&f).unwrap();
        p.put(name, 1, b"two").unwrap();
        p.put(name, 2, b"three").unwrap();
        std::fs::write(&f, &old).unwrap();
        assert_eq!(code(p.get(name)), "ProfileRollback", "{name}: control");
        p.delete_unread(name).unwrap();
        assert!(p.get(name).unwrap().is_none(), "{name}");
        let m = c.manifest(PQCHAT).unwrap();
        assert_eq!(m.tombstones.get(name), Some(&3), "{name}");
        assert!(!m.items.contains_key(name), "{name}");
        std::fs::write(&f, &old).unwrap();
        assert_eq!(
            code(p.get(name)),
            "ProfileRollback",
            "{name}: before the rebuild"
        );
        p.delete_unread(name).unwrap();
        p.put(name, 0, b"rebuilt").unwrap();
        let (pt, rev) = p.get(name).unwrap().unwrap();
        assert_eq!(
            (&pt[..], rev),
            (&b"rebuilt"[..], 4),
            "{name}: above the tombstone"
        );
        let m = c.manifest(PQCHAT).unwrap();
        assert!(m.tombstones.is_empty(), "{name}: replaced by the item");
        std::fs::write(&f, &old).unwrap();
        assert_eq!(
            code(p.get(name)),
            "ProfileRollback",
            "{name}: after the rebuild"
        );
        p.delete_unread(name).unwrap();
        p.put(name, 0, b"again").unwrap();
    }
    // an item only on disk, above its manifest (a stop before the manifest's write): its file's rev is the last
    p.put("prefs/y", 0, b"a").unwrap();
    let mf = manifest_file(&d, &k, "pqchat");
    let (m1, a1) = (
        std::fs::read(&mf).unwrap(),
        std::fs::read(d.join("profile.head")).unwrap(),
    );
    p.put("prefs/y", 1, b"b").unwrap();
    let fy = file_of(&d, &k, "pqchat", "prefs/y");
    let at2 = std::fs::read(&fy).unwrap();
    drop((p, c));
    std::fs::write(&mf, &m1).unwrap();
    std::fs::write(d.join("profile.head"), &a1).unwrap();
    let c = Arc::new(open(&d, &k).unwrap());
    let p = scaas_profile::RawPart::new(c.clone(), PQCHAT);
    p.delete_unread("prefs/y").unwrap();
    assert_eq!(
        c.manifest(PQCHAT).unwrap().tombstones.get("prefs/y"),
        Some(&2)
    );
    p.put("prefs/y", 0, b"c").unwrap();
    std::fs::write(&fy, &at2).unwrap();
    assert_eq!(code(p.get("prefs/y")), "ProfileRollback");
    // refusals: an epoch item's name, another part; nothing removed
    p.put("e/0xab/1/seen", 0, b"s").unwrap();
    assert_eq!(code(p.delete_unread("e/0xab/1/seen")), "Argument");
    assert_eq!(code(p.delete_unread("e/0xab/x")), "Argument");
    assert_eq!(&p.get("e/0xab/1/seen").unwrap().unwrap().0[..], b"s");
    assert_eq!(code(c.delete_raw_unread(SDK, "settings")), "Argument");
    assert_eq!(code(c.delete_raw_unread(PQVAULT, "x")), "Argument");
    // a file's rev above 2^53 is no item's (no seal opens it): not taken as the last rev
    let fz = file_of(&d, &k, "pqchat", "prefs/z");
    std::fs::write(&fz, br#"{"rev":9007199254740993,"sealed":"AAAA"}"#).unwrap();
    p.delete_unread("prefs/z").unwrap();
    assert!(!fz.exists());
    p.put("prefs/z", 0, b"z").unwrap();
    assert_eq!(p.get("prefs/z").unwrap().unwrap().1, 1);
    // twins: an untouched item reads; nothing to remove leaves no tombstone
    assert_eq!(&p.get("sessions").unwrap().unwrap().0[..], b"again");
    p.delete_unread("prefs/none").unwrap();
    assert!(!c
        .manifest(PQCHAT)
        .unwrap()
        .tombstones
        .contains_key("prefs/none"));
}
