// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Pool records in a profile (CLI-UPR-0019, docs/clients/scaas-sdk.md#pool-manifests; plan
//! docs/superpowers/plans/2026-12-09-pqz-anonymity-l4.md#profile-pool-tests, the backend's parts): the paged trees of Zether and
//! PQZ record names, their roots in part `sdk`'s manifest, splits, the re-seal, and the page refusals, each with the intact
//! tree as its control. The prefixes are bulk fixtures (`Core::pool_seed`, feature `test-hooks`); the writes under test are
//! the production `pool_put_if`. Splits at a test's size (`Core::set_pool_page_bytes`: the bound set just above the seeded
//! root's bytes, so one more name splits it); one byte split at the real 16 MiB (258 names of 65,000 bytes fill one leaf, the
//! 259th splits it) and the count bound at the real 65,536 entries.
#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::Engine;
use scaas_profile::{
    uuid7, Core, CoreOpen, Error, Head, KdfParams, Manifest, PoolPage, PoolTree, ProfilePart,
    Profiles, ProfilesConfig,
};
use scaas_ua::wallet::ProfileKeys;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const ID: &str = "01a21ce0-6e7b-7e63-9b1d-f667cc7d8daa";
const SDK: ProfilePart = ProfilePart::Sdk;
const Z: PoolTree = PoolTree::Zether;
const Q: PoolTree = PoolTree::Pqz;
const PASS: &[u8] = b"correct horse battery staple";
const PASS2: &[u8] = b"another passphrase, longer";
const TEST: KdfParams = KdfParams { m_kib: 8192, t: 1 };
/// A name's length for the byte splits: 258 of them fit one 16 MiB leaf, 259 do not.
const BIG: usize = 65_000;
const FULL: usize = 258;

fn tmp() -> PathBuf {
    use std::hash::{BuildHasher, RandomState};
    let mut r = [0u8; 10];
    r[..8].copy_from_slice(&RandomState::new().hash_one(19u8).to_le_bytes());
    let d = std::env::temp_dir().join(format!(
        "scaas-profile-pool-{}-{}",
        std::process::id(),
        uuid7(0, &r)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn keys() -> Arc<ProfileKeys> {
    let k = ProfileKeys::new();
    k.create_dek().unwrap();
    Arc::new(k)
}

fn open(dir: &Path, keys: &Arc<ProfileKeys>) -> Result<Core, Error> {
    Core::open(CoreOpen {
        dir: dir.to_path_buf(),
        id: ID.into(),
        gen: 1,
        keys: Some(keys.clone()),
        keychain: None,
        envelope: Head::of(1, b"profile.envelope at rev 1"),
        migration_pending: false,
    })
}

fn rec(rev: u64, body: &str) -> Vec<u8> {
    format!(r#"{{"rev":{rev},"body":"{body}"}}"#).into_bytes()
}

fn code<T>(r: Result<T, Error>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "ok")
}

/// A name of [`BIG`] bytes.
fn big(tag: &str, i: usize) -> String {
    let mut s = format!("{tag}-{i:05}-");
    s.extend(std::iter::repeat_n('x', BIG - s.len()));
    s
}

/// [`FULL`] big records of `tree`, values distinct per tree.
fn full_leaf(tree: PoolTree) -> Vec<(String, Vec<u8>)> {
    (0..FULL)
        .map(|i| (big(tree.name(), i), rec(1, &format!("{}-{i}", tree.name()))))
        .collect()
}

/// 40 small records of `tree`, values distinct per tree, the names of one length in both trees.
fn small_leaf(tree: PoolTree) -> Vec<(String, Vec<u8>)> {
    (0..40)
        .map(|i| {
            (
                format!("{:-<6}-{i:05}", tree.name()),
                rec(1, &format!("{}-{i}", tree.name())),
            )
        })
        .collect()
}

/// The page byte bound set just above every tree's root page as seeded (one more name splits it); the bound returned.
fn tight(c: &Core) -> usize {
    let n = PoolTree::ALL
        .iter()
        .flat_map(|t| {
            c.pool_pages(*t)
                .unwrap()
                .into_iter()
                .map(|p| p.json(*t).unwrap().len())
        })
        .max()
        .unwrap();
    c.set_pool_page_bytes(n + 8);
    n + 8
}

fn page_file(gdir: &Path, k: &ProfileKeys, tree: PoolTree, id: &str, rev: u64) -> PathBuf {
    gdir.join(k.item_file("profile", &tree.page_name(id, rev)).unwrap())
}

/// Every name and value of `want` read back, and no other live name, in each tree.
fn check(c: &Core, want: &BTreeMap<&str, BTreeMap<String, Vec<u8>>>, stage: &str) {
    for tree in PoolTree::ALL {
        let w = &want[tree.name()];
        let names: Vec<String> = c.pool_list(tree).unwrap().into_keys().collect();
        assert!(
            names.iter().eq(w.keys()),
            "{} names {stage}: {} listed, {} wanted",
            tree.name(),
            names.len(),
            w.len()
        );
        for (n, v) in w {
            let got = c.pool_get(tree, n).unwrap().map(|(pt, _)| pt.to_vec());
            assert_eq!(got.as_ref(), Some(v), "{} value {stage}", tree.name());
        }
    }
}

/// A fresh protected profile (generation 1, the test KDF set).
fn protected() -> (Profiles, String, scaas_profile::OpenProfile) {
    let p = Profiles::new(ProfilesConfig::new(tmp().join("root"))).unwrap();
    let id = p.list().unwrap()[0].id.clone();
    let o = p.open(&id, None).unwrap();
    o.set_passphrase(PASS, Some(TEST), None, None).unwrap();
    (p, id, o)
}

/// The plan's `pool_roots_survive_split_and_reseal`: one sealed `sdk` manifest with a Zether and a PQZ root over distinct
/// values (control: both sets read); one tree split, reopened, both sets read; re-sealed, reopened, both read again; then
/// from the same fixture the other tree splitting. Kills the untouched root's omission at the split's publication and at
/// the re-seal (each tree's names after that stage).
#[test]
fn pool_roots_survive_split_and_reseal() {
    for splitting in PoolTree::ALL {
        let other = if splitting == Z { Q } else { Z };
        let (p, id, o) = protected();
        let mut want: BTreeMap<&str, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
        for tree in PoolTree::ALL {
            let fx = small_leaf(tree);
            o.core().pool_seed(tree, &fx, &[]).unwrap();
            want.insert(tree.name(), fx.into_iter().collect());
        }
        let bound = tight(o.core());
        let roots = o.core().manifest(SDK).unwrap().pool;
        assert_eq!(roots.keys().collect::<Vec<_>>(), ["pqz", "zether"]);
        check(o.core(), &want, "seeded");
        // one more name splits `splitting`'s root leaf on bytes; the other tree's root stays as it was
        let extra = format!("{}-extra-00000", splitting.name());
        o.core()
            .pool_put_if(splitting, &extra, None, &rec(1, "extra"))
            .unwrap();
        want.get_mut(splitting.name())
            .unwrap()
            .insert(extra, rec(1, "extra"));
        assert!(o.core().pool_pages(splitting).unwrap().len() > 2, "split");
        assert_eq!(
            o.core().manifest(SDK).unwrap().pool.get(other.name()),
            roots.get(other.name()),
            "the untouched {} root after the split's publication",
            other.name()
        );
        assert_eq!(o.core().pool_pages(other).unwrap().len(), 1);
        o.lock();
        let o = p.open(&id, Some(PASS)).unwrap();
        check(o.core(), &want, "after the split");
        o.core().set_pool_page_bytes(bound);
        o.change_passphrase(PASS, PASS2, Some(TEST)).unwrap();
        check(o.core(), &want, "after the re-seal");
        o.lock();
        let o = p.open(&id, Some(PASS2)).unwrap();
        check(o.core(), &want, "after the re-seal, reopened");
        // the re-seal rebuilt the split tree split (41 names do not fit one leaf at the bound), the other one leaf
        assert!(o.core().pool_pages(splitting).unwrap().len() > 2);
        assert_eq!(o.core().pool_pages(other).unwrap().len(), 1);
        o.lock();
    }
}

/// The sealed manifest of part `part` written by hand at stored rev `rev` (a bulk fixture of the ordinary list).
fn put_manifest(gdir: &Path, k: &ProfileKeys, part: &str, rev: u64, m: &Manifest) {
    let name = format!("manifest:{part}");
    let sealed = k
        .seal_item("profile", &name, rev, &m.json(part).unwrap())
        .unwrap();
    let file = format!(
        r#"{{"rev":{rev},"sealed":"{}"}}"#,
        base64::engine::general_purpose::STANDARD.encode(sealed)
    );
    std::fs::write(gdir.join(k.item_file("profile", &name).unwrap()), file).unwrap();
}

/// The plan's boundary case, the backend's part (`pool_records_cross_manifest_limit`): part `sdk`'s list at 65,535 entries
/// with a tombstone, one more ordinary name lands, the next is `ProfilePartFull`; with that list full, 65,537 live Zether
/// records (65,535 seeded beside a tombstone, the 65,536th splitting the full root leaf, the 65,537th), the list still full;
/// reopened, one walk checks every page's identity and revision and every entry, the first and last values, the tombstone
/// and the ordinary item. Kills pool names indexed in the flat list.
#[test]
fn pool_records_cross_manifest_limit() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    let ordinary: Vec<(String, u64)> = (0..65_534).map(|i| (format!("o{i}"), 1)).collect();
    let m = Manifest::from_lists(1, ordinary, vec![("t".into(), 1)]).unwrap();
    put_manifest(&d.join("g1"), &k, "sdk", 1, &m);
    c.put_if(SDK, "ordinary", None, &rec(1, "o")).unwrap();
    assert_eq!(
        code(c.put_if(SDK, "one-more", None, &rec(1, "x"))),
        "ProfilePartFull"
    );
    let fx: Vec<(String, Vec<u8>)> = (0..65_535)
        .map(|i| (format!("z{i:05}"), rec(1, &format!("v{i}"))))
        .collect();
    c.pool_seed(Z, &fx, &[("zt".into(), 1)]).unwrap();
    let root = c.pool_pages(Z).unwrap();
    assert_eq!(root.len(), 1, "one leaf of 65,536 entries");
    assert_eq!(
        root[0].leaf.items.len() + root[0].leaf.tombstones.len(),
        65_536
    );
    for i in [65_535, 65_536] {
        assert_eq!(
            code(c.pool_put_if(Z, &format!("z{i:05}"), None, &rec(1, &format!("v{i}")))),
            "ok",
            "pool entry {}: part sdk's list is not the pool's",
            i + 1
        );
    }
    assert_eq!(
        code(c.put_if(SDK, "one-more", None, &rec(1, "x"))),
        "ProfilePartFull",
        "the ordinary list still full"
    );
    drop(c);
    let c = open(&d, &k).unwrap();
    let pages = c.pool_pages(Z).unwrap();
    let by_id: BTreeMap<&str, &PoolPage> = pages.iter().map(|p| (p.id.as_str(), p)).collect();
    let (mut live, mut tombs) = (BTreeMap::new(), BTreeMap::new());
    for p in &pages {
        for (digit, h) in &p.children {
            let child = by_id[format!("{}{digit}", p.id).as_str()];
            assert_eq!(child.leaf.rev, h.rev, "a child's identity and revision");
        }
        assert!(p.children.is_empty() || p.leaf.items.is_empty());
        assert!(p.leaf.items.len() + p.leaf.tombstones.len() <= 65_536);
        live.extend(p.leaf.items.clone());
        tombs.extend(p.leaf.tombstones.clone());
    }
    assert!(
        pages.len() > 2 && !pages[0].children.is_empty(),
        "the root split"
    );
    assert_eq!(live.len(), 65_537);
    assert!(live.iter().all(|(n, r)| n.starts_with('z') && *r == 1));
    assert_eq!(tombs, BTreeMap::from([("zt".to_string(), 1)]));
    let value = |n: &str| {
        c.pool_get(Z, n)
            .unwrap()
            .map(|(pt, rev)| (pt.to_vec(), rev))
    };
    assert_eq!(value("z00000"), Some((rec(1, "v0"), 1)));
    assert_eq!(value("z65536"), Some((rec(1, "v65536"), 1)));
    assert_eq!(value("zt"), None, "the tombstone");
    assert_eq!(
        c.get(SDK, "ordinary").unwrap().map(|(pt, _)| pt.to_vec()),
        Some(rec(1, "o"))
    );
}

/// A split stopped before its root's publication (the manifest's write): reopened, the previous tree is whole (one page,
/// every name and value); the retry lands, and every name reads after a reopen. Kills eviction on split.
#[test]
fn pool_split_interrupted_reopens_previous_tree() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    let fx = small_leaf(Z);
    c.pool_seed(Z, &fx, &[]).unwrap();
    let bound = tight(&c);
    let mut want: BTreeMap<&str, BTreeMap<String, Vec<u8>>> = BTreeMap::from([
        ("zether", fx.into_iter().collect()),
        ("pqz", BTreeMap::new()),
    ]);
    let before = c.manifest(SDK).unwrap().pool;
    c.before_manifest_write(Box::new(|| panic!("stopped before the root's publication")));
    let late = "zether-late".to_string();
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        c.pool_put_if(Z, &late, None, &rec(1, "late"))
    }));
    assert!(stopped.is_err());
    drop(c);
    let c = open(&d, &k).unwrap();
    assert_eq!(c.manifest(SDK).unwrap().pool, before, "the previous root");
    assert_eq!(c.pool_pages(Z).unwrap().len(), 1, "the previous tree");
    check(&c, &want, "in the previous tree");
    c.set_pool_page_bytes(bound);
    // the retry: the record as read (written before the stop), then the next write over it
    let prev = c.pool_get(Z, &late).unwrap().map(|(_, rev)| rev);
    assert_eq!(prev, Some(1));
    c.pool_put_if(Z, &late, prev, &rec(2, "late")).unwrap();
    want.get_mut("zether").unwrap().insert(late, rec(2, "late"));
    assert!(c.pool_pages(Z).unwrap().len() > 2, "split");
    drop(c);
    let c = open(&d, &k).unwrap();
    check(&c, &want, "after the retried split");
}

/// The byte bound at its real size: 258 names of 65,000 bytes fill one 16 MiB leaf, the 259th splits it; every page within
/// 16 MiB, every name listed, the first and last values read after a reopen.
#[test]
fn pool_split_on_bytes() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    let fx = full_leaf(Z);
    c.pool_seed(Z, &fx, &[]).unwrap();
    assert_eq!(c.pool_pages(Z).unwrap().len(), 1);
    let last = big("zether-last", 0);
    c.pool_put_if(Z, &last, None, &rec(1, "last")).unwrap();
    drop(c);
    let c = open(&d, &k).unwrap();
    let pages = c.pool_pages(Z).unwrap();
    assert!(
        pages.len() > 2 && !pages[0].children.is_empty(),
        "the root split"
    );
    assert!(pages.iter().all(|p| p.json(Z).unwrap().len() <= 16 << 20));
    assert_eq!(c.pool_list(Z).unwrap().len(), FULL + 1);
    let value = |n: &str| c.pool_get(Z, n).unwrap().map(|(pt, _)| pt.to_vec());
    assert_eq!(value(&fx[0].0), Some(fx[0].1.clone()));
    assert_eq!(value(&last), Some(rec(1, "last")));
}

/// A name of `tree` whose key's first digit is `digit` (it lands in the root's child `digit`), the `n`th such.
fn name_under(k: &ProfileKeys, tree: PoolTree, digit: &str, n: usize) -> String {
    (0..)
        .map(|i| format!("small-{i}"))
        .filter(|s| k.item_file(tree.label(), s).unwrap().starts_with(digit))
        .nth(n)
        .unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        match e.file_type().unwrap().is_dir() {
            true => copy_dir(&e.path(), &to.join(e.file_name())),
            false => drop(std::fs::copy(e.path(), to.join(e.file_name())).unwrap()),
        }
    }
}

/// A referenced page removed is `ProfileDamaged`, an older copy put back `ProfileRollback`, another copy's page of the same
/// identity and revision (a divergent copy of the profile, the same keys) `ProfileRollback`; never an empty subtree; the
/// intact tree as the control after each. Kills the child hash check skipped.
#[test]
fn pool_pages_missing_stale_substituted() {
    let (d, k) = (tmp(), keys());
    let gdir = d.join("g1");
    let c = open(&d, &k).unwrap();
    c.pool_seed(Z, &small_leaf(Z), &[]).unwrap();
    tight(&c);
    c.pool_put_if(Z, "zether-split", None, &rec(1, "s"))
        .unwrap();
    let pages = c.pool_pages(Z).unwrap();
    let (digit, h) = pages[0].children.iter().next().unwrap();
    let (digit, rev) = (digit.clone(), h.rev);
    let (a, b, x) = (
        name_under(&k, Z, &digit, 0),
        name_under(&k, Z, &digit, 1),
        name_under(&k, Z, &digit, 2),
    );
    c.pool_put_if(Z, &a, None, &rec(1, "a")).unwrap();
    let rev = rev + 1;
    let intact = |c: &Core| {
        assert!(c.pool_pages(Z).unwrap().len() > 2);
        assert_eq!(c.pool_get(Z, &a).unwrap().unwrap().1, 1);
    };
    intact(&c);

    // removed: missing, never an empty subtree
    let f = page_file(&gdir, &k, Z, &digit, rev);
    let held = std::fs::read(&f).unwrap();
    std::fs::remove_file(&f).unwrap();
    assert_eq!(code(c.pool_pages(Z)), "ProfileDamaged");
    assert_eq!(code(c.pool_get(Z, &a)), "ProfileDamaged");
    assert_eq!(
        code(c.pool_put_if(Z, &a, Some(1), &rec(2, "a"))),
        "ProfileDamaged"
    );
    std::fs::write(&f, &held).unwrap();
    intact(&c);

    // an older copy of the same slot (two writes later) put back
    let old = std::fs::read(&f).unwrap();
    c.pool_put_if(Z, &a, Some(1), &rec(2, "a")).unwrap();
    c.pool_put_if(Z, &a, Some(2), &rec(3, "a")).unwrap();
    let rev = rev + 2;
    let now = std::fs::read(&f).unwrap();
    std::fs::write(&f, &old).unwrap();
    assert_eq!(code(c.pool_pages(Z)), "ProfileRollback");
    assert_eq!(code(c.pool_get(Z, &a)), "ProfileRollback");
    std::fs::write(&f, &now).unwrap();
    assert_eq!(c.pool_get(Z, &a).unwrap().unwrap().1, 3);

    // a divergent copy: each writes one name into the same leaf, at the same next rev
    let d2 = tmp();
    copy_dir(&d, &d2);
    let c2 = open(&d2, &k).unwrap();
    c.pool_put_if(Z, &b, None, &rec(1, "b")).unwrap();
    c2.pool_put_if(Z, &x, None, &rec(1, "x")).unwrap();
    let f2 = page_file(&d2.join("g1"), &k, Z, &digit, rev + 1);
    let f = page_file(&gdir, &k, Z, &digit, rev + 1);
    let mine = std::fs::read(&f).unwrap();
    assert_eq!(scaas_profile::rev_of(&mine), rev + 1);
    assert_eq!(scaas_profile::rev_of(&std::fs::read(&f2).unwrap()), rev + 1);
    std::fs::copy(&f2, &f).unwrap();
    assert_eq!(
        code(c.pool_pages(Z)),
        "ProfileRollback",
        "a substituted page of the same identity and revision"
    );
    assert_eq!(code(c.pool_get(Z, &b)), "ProfileRollback");
    std::fs::write(&f, &mine).unwrap();
    assert_eq!(c.pool_get(Z, &b).unwrap().unwrap().1, 1);
    assert_eq!(c.pool_get(Z, &x).unwrap(), None);
}

/// The records' own rules (the item rules against the leaf): compare-and-swap on the caller's revision, a delete's
/// tombstone (the old record put back reads as rolled back; a re-creation above it), no ordinary item shared with a
/// record of the same name, an unprotected profile refused; the trees apart.
#[test]
fn pool_records_follow_the_item_rules() {
    let (d, k) = (tmp(), keys());
    let c = open(&d, &k).unwrap();
    assert_eq!(c.pool_get(Z, "n").unwrap(), None);
    assert!(c.pool_pages(Z).unwrap().is_empty());
    c.pool_put_if(Z, "n", None, &rec(1, "z")).unwrap();
    assert_eq!(
        code(c.pool_put_if(Z, "n", None, &rec(1, "z"))),
        "StoreConflict"
    );
    c.pool_put_if(Q, "n", None, &rec(1, "q")).unwrap();
    c.put_if(SDK, "n", None, &rec(1, "sdk")).unwrap();
    assert_eq!(c.pool_get(Z, "n").unwrap().unwrap().0.to_vec(), rec(1, "z"));
    assert_eq!(c.pool_get(Q, "n").unwrap().unwrap().0.to_vec(), rec(1, "q"));
    assert_eq!(c.get(SDK, "n").unwrap().unwrap().0.to_vec(), rec(1, "sdk"));
    assert_eq!(names(&c.manifest(SDK).unwrap().items), ["n"]);
    let file = d.join("g1").join(k.item_file(Z.label(), "n").unwrap());
    let old = std::fs::read(&file).unwrap();
    c.pool_put_if(Z, "n", Some(1), &rec(2, "z2")).unwrap();
    c.pool_delete(Z, "n").unwrap();
    assert_eq!(c.pool_get(Z, "n").unwrap(), None);
    assert!(!file.exists());
    std::fs::write(&file, &old).unwrap();
    assert_eq!(c.pool_get(Z, "n").unwrap().unwrap().0.to_vec(), rec(1, "z"));
    assert_eq!(
        code(c.pool_put_if(Z, "n", Some(1), &rec(2, "z"))),
        "ProfileRollback"
    );
    std::fs::remove_file(&file).unwrap();
    c.pool_put_if(Z, "n", None, &rec(1, "again")).unwrap();
    assert_eq!(c.pool_list(Z).unwrap()["n"], 3, "above its tombstone");
    drop(c);
    let c = open(&d, &k).unwrap();
    assert_eq!(
        c.pool_get(Z, "n").unwrap().unwrap(),
        (rec(1, "again").into(), 1)
    );
    assert_eq!(c.pool_get(Q, "n").unwrap().unwrap().1, 1);
    let plain = Core::open(CoreOpen {
        dir: tmp(),
        id: ID.into(),
        gen: 0,
        keys: None,
        keychain: None,
        envelope: Head::of(1, b"e"),
        migration_pending: false,
    })
    .unwrap();
    assert_eq!(code(plain.pool_get(Z, "n")), "ProfilePassphraseRequired");
    assert_eq!(
        code(plain.pool_put_if(Z, "n", None, &rec(1, "z"))),
        "ProfilePassphraseRequired"
    );
}

fn names(m: &BTreeMap<String, u64>) -> Vec<&str> {
    m.keys().map(String::as_str).collect()
}
