// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 5: the pool's sealed records (ZAP-0078 "Kept") over a plain `SecureStore` (no
//! `user-profile`): every value sealed by `ua-rs` (`poolSealRecord` on the fixture seed's spend handle, a view
//! handle's import of `derivations.json`'s genuine row), kept, reopened and read back; the raw store searched for the
//! plaintexts; the hidden set's session counted for writes. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::by_id::{edited, get, is_index, is_item, names, put, remove, select, shelf};
use super::*;
use crate::confidential::pool::rows_tests::{bytes, import_body, load};
use crate::confidential::pool::{on_handle, open_set, spend, view_import};
use crate::vault::{ImportWords, MemoryStore, SecureStore, StoreLock, StoredItem, Unlock};
use crate::{Limits, RuntimeChoice, SdkConfig};
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";

/// A store (a memory store, or a user profile's part `sdk`) that counts writes, keeps every byte written, and can answer one
/// index write with a competing writer's (`Conflict`, that writer's index kept).
pub(crate) struct Recording {
    inner: Arc<dyn SecureStore>,
    writes: AtomicUsize,
    written: Mutex<Vec<(String, Vec<u8>)>>,
    rival: Mutex<Option<Vec<u8>>>,
    /// how many more writes and deletions there are before the process is gone (none: no such stop)
    left: Mutex<Option<usize>>,
}

impl Recording {
    fn over(inner: Arc<dyn SecureStore>) -> Recording {
        Recording {
            inner,
            writes: AtomicUsize::default(),
            written: Mutex::default(),
            rival: Mutex::default(),
            left: Mutex::default(),
        }
    }

    fn step(&self) -> Result<(), StoreError> {
        let mut left = self.left.lock().unwrap();
        match left.as_mut() {
            Some(0) => return Err(StoreError::Io),
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }
}

impl Default for Recording {
    fn default() -> Recording {
        Recording::over(MemoryStore::new())
    }
}

#[async_trait::async_trait]
impl SecureStore for Recording {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        self.inner.get(name, reason).await
    }
    async fn put_if(
        &self,
        name: String,
        prev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        let rival = match is_index(&name) {
            true => self.rival.lock().unwrap().take(),
            false => None,
        };
        if let Some(theirs) = rival {
            self.inner.put_if(name, prev, theirs, policy).await?;
            return Err(StoreError::Conflict);
        }
        self.step()?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.written
            .lock()
            .unwrap()
            .push((name.clone(), bytes.clone()));
        self.inner.put_if(name, prev, bytes, policy).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.step()?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(name).await
    }
    async fn settle(&self) -> Result<(), StoreError> {
        self.inner.settle().await
    }
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

impl Recording {
    /// Whether any write so far holds `needle` in clear.
    pub(crate) fn holds_in_clear(&self, needle: &[u8]) -> bool {
        let w = self.written.lock().unwrap();
        w.iter().any(|(_, b)| holds(b, needle))
    }
}

async fn open(store: Arc<Recording>) -> Arc<Sdk> {
    Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

/// The fixture seed `pq_kat` imported into an SDK over `store`: the seed id.
pub(crate) async fn with_seed(store: Arc<Recording>) -> (Arc<Sdk>, String) {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let keys = load("ua/keys.json");
    let m = keys["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap()
        .clone();
    let sdk = open(store).await;
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(m["words"].as_str().unwrap()),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (sdk, seed)
}

/// `derivations.json`'s fixture seed row: its UA, chain and token.
pub(crate) fn pool_of() -> (W, W, [u8; 20]) {
    let v = load("zether-pool/derivations.json");
    let r = v["seeds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "pq_kat")
        .unwrap()
        .clone();
    let a = |k: &str| bytes(&r[k]);
    (
        a("ua").try_into().unwrap(),
        a("chainUid").try_into().unwrap(),
        a("token").try_into().unwrap(),
    )
}

fn pool_scope(chain_uid: W, ua: W, token: [u8; 20]) -> Scope {
    Scope::Pool {
        chain_uid,
        ua,
        token,
    }
}

/// `plaintext` sealed by the spend handle of `set` as record type `kind` (`ua_scope`: the UA's).
fn seal(sdk: &Sdk, set: &str, kind: u8, ua_scope: bool, plaintext: &[u8]) -> String {
    let (ua, uid, token) = pool_of();
    let (_s, h) = spend(sdk, set, ua, uid, token).unwrap();
    let out = on_handle(
        &h,
        "poolSealRecord",
        &json!({"recordType": kind, "uaScope": ua_scope, "plaintext": crate::text::hex(plaintext)}),
    )
    .unwrap();
    out["record"].as_str().unwrap().to_owned()
}

/// What each record carries that must not rest in clear (ZAP-0078): a label, a value, a payee's UA, a `kemPk`.
fn secrets() -> Vec<Vec<u8>> {
    vec![
        vec![0x5a; 32],                      // a label
        1_234_567u64.to_be_bytes().to_vec(), // a value
        vec![0xc3; 32],                      // a payee's UA
        vec![0x7e; 64],                      // a kemPk's first bytes
    ]
}

fn plaintext(kind: u8) -> Vec<u8> {
    let mut p = vec![kind];
    for s in secrets() {
        p.extend(s);
    }
    p
}

/// Every record type of ZAP-0074 (1 a deposit's public data … 7 a `check` confirmation) under its scope: 4 (the
/// dedication list) and 6 (a cosigner's role-2 attestation) the UA's, the others the pool's.
fn kinds() -> Vec<(u8, bool)> {
    (1..=7).map(|k| (k, k == 4 || k == 6)).collect()
}

fn scope_for(ua_scope: bool) -> Scope {
    let (ua, uid, token) = pool_of();
    if ua_scope {
        Scope::Ua { ua }
    } else {
        pool_scope(uid, ua, token)
    }
}

/// Whether `needle` occurs in `hay` raw, as hex, as the numbers serde writes a byte array as, as hex of a text that has it as
/// either, or as base64.
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    use base64::Engine;
    let hex = |b: &[u8]| crate::text::hex(b).split_off(2).into_bytes();
    let numbers = needle.iter().map(u8::to_string).collect::<Vec<_>>();
    let numbers = numbers.join(",").into_bytes();
    let forms = [
        needle.to_vec(),
        hex(needle),
        hex(&hex(needle)),
        hex(&numbers),
        numbers,
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(needle)
            .into_bytes(),
        base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(needle)
            .into_bytes(),
    ];
    forms
        .iter()
        .any(|f| hay.windows(f.len()).any(|w| w == f.as_slice()))
}

/// ZAP-0078 "Kept" without `user-profile`: each record type and a run of kept entries written, the SDK reopened over the
/// same store, each read back equal; nothing in `sdk.state`; the raw bytes hold no secret in clear (a clear write of the
/// same plaintext as the positive control).
#[tokio::test(flavor = "multi_thread")]
async fn pool_records_without_user_profile() {
    records_case(Arc::new(Recording::default())).await;
}

/// The same cases over a profile's part `sdk` (CLI-UPR-0019): the records go to the Zether tree, part `sdk`'s list
/// unchanged by them, read back after the SDK reopens over the user profile; nothing of a secret in the user profile's files.
#[cfg(feature = "user-profile")]
#[tokio::test(flavor = "multi_thread")]
async fn pool_records_with_user_profile() {
    use scaas_profile::{Core, CoreOpen, Head, PoolTree, ProfilePart};
    let dir = std::env::temp_dir().join(format!(
        "scaas-sdk-pool-{}-{:x}",
        std::process::id(),
        std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = scaas_ua::wallet::ProfileKeys::new();
    keys.create_dek().unwrap();
    let core = Arc::new(
        Core::open(CoreOpen {
            dir: dir.clone(),
            id: "01a21ce0-6e7b-7e63-9b1d-f667cc7d8daa".into(),
            gen: 1,
            keys: Some(Arc::new(keys)),
            keychain: None,
            envelope: Head::of(1, b"profile.envelope at rev 1"),
            migration_pending: false,
        })
        .unwrap(),
    );
    let part = crate::user_profile::PartStore::new(core.clone(), ProfilePart::Sdk).unwrap();
    let store = Arc::new(Recording::over(part));
    // the seed's own items (keystore, sdk.state) first, then the pool's
    let (sdk, seed) = with_seed(store.clone()).await;
    let listed = core.manifest(ProfilePart::Sdk).unwrap().items.len();
    records_after_seed(store, sdk, seed).await;
    assert_eq!(
        core.manifest(ProfilePart::Sdk).unwrap().items.len(),
        listed,
        "no pool record in part sdk's list"
    );
    let tree = core.pool_list(PoolTree::Zether).unwrap();
    assert!(
        tree.keys().filter(|n| is_item(n)).count() == kinds().len() + 3 + 1 + 1
            && tree.len() == kinds().len() + 3 + 1 + 1 + 4,
        "the pool records in the Zether tree"
    );
    let mut disk = vec![];
    let mut todo = vec![dir.clone()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                disk.extend(std::fs::read(&p).unwrap());
            }
        }
    }
    for s in secrets() {
        assert!(
            !holds(&disk, &s),
            "a secret in clear in the user profile's files"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

async fn records_case(store: Arc<Recording>) {
    let (sdk, seed) = with_seed(store.clone()).await;
    records_after_seed(store, sdk, seed).await;
}

async fn records_after_seed(store: Arc<Recording>, sdk: Arc<Sdk>, seed: String) {
    let state_before = store
        .inner
        .get("sdk.state".into(), String::new())
        .await
        .unwrap()
        .map(|i| i.bytes);
    let mut kept = vec![];
    for (kind, ua_scope) in kinds() {
        let s = seal(&sdk, &seed, kind, ua_scope, &plaintext(kind));
        let name = Name::Record {
            kind,
            key: "a1".into(),
        };
        put(&sdk, &seed, &scope_for(ua_scope), &name, &s)
            .await
            .unwrap();
        kept.push((scope_for(ua_scope), name, s));
    }
    for i in 0..3u64 {
        let s = seal(&sdk, &seed, 1, false, &plaintext(1));
        let name = Name::Entry {
            root: i,
            position: i,
            mark: 1,
        };
        put(&sdk, &seed, &scope_for(false), &name, &s)
            .await
            .unwrap();
        kept.push((scope_for(false), name, s));
    }
    let name = Name::Outgoing("ab12".into());
    let s = seal(&sdk, &seed, 1, false, &plaintext(1));
    put(&sdk, &seed, &scope_for(false), &name, &s)
        .await
        .unwrap();
    kept.push((scope_for(false), name, s));
    // reopened over the same store
    drop(sdk);
    let sdk = open(store.clone()).await;
    for (scope, name, s) in &kept {
        assert_eq!(
            get(&sdk, &seed, scope, name).await.unwrap().as_deref(),
            Some(s.as_str()),
            "{name:?} read back after reopen"
        );
    }
    let ns = names(&sdk, &seed, &scope_for(false)).await.unwrap();
    assert_eq!(ns.len(), 5 + 3 + 1, "the pool scope's names");
    let after = store
        .inner
        .get("sdk.state".into(), String::new())
        .await
        .unwrap()
        .map(|i| i.bytes);
    assert_eq!(after, state_before, "nothing of the pool in sdk.state");
    // the raw bytes: no secret in clear
    let raw: Vec<u8> = store
        .written
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(n, b)| n.bytes().chain(b.iter().copied()).collect::<Vec<_>>())
        .collect();
    for s in secrets() {
        assert!(!holds(&raw, &s), "a secret in clear in the store");
    }
    // the positive control: the same plaintext kept in clear is found
    let clear = crate::text::hex(&plaintext(2));
    put(
        &sdk,
        &seed,
        &scope_for(false),
        &Name::Record {
            kind: 2,
            key: "clear".into(),
        },
        &clear,
    )
    .await
    .unwrap();
    let raw: Vec<u8> = store
        .written
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(_, b)| b.clone())
        .collect();
    assert!(
        secrets().iter().all(|s| holds(&raw, s)),
        "the clear control is found"
    );
}

/// ZAP-0078: two tokens of one chain, and two chains of one chain id, are kept apart.
#[tokio::test(flavor = "multi_thread")]
async fn pools_kept_apart() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store).await;
    let (ua, uid, token) = pool_of();
    let mut other_uid = uid;
    other_uid[0] ^= 1;
    let mut other_token = token;
    other_token[19] ^= 1;
    let view = |tier, version| Scope::View {
        chain_uid: uid,
        ua,
        token,
        tier,
        version,
    };
    let scopes = [
        pool_scope(uid, ua, token),
        pool_scope(uid, ua, other_token),
        pool_scope(other_uid, ua, token),
        Scope::Ua { ua },
        view(1, None),
        view(1, Some(0)),
        view(1, Some(1)),
        view(2, None),
    ];
    let name = Name::Record {
        kind: 1,
        key: "same".into(),
    };
    for (i, s) in scopes.iter().enumerate() {
        put(&sdk, &seed, s, &name, &format!("v{i}")).await.unwrap();
    }
    for (i, s) in scopes.iter().enumerate() {
        assert_eq!(
            get(&sdk, &seed, s, &name).await.unwrap(),
            Some(format!("v{i}")),
            "scope {i} holds its own"
        );
        assert_eq!(names(&sdk, &seed, s).await.unwrap().len(), 1, "scope {i}");
    }
}

/// A write whose index another writer changed in between is refused by revision, read again and retried: both names
/// kept.
#[tokio::test(flavor = "multi_thread")]
async fn conflicting_write_retried() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let scope = scope_for(false);
    put(
        &sdk,
        &seed,
        &scope,
        &Name::Record {
            kind: 1,
            key: "first".into(),
        },
        "x",
    )
    .await
    .unwrap();
    // another writer's index: one more name, one revision on
    let at = shelf(&sdk, &seed, &scope).await;
    let other = |ix: &mut Index| {
        let item = "another writer's item".to_owned();
        ix.names.insert("r.1.other".into(), item);
    };
    let (_, theirs) = edited(&at, other).await.swap_remove(0);
    *store.rival.lock().unwrap() = Some(theirs);
    put(
        &sdk,
        &seed,
        &scope,
        &Name::Record {
            kind: 1,
            key: "second".into(),
        },
        "y",
    )
    .await
    .unwrap();
    assert!(
        store.rival.lock().unwrap().is_none(),
        "the conflict was met"
    );
    let ns = names(&sdk, &seed, &scope).await.unwrap();
    for k in ["first", "second", "other"] {
        assert!(
            ns.contains(&Name::Record {
                kind: 1,
                key: k.into()
            }),
            "{k} kept after the retry"
        );
    }
}

/// L3 controller call 12: no count limit and no eviction: more entries than one command takes, the SDK reopened, the
/// first and the last read back on their own.
#[tokio::test(flavor = "multi_thread")]
async fn sealed_entries_survive_reopen() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let scope = scope_for(false);
    let n = POOL_KEPT_MAX as u64 + 2;
    for i in 0..n {
        let name = Name::Entry {
            root: i,
            position: i,
            mark: 1,
        };
        put(&sdk, &seed, &scope, &name, &format!("entry-{i}"))
            .await
            .unwrap();
    }
    drop(sdk);
    let sdk = open(store).await;
    for i in [0, n - 1] {
        let sel = select(&sdk, &seed, &scope, &[i], &[], None).await.unwrap();
        assert_eq!(sel.entries.len(), 1, "entry {i} found");
        assert_eq!(
            sel.entries[0].1,
            format!("entry-{i}"),
            "the first and the last kept"
        );
        assert!(sel.next.is_none());
    }
    assert_eq!(names(&sdk, &seed, &scope).await.unwrap().len(), n as usize);
}

/// L3 controller call 12: a call takes only the entries at the positions or line roots it names, at most the facade's
/// count; a further call over the same pages takes the rest.
#[tokio::test(flavor = "multi_thread")]
async fn only_requested_entries_per_call() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store).await;
    let scope = scope_for(false);
    let n = POOL_KEPT_MAX as u64 + 40;
    for i in 0..n {
        // lines of two: a root at an even position and its head at the next
        let name = Name::Entry {
            root: i - i % 2,
            position: i,
            mark: if i % 2 == 0 { 1 } else { 2 },
        };
        put(&sdk, &seed, &scope, &name, &format!("entry-{i}"))
            .await
            .unwrap();
    }
    let at = |e: &(Name, String)| match e.0 {
        Name::Entry { position, root, .. } => (position, root),
        _ => panic!(),
    };
    // positions named
    let sel = select(&sdk, &seed, &scope, &[5, 700], &[], None)
        .await
        .unwrap();
    let got: Vec<u64> = sel.entries.iter().map(|e| at(e).0).collect();
    assert_eq!(got, vec![5, 700], "only the positions asked");
    // a line by its root
    let sel = select(&sdk, &seed, &scope, &[], &[10], None).await.unwrap();
    let got: Vec<u64> = sel.entries.iter().map(|e| at(e).0).collect();
    assert_eq!(got, vec![10, 11], "the line asked");
    // every position: one batch at the bound, then the rest over the same pages
    let all: Vec<u64> = (0..n).collect();
    let first = select(&sdk, &seed, &scope, &all, &[], None).await.unwrap();
    assert_eq!(first.entries.len(), POOL_KEPT_MAX, "the command's bound");
    let next = first.next.expect("a further call");
    let second = select(&sdk, &seed, &scope, &all, &[], Some(next))
        .await
        .unwrap();
    assert_eq!(second.entries.len(), 40);
    assert!(second.next.is_none());
    let mut seen: Vec<u64> = first
        .entries
        .iter()
        .chain(&second.entries)
        .map(|e| at(e).0)
        .collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, all, "each entry once over the two calls");
}

/// CLI-SDK-0004, ZAP-0078: a hidden set's records rest in the session only: no write to the store (keys, items, index,
/// `sdk.state`) while it receives records, none at its lock; reopened, the set holds nothing; the main set beside it
/// writes (the positive control).
#[tokio::test(flavor = "multi_thread")]
async fn hidden_pool_session() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let set = sdk
        .vault()
        .open_hidden(
            seed.clone(),
            Unlock::Passphrase(sec(PASS)),
            sec("a hidden one"),
        )
        .await
        .unwrap()
        .id;
    let before = store.writes.load(Ordering::SeqCst);
    let scope = scope_for(false);
    for (kind, ua_scope) in kinds() {
        let s = seal(&sdk, &set, kind, ua_scope, &plaintext(kind));
        put(
            &sdk,
            &set,
            &scope_for(ua_scope),
            &Name::Record {
                kind,
                key: "h".into(),
            },
            &s,
        )
        .await
        .unwrap();
    }
    put(
        &sdk,
        &set,
        &scope,
        &Name::Entry {
            root: 1,
            position: 1,
            mark: 1,
        },
        "e",
    )
    .await
    .unwrap();
    assert_eq!(
        names(&sdk, &set, &scope).await.unwrap().len(),
        6,
        "the session holds them"
    );
    assert_eq!(
        store.writes.load(Ordering::SeqCst),
        before,
        "no write while the hidden set keeps records"
    );
    // what a call that began before the lock holds
    let at = shelf(&sdk, &set, &scope).await;
    let ours = open_set(&sdk, &set).unwrap();
    // a lock takes the set out of the session before it locks its wallet: a call between the two finds a wallet that still
    // works and no session, never the persistent store
    let taken = sdk.hidden.lock().unwrap().remove(&set).unwrap();
    assert!(
        ours.wallet.fingerprint().is_ok(),
        "the wallet not locked yet"
    );
    let between = Shelf::of(&sdk, &set, &ours, &scope).map(drop);
    assert_eq!(
        between.unwrap_err().code(),
        "WalletLocked",
        "out of the session"
    );
    assert_eq!(
        stored(&at).await.map(drop).unwrap_err().code(),
        "WalletLocked"
    );
    sdk.hidden.lock().unwrap().insert(set.clone(), taken);
    sdk.vault().lock(seed.clone()).await;
    let e = Name::Entry {
        root: 2,
        position: 2,
        mark: 1,
    };
    let staged = [(e.clone(), "late".to_owned())];
    let late = Commit {
        tier: "spend",
        base: 0,
        staged: &staged,
        removed: &[],
        next: "a checkpoint",
    };
    for (what, r) in [
        ("put", super::put(&at, &e, "late").await),
        ("commit", commit(&at, late).await),
        ("remove", super::remove(&at, &e).await),
        ("stored", stored(&at).await.map(drop)),
        (
            "a new shelf",
            Shelf::of(&sdk, &set, &ours, &scope).map(drop),
        ),
    ] {
        assert_eq!(r.unwrap_err().code(), "WalletLocked", "{what}");
    }
    assert_eq!(
        store.writes.load(Ordering::SeqCst),
        before,
        "none at its lock"
    );
    assert!(
        sdk.pool_session.lock().unwrap().get(&set).is_none(),
        "the session's items dropped at the lock"
    );
    // reopened: the session is empty
    sdk.vault()
        .unlock(seed.clone(), Unlock::Passphrase(sec(PASS)))
        .await
        .unwrap();
    let set2 = sdk
        .vault()
        .open_hidden(
            seed.clone(),
            Unlock::Passphrase(sec(PASS)),
            sec("a hidden one"),
        )
        .await
        .unwrap()
        .id;
    assert!(
        names(&sdk, &set2, &scope).await.unwrap().is_empty(),
        "nothing after the lock"
    );
    assert!(names(&sdk, &set, &scope).await.unwrap().is_empty());
    // the hidden set's index is not the main one's, and no item of the store has its names
    let (ours, theirs) = (
        shelf(&sdk, &seed, &scope).await,
        shelf(&sdk, &set2, &scope).await,
    );
    assert_ne!(ours.index, theirs.index);
    // the control: the main set writes
    put(
        &sdk,
        &seed,
        &scope,
        &Name::Entry {
            root: 1,
            position: 1,
            mark: 1,
        },
        "e",
    )
    .await
    .unwrap();
    assert!(
        store.writes.load(Ordering::SeqCst) > before,
        "the main set's records are written"
    );
    let written = store.written.lock().unwrap();
    let wrote = |name: &String| written.iter().any(|(n, _)| n == name);
    assert!(wrote(&ours.index) && wrote(&ours.head), "the control");
    assert!(!wrote(&theirs.index) && !wrote(&theirs.head));
}

/// ZAP-0074's record scope 1 (fix re-read Z-3): the dedication list across two chains and a cosigner's role-2
/// attestations rest under the UA's scope, with no chain and no token, and reopen there; no pool scope of the UA holds
/// them.
#[tokio::test(flavor = "multi_thread")]
async fn ua_scope_records_survive_reopen_without_a_token() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let (ua, uid, token) = pool_of();
    let ded = seal(&sdk, &seed, 4, true, b"two chains: c1/t1 v1, c2/t2 v1");
    let att = seal(&sdk, &seed, 6, true, b"role-2 attestation");
    let u = Scope::Ua { ua };
    put(
        &sdk,
        &seed,
        &u,
        &Name::Record {
            kind: 4,
            key: "list".into(),
        },
        &ded,
    )
    .await
    .unwrap();
    put(
        &sdk,
        &seed,
        &u,
        &Name::Record {
            kind: 6,
            key: "a1".into(),
        },
        &att,
    )
    .await
    .unwrap();
    drop(sdk);
    let sdk = open(store).await;
    assert_eq!(
        get(
            &sdk,
            &seed,
            &u,
            &Name::Record {
                kind: 4,
                key: "list".into()
            }
        )
        .await
        .unwrap(),
        Some(ded)
    );
    assert_eq!(
        get(
            &sdk,
            &seed,
            &u,
            &Name::Record {
                kind: 6,
                key: "a1".into()
            }
        )
        .await
        .unwrap(),
        Some(att)
    );
    for s in [pool_scope(uid, ua, token), pool_scope([0; 32], ua, [0; 20])] {
        assert!(
            names(&sdk, &seed, &s).await.unwrap().is_empty(),
            "no pool scope holds the UA's records"
        );
    }
}

/// Fix re-read Z-3: a view handle is per pool, so its dedication list rests under its pool's scope and reopens there.
#[tokio::test(flavor = "multi_thread")]
async fn imported_view_handle_dedication_list_reopens_under_its_pool_scope() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let v = load("zether-pool/derivations.json");
    let row = v["viewKeyImport"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "genuine/shared")
        .unwrap()
        .clone();
    let (h, _) = view_import(&bytes(&row["bytes"]), &import_body(&row)).unwrap();
    let named = &row["named"];
    let scope = pool_scope(
        bytes(&named["chainUid"]).try_into().unwrap(),
        bytes(&named["ua"]).try_into().unwrap(),
        bytes(&named["token"]).try_into().unwrap(),
    );
    let body = json!({"recordType": 4, "uaScope": false, "plaintext": "0x0102"});
    let out: Value = serde_json::from_str(
        &h.pool_call(
            "poolSealRecord",
            &serde_json::to_vec(&body).unwrap(),
            &PoolHandles::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let sealed = out["record"].as_str().unwrap().to_owned();
    let name = Name::Record {
        kind: 4,
        key: "list".into(),
    };
    put(&sdk, &seed, &scope, &name, &sealed).await.unwrap();
    drop(sdk);
    let sdk = open(store).await;
    assert_eq!(get(&sdk, &seed, &scope, &name).await.unwrap(), Some(sealed));
    let ua: W = bytes(&named["ua"]).try_into().unwrap();
    assert!(
        names(&sdk, &seed, &Scope::Ua { ua })
            .await
            .unwrap()
            .is_empty(),
        "not the UA's scope"
    );
}

/// ZAP-0078: an entry the facade names stale is removed by name, its index row with it; the rest stays, the store
/// keeps no copy of it.
#[tokio::test(flavor = "multi_thread")]
async fn stale_entry_removed() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let scope = scope_for(false);
    let e = |p: u64| Name::Entry {
        root: p,
        position: p,
        mark: 1,
    };
    for p in [3, 4] {
        put(&sdk, &seed, &scope, &e(p), &format!("entry-{p}"))
            .await
            .unwrap();
    }
    let at = shelf(&sdk, &seed, &scope).await;
    let raw = stored(&at).await.unwrap().items["e.3.3.1"].clone();
    assert!(store
        .inner
        .get(raw.clone(), String::new())
        .await
        .unwrap()
        .is_some());
    remove(&sdk, &seed, &scope, &e(3)).await.unwrap();
    assert_eq!(names(&sdk, &seed, &scope).await.unwrap(), vec![e(4)]);
    assert_eq!(
        get(&sdk, &seed, &scope, &e(3)).await.unwrap(),
        None,
        "no copy left in the store"
    );
    let raw = store.inner.get(raw, String::new()).await.unwrap();
    assert!(raw.is_none(), "no copy left in the store");
}

/// Two seeds that hold one group UA keep their records apart; a seed's are its words', not its id's.
#[tokio::test(flavor = "multi_thread")]
async fn seeds_of_one_group_ua_kept_apart() {
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let (ua, uid, token) = pool_of();
    let other = Wallet::generate().unwrap().0;
    for s in [Scope::Ua { ua }, pool_scope(uid, ua, token)] {
        let ours = shelf(&sdk, &seed, &s).await;
        let theirs = Shelf::with(&sdk, None, &other, &s).unwrap();
        assert_ne!((&ours.index, &ours.head), (&theirs.index, &theirs.head));
        // the same words under another id
        let again = shelf(&sdk, "another id", &s).await;
        assert_eq!((&ours.index, &ours.head), (&again.index, &again.head));
    }
}

/// ZAP-0078 (review S-3, owner 2026-12-25): the index is one sealed record of this wallet, this scope and this store, the last one
/// written. Another in its place, an earlier one put back, one changed, in clear or without its head is `PoolIndexRefused`
/// to every read and write, which leave the store as it was. The controls: the untouched one, one whose head's write
/// failed, and a store with neither, which is empty.
#[tokio::test(flavor = "multi_thread")]
async fn index_not_the_last_of_this_wallet_and_store_is_refused() {
    let name = |k: &str| Name::Record {
        kind: 3,
        key: k.into(),
    };
    let (ua, uid, token) = pool_of();
    let scope = pool_scope(uid, ua, token);
    let view = Scope::View {
        chain_uid: uid,
        ua,
        token,
        tier: 1,
        version: None,
    };
    let of =
        |store: Arc<MemoryStore>| async move { with_seed(Arc::new(Recording::over(store))).await };
    let (store, theirs) = (MemoryStore::new(), MemoryStore::new());
    let (sdk, seed) = of(store.clone()).await;
    let at = shelf(&sdk, &seed, &scope).await;
    super::put(&at, &name("a"), "one").await.unwrap();
    let earlier = store.items().clone();
    super::put(&at, &name("a"), "two").await.unwrap();
    let good = store.items().clone();
    // the same wallet's other scope, the same wallet's other store some revisions on, and another wallet's index
    let beside = shelf(&sdk, &seed, &view).await;
    let (other, id) = of(theirs.clone()).await;
    let elsewhere = shelf(&other, &id, &scope).await;
    let wallet = Wallet::generate().unwrap().0;
    let foreign = Shelf::with(&other, None, &wallet, &scope).unwrap();
    for at in [&beside, &elsewhere, &foreign] {
        for t in ["x", "y", "z"] {
            super::put(at, &name("a"), t).await.unwrap();
        }
    }
    let (mine, others) = (store.items().clone(), theirs.items().clone());
    let clear = serde_json::to_vec(&Item {
        rev: 2,
        v: r#"{"of":"","rev":2,"store":"","v":{"names":{},"ckpts":{},"scans":0}}"#.into(),
    });
    let changed = |bytes: &[u8], f: &dyn Fn(&mut Item)| {
        let mut i: Item = serde_json::from_slice(bytes).unwrap();
        f(&mut i);
        serde_json::to_vec(&i).unwrap()
    };
    let (ix, head) = (good[&at.index].clone(), good[&at.head].clone());
    let flip = |i: &mut Item| {
        let c = if i.v.as_bytes()[30] == b'A' { "B" } else { "A" };
        i.v.replace_range(30..31, c);
    };
    let refused = "PoolIndexRefused";
    for (what, index, head, want) in [
        ("untouched", Some(ix.clone()), Some(head.clone()), "Ok"),
        (
            "ahead of its head",
            Some(ix.clone()),
            Some(earlier[&at.head].clone()),
            "Ok",
        ),
        ("neither", None, None, "Ok"),
        (
            "an earlier one",
            Some(earlier[&at.index].clone()),
            Some(head.clone()),
            refused,
        ),
        (
            "another scope's",
            Some(mine[&beside.index].clone()),
            Some(mine[&beside.head].clone()),
            refused,
        ),
        (
            "another store's",
            Some(others[&elsewhere.index].clone()),
            Some(head.clone()),
            refused,
        ),
        (
            "another wallet's",
            Some(others[&foreign.index].clone()),
            Some(others[&foreign.head].clone()),
            refused,
        ),
        (
            "changed",
            Some(changed(&ix, &flip)),
            Some(head.clone()),
            refused,
        ),
        (
            "a later revision's number",
            Some(changed(&ix, &|i| i.rev += 1)),
            Some(head.clone()),
            refused,
        ),
        (
            "in clear",
            Some(clear.unwrap()),
            Some(head.clone()),
            refused,
        ),
        (
            "no item",
            Some(b"index".to_vec()),
            Some(head.clone()),
            refused,
        ),
        ("lost", None, Some(head.clone()), refused),
        ("without its head", Some(ix.clone()), None, refused),
    ] {
        let mut now = good.clone();
        for (n, b) in [(&at.index, index), (&at.head, head)] {
            now.remove(n);
            now.extend(b.map(|b| (n.clone(), b)));
        }
        let none = !now.contains_key(&at.index) && want == "Ok";
        *store.items() = now.clone();
        let code = |r: Result<(), SdkError>| r.map_or_else(|e| e.code(), |()| "Ok");
        let got = super::get(&at, &name("a")).await;
        if let Ok(got) = &got {
            let two = (!none).then(|| "two".to_owned());
            assert_eq!(*got, two, "{what}");
        }
        assert_eq!(code(got.map(drop)), want, "{what}: get");
        assert_eq!(
            code(super::names(&at).await.map(drop)),
            want,
            "{what}: names"
        );
        if want == refused {
            let c = Commit {
                tier: "spend",
                base: 1,
                staged: &[],
                removed: &[],
                next: "a checkpoint",
            };
            assert_eq!(code(commit(&at, c).await), want, "{what}: commit");
            assert_eq!(
                code(super::remove(&at, &name("a")).await),
                want,
                "{what}: remove"
            );
        }
        assert_eq!(
            code(super::put(&at, &name("b"), "b").await),
            want,
            "{what}: put"
        );
        assert_eq!(*store.items() == now, want == refused, "{what}: the store");
        // a call that gives its records anew
        begin_again(&at).await.unwrap();
        super::put(&at, &name("b"), "b").await.unwrap();
        let left = super::names(&at).await.unwrap();
        let kept = usize::from(want == "Ok" && !none);
        assert_eq!(left.len(), 1 + kept, "{what}: begun again");
    }
}

/// Every name the store writes is a file name of the native store (at most 255 bytes) and names neither the UA, the chain nor
/// the token; each is kept and read back over a `FileStore`.
#[tokio::test(flavor = "multi_thread")]
async fn longest_names_kept_by_a_file_store() {
    let dir = std::env::temp_dir().join(format!(
        "scaas-sdk-names-{}-{:x}",
        std::process::id(),
        std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8)
    ));
    let fs = crate::vault::FileStore::new(&dir).unwrap();
    let store = Arc::new(Recording::over(fs));
    let (sdk, seed) = with_seed(store.clone()).await;
    let (ua, uid, token) = pool_of();
    let max = u64::MAX - 1;
    let long = "ab".repeat(32);
    let all = [
        Name::Entry {
            root: max,
            position: max,
            mark: 5,
        },
        Name::Unused {
            root: max,
            position: max,
            mark: 5,
        },
        Name::Pages {
            of: List::Leaves,
            from: max - 4_096,
            to: max,
            hash: long.clone(),
        },
        Name::AspList {
            root: [0xab; 32],
            hash: [0xcd; 32],
        },
        Name::Labels(long.clone()),
        Name::Outgoing(long.clone()),
        Name::Record {
            kind: 8,
            key: format!("credit-0x{long}"),
        },
        Name::Record {
            kind: 6,
            key: format!("kem-{max}-{long}"),
        },
    ];
    let view = Scope::View {
        chain_uid: uid,
        ua,
        token,
        tier: 1,
        version: Some(max),
    };
    for scope in [pool_scope(uid, ua, token), view] {
        for n in &all {
            put(&sdk, &seed, &scope, n, "x").await.unwrap();
            let got = get(&sdk, &seed, &scope, n).await.unwrap();
            assert_eq!(got.as_deref(), Some("x"), "{n:?}");
        }
        assert_eq!(names(&sdk, &seed, &scope).await.unwrap().len(), all.len());
    }
    let hex = |b: &[u8]| crate::text::hex(b).trim_start_matches("0x").to_owned();
    let written = store.written.lock().unwrap();
    let ours: Vec<_> = written.iter().filter(|(n, _)| is_item(n)).collect();
    assert_eq!(ours.len(), 2 * all.len());
    for (n, b) in ours {
        for w in [hex(&ua), hex(&uid), hex(&token), long.clone()] {
            assert!(!n.contains(&w) && !holds(b, w.as_bytes()), "{n}");
        }
    }
    drop(written);
    std::fs::remove_dir_all(&dir).ok();
}

fn asp(i: usize) -> Name {
    let hash = scaas_ua::keccak256(&i.to_be_bytes());
    Name::AspList {
        root: [0xab; 32],
        hash,
    }
}

/// `names` kept on `at` by one scan's commit, each as its own text.
async fn scanned(at: &Shelf<'_>, base: u64, names: &[Name]) -> Result<(), SdkError> {
    let texts = |n: &Name| (n.clone(), n.text().unwrap());
    let staged: Vec<_> = names.iter().map(texts).collect();
    let c = Commit {
        tier: "spend",
        base,
        staged: &staged,
        removed: &[],
        next: "a checkpoint",
    };
    commit(at, c).await
}

/// The items written since the first `from` writes that hold ranges of `at`'s names and are still there: neither an index, a
/// head nor an item a name has.
async fn ranges(store: &Recording, at: &Shelf<'_>, from: usize) -> Vec<String> {
    let named: BTreeSet<String> = stored(at).await.unwrap().items.into_values().collect();
    let since: BTreeSet<String> = {
        let all = store.written.lock().unwrap();
        all[from..].iter().map(|(n, _)| n.clone()).collect()
    };
    let mut out = vec![];
    for n in since
        .into_iter()
        .filter(|n| is_item(n) && !named.contains(n))
    {
        let there = store.inner.get(n.clone(), String::new()).await.unwrap();
        out.extend(there.map(|_| n));
    }
    out
}

/// ZAP-0078's Change of 2026-12-14 (3): the kept entries have no count limit. More names than one sealed index of 11 MiB holds
/// are kept by a scan's commit and read back by an SDK opened again; every piece written stays small, whatever the count;
/// a name kept again or removed writes its own range alone and leaves no old one; and nothing written tells a name.
#[tokio::test(flavor = "multi_thread")]
async fn names_have_no_count_limit() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let scope = scope_for(false);
    let n = 75_000;
    let all: Vec<Name> = (0..n).map(asp).collect();
    let at = shelf(&sdk, &seed, &scope).await;
    scanned(&at, 0, &all).await.unwrap();
    drop(at);
    drop(sdk);
    let sdk = open(store.clone()).await;
    let at = shelf(&sdk, &seed, &scope).await;
    let texts = |s: &Stored<'_>| s.items.keys().cloned().collect::<BTreeSet<_>>();
    let mut want: BTreeSet<String> = all.iter().map(|n| n.text().unwrap()).collect();
    assert_eq!(texts(&stored(&at).await.unwrap()), want);
    let count = ranges(&store, &at, 0).await.len();
    assert!(count > 1, "the names in ranges");
    for i in [0, n / 2, n - 1] {
        let writes = store.writes.load(Ordering::SeqCst);
        super::put(&at, &all[i], "again").await.unwrap();
        let writes = store.writes.load(Ordering::SeqCst) - writes;
        // the item, its range, the index and its head; the old item and the old range deleted
        assert!(writes <= 6, "{writes} writes for one name");
        let got = super::get(&at, &all[i]).await.unwrap();
        assert_eq!(got.as_deref(), Some("again"));
    }
    super::remove(&at, &all[1]).await.unwrap();
    want.remove(&all[1].text().unwrap());
    assert_eq!(texts(&stored(&at).await.unwrap()), want);
    assert_eq!(
        ranges(&store, &at, 0).await.len(),
        count,
        "no old range left"
    );
    // a range whose every name goes
    let c = Commit {
        tier: "spend",
        base: stored(&at).await.unwrap().base,
        staged: &[],
        removed: &all[2..],
        next: "a checkpoint",
    };
    commit(&at, c).await.unwrap();
    let left = texts(&stored(&at).await.unwrap());
    assert_eq!(
        left.into_iter().collect::<Vec<_>>(),
        [asp(0).text().unwrap()]
    );
    assert!(
        ranges(&store, &at, 0).await.len() <= 1,
        "an empty range kept"
    );
    let written = store.written.lock().unwrap();
    for (name, b) in written.iter().filter(|(n, _)| is_item(n) || is_index(n)) {
        assert!(b.len() < 2 << 20, "{name}: {} bytes", b.len());
    }
    let pieces = written.iter().filter(|(_, b)| b.len() > 1_024);
    for (name, b) in pieces.filter(|(n, _)| is_item(n) || is_index(n)) {
        assert!(!holds(b, b"a.abab"), "a name in clear in {name}");
    }
}

/// The process gone after any one write or deletion of a change to an index in ranges: opened again, the store holds what it held
/// before or what the change made of it, whole, and the next change goes through.
#[tokio::test(flavor = "multi_thread")]
async fn index_in_ranges_survives_a_stop_at_every_write() {
    let mem = MemoryStore::new();
    let store = Arc::new(Recording::over(mem.clone()));
    let (sdk, seed) = with_seed(store.clone()).await;
    let scope = scope_for(false);
    let all: Vec<Name> = (0..9_000).map(asp).collect();
    let at = shelf(&sdk, &seed, &scope).await;
    scanned(&at, 0, &all).await.unwrap();
    assert!(
        !ranges(&store, &at, 0).await.is_empty(),
        "the names in ranges"
    );
    let base = stored(&at).await.unwrap().base;
    let good = mem.items().clone();
    let read = || async {
        let s = stored(&at).await.unwrap();
        let mut texts = BTreeMap::new();
        for i in [0, 4_500, 8_999, 9_000, 9_001] {
            texts.insert(i, s.get(&asp(i)).await.unwrap());
        }
        (s.items.len(), texts)
    };
    let before = read().await;
    let names = [asp(9_000), asp(9_001), asp(4_500)];
    let mut seen = BTreeSet::new();
    for scan in [true, false] {
        for left in 0.. {
            *mem.items() = good.clone();
            *store.left.lock().unwrap() = Some(left);
            let _ = match scan {
                true => scanned(&at, base, &names).await,
                false => super::put(&at, &names[0], "one").await,
            };
            let done = store.left.lock().unwrap().take() != Some(0);
            let now = read().await;
            let new = if scan { 9_002 } else { 9_001 };
            let whole = now == before || (now.0 == new && now.1[&9_000].is_some());
            assert!(whole, "stopped after {left} writes: {now:?}");
            assert!(now.1[&4_500].is_some() && now.1[&0] == before.1[&0]);
            seen.insert((scan, now == before));
            super::put(&at, &names[1], "next").await.unwrap();
            let next = super::get(&at, &names[1]).await.unwrap();
            assert_eq!(next.as_deref(), Some("next"), "after {left} writes");
            if done {
                break;
            }
        }
    }
    assert_eq!(seen.len(), 4, "a stop on either side of the publication");
}

/// A range that is not the one its index names is `PoolIndexRefused` to every read and write, never read as fewer names: lost,
/// changed, an earlier one, another range of the same index, another scope's or another wallet's in its place. A scan then
/// begins the index again. The control: the untouched one.
#[tokio::test(flavor = "multi_thread")]
async fn range_that_is_not_the_indexs_is_refused() {
    let mem = MemoryStore::new();
    let store = Arc::new(Recording::over(mem.clone()));
    let (sdk, seed) = with_seed(store.clone()).await;
    let (ua, uid, token) = pool_of();
    let all: Vec<Name> = (0..9_000).map(asp).collect();
    let view = Scope::View {
        chain_uid: uid,
        ua,
        token,
        tier: 1,
        version: None,
    };
    let at = shelf(&sdk, &seed, &pool_scope(uid, ua, token)).await;
    let beside = shelf(&sdk, &seed, &view).await;
    let wallet = Wallet::generate().unwrap().0;
    let foreign = Shelf::with(&sdk, None, &wallet, &pool_scope(uid, ua, token)).unwrap();
    let (mut range, mut earlier) = (vec![], None);
    // `at` twice: every range written anew
    for of in [&beside, &foreign, &at, &at] {
        let from = store.written.lock().unwrap().len();
        let base = stored(of).await.unwrap().base;
        scanned(of, base, &all).await.unwrap();
        let names = ranges(&store, of, from).await;
        earlier = range.last().map(|(_, b): &(_, Vec<u8>)| b.clone());
        let first = mem.items()[&names[0]].clone();
        range.push((names, first));
    }
    let [(others, _), (theirs, _), _, (ours, _)] = &range[..] else {
        panic!()
    };
    let good = mem.items().clone();
    let one = &ours[0];
    let mut flipped: Item = serde_json::from_slice(&good[one]).unwrap();
    let c = if flipped.v.as_bytes()[30] == b'A' {
        "B"
    } else {
        "A"
    };
    flipped.v.replace_range(30..31, c);
    for (what, put, refused) in [
        ("untouched", Some(good[one].clone()), false),
        ("lost", None, true),
        ("changed", Some(serde_json::to_vec(&flipped).unwrap()), true),
        ("an earlier one", earlier.clone(), true),
        ("another range", Some(good[&ours[1]].clone()), true),
        ("another scope's", Some(good[&others[0]].clone()), true),
        ("another wallet's", Some(good[&theirs[0]].clone()), true),
    ] {
        let mut now = good.clone();
        now.remove(one);
        now.extend(put.map(|b| (one.clone(), b)));
        *mem.items() = now.clone();
        let want = if refused { "PoolIndexRefused" } else { "Ok" };
        let code = |r: Result<(), SdkError>| r.map_or_else(|e| e.code(), |()| "Ok");
        for n in [&all[0], &all[4_500]] {
            assert_eq!(
                code(super::get(&at, n).await.map(drop)),
                want,
                "{what}: get"
            );
        }
        assert_eq!(
            code(super::names(&at).await.map(drop)),
            want,
            "{what}: names"
        );
        assert_eq!(
            code(super::put(&at, &asp(9_000), "x").await),
            want,
            "{what}: put"
        );
        assert_eq!(*mem.items() == now, refused, "{what}: the store");
        if refused {
            let base = stored_for_scan(&at).await.unwrap().base;
            scanned(&at, base, &all[..5_000]).await.unwrap();
            assert_eq!(super::names(&at).await.unwrap().len(), 5_000, "{what}");
        }
    }
}
