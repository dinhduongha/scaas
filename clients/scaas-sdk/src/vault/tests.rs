// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T2c: the writers' rules (spec §6.3) over a counting in-memory store and over `FileStore`; the parser's depth scan and
//! a property test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use super::keystore::PARSED;
use super::*;
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

fn rows() -> serde_json::Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../smartcontracts/vectors/keystore/keystore.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The "four seeds" row's entries.
fn entries() -> Vec<SeedEntry> {
    let v = rows();
    let four = v["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "four seeds")
        .unwrap();
    Keystore::parse(four["text"].as_str().unwrap().as_bytes())
        .unwrap()
        .seeds
}

fn entry(n: u32) -> SeedEntry {
    let mut e = entries()[0].clone();
    let id = format!("{n:08x}-0000-4000-8000-000000000000");
    // vault v2: each vault text carries its seed's id (the parse checks it; the AAD no longer opens, which these tests never do)
    for t in e.vaults.values_mut() {
        *t = t.replace(&e.id, &id);
    }
    e.id = id;
    e.label = format!("Seed {n}");
    e
}

/// An in-memory store: the rev rule, a count of `put_if` calls, `conflicts` forced answers, a lock.
#[derive(Default)]
struct Mem {
    items: Mutex<HashMap<String, Vec<u8>>>,
    puts: AtomicUsize,
    conflicts: AtomicUsize,
    lock: Arc<tokio::sync::Mutex<()>>,
}

#[async_trait]
impl SecureStore for Mem {
    async fn get(&self, name: String, _: String) -> Result<Option<StoredItem>, StoreError> {
        Ok(self.items.lock().unwrap().get(&name).map(|b| StoredItem {
            rev: store::rev_of(b),
            bytes: b.clone(),
        }))
    }
    async fn put_if(
        &self,
        name: String,
        prev: Option<u64>,
        bytes: Vec<u8>,
        _: StorePolicy,
    ) -> Result<(), StoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        if name == KEYSTORE && self.conflicts.load(Ordering::SeqCst) > 0 {
            self.conflicts.fetch_sub(1, Ordering::SeqCst);
            return Err(StoreError::Conflict);
        }
        let mut items = self.items.lock().unwrap();
        if items.get(&name).map(|b| store::rev_of(b)) != prev {
            return Err(StoreError::Conflict);
        }
        items.insert(name, bytes);
        Ok(())
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.items.lock().unwrap().remove(&name);
        Ok(())
    }
    async fn lock(&self, _: String) -> Result<Arc<StoreLock>, StoreError> {
        Ok(StoreLock::new(Box::new(
            self.lock.clone().lock_owned().await,
        )))
    }
}

fn add(n: u32) -> impl FnMut(&mut Keystore) -> Result<(), SdkError> {
    move |ks| {
        ks.seeds.push(entry(n));
        Ok(())
    }
}

#[tokio::test]
async fn put_if_conflict() {
    let m = Arc::new(Mem::default());
    let f = KeystoreFile::new(m.clone());
    f.update(add(1)).await.unwrap();
    // the rev moved twice under the SDK: it reloads and reapplies, the third try lands
    m.conflicts.store(2, Ordering::SeqCst);
    let mut applied = 0;
    let ks = f
        .update(|ks| {
            applied += 1;
            ks.seeds.push(entry(2));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!((applied, ks.rev, ks.seeds.len()), (3, 2, 2));
    // three in a row reach the caller, and nothing changed
    m.conflicts.store(3, Ordering::SeqCst);
    assert_eq!(f.update(add(3)).await.unwrap_err().code(), "StoreConflict");
    assert_eq!(f.load().await.unwrap().keystore.rev, 2);
}

#[tokio::test]
async fn keystore_prev_kept() {
    let m = Arc::new(Mem::default());
    let f = KeystoreFile::new(m.clone());
    f.update(add(1)).await.unwrap();
    assert!(
        m.items.lock().unwrap().get(PREV).is_none(),
        "nothing replaced yet"
    );
    for n in 2..5 {
        let before = m.items.lock().unwrap()[KEYSTORE].clone();
        f.update(add(n)).await.unwrap();
        assert_eq!(m.items.lock().unwrap()[PREV], before, "replace {n}");
    }
}

#[tokio::test]
async fn anchor_detects_rollback() {
    let m = Arc::new(Mem::default());
    let f = KeystoreFile::new(m.clone());
    f.update(add(1)).await.unwrap();
    let old = m.items.lock().unwrap()[KEYSTORE].clone();
    f.update(add(2)).await.unwrap();
    let l = f.load().await.unwrap();
    assert!(!l.rollback, "control: the current container");
    assert_eq!(l.keystore.seeds.len(), 2);
    // an older container put back behind the SDK: read, not fatal, flagged
    m.items.lock().unwrap().insert(KEYSTORE.into(), old.clone());
    let l = f.load().await.unwrap();
    assert!(l.rollback);
    assert_eq!(l.keystore.seeds.len(), 1);
    // another container at the anchor's rev: flagged too
    let mut other = Keystore::parse(&old).unwrap();
    other.rev = 2;
    other.seeds[0].label = "Other".into();
    m.items
        .lock()
        .unwrap()
        .insert(KEYSTORE.into(), other.serialize().unwrap().into_bytes());
    assert!(f.load().await.unwrap().rollback);
}

/// Review A-6 (spec §6.3): while a rollback holds, a write is `KeystoreRollback` and changes nothing (the anchor keeps the
/// evidence); after `accept_rollback` the anchor names the stored copy and writes resume; control: a current container writes.
#[tokio::test]
async fn rollback_blocks_writes_until_accepted() {
    let m = Arc::new(Mem::default());
    let f = KeystoreFile::new(m.clone());
    f.update(add(1)).await.unwrap();
    let old = m.items.lock().unwrap()[KEYSTORE].clone();
    f.update(add(2)).await.unwrap();
    m.items.lock().unwrap().insert(KEYSTORE.into(), old.clone());
    let head = m.items.lock().unwrap()[HEAD].clone();
    assert_eq!(
        f.update(add(3)).await.unwrap_err().code(),
        "KeystoreRollback"
    );
    assert_eq!(m.items.lock().unwrap()[KEYSTORE], old, "nothing written");
    assert_eq!(m.items.lock().unwrap()[HEAD], head, "the anchor kept");
    assert!(f.load().await.unwrap().rollback, "still flagged");
    f.accept_rollback().await.unwrap();
    assert!(!f.load().await.unwrap().rollback, "accepted");
    let ks = f.update(add(3)).await.unwrap();
    assert_eq!(ks.seeds.len(), 2, "the accepted copy and the new seed");
}

#[tokio::test]
async fn size_contract() {
    assert_eq!(anchor(999_999_999_999, b"x").unwrap().len(), 64);
    assert_eq!(
        anchor(1_000_000_000_000, b"x").unwrap_err().code(),
        "Argument"
    );
    let m = Arc::new(Mem::default());
    let mut ks = Keystore {
        rev: 1_000_000_000_000 - 1,
        seeds: vec![],
    };
    m.items
        .lock()
        .unwrap()
        .insert(KEYSTORE.into(), ks.serialize().unwrap().into_bytes());
    let f = KeystoreFile::new(m.clone());
    assert_eq!(f.update(add(1)).await.unwrap_err().code(), "Argument");
    assert_eq!(
        m.puts.load(Ordering::SeqCst),
        0,
        "refused before any put_if"
    );
    // control: one rev lower fits
    ks.rev -= 1;
    m.items
        .lock()
        .unwrap()
        .insert(KEYSTORE.into(), ks.serialize().unwrap().into_bytes());
    f.update(add(1)).await.unwrap();
    assert!(m.items.lock().unwrap()[HEAD].len() <= HEAD_MAX);
}

#[tokio::test]
async fn a_refusing_reader_never_writes() {
    let m = Arc::new(Mem::default());
    let f = KeystoreFile::new(m.clone());
    f.update(add(1)).await.unwrap();
    let puts = m.puts.load(Ordering::SeqCst);
    let good = m.items.lock().unwrap()[KEYSTORE].clone();
    let unknown = String::from_utf8(good.clone()).unwrap().replacen(
        "\"rev\":1,",
        "\"rev\":1,\"extra\":0,",
        1,
    );
    m.items
        .lock()
        .unwrap()
        .insert(KEYSTORE.into(), unknown.into_bytes());
    assert_eq!(f.update(add(2)).await.unwrap_err().code(), "VaultFormat");
    assert_eq!(f.load().await.unwrap_err().code(), "VaultFormat");
    assert_eq!(
        m.puts.load(Ordering::SeqCst),
        puts,
        "no put_if after a refusal"
    );
    // control: the container fixed, the write goes through
    m.items.lock().unwrap().insert(KEYSTORE.into(), good);
    f.update(add(2)).await.unwrap();
    assert!(m.puts.load(Ordering::SeqCst) > puts);
}

#[cfg(feature = "file-store")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_sdks_one_directory() {
    let d = std::env::temp_dir().join(format!("scaas-sdk-two-{}-{:x}", std::process::id(), {
        use std::hash::{BuildHasher, RandomState};
        RandomState::new().hash_one(1u8)
    }));
    let (a, b) = (FileStore::new(&d).unwrap(), FileStore::new(&d).unwrap());
    let (fa, fb) = (
        Arc::new(KeystoreFile::new(a)),
        Arc::new(KeystoreFile::new(b)),
    );
    let mut tasks = vec![];
    for n in 0..8u32 {
        let f = if n % 2 == 0 { fa.clone() } else { fb.clone() };
        tasks.push(tokio::spawn(async move {
            f.update(add(n)).await.map(|ks| ks.rev)?;
            // a rename of this writer's seed, interleaved with the other's writes
            f.update(move |ks| {
                let s = ks
                    .seeds
                    .iter_mut()
                    .find(|s| s.id == entry(n).id)
                    .ok_or(SdkError::SeedUnknown)?;
                s.label = format!("Renamed {n}");
                Ok(())
            })
            .await
            .map(|ks| ks.rev)
        }));
    }
    let mut revs = vec![];
    for t in tasks {
        revs.push(t.await.unwrap().unwrap());
    }
    let l = fa.load().await.unwrap();
    assert_eq!(l.keystore.seeds.len(), 8, "every seed present");
    assert!(l
        .keystore
        .seeds
        .iter()
        .all(|s| s.label.starts_with("Renamed")));
    assert_eq!(l.keystore.rev, 16, "one rev per write");
    revs.sort();
    revs.dedup();
    assert_eq!(revs.len(), 8, "no two writes at one rev");
    assert!(!l.rollback);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn depth_is_scanned_before_parsing() {
    let before = PARSED.with(|n| n.get());
    let deep = format!("{}{}", "[".repeat(6), "]".repeat(6));
    assert_eq!(
        Keystore::parse(deep.as_bytes()).unwrap_err().code(),
        "VaultFormat"
    );
    let huge = "[".repeat(1 << 20);
    assert_eq!(
        Keystore::parse(huge.as_bytes()).unwrap_err().code(),
        "VaultFormat"
    );
    assert_eq!(
        PARSED.with(|n| n.get()),
        before,
        "neither reached serde_json"
    );
    // control: depth 5 reaches the parser (and is refused there for its shape)
    let five = format!("{}{}", "[".repeat(5), "]".repeat(5));
    assert_eq!(
        Keystore::parse(five.as_bytes()).unwrap_err().code(),
        "VaultFormat"
    );
    assert_eq!(PARSED.with(|n| n.get()), before + 1);
}

/// Random bytes and mutations of every valid row under the caps: a named refusal or a container, never a panic.
#[test]
fn parser_property() {
    let v = rows();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut n = 0;
    for r in v["valid"].as_array().unwrap() {
        let b = r["text"].as_str().unwrap().as_bytes().to_vec();
        for _ in 0..300 {
            let mut m = b.clone();
            let at = (next() as usize) % m.len();
            match next() % 4 {
                0 => m[at] = next() as u8,
                1 => m[at] = b'{',
                2 => {
                    m.remove(at);
                }
                _ => m.insert(at, b'"'),
            }
            match Keystore::parse(&m) {
                Ok(_) => {}
                Err(e) => assert!(
                    matches!(e.code(), "VaultFormat" | "VaultVersion"),
                    "{}",
                    e.code()
                ),
            }
            n += 1;
        }
    }
    for len in [0usize, 1, 7, 100, 4096] {
        let junk: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        assert!(Keystore::parse(&junk).is_err());
    }
    assert!(n >= 1500);
}

fn secret(b: &[u8]) -> Arc<scaas_ua::wallet::SecretBytes> {
    Arc::new(
        scaas_ua::wallet::SecretBytes::from_zeroizing(zeroize::Zeroizing::new(b.to_vec())).unwrap(),
    )
}

const PASS: &[u8] = "river-otter-7 ünï".as_bytes();
const REPO: &[u8] = b"bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

/// Owner 2026-11-18 (i): a passphrase unlock opens every vault of the seed at unlock (eager); the passphrase is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passphrase_unlock_opens_every_vault() {
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let v = s.vault();
    let id = v
        .import_words(ImportWords {
            label: "Main".into(),
            words: secret(REPO),
            vault_passphrase: secret(PASS),
        })
        .await
        .unwrap()
        .id;
    let key = ImportKey {
        seed: id.clone(),
        network: "evm".into(),
        secret: secret(&[0x11; 32]),
        vault_passphrase: secret(PASS),
        key_passphrase: None,
    };
    v.import_key(key).await.unwrap();
    v.lock(id.clone()).await;
    assert!(s.open_seed(&id).is_err(), "control: locked");
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    let w = s.open_seed(&id).unwrap();
    assert!(w.wallet.label_open("manifest"));
    assert!(
        w.wallet.label_open("native-import:evm:0"),
        "opened at unlock"
    );
    assert!(w
        .wallet
        .imported_key(scaas_ua::wallet::Network::Evm, 0)
        .is_ok());
}

/// A platform authenticator for the first-use tests: HMAC(handle, salt) as the platform secret.
struct Platform;

#[async_trait]
impl crate::platform::Authenticator for Platform {
    async fn create_passkey(
        &self,
        _: String,
        _: String,
        _: Vec<Vec<u8>>,
    ) -> Result<crate::platform::PasskeyCreated, crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    /// A passkey with PRF (plan W3's key-lock tests): HMAC("passkey", salt) as the PRF output, credential `c0`.
    async fn get_assertion(
        &self,
        req: crate::platform::AssertionRequest,
        out: Arc<scaas_ua::wallet::SecretBytes>,
    ) -> Result<crate::platform::Assertion, crate::platform::AuthError> {
        let salt = req.prf_salt.ok_or(crate::platform::AuthError::Refused)?;
        out.with_mut(|b| b.copy_from_slice(&scaas_ua::wallet::hmac_sha256(b"passkey", &salt)));
        Ok(crate::platform::Assertion {
            credential_id: vec![0xc0],
            authenticator_data: vec![],
            client_data_json: vec![],
            signature: vec![],
            prf: true,
        })
    }
    async fn platform_secret(
        &self,
        handle: String,
        salt: Vec<u8>,
        _: String,
        _: Option<crate::platform::KeyPolicy>,
        out: Arc<scaas_ua::wallet::SecretBytes>,
    ) -> Result<(), crate::platform::AuthError> {
        out.with_mut(|b| {
            b.copy_from_slice(&scaas_ua::wallet::hmac_sha256(handle.as_bytes(), &salt))
        });
        Ok(())
    }
    async fn p256_generate(
        &self,
        _: crate::platform::KeyPolicy,
    ) -> Result<crate::platform::SePublic, crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    async fn p256_sign(
        &self,
        _: String,
        _: Vec<u8>,
        _: String,
    ) -> Result<Vec<u8>, crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
}

/// A seed with platform unlock and one import, locked, then unlocked by the platform secret.
async fn platform_session() -> (Arc<crate::Sdk>, String) {
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: Some(Arc::new(Platform)),
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let v = s.vault();
    let id = v
        .import_words(ImportWords {
            label: "Main".into(),
            words: secret(REPO),
            vault_passphrase: secret(PASS),
        })
        .await
        .unwrap()
        .id;
    let policy = crate::platform::KeyPolicy {
        biometry_current_set: true,
        invalidated_by_enrollment: true,
    };
    v.enable_platform_unlock(id.clone(), secret(PASS), policy)
        .await
        .unwrap();
    v.import_key(ImportKey {
        seed: id.clone(),
        network: "evm".into(),
        secret: secret(&[0x11; 32]),
        vault_passphrase: secret(PASS),
        key_passphrase: None,
    })
    .await
    .unwrap();
    v.lock(id.clone()).await;
    v.unlock(id.clone(), Unlock::Platform).await.unwrap();
    (s, id)
}

/// Owner 2026-11-18 (b): a PRF unlock opens no import before its first use; the first use opens it with the retained key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imports_open_on_first_use() {
    let (s, id) = platform_session().await;
    let w = s.open_seed(&id).unwrap();
    assert!(w.wallet.label_open("manifest"));
    assert!(
        !w.wallet.label_open("native-import:evm:0"),
        "not opened at unlock"
    );
    assert!(w
        .wallet
        .imported_key(scaas_ua::wallet::Network::Evm, 0)
        .is_err());
    s.open_on_use(&id, "native-import:evm:0").await.unwrap();
    assert!(
        w.wallet.label_open("native-import:evm:0"),
        "opened at first use"
    );
    assert!(w
        .wallet
        .imported_key(scaas_ua::wallet::Network::Evm, 0)
        .is_ok());
    s.open_on_use(&id, "native-import:evm:0").await.unwrap();
}

/// Lock zeroes the retained key: after lock and a passphrase unlock, no vault opens through a kept key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_drops_the_retained_key() {
    let (s, id) = platform_session().await;
    s.vault().lock(id.clone()).await;
    s.vault()
        .unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    let w = s.open_seed(&id).unwrap();
    assert!(
        w.wallet.label_open("native-import:evm:0"),
        "a passphrase unlock opens every vault"
    );
    let v = super::unlock::vault_of(&s.entry(&id).await.unwrap(), "native-import:evm:0").unwrap();
    assert_eq!(
        w.wallet.open_label_vault_retained(&v),
        Err(scaas_ua::wallet::Error::Argument),
        "no key kept across lock"
    );
}

/// Closing review P2-7 (A): the keystore write of `import_key` fails after the open wallet took the key: the seed is locked, so
/// no later re-seal (`derive_child`, the next import) writes a manifest that lists an import without a vault; after the next
/// unlock the stored manifest has no such import, and the next import takes number 0 again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_key_failed_write_leaves_no_ghost_import() {
    let m = Arc::new(Mem::default());
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: m.clone(),
        authenticator: None,
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let v = s.vault();
    let words = ImportWords {
        label: "Main".into(),
        words: secret(REPO),
        vault_passphrase: secret(PASS),
    };
    let id = v.import_words(words).await.unwrap().id;
    let key = |b: u8| ImportKey {
        seed: id.clone(),
        network: "evm".into(),
        secret: secret(&[b; 32]),
        vault_passphrase: secret(PASS),
        key_passphrase: None,
    };
    m.conflicts.store(3, Ordering::SeqCst); // every try of the write conflicts
    assert_eq!(
        v.import_key(key(0x11)).await.unwrap_err().code(),
        "StoreConflict"
    );
    assert!(
        s.open_seed(&id).is_err(),
        "locked: the open wallet held an import the store has not"
    );
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    let w = s.open_seed(&id).unwrap();
    assert!(
        w.wallet
            .imported_key(scaas_ua::wallet::Network::Evm, 0)
            .is_err(),
        "no ghost import"
    );
    assert_eq!(
        v.import_key(key(0x22)).await.unwrap().index,
        0,
        "control: the number is free"
    );
}

/// Review T26 A-4 (CLI-SDK-0006): `unlock` of a seed already open keeps its one session: no second wallet replaces the first,
/// so `lock` locks the wallet every call in flight holds. The twin: a locked seed unlocks into a new session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_of_an_open_seed_keeps_its_session() {
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let v = s.vault();
    let id = v
        .import_words(ImportWords {
            label: "Main".into(),
            words: secret(REPO),
            vault_passphrase: secret(PASS),
        })
        .await
        .unwrap()
        .id;
    let held = s.open_seed(&id).unwrap();
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&held, &s.open_seed(&id).unwrap()),
        "one session"
    );
    v.lock(id.clone()).await;
    assert!(
        !held.wallet.label_open("manifest"),
        "the lock reached the wallet a call holds"
    );
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&held, &s.open_seed(&id).unwrap()),
        "control: a new session after a lock"
    );
}

/// user-profiles UP4 (spec §7.2 "Errors"): each new store code reaches the `SdkError` of its name, from the keystore's mapping
/// and `sdk.state`'s (one function); `Conflict` stays `StoreConflict`, the rest `VaultIo`.
#[test]
fn store_codes_map_by_name() {
    for (e, want) in [
        (StoreError::VaultFormat, "VaultFormat"),
        (StoreError::ProfileLocked, "ProfileLocked"),
        (
            StoreError::ProfilePassphraseRequired,
            "ProfilePassphraseRequired",
        ),
        (StoreError::ProfileRollback, "ProfileRollback"),
        (StoreError::ProfileDamaged, "ProfileDamaged"),
        // owner 2026-11-28 (CLI-UPR-0022): a writer that waited on a re-seal, a part's manifest full
        (StoreError::ProfileBusy, "ProfileBusy"),
        (StoreError::ProfilePartFull, "ProfilePartFull"),
        (StoreError::Conflict, "StoreConflict"),
        (StoreError::Io, "VaultIo"),
        (StoreError::Unavailable, "VaultIo"),
        (StoreError::Unexpected, "VaultIo"),
    ] {
        assert_eq!(io(e).code(), want, "{e:?}");
    }
}

/// Review R4 (CLI-UPR-0024, controller call 2026-11-28): the seed-wide loops skip a `native-import-locked:` vault, which only its
/// own passphrase opens: keystore.json's "a seed with a key-locked import vault" unlocks by the seed's passphrase (the locked
/// key stays unopened), changes its passphrase and turns platform unlock on, the key-locked vault's text untouched each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_locked_vault_skipped_by_seed_wide_loops() {
    const LOCKED: &str = "native-import-locked:evm:0";
    let v = rows();
    let text = v["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "a seed with a key-locked import vault")
        .unwrap()["text"]
        .as_str()
        .unwrap()
        .to_string();
    let ks = Keystore::parse(text.as_bytes()).unwrap();
    let (id, locked) = (ks.seeds[0].id.clone(), ks.seeds[0].vaults[LOCKED].clone());
    let m = MemoryStore::new();
    m.put_if(
        KEYSTORE.into(),
        None,
        text.into_bytes(),
        StorePolicy::default(),
    )
    .await
    .unwrap();
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: m.clone(),
        authenticator: Some(Arc::new(Platform)),
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let stored = || async {
        let e = s.entry(&id).await.unwrap();
        e.vaults[LOCKED].clone()
    };
    let vault = s.vault();
    vault
        .unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    assert!(
        !s.open_seed(&id).unwrap().wallet.label_open(LOCKED),
        "the key-locked key unopened"
    );
    const NEW: &[u8] = b"a new seed passphrase";
    vault
        .change_passphrase(id.clone(), secret(PASS), secret(NEW))
        .await
        .unwrap();
    assert_eq!(stored().await, locked, "the re-wrap skips it");
    // plan W3: the key open (by its own passphrase, unchanged by the seed's change) while platform unlock is turned on
    vault
        .unlock_key(
            id.clone(),
            imported(0),
            Unlock::Passphrase(secret(KEY_PASS)),
        )
        .await
        .unwrap();
    assert!(s.open_seed(&id).unwrap().wallet.label_open(LOCKED));
    let policy = crate::platform::KeyPolicy {
        biometry_current_set: true,
        invalidated_by_enrollment: true,
    };
    vault
        .enable_platform_unlock(id.clone(), secret(NEW), policy)
        .await
        .unwrap();
    assert_eq!(stored().await, locked, "the PRF enable skips it");
    vault
        .unlock(id.clone(), Unlock::Passphrase(secret(NEW)))
        .await
        .unwrap();
    vault.disable_prf_unlock(id.clone()).await.unwrap();
    assert_eq!(stored().await, locked, "the PRF disable skips it");
}

// ---- plan W3: the key lock's SDK calls (user-profiles spec §7.4, §17 "key lock"; CLI-UPR-0024) ----

const KEY_PASS: &[u8] = "own key-lock 9 ünï".as_bytes();
const LOCKED_EVM0: &str = "native-import-locked:evm:0";

fn imported(index: u32) -> ImportedKey {
    ImportedKey {
        network: "evm".into(),
        index,
    }
}

#[cfg(feature = "evm")]
/// A seed on `store` (a passkey, platform or passphrase-only unlock as `how` says) with import 0 key-locked under
/// `KEY_PASS` and import 1 plain; the seed open as made.
async fn key_lock_session(
    store: Arc<dyn SecureStore>,
    how: Option<Unlock>,
) -> (Arc<crate::Sdk>, String) {
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store,
        authenticator: Some(Arc::new(Platform)),
        rp_id: Some("example.org".into()),
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let v = s.vault();
    let id = v
        .import_words(ImportWords {
            label: "Main".into(),
            words: secret(REPO),
            vault_passphrase: secret(PASS),
        })
        .await
        .unwrap()
        .id;
    let policy = crate::platform::KeyPolicy {
        biometry_current_set: true,
        invalidated_by_enrollment: true,
    };
    match how {
        Some(Unlock::Platform) => v
            .enable_platform_unlock(id.clone(), secret(PASS), policy)
            .await
            .unwrap(),
        Some(Unlock::Passkey) => v
            .enable_passkey_unlock(id.clone(), secret(PASS))
            .await
            .unwrap(),
        _ => {}
    }
    let req = |b: u8| ImportKey {
        seed: id.clone(),
        network: "evm".into(),
        secret: secret(&[b; 32]),
        vault_passphrase: secret(PASS),
        key_passphrase: None,
    };
    v.import_key_locked(req(0x11), secret(KEY_PASS))
        .await
        .unwrap();
    v.import_key(req(0x22)).await.unwrap();
    (s, id)
}

#[cfg(feature = "evm")]
fn signer(seed: &str, index: u32) -> crate::op::KeyRef {
    crate::op::KeyRef::Imported {
        seed: seed.into(),
        network: "evm".into(),
        index,
    }
}

#[cfg(feature = "evm")]
/// The code of `key_opened` for import `index` (a signature's key lookup): `Ok` or the refusal.
async fn sign_code(s: &crate::Sdk, seed: &str, index: u32) -> &'static str {
    match crate::op::key_opened(s, &signer(seed, index)).await {
        Ok(_) => "Ok",
        Err(e) => e.code(),
    }
}

#[cfg(feature = "evm")]
/// `ImportKey` with a key passphrase (`import_key_locked` until W7): the vault `native-import-locked:evm:0` with a pin
/// envelope only though the seed has platform unlock (the plain import beside it carries the seed's PRF envelope, the
/// positive twin), no plain vault of it, the manifest marking it; held after the import; a weak key passphrase refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_import_with_key_passphrase_is_pin_only() {
    let (s, id) = key_lock_session(MemoryStore::new(), Some(Unlock::Platform)).await;
    let e = s.entry(&id).await.unwrap();
    assert_eq!(
        super::unlock::vault_of(&e, LOCKED_EVM0)
            .unwrap()
            .prf_params(),
        None
    );
    assert!(!e.vaults.contains_key("native-import:evm:0"));
    assert!(
        super::unlock::vault_of(&e, "native-import:evm:1")
            .unwrap()
            .prf_params()
            .is_some(),
        "the positive twin: a plain import takes the seed's PRF envelope"
    );
    let w = s.open_seed(&id).unwrap();
    assert_eq!(w.wallet.backup_left_out(), 1);
    assert_eq!(sign_code(&s, &id, 0).await, "Ok", "held after the import");
    let weak = s
        .vault()
        .import_key_locked(
            ImportKey {
                seed: id.clone(),
                network: "evm".into(),
                secret: secret(&[0x33; 32]),
                vault_passphrase: secret(PASS),
                key_passphrase: None,
            },
            secret(b"short"),
        )
        .await;
    assert_eq!(weak.unwrap_err().code(), "VaultPassphraseWeak");
}

#[cfg(feature = "evm")]
/// Plan W7: `ImportKey.key_passphrase` is the key lock's binding form: `import_key` with it is `import_key_locked` (a weak key
/// passphrase `VaultPassphraseWeak`, nothing written; else the locked vault and no plain vault of it, the key held); the twin
/// without it the plain import.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w7_import_key_with_key_passphrase_is_locked() {
    let (s, id) = key_lock_session(MemoryStore::new(), None).await;
    let req = |b: u8, key_passphrase: Option<Arc<scaas_ua::wallet::SecretBytes>>| ImportKey {
        seed: id.clone(),
        network: "evm".into(),
        secret: secret(&[b; 32]),
        vault_passphrase: secret(PASS),
        key_passphrase,
    };
    let weak = s
        .vault()
        .import_key(req(0x33, Some(secret(b"short"))))
        .await;
    assert_eq!(weak.unwrap_err().code(), "VaultPassphraseWeak");
    let k = s
        .vault()
        .import_key(req(0x33, Some(secret(KEY_PASS))))
        .await
        .unwrap();
    let e = s.entry(&id).await.unwrap();
    let n = k.index;
    assert!(e
        .vaults
        .contains_key(&format!("native-import-locked:evm:{n}")));
    assert!(!e.vaults.contains_key(&format!("native-import:evm:{n}")));
    assert_eq!(sign_code(&s, &id, n).await, "Ok", "held after the import");
    let plain = s.vault().import_key(req(0x44, None)).await.unwrap();
    let e = s.entry(&id).await.unwrap();
    assert!(e
        .vaults
        .contains_key(&format!("native-import:evm:{}", plain.index)));
}

#[cfg(feature = "evm")]
/// §17 "key lock": no unlock of the seed opens a key-locked import, by its passphrase, its passkey or its platform secret
/// (eager or on first use); a signature by it is `KeyLocked`. The positive twin: the plain import signs after each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_not_opened_by_seed_unlock() {
    for how in [Unlock::Passkey, Unlock::Platform] {
        let (s, id) = key_lock_session(
            MemoryStore::new(),
            Some(match how {
                Unlock::Passkey => Unlock::Passkey,
                _ => Unlock::Platform,
            }),
        )
        .await;
        for again in [Unlock::Passphrase(secret(PASS)), how] {
            s.vault().lock(id.clone()).await;
            s.vault().unlock(id.clone(), again).await.unwrap();
            assert!(!s.open_seed(&id).unwrap().wallet.label_open(LOCKED_EVM0));
            assert!(s.open_on_use(&id, LOCKED_EVM0).await.is_err());
            assert_eq!(sign_code(&s, &id, 0).await, "KeyLocked");
            assert_eq!(sign_code(&s, &id, 1).await, "Ok", "the positive twin");
        }
    }
}

#[cfg(feature = "evm")]
/// §17 "key lock": `unlock_key` with its passphrase opens it (a wrong one `VaultOpen`; a plain import `Argument`), the
/// key signs; `lock_key` drops it (`KeyLocked` again; a plain import `Argument`); a locked seed `WalletLocked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_unlock_key_opens_and_lock_key_drops() {
    let (s, id) = key_lock_session(MemoryStore::new(), None).await;
    let v = s.vault();
    v.lock(id.clone()).await;
    let pass = |p: &[u8]| Unlock::Passphrase(secret(p));
    assert_eq!(
        v.unlock_key(id.clone(), imported(0), pass(KEY_PASS))
            .await
            .unwrap_err()
            .code(),
        "WalletLocked"
    );
    v.unlock(id.clone(), pass(PASS)).await.unwrap();
    assert_eq!(sign_code(&s, &id, 0).await, "KeyLocked");
    assert_eq!(
        v.unlock_key(id.clone(), imported(0), pass(PASS))
            .await
            .unwrap_err()
            .code(),
        "VaultOpen",
        "the seed's passphrase"
    );
    assert_eq!(
        v.unlock_key(id.clone(), imported(1), pass(PASS))
            .await
            .unwrap_err()
            .code(),
        "Argument"
    );
    v.unlock_key(id.clone(), imported(0), pass(KEY_PASS))
        .await
        .unwrap();
    assert_eq!(sign_code(&s, &id, 0).await, "Ok");
    assert_eq!(
        v.lock_key(id.clone(), imported(1))
            .await
            .unwrap_err()
            .code(),
        "Argument"
    );
    v.lock_key(id.clone(), imported(0)).await.unwrap();
    assert_eq!(sign_code(&s, &id, 0).await, "KeyLocked");
    assert_eq!(sign_code(&s, &id, 1).await, "Ok", "the positive twin");
}

#[cfg(feature = "evm")]
/// Owner 2026-11-30 (CLI-TUI-0013, the payer list's imported keys): `imported_keys` lists the seed's imports by network and
/// index, each with its key-locked flag and its address while open, and no secret: the key-locked import 0, dropped by
/// `lock_key`, is `locked` with no address; the plain import 1 is open with its address. The positive control: import 0
/// after `unlock_key` is listed open with the address its key prints. A locked seed: `WalletLocked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imported_keys_lists_the_locked_and_the_open() {
    let (s, id) = key_lock_session(MemoryStore::new(), None).await;
    let v = s.vault();
    let addr = |n: u32| {
        s.open_seed(&id)
            .unwrap()
            .wallet
            .imported_key(scaas_ua::wallet::Network::Evm, n)
            .unwrap()
            .address()
    };
    let (a0, a1) = (addr(0), addr(1));
    assert!(a1.is_some() && a0 != a1);
    v.lock_key(id.clone(), imported(0)).await.unwrap();
    let row = |index, locked, address| ImportedRow {
        network: "evm".into(),
        index,
        locked,
        address,
    };
    assert_eq!(
        v.imported_keys(id.clone()).await.unwrap(),
        vec![row(0, true, None), row(1, false, a1.clone())]
    );
    v.unlock_key(
        id.clone(),
        imported(0),
        Unlock::Passphrase(secret(KEY_PASS)),
    )
    .await
    .unwrap();
    assert_eq!(
        v.imported_keys(id.clone()).await.unwrap(),
        vec![row(0, false, a0), row(1, false, a1)]
    );
    v.lock(id.clone()).await;
    assert_eq!(
        v.imported_keys(id.clone()).await.unwrap_err().code(),
        "WalletLocked"
    );
}

#[cfg(feature = "evm")]
/// §17 "key lock": `unlock_key` refuses `Unlock::Passkey` and `Unlock::Platform` (`Argument`, nothing asked), on a seed
/// with either unlock; the key stays locked. The positive twin: its passphrase opens it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_unlock_key_refuses_passkey_and_platform() {
    let (s, id) = key_lock_session(MemoryStore::new(), Some(Unlock::Platform)).await;
    let v = s.vault();
    v.lock_key(id.clone(), imported(0)).await.unwrap();
    for u in [Unlock::Passkey, Unlock::Platform] {
        assert_eq!(
            v.unlock_key(id.clone(), imported(0), u)
                .await
                .unwrap_err()
                .code(),
            "Argument"
        );
        assert_eq!(sign_code(&s, &id, 0).await, "KeyLocked");
    }
    v.unlock_key(
        id.clone(),
        imported(0),
        Unlock::Passphrase(secret(KEY_PASS)),
    )
    .await
    .unwrap();
    assert_eq!(sign_code(&s, &id, 0).await, "Ok");
}

#[cfg(feature = "evm")]
/// §17 "key lock" (`keystore.prev`): `lock_key_separately` moves the plain import 1 under its own passphrase: the container
/// and `keystore.prev` hold no `native-import:evm:1` vault, the new vault is pin-only; a plain import's seed still opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_lock_key_separately_no_plain_vault_in_keystore_or_prev() {
    let m = MemoryStore::new();
    let (s, id) = key_lock_session(m.clone(), Some(Unlock::Platform)).await;
    s.vault()
        .lock_key_separately(id.clone(), imported(1), secret(KEY_PASS))
        .await
        .unwrap();
    for item in [KEYSTORE, PREV] {
        let b = m
            .get(item.into(), String::new())
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let ks = Keystore::parse(&b).unwrap();
        let e = ks.seeds.iter().find(|e| e.id == id).unwrap();
        assert!(!e.vaults.contains_key("native-import:evm:1"), "{item}");
        assert!(
            e.vaults.contains_key("native-import-locked:evm:1"),
            "{item}"
        );
        assert_eq!(
            super::unlock::vault_of(e, "native-import-locked:evm:1")
                .unwrap()
                .prf_params(),
            None
        );
    }
    let v = s.vault();
    v.lock(id.clone()).await;
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    assert_eq!(sign_code(&s, &id, 1).await, "KeyLocked");
    // review B-7: a key already key-locked (import 0, locked at its import) gets the scrub write alone, `Ok`; an import the
    // seed does not hold is refused, as is a weak key passphrase
    v.lock_key_separately(id.clone(), imported(0), secret(KEY_PASS))
        .await
        .unwrap();
    assert_eq!(
        v.lock_key_separately(id.clone(), imported(7), secret(KEY_PASS))
            .await
            .unwrap_err()
            .code(),
        "Argument"
    );
    assert_eq!(
        v.lock_key_separately(id.clone(), imported(1), secret(b"short"))
            .await
            .unwrap_err()
            .code(),
        "VaultPassphraseWeak"
    );
}

#[cfg(feature = "evm")]
/// A [`MemoryStore`] whose `keystore.prev` write fails once, after `allow` more pass, while armed.
struct PrevFails {
    inner: Arc<MemoryStore>,
    armed: std::sync::atomic::AtomicBool,
    allow: AtomicUsize,
}

#[cfg(feature = "evm")]
#[async_trait]
impl SecureStore for PrevFails {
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
        if name == PREV && self.armed.load(Ordering::SeqCst) {
            if self.allow.load(Ordering::SeqCst) == 0 {
                self.armed.store(false, Ordering::SeqCst);
                return Err(StoreError::Io);
            }
            self.allow.fetch_sub(1, Ordering::SeqCst);
        }
        self.inner.put_if(name, prev, bytes, policy).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.inner.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(name).await
    }
}

#[cfg(feature = "evm")]
/// Review B-7: the second write of `lock_key_separately` failing (its `keystore.prev` write refused) returns the error with
/// the key already key-locked and the plain vault still in `keystore.prev`; the same call again (the seed unlocked) runs the
/// scrub write alone and returns `Ok`: neither the container nor `keystore.prev` holds the plain vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b7_lock_key_separately_retry_finishes_the_scrub() {
    let m = MemoryStore::new();
    let st = Arc::new(PrevFails {
        inner: m.clone(),
        armed: Default::default(),
        allow: AtomicUsize::new(1),
    });
    let (s, id) = key_lock_session(st.clone(), None).await;
    let v = s.vault();
    st.armed.store(true, Ordering::SeqCst);
    assert!(v
        .lock_key_separately(id.clone(), imported(1), secret(KEY_PASS))
        .await
        .is_err());
    let plain_in = |item: &str| {
        let m = m.clone();
        let item = item.to_string();
        let id = id.clone();
        async move {
            let b = m.get(item, String::new()).await.unwrap().unwrap().bytes;
            let ks = Keystore::parse(&b).unwrap();
            let e = ks.seeds.into_iter().find(|e| e.id == id).unwrap();
            e.vaults.contains_key("native-import:evm:1")
        }
    };
    assert!(!plain_in(KEYSTORE).await, "the first write landed");
    assert!(plain_in(PREV).await, "the scrub write failed");
    v.unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    v.lock_key_separately(id.clone(), imported(1), secret(KEY_PASS))
        .await
        .unwrap();
    assert!(!plain_in(KEYSTORE).await && !plain_in(PREV).await);
    assert_eq!(sign_code(&s, &id, 1).await, "KeyLocked");
}

#[cfg(feature = "evm")]
/// Review B-1 (plan W3): `lock_key_separately` marks a held import and drops the held key at the mark, in the session that
/// opened its plain vault (here on first use, the seed opened by its platform secret): `KeyLocked` until `unlock_key`, which
/// opens it with the new passphrase. The control: the key signed before the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_lock_key_separately_drops_the_held_key() {
    let (s, id) = key_lock_session(MemoryStore::new(), Some(Unlock::Platform)).await;
    let v = s.vault();
    v.lock(id.clone()).await;
    v.unlock(id.clone(), Unlock::Platform).await.unwrap();
    assert_eq!(
        sign_code(&s, &id, 1).await,
        "Ok",
        "control: opened on first use"
    );
    v.lock_key_separately(id.clone(), imported(1), secret(KEY_PASS))
        .await
        .unwrap();
    assert_eq!(sign_code(&s, &id, 1).await, "KeyLocked");
    v.unlock_key(
        id.clone(),
        imported(1),
        Unlock::Passphrase(secret(KEY_PASS)),
    )
    .await
    .unwrap();
    assert_eq!(sign_code(&s, &id, 1).await, "Ok");
}

/// keystore.json `keyLocked` (CLI-UPR-0024, the reader's refusal): the container's key-locked vault replaced by the row's with
/// a `prf` envelope is `VaultFormat` at `unlock_key`; the pin-only row opens with its passphrase (the positive twin).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kl_container_locked_with_prf_is_vault_format() {
    let v = rows();
    let row = |id: &str| -> String {
        v["valid"]
            .as_array()
            .unwrap()
            .iter()
            .chain(v["keyLocked"].as_array().unwrap())
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
            .to_string()
    };
    let text: String =
        serde_json::from_str::<serde_json::Value>(&row("a seed with a key-locked import vault"))
            .unwrap()["text"]
            .as_str()
            .unwrap()
            .into();
    let with_prf: serde_json::Value =
        serde_json::from_str(&row("a key-locked import vault with a prf envelope")).unwrap();
    let m = MemoryStore::new();
    m.put_if(
        KEYSTORE.into(),
        None,
        text.clone().into_bytes(),
        StorePolicy::default(),
    )
    .await
    .unwrap();
    let s = crate::Sdk::open(crate::SdkConfig {
        chain_profiles: vec![],
        store: m.clone(),
        authenticator: None,
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let id = Keystore::parse(text.as_bytes()).unwrap().seeds[0]
        .id
        .clone();
    let vault = s.vault();
    vault
        .unlock(id.clone(), Unlock::Passphrase(secret(PASS)))
        .await
        .unwrap();
    let mut ks = Keystore::parse(text.as_bytes()).unwrap();
    ks.seeds[0].vaults.insert(
        LOCKED_EVM0.into(),
        with_prf["vault"].as_str().unwrap().into(),
    );
    let planted = ks.serialize().unwrap().into_bytes();
    let rev = || async {
        m.get(KEYSTORE.into(), String::new())
            .await
            .unwrap()
            .unwrap()
            .rev
    };
    m.put_if(
        KEYSTORE.into(),
        Some(rev().await),
        planted,
        StorePolicy::default(),
    )
    .await
    .unwrap();
    let k = Unlock::Passphrase(secret(KEY_PASS));
    assert_eq!(
        vault
            .unlock_key(id.clone(), imported(0), k)
            .await
            .unwrap_err()
            .code(),
        "VaultFormat"
    );
    m.put_if(
        KEYSTORE.into(),
        Some(rev().await),
        text.into_bytes(),
        StorePolicy::default(),
    )
    .await
    .unwrap();
    vault
        .unlock_key(
            id.clone(),
            imported(0),
            Unlock::Passphrase(secret(KEY_PASS)),
        )
        .await
        .unwrap();
    assert!(s.open_seed(&id).unwrap().wallet.label_open(LOCKED_EVM0));
}
