// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan W1 (user-profiles spec §7.2 "One store core, two faces", §17 "re-seal writes", G1, G11; CLI-PQC-0009, CLI-PQC-0018 F5,
//! CLI-UPR-0022, CLI-UPR-0025): the crate's store over a user profile's sealed part `pqchat` (`ProfileStore` over
//! `UserProfile::pqchat_part()`), its calls on blocking threads; concurrent writers of one counter; a writer through
//! `change_passphrase`; the store's codes after a profile lock; drafts. Each profile is made unprotected and sealed at the
//! test KDF set (feature `test-hooks`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqchat_core::profile_store::ProfileStore;
use pqchat_core::stores::ChainSpend;
use pqchat_core::{Items, MemoryStore, PqChat, PqChatConfig, PqChatStore};
use scaas_sdk::user_profile::{
    KdfParams, ProfileSdkConfig, ProfileUnlock, ProfilesConfig, Step, UserProfile, UserProfiles,
};
use scaas_sdk::{RuntimeChoice, Sdk, SecretBytes};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const PASS2: &str = "lake-heron-9 ünï";
const KDF: KdfParams = KdfParams { m_kib: 8192, t: 1 };
const EPOCH: &str = "0x1b10fe0ecad6db2b08f128756e79939f5b6139551516e48fcc1cdde88b8be4d1";
const DEVICE: &str = "0x00112233445566778899aabbccddeeff";
/// One app core declares PqChat's label prefix at a time, process-wide (the SDK refuses overlapping live prefixes).
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// An epoch record of id `EPOCH` (the own chain's scope).
fn ep() -> pqchat_core::model::Epoch {
    let z = pqchat_core::model::ZERO32.to_string();
    pqchat_core::model::Epoch {
        id: EPOCH.into(),
        session_id: EPOCH.into(),
        author: z.clone(),
        nonce: 0,
        epoch: 0,
        parent: z.clone(),
        admins: vec![],
        members: vec![],
        wrap_hashes: vec![],
        sealed_info: vec![],
        sig_hash: z,
    }
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// A temporary directory, removed with everything under it on drop (review C-6).
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Tmp {
    use std::hash::{BuildHasher, RandomState};
    let d = std::env::temp_dir().join(format!(
        "pqchat-profile-{}-{:x}",
        std::process::id(),
        RandomState::new().hash_one(0u8)
    ));
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

/// A root with one profile, sealed under `PASS` at the test KDF set and open: `(profiles, profile, temp dir, id)`; the root
/// is the temp dir's `root`.
async fn sealed() -> (Arc<UserProfiles>, Arc<UserProfile>, Tmp, String) {
    let t = tmp();
    let root = t.0.join("root");
    let ups = UserProfiles::new(ProfilesConfig::new(root.to_string_lossy().into_owned()))
        .await
        .unwrap();
    let id = ups.create("chat".into()).await.unwrap().id;
    let up = ups.open(id.clone(), None).await.unwrap();
    up.set_passphrase(sec(PASS), Some(KDF), None, None)
        .await
        .unwrap();
    (ups, up, t, id)
}

fn store(up: &UserProfile) -> Arc<dyn PqChatStore> {
    Arc::new(ProfileStore::new(up.pqchat_part().unwrap()))
}

async fn chat(up: &UserProfile, store: Arc<dyn PqChatStore>) -> Arc<PqChat> {
    let sdk: Arc<Sdk> = up
        .sdk(ProfileSdkConfig {
            chain_profiles: vec![],
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            clock: None,
            gas_tables: vec![],
            limits: None,
        })
        .await
        .unwrap();
    PqChat::new(sdk, store, PqChatConfig::default()).unwrap()
}

/// Every file under `root` and its bytes.
fn files(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                out.push((p.to_string_lossy().into_owned(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// Positive control of the face: items round-trip at the crate's revisions (0 absent, then +1), sealed, and survive the
/// profile's lock and reopen.
#[tokio::test(flavor = "multi_thread")]
async fn profile_store_round_trip() {
    let (ups, up, _t, id) = sealed().await;
    let s = store(&up);
    assert!(s.sealed() && !MemoryStore::new().sealed());
    assert!(s.load("a").unwrap().is_none());
    assert!(s.replace("a", 0, b"1").unwrap());
    assert!(!s.replace("a", 0, b"2").unwrap(), "a stale revision");
    assert!(s.replace("a", 1, b"3").unwrap());
    let i = s.load("a").unwrap().unwrap();
    assert_eq!((i.revision, i.value.as_slice()), (2, &b"3"[..]));
    Items(&*s)
        .update::<Vec<String>, _>("rooms", |_| Ok(vec!["x".into()]))
        .await
        .unwrap();
    up.clone().lock().await;
    let up = ups
        .open(id, Some(ProfileUnlock::Passphrase(sec(PASS))))
        .await
        .unwrap();
    let s = store(&up);
    assert_eq!(s.load("a").unwrap().unwrap().revision, 2);
    assert_eq!(
        Items(&*s).get::<Vec<String>>("rooms").await.unwrap(),
        Some(vec!["x".to_string()])
    );
}

/// §17 "re-seal writes", CLI-UPR-0022: 16 tasks take the own chain's counter at once through the profile face (a task whose
/// three tries all met another writer is `StoreConflict` and takes again, counted): 16 distinct counters 0..16, so no chain
/// key position is used twice; the stored next counter is 16.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_take_counter_never_reuses_a_position() {
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let pq = pq.clone();
            tokio::spawn(async move {
                let mut refused = 0u64;
                loop {
                    match pq.take_counter(&ep(), DEVICE).await {
                        Ok(n) => return (n, refused),
                        Err(e) if e.code() == "StoreConflict" => refused += 1,
                        Err(e) => panic!("{e}"),
                    }
                }
            })
        })
        .collect();
    let mut taken = vec![];
    let mut refused = 0;
    for t in tasks {
        let (n, r) = t.await.unwrap();
        taken.push(n);
        refused += r;
    }
    taken.sort();
    assert_eq!(taken, (0..16).collect::<Vec<u64>>(), "refused {refused}");
    assert_eq!(pq.next_counter(&ep(), DEVICE).await.unwrap(), 16);
}

/// §17 "re-seal writes" (the pqchat-core writer, CLI-UPR-0025): a counter taken while `change_passphrase` holds the store write
/// lock waits (no `StoreConflict`, no `ProfileBusy`), lands after the commit under the new keys, and the counter never goes
/// backwards; the new passphrase opens it. Positive control: the take before the re-seal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_through_change_passphrase_waits() {
    writer_waits().await
}

/// Review C-6: [`writer_through_change_passphrase_waits`] on a one-thread runtime, so the store's calls must leave the async
/// thread (`spawn_blocking`): run in place, the writer's wait for the lock stalls the runtime, the probe below never runs
/// before the writer gives up (`ProfileBusy` after the 5 s wait set here) and the writer is finished when it looks.
#[tokio::test(flavor = "current_thread")]
async fn writer_through_change_passphrase_waits_on_one_thread() {
    writer_waits().await
}

async fn writer_waits() {
    let _one = ONE.lock().await;
    let (ups, up, _t, id) = sealed().await;
    up.core().set_write_wait(Duration::from_secs(5));
    let pq = chat(&up, store(&up)).await;
    assert_eq!(pq.take_counter(&ep(), DEVICE).await.unwrap(), 0);
    let (reached, at) = std::sync::mpsc::channel();
    let (release, go) = std::sync::mpsc::channel::<()>();
    let mut once = Some((reached, go));
    up.reseal_hook(Box::new(move |s| {
        if s == Step::Generation {
            if let Some((reached, go)) = once.take() {
                reached.send(()).unwrap();
                go.recv().unwrap();
            }
        }
        false
    }));
    let u = up.clone();
    let reseal =
        tokio::spawn(async move { u.change_passphrase(sec(PASS), sec(PASS2), None).await });
    tokio::task::spawn_blocking(move || at.recv().unwrap())
        .await
        .unwrap();
    let p = pq.clone();
    let writer = tokio::spawn(async move { p.take_counter(&ep(), DEVICE).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!writer.is_finished(), "the writer waits for the re-seal");
    release.send(()).unwrap();
    reseal.await.unwrap().unwrap();
    assert_eq!(writer.await.unwrap().unwrap(), 1);
    assert_eq!(pq.next_counter(&ep(), DEVICE).await.unwrap(), 2);
    drop(pq);
    up.clone().lock().await;
    let up = ups
        .open(id, Some(ProfileUnlock::Passphrase(sec(PASS2))))
        .await
        .unwrap();
    let s = store(&up);
    let at = pqchat_core::chain_state::own_key(&ep(), DEVICE);
    assert_eq!(Items(&*s).get::<u64>(&at).await.unwrap(), Some(2));
}

/// G11 (pqchat-core's `StoreFault` code): after `UserProfile::lock` a PqChat call is `ProfileLocked`, not `StoreIo`. The twin:
/// the same call while the profile is open.
#[tokio::test(flavor = "multi_thread")]
async fn store_fault_carries_profile_locked() {
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    assert_eq!(pq.next_counter(&ep(), DEVICE).await.unwrap(), 0);
    up.clone().lock().await;
    let e = pq.next_counter(&ep(), DEVICE).await.unwrap_err();
    assert_eq!(e.code(), "ProfileLocked");
    let e = pq.take_counter(&ep(), DEVICE).await.unwrap_err();
    assert_eq!(e.code(), "ProfileLocked");
}

/// CLI-PQC-0018 F5: a draft per (topic, parent) round-trips in the sealed store and is cleared by `None`; a post's and a reply's
/// are apart. On a store that is not sealed (the memory store) both calls are `Argument`.
#[tokio::test(flavor = "multi_thread")]
async fn draft_sealed_round_trip_and_refused_on_memory_store() {
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let reply = Some(EPOCH.to_string());
    assert_eq!(pq.draft(EPOCH, None).await.unwrap(), None);
    pq.set_draft(EPOCH, None, Some("# a post".into()))
        .await
        .unwrap();
    pq.set_draft(EPOCH, reply.clone(), Some("a reply".into()))
        .await
        .unwrap();
    assert_eq!(
        pq.draft(EPOCH, None).await.unwrap().as_deref(),
        Some("# a post")
    );
    assert_eq!(
        pq.draft(&EPOCH.to_uppercase().replace("0X", "0x"), reply.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("a reply")
    );
    pq.set_draft(EPOCH, None, None).await.unwrap();
    assert_eq!(pq.draft(EPOCH, None).await.unwrap(), None);
    assert_eq!(
        pq.draft(EPOCH, reply).await.unwrap().as_deref(),
        Some("a reply")
    );
    drop(pq);
    let m = chat(&up, Arc::new(MemoryStore::new())).await;
    let e = m
        .set_draft(EPOCH, None, Some("x".into()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    assert_eq!(m.draft(EPOCH, None).await.unwrap_err().code(), "Argument");
}

/// G1: a draft's text and the session keys' names (a topic id, a UA, a room id) are in no file name and no plain byte of the
/// profile; control: the store reads them back.
#[tokio::test(flavor = "multi_thread")]
async fn g1_draft_and_session_keys_not_on_disk() {
    let _one = ONE.lock().await;
    let (_ups, up, t, _) = sealed().await;
    let root = t.0.join("root");
    let s = store(&up);
    let ua = "0x5ca0000000000000000000000000000000000ab1";
    let room = "!AbCdEf:matrix.org";
    let pq = chat(&up, s.clone()).await;
    pq.set_draft(EPOCH, None, Some("DRAFT-TEXT-71c".into()))
        .await
        .unwrap();
    let key = format!("room/{room}/{ua}");
    assert!(s.replace(&key, 0, br#""bound""#).unwrap());
    assert_eq!(
        pq.draft(EPOCH, None).await.unwrap().as_deref(),
        Some("DRAFT-TEXT-71c")
    );
    assert!(s.load(&key).unwrap().is_some());
    let all = files(&root);
    assert!(!all.is_empty());
    for (name, bytes) in all {
        for w in [
            EPOCH,
            &EPOCH[2..],
            ua,
            &ua[2..],
            room,
            "DRAFT-TEXT-71c",
            "draft",
        ] {
            assert!(!name.contains(w), "{w} in a file name");
            assert!(
                !bytes.windows(w.len()).any(|x| x == w.as_bytes()),
                "{w} in a file's bytes"
            );
        }
    }
}

/// Base64 (RFC 4648 §4, padded): the item file's `sealed` form.
fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
        let n = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            s.push(match i <= c.len() {
                true => char::from(T[(n >> (18 - 6 * i) & 63) as usize]),
                false => '=',
            });
        }
    }
    s
}

/// Part `pqchat`'s manifest sealed again by hand, its own entries kept and filler entries up to 65,536.
fn fill(up: &UserProfile) {
    use scaas_sdk::user_profile::{Manifest, ProfilePart, PART_MAX};
    let c = up.core();
    let k = c.keys().unwrap();
    let m = c.manifest(ProfilePart::PqChat).unwrap();
    let mut items: Vec<(String, u64)> = m.items.into_iter().collect();
    let n = items.len();
    items.extend((n..PART_MAX).map(|i| (format!("filler/{i}"), 1)));
    let rev = m.rev + 1;
    let pt = Manifest::from_lists(rev, items, vec![])
        .unwrap()
        .json("pqchat")
        .unwrap();
    let sealed = k.seal_item("profile", "manifest:pqchat", rev, &pt).unwrap();
    let name = k.item_file("profile", "manifest:pqchat").unwrap();
    let file = std::fs::read_dir(c.dir())
        .unwrap()
        .map(|e| e.unwrap().path().join(&name))
        .find(|p| p.exists())
        .expect("the manifest's generation");
    std::fs::write(
        file,
        format!(r#"{{"rev":{rev},"sealed":"{}"}}"#, b64(&sealed)),
    )
    .unwrap();
}

/// Review C-1 = F-1 (user-profiles spec §7.2, CLI-PQC-0009; C-2's code for this case): a full part `pqchat` reaches the
/// caller as `ProfilePartFull` by name (never `StoreIo`), nothing written. Twin: an item the part already lists is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_part_is_profile_part_full() {
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let reply = Some(EPOCH.to_string());
    pq.set_draft(EPOCH, None, Some("kept".into()))
        .await
        .unwrap();
    fill(&up);
    pq.set_draft(EPOCH, None, Some("still".into()))
        .await
        .unwrap();
    let e = pq
        .set_draft(EPOCH, reply.clone(), Some("one more".into()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "ProfilePartFull");
    assert_eq!(
        pq.draft(EPOCH, reply).await.unwrap(),
        None,
        "nothing written"
    );
    assert_eq!(
        pq.draft(EPOCH, None).await.unwrap().as_deref(),
        Some("still")
    );
}

/// Review C-5 (b) (CLI-PQC-0018 F5, with C-1): a cleared draft is removed, not kept as an empty item: its name leaves part
/// `pqchat`'s manifest. Twin: the other draft stays listed.
#[tokio::test(flavor = "multi_thread")]
async fn a_cleared_draft_leaves_the_manifest() {
    use scaas_sdk::user_profile::ProfilePart;
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let reply = Some(EPOCH.to_string());
    pq.set_draft(EPOCH, None, Some("a".into())).await.unwrap();
    pq.set_draft(EPOCH, reply.clone(), Some("b".into()))
        .await
        .unwrap();
    pq.set_draft(EPOCH, None, None).await.unwrap();
    let m = up.core().manifest(ProfilePart::PqChat).unwrap();
    let zero = pqchat_core::model::ZERO32;
    assert!(!m.items.contains_key(&format!("draft:{EPOCH}:{zero}")));
    assert!(m.items.contains_key(&format!("draft:{EPOCH}:{EPOCH}")));
    assert_eq!(pq.draft(EPOCH, None).await.unwrap(), None);
    assert_eq!(pq.draft(EPOCH, reply).await.unwrap().as_deref(), Some("b"));
}

/// The file of part `pqchat`'s item `name` in the profile's current generation.
fn item_path(up: &UserProfile, name: &str) -> PathBuf {
    let c = up.core();
    let f = c.keys().unwrap().item_file("pqchat", name).unwrap();
    std::fs::read_dir(c.dir())
        .unwrap()
        .map(|e| e.unwrap().path().join(&f))
        .find(|p| p.exists())
        .expect("the item's generation")
}

/// Review C-2 = F-2 (a–c) (O21, CLI-UPR-0022, CLI-UPR-0025, user-profiles spec §7.3 step 1): the store's codes reach a pqchat-core
/// caller by name, never `StoreIo`: a writer held past its wait is `ProfileBusy` and writes nothing, a value above 16 MiB is
/// `Argument`, an unprotected profile's part is `ProfilePassphraseRequired`. Twins: the same writer once the lock is free,
/// a value at the bound's side, the sealed profile's part.
#[tokio::test(flavor = "multi_thread")]
async fn store_codes_pass_by_name() {
    let _one = ONE.lock().await;
    let (ups, up, _t, _) = sealed().await;
    let s = store(&up);
    let it = Items(&*s);
    up.core().set_write_wait(Duration::from_millis(200));
    let held = up.core().write_lock().unwrap();
    let e = it.update::<u64, _>("busy", |_| Ok(1)).await.unwrap_err();
    assert_eq!(e.code(), "ProfileBusy");
    drop(held);
    assert_eq!(
        it.get::<u64>("busy").await.unwrap(),
        None,
        "nothing written"
    );
    it.update::<u64, _>("busy", |_| Ok(1)).await.unwrap();
    let big = "x".repeat(16 << 20);
    let e = it
        .update::<String, _>("big", |_| Ok(big.clone()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    it.update::<String, _>("big", |_| Ok("x".repeat(1 << 10)))
        .await
        .unwrap();
    let id = ups.create("plain".into()).await.unwrap().id;
    let plain = ups.open(id, None).await.unwrap();
    use scaas_sdk::user_profile::{ProfilePart, RawPart};
    let p = ProfileStore::new(RawPart::new(plain.core(), ProfilePart::PqChat));
    let e = Items(&p).get::<u64>("busy").await.unwrap_err();
    assert_eq!(e.code(), "ProfilePassphraseRequired");
    assert_eq!(it.get::<u64>("busy").await.unwrap(), Some(1));
}

/// Review C-6 and F-3 (user-profiles spec §7.2, §14 root-writer row, CLI-PQC-0009): the profile store's damage codes reach
/// pqchat-core by name: an item file that does not open is `VaultFormat`, a listed item removed is `ProfileDamaged`, an older
/// item file put back is `ProfileRollback` on read and on write through `Items` (the crate's own reads of `sessions` delete it
/// unread instead: `a_rolled_back_rebuilt_item_is_reset_and_its_old_bytes_refused`). Twin each time: an untouched item reads.
#[tokio::test(flavor = "multi_thread")]
async fn store_damage_codes_pass_by_name() {
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let s = store(&up);
    let pq = chat(&up, s.clone()).await;
    for k in ["twin", "junk", "gone"] {
        assert!(s.replace(k, 0, b"1").unwrap());
    }
    assert!(s.replace("sessions", 0, b"{}").unwrap());
    let old = std::fs::read(item_path(&up, "sessions")).unwrap();
    assert!(s.replace("sessions", 1, b"{}").unwrap());
    assert!(pq.known().await.unwrap().is_empty(), "control");
    std::fs::write(item_path(&up, "junk"), b"{}").unwrap();
    std::fs::remove_file(item_path(&up, "gone")).unwrap();
    std::fs::write(item_path(&up, "sessions"), &old).unwrap();
    let it = Items(&*s);
    assert_eq!(
        it.get::<u64>("junk").await.unwrap_err().code(),
        "VaultFormat"
    );
    assert_eq!(
        it.get::<u64>("gone").await.unwrap_err().code(),
        "ProfileDamaged"
    );
    assert_eq!(
        it.get::<serde_json::Value>("sessions")
            .await
            .unwrap_err()
            .code(),
        "ProfileRollback"
    );
    let e = it
        .update::<serde_json::Value, _>("sessions", |_| Ok(serde_json::json!({})))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "ProfileRollback");
    assert_eq!(it.get::<u64>("twin").await.unwrap(), Some(1));
}

/// Controller 2026-11-29 call 5 (CLI-PQC-0009, user-profiles spec §7.2): a rolled-back item the crate rebuilds from other data
/// is deleted unread and moves the store forward. `prefs/<session>`: the next write (`set_receipts`) resets it to the
/// defaults and says so (`ItemReset` with the session), the rolled-back choice (`chain_spend`) gone; the old bytes put back
/// are refused (`ProfileRollback`), and the crate's next read resets again. `sessions`: `known` reads it as absent (the app
/// told), `accept` writes it again above the tombstone, the old bytes put back are refused. The device id and a counter
/// stay fail closed: `delete_unread` refuses them (`Argument`), nothing removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_rebuilt_item_is_reset_and_its_old_bytes_refused() {
    use pqchat_core::Event;
    use scaas_sdk::user_profile::ProfilePart;
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let s = store(&up);
    let pq = chat(&up, s.clone()).await;
    let it = Items(&*s);
    let resets = || {
        pq.events()
            .into_iter()
            .filter(|e| matches!(e, Event::ItemReset { .. }))
            .collect::<Vec<_>>()
    };
    let prefs = format!("prefs/{EPOCH}");
    pq.consent_chain_spend(EPOCH, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    let pf = item_path(&up, &prefs);
    let old = std::fs::read(&pf).unwrap();
    pq.consent_chain_spend(EPOCH, ChainSpend::YesWithFigure)
        .await
        .unwrap();
    pq.set_receipts(EPOCH, false).await.unwrap();
    std::fs::write(&pf, &old).unwrap();
    assert_eq!(
        it.get::<serde_json::Value>(&prefs)
            .await
            .unwrap_err()
            .code(),
        "ProfileRollback"
    );
    pq.set_receipts(EPOCH, true).await.unwrap();
    assert_eq!(
        resets(),
        [Event::ItemReset {
            session: Some(EPOCH.into())
        }]
    );
    let now = it.get::<serde_json::Value>(&prefs).await.unwrap().unwrap();
    assert_eq!(
        (&now["chain_spend"], &now["receipts"]),
        (&false.into(), &true.into())
    );
    let m = up.core().manifest(ProfilePart::PqChat).unwrap();
    assert_eq!(m.items.get(&prefs), Some(&4), "above the tombstone (3)");
    std::fs::write(&pf, &old).unwrap();
    assert_eq!(
        it.get::<serde_json::Value>(&prefs)
            .await
            .unwrap_err()
            .code(),
        "ProfileRollback"
    );
    pq.set_receipts(EPOCH, true).await.unwrap();
    assert_eq!(resets().len(), 1, "told again");
    // the session list
    let sr = pqchat_core::reads::SessionRef {
        chain: "c".into(),
        home: pqchat_core::model::ZERO32.into(),
        session_id: EPOCH.into(),
    };
    pq.accept(&sr, ChainSpend::No).await.unwrap();
    let sf = item_path(&up, "sessions");
    let old = std::fs::read(&sf).unwrap();
    pq.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    std::fs::write(&sf, &old).unwrap();
    assert!(pq.known().await.unwrap().is_empty());
    assert_eq!(resets(), [Event::ItemReset { session: None }]);
    std::fs::write(&sf, &old).unwrap();
    assert_eq!(
        it.get::<serde_json::Value>("sessions")
            .await
            .unwrap_err()
            .code(),
        "ProfileRollback",
        "refused before the rebuild"
    );
    pq.accept(&sr, ChainSpend::YesWithFigure).await.unwrap();
    assert_eq!(resets().len(), 1, "accept's write deleted it unread");
    assert_eq!(pq.known().await.unwrap().len(), 1);
    std::fs::write(&sf, &old).unwrap();
    assert_eq!(
        it.get::<serde_json::Value>("sessions")
            .await
            .unwrap_err()
            .code(),
        "ProfileRollback",
        "refused after the rebuild"
    );
    // fail closed: the device id and a counter
    let counter = pqchat_core::chain_state::own_key(&ep(), DEVICE);
    pq.start_device(Some("anchor".into())).await.unwrap();
    pq.take_counter(&ep(), DEVICE).await.unwrap();
    for k in ["device", counter.as_str()] {
        assert!(s.load(k).unwrap().is_some(), "{k}: control");
        assert_eq!(
            it.delete_unread(k).await.unwrap_err().code(),
            "Argument",
            "{k}"
        );
        assert!(s.load(k).unwrap().is_some(), "{k}: nothing removed");
    }
}

/// Review H-2 = F-4 (CLI-PQC-0009: a counter is never used twice; CLI-UPR-0025): an older own-chain counter item put back is
/// `ProfileRollback` on read and on take, `accept_rollback` of part `pqchat` is refused (`Argument`), and no counter is
/// handed out after it: never one below the next it used. Control: the takes before.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_counter_is_never_taken_again() {
    use scaas_sdk::user_profile::ProfilePart;
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let at = pqchat_core::chain_state::own_key(&ep(), DEVICE);
    assert_eq!(pq.take_counter(&ep(), DEVICE).await.unwrap(), 0);
    let old = std::fs::read(item_path(&up, &at)).unwrap();
    assert_eq!(pq.take_counter(&ep(), DEVICE).await.unwrap(), 1);
    std::fs::write(item_path(&up, &at), &old).unwrap();
    assert_eq!(
        pq.next_counter(&ep(), DEVICE).await.unwrap_err().code(),
        "ProfileRollback"
    );
    assert_eq!(
        pq.take_counter(&ep(), DEVICE).await.unwrap_err().code(),
        "ProfileRollback"
    );
    let e = up
        .accept_rollback(ProfilePart::PqChat, at.clone())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    assert_eq!(
        pq.take_counter(&ep(), DEVICE).await.unwrap_err().code(),
        "ProfileRollback"
    );
}

/// Review C-5 (a), (c) (CLI-PQC-0018 F5, explicit parameters): a draft's topic id and parent are `0x` and 64 hex digits and its
/// body at most `BODY_MAX` bytes, else `Argument` with nothing written (part `pqchat`'s manifest unchanged); a draft read with
/// such an id is `Argument` too. Twins: an id in upper case, a body of `BODY_MAX` bytes.
#[tokio::test(flavor = "multi_thread")]
async fn draft_ids_and_body_bounded() {
    use pqchat_core::content::BODY_MAX;
    use scaas_sdk::user_profile::ProfilePart;
    let _one = ONE.lock().await;
    let (_ups, up, _t, _) = sealed().await;
    let pq = chat(&up, store(&up)).await;
    let listed = || up.core().manifest(ProfilePart::PqChat).unwrap().items.len();
    let before = listed();
    let long = format!("0x{}", "a".repeat(1 << 20));
    let bad = [
        "0x12".to_string(),
        EPOCH[2..].to_string(),
        format!("0x{}", "g".repeat(64)),
        format!("{EPOCH}00"),
        long,
    ];
    for b in &bad {
        let e = pq.set_draft(b, None, Some("x".into())).await.unwrap_err();
        assert_eq!(e.code(), "Argument", "topic {}", &b[..b.len().min(70)]);
        let e = pq
            .set_draft(EPOCH, Some(b.clone()), Some("x".into()))
            .await
            .unwrap_err();
        assert_eq!(e.code(), "Argument", "parent {}", &b[..b.len().min(70)]);
        assert_eq!(pq.draft(b, None).await.unwrap_err().code(), "Argument");
    }
    let e = pq
        .set_draft(EPOCH, None, Some("é".repeat(BODY_MAX / 2 + 1)))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    assert_eq!(listed(), before, "nothing written");
    let upper = EPOCH.to_uppercase().replace("0X", "0x");
    pq.set_draft(&upper, None, Some("a".repeat(BODY_MAX)))
        .await
        .unwrap();
    assert_eq!(
        pq.draft(EPOCH, None).await.unwrap().map(|b| b.len()),
        Some(BODY_MAX)
    );
}
