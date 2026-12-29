// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Task 6: the records over a plain `SecureStore` and over a user profile, each kind sealed by `ua-rs`, kept,
//! reopened and read back; the raw store searched for the plaintexts; a hidden set counted for writes. The container's own
//! cases (the index, its ranges, a conflicting writer) are `pool_store_tests.rs`'s. Test material only.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::fixture::{vectors, watched, CHAIN, TOKEN};
use super::*;
use crate::confidential::pool_shelf::names;
use crate::confidential::pool_shelf::testing::{holds, open as sdk_over, sec, Recording, PASS};
use crate::vault::{ImportWords, OpenSeed, Unlock};
use crate::Sdk;
use scaas_ua::facade::pqz_pool::{POOL_ENTRY_HEAD, POOL_ENTRY_IMPORTED, POOL_ENTRY_REOPENABLE};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(crate) const POOL: PqzPoolRecordScope = PqzPoolRecordScope::Pool {
    chain_uid: CHAIN,
    token: TOKEN,
};

pub(crate) fn pool_scope() -> Scope {
    Scope::Pool {
        chain_uid: CHAIN,
        ua: watched().0,
        token: TOKEN,
    }
}

/// The set `id` of `sdk`, open.
pub(crate) fn opened(sdk: &Sdk, id: &str) -> Arc<OpenSeed> {
    match sdk.hidden.lock().unwrap().get(id) {
        Some((_, s)) => s.clone(),
        None => sdk.open_seed(id).unwrap(),
    }
}

/// The fixture seed `pq_kat` in an SDK over `store`, unlocked.
pub(crate) async fn with_seed(store: Arc<Recording>) -> (Arc<Sdk>, String) {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = vectors("ua/keys.json");
    let mut l = k["mnemonics"].as_array().unwrap().iter();
    let m = l.find(|m| m["id"] == "pq_kat").unwrap();
    let sdk = sdk_over(store).await;
    let words = ImportWords {
        label: "main".into(),
        words: sec(m["words"].as_str().unwrap()),
        vault_passphrase: sec(PASS),
    };
    let seed = sdk.vault().import_words(words).await.unwrap().id;
    (sdk, seed)
}

/// `store` opened again, its seed unlocked.
pub(crate) async fn again(store: Arc<Recording>, seed: &str) -> Arc<Sdk> {
    let sdk = sdk_over(store).await;
    let pass = Unlock::Passphrase(sec(PASS));
    sdk.vault().unlock(seed.into(), pass).await.unwrap();
    sdk
}

pub(crate) fn shelf<'a>(sdk: &'a Sdk, id: &str, scope: &Scope) -> PqzShelf<'a> {
    Shelf::of(sdk, id, &opened(sdk, id), scope).unwrap()
}

pub(crate) fn handle(sdk: &Sdk, id: &str) -> Handle {
    Handle::Spend(opened(sdk, id).wallet.pqz_pool_spend(watched().0).unwrap())
}

/// What must not rest in clear: a payment's number, its salt, a deposit's salt, a payee's UA.
const SECRETS: [&[u8]; 4] = [&[0x5a; 32], b"INV-2026-000417", &[0xc3; 16], &[0x7e; 32]];
/// The deposit number those records are of, which no item's name says either.
const DEPOSIT: u64 = 7_654_321;

fn record_of(kind: Kind) -> Value {
    let x = |b: &[u8]| crate::text::hex(b);
    json!({"kind": kind as u8, "payNo": x(SECRETS[1]), "salt": x(SECRETS[0]), "depositSalt": x(SECRETS[2]),
        "payee": x(SECRETS[3]), "depositNo": DEPOSIT})
}

/// PQP-0112: the names an index and its head are found by, computed apart from this code: `HKDF-SHA256(poolSeed, "",
/// "SCAAS-PQZ-POOL-STORE-NAME-V1" ‖ chainUid ‖ token ‖ of, 16)`, `of` the word `index/` or `head/`, the family's prefix and the
/// scope's fields. One changed here loses every item kept before.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_name_is_its_known_answer() {
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let ua = watched().0;
    let view = Scope::View {
        chain_uid: CHAIN,
        ua,
        token: TOKEN,
        tier: 1,
        version: Some(7),
    };
    for (scope, index, head) in [
        (
            pool_scope(),
            "qe442196ff2616eefa5c727d7269a819c",
            "qcfae60f70bbbb901b548446d2dba2f95",
        ),
        (
            view,
            "qc0a6b435fc682b606d18259714233c0b",
            "q21ae6e8c05522b4c3f0a66de461f0511",
        ),
        (
            Scope::Ua { ua },
            "q655495cc526099f3c0bb67e2a2473570",
            "q554f0b6329307c6c2543a41ec2b66462",
        ),
    ] {
        let at = shelf(&sdk, &seed, &scope);
        assert_eq!((at.index.as_str(), at.head.as_str()), (index, head));
    }
}

fn entry(of: Id, mark: u8) -> Name {
    Name::Entry { of, mark }
}

/// Every kind kept, nothing of it in clear in the raw store, neither the values nor the names (a payment's id, a deposit's
/// number); then read back after the store was opened again, each under its own type and scope alone.
async fn every_kind(store: Arc<Recording>, sdk: Arc<Sdk>, seed: String) -> Arc<Sdk> {
    let pay = hashed("INV-2026-000417");
    let deposit = DEPOSIT.to_string();
    let key = |k: Kind| match k {
        Kind::Payment => pay.clone(),
        _ => deposit.clone(),
    };
    let scope = |k: Kind| match k.of_the_ua() {
        true => Scope::Ua { ua: watched().0 },
        false => pool_scope(),
    };
    {
        let h = handle(&sdk, &seed);
        for k in Kind::ALL {
            let at = shelf(&sdk, &seed, &scope(k));
            keep(&at, &h, &POOL, (k, &key(k)), &record_of(k))
                .await
                .unwrap();
        }
        let at = shelf(&sdk, &seed, &pool_scope());
        for n in [
            entry(Id::Deposit(DEPOSIT), POOL_ENTRY_REOPENABLE),
            entry(Id::Leaf(u32::MAX), POOL_ENTRY_HEAD),
            entry(Id::Deposit(u32::MAX.into()), POOL_ENTRY_IMPORTED),
        ] {
            put(&at, &n, "a sealed entry").await.unwrap();
        }
    }
    for (s, w) in SECRETS
        .iter()
        .zip(["a salt", "payNo", "a deposit's salt", "a payee"])
    {
        assert!(!store.holds_in_clear(s), "{w} in clear");
    }
    for (n, b) in store.written.lock().unwrap().iter() {
        for t in [&deposit, &pay] {
            assert!(!n.contains(t.as_str()) && !holds(b, t.as_bytes()), "a name");
        }
    }
    // the control: the same record written plain is found
    let plain = serde_json::to_vec(&record_of(Kind::Deposit)).unwrap();
    assert!(SECRETS.iter().all(|s| holds(&plain, s)));
    drop(sdk);
    let sdk = again(store.clone(), &seed).await;
    let h = handle(&sdk, &seed);
    for k in Kind::ALL {
        let at = shelf(&sdk, &seed, &scope(k));
        let got: Option<Value> = kept(&at, &h, &POOL, (k, &key(k))).await.unwrap();
        assert_eq!(got.unwrap(), record_of(k), "{k:?}");
        // of its own type and scope alone
        let sealed = get(&at, &record(k, &key(k))).await.unwrap().unwrap();
        let Handle::Spend(own) = &h else {
            unreachable!()
        };
        for (of, ua) in [(PqzPoolRecordScope::Ua, true), (POOL, false)] {
            let opens = own.pool_record_open(k as u8, &of, &sealed).is_ok();
            assert_eq!(opens, k.of_the_ua() == ua, "{k:?} {of:?}");
        }
        for other in Kind::ALL.into_iter().filter(|o| *o != k) {
            assert!(open::<Value>(&h, other, &POOL, &sealed).is_err());
        }
    }
    let at = shelf(&sdk, &seed, &pool_scope());
    let all = names(&at).await.unwrap();
    let of_the_pool = Kind::ALL.iter().filter(|k| !k.of_the_ua()).count();
    assert_eq!(all.len(), of_the_pool + 3);
    // a pending deposit's key is its number, never the leaf index 2^32 - 1 of its record
    assert!(all.contains(&entry(Id::Leaf(u32::MAX), POOL_ENTRY_HEAD)));
    assert!(all.contains(&entry(Id::Deposit(u32::MAX.into()), POOL_ENTRY_IMPORTED)));
    sdk
}

#[tokio::test(flavor = "multi_thread")]
async fn pool_records_without_user_profile() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    every_kind(store, sdk, seed).await;
}

/// The same over a user profile's part `sdk`: the items are in the PQZ tree, none in the Zether one or the part's own list.
#[cfg(feature = "user-profile")]
#[tokio::test(flavor = "multi_thread")]
async fn pool_records_with_user_profile() {
    use scaas_profile::{Core, CoreOpen, Head, PoolTree, ProfilePart};
    let dir = std::env::temp_dir().join(format!(
        "scaas-sdk-pqz-pool-{}-{:x}",
        std::process::id(),
        std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = scaas_ua::wallet::ProfileKeys::new();
    keys.create_dek().unwrap();
    let core = CoreOpen {
        dir: dir.clone(),
        id: "01a21ce0-6e7b-7e63-9b1d-f667cc7d8daa".into(),
        gen: 1,
        keys: Some(Arc::new(keys)),
        keychain: None,
        envelope: Head::of(1, b"profile.envelope at rev 1"),
        migration_pending: false,
    };
    let core = Arc::new(Core::open(core).unwrap());
    let part = crate::user_profile::PartStore::new(core.clone(), ProfilePart::Sdk).unwrap();
    let store = Arc::new(Recording::over(part));
    let (sdk, seed) = with_seed(store.clone()).await;
    let listed = || core.manifest(ProfilePart::Sdk).unwrap().items.len();
    let before = listed();
    every_kind(store, sdk, seed).await;
    assert_eq!(listed(), before, "none in part sdk's list");
    assert!(core.pool_list(PoolTree::Zether).unwrap().is_empty());
    // the items, and the index and the head of two scopes
    let tree = core.pool_list(PoolTree::Pqz).unwrap();
    assert_eq!(tree.len(), Kind::ALL.len() + 3 + 4);
    std::fs::remove_dir_all(&dir).ok();
}

/// The wallet of `pq_kat`'s index names in the two pools' containers differ, over one UA and one pool (PQP-0112).
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn families_never_share_an_index() {
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let ours = shelf(&sdk, &seed, &pool_scope());
    let set = opened(&sdk, &seed);
    let theirs =
        crate::confidential::pool_store::Shelf::of(&sdk, &seed, &set, &pool_scope()).unwrap();
    assert_ne!(ours.index.trim_start_matches('q'), theirs.index);
}

/// The records of the UA as a whole, and no others, are sealed under no pool (PQP-0117): one found under each of the UA's pools.
#[test]
fn records_of_the_ua() {
    let of_the_ua: Vec<Kind> = Kind::ALL.into_iter().filter(|k| k.of_the_ua()).collect();
    use Kind::*;
    assert_eq!(
        of_the_ua,
        [Dedications, Attestation, ViewCheck, OwedStep, Payment]
    );
}

/// CLI-SDK-0004: what a hidden set keeps rests in its session alone: no write while it keeps every kind, none at its lock, the
/// set opened again empty. The main set beside it writes (the control).
#[tokio::test(flavor = "multi_thread")]
async fn hidden_set_keeps_in_the_session_alone() {
    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let hide = || async {
        let v = sdk.vault();
        let pass = Unlock::Passphrase(sec(PASS));
        v.open_hidden(seed.clone(), pass, sec("a hidden one"))
            .await
            .unwrap()
            .id
    };
    let set = hide().await;
    let writes = || store.writes.load(Ordering::SeqCst);
    let before = writes();
    let h = handle(&sdk, &set);
    let at = shelf(&sdk, &set, &pool_scope());
    for k in Kind::ALL {
        keep(&at, &h, &POOL, (k, "h"), &record_of(k)).await.unwrap();
    }
    assert_eq!(names(&at).await.unwrap().len(), Kind::ALL.len());
    assert_eq!(writes(), before);
    sdk.vault().lock(seed.clone()).await;
    assert_eq!(writes(), before);
    let e = names(&at).await.unwrap_err();
    assert_eq!(e.code(), "WalletLocked");
    let pass = Unlock::Passphrase(sec(PASS));
    sdk.vault().unlock(seed.clone(), pass).await.unwrap();
    let set = hide().await;
    let at = shelf(&sdk, &set, &pool_scope());
    assert!(names(&at).await.unwrap().is_empty());
    let before = writes();
    let at = shelf(&sdk, &seed, &pool_scope());
    keep(&at, &handle(&sdk, &seed), &POOL, (Kind::Issued, "h"), &1)
        .await
        .unwrap();
    assert!(writes() > before);
}

/// Each list keeps a record at the words its ABI form has. At another width no load takes the list back: a scan reads from position 0
/// each time, and what a withdraw owes is never offered.
#[test]
fn a_list_keeps_its_records_whole() {
    use super::super::pages::{Deposit, Digest, Spend};
    use alloy::sol_types::SolValue;
    let of = |l: List, record: Vec<u8>| assert_eq!(l.of().1 * 32, record.len(), "{l:?}");
    of(List::Leaves, Digest::default().abi_encode());
    of(List::Spends, Spend::default().abi_encode());
    of(List::Deposits, Deposit::default().abi_encode());
    of(List::Completions, 0u64.abi_encode());
}

/// Every name reads back as itself, and none of another form is one.
#[test]
fn names_read_back() {
    let hash = "ab".repeat(32);
    let part = |opening| Name::Part {
        of: super::super::keys::PartOf {
            ua: [9; 32],
            version: 9,
            ptr: [8; 20].into(),
            opening,
        },
        hash: hash.clone(),
    };
    let all = [
        entry(Id::Deposit(u64::MAX), 1),
        entry(Id::Leaf(u32::MAX), 4),
        Name::Used { version: 7, k: 9 },
        record(Kind::Issued, "7-9"),
        Name::AspList {
            root: [3; 64],
            hash: [4; 32],
        },
        Name::State(hash.clone()),
        Name::Key {
            ua: [9; 32],
            version: 9,
            hash: hash.clone(),
        },
        Name::Code {
            ptr: [9; 20],
            hash: hash.clone(),
        },
        part(false),
        part(true),
    ];
    let pages = List::ALL.map(|l| ItemName::pages(l.of(), 0, 4_096, hash.clone()));
    let mut texts = BTreeSet::new();
    for n in all.iter().chain(&pages) {
        let t = n.text().unwrap();
        assert_eq!(Name::parse(&t).as_ref(), Some(n), "{t}");
        assert!(texts.insert(t));
    }
    for s in [
        "",
        "e.7.1",
        "e.x7.1",
        "z.1.2.ab",
        "r.4",
        "a.00.00",
        "e.d1.1.1.1",
    ] {
        assert_eq!(Name::parse(s), None, "{s}");
    }
    assert!(record(Kind::Issued, "a.b").text().is_err());
    assert_eq!(hashed("INV-1").len(), 64, "a payment's id");
}
