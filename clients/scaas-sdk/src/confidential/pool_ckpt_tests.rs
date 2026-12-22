// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 6: checkpoints (ZAP-0056 "Checkpoints"; ARCH-POS-0031 "Storage failure"). Reads over the
//! fake chain of Task 4's tests; the store's failures injected in a wrapper, in `FileStore`'s directory sync and in a
//! profile's anchor write. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::confidential::pool::spend;
use crate::confidential::pool_read::tests::fake_chain::{block, Fake};
use crate::confidential::pool_read::tests::{
    chain_derived, forget, get as get_word, history, is_node_fault, keyed, one, pin_row, pin_slot,
    positions, put as put_word, set_words, w32, FINAL, HEAD,
};
use crate::confidential::pool_read::{final_resume, Pages};
use crate::confidential::pool_scan::scan;
use crate::vault::{
    FileStore, ImportWords, MemoryStore, SecureStore, StoreLock, StoredItem, Unlock,
};
use crate::{Limits, RuntimeChoice, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const TIER: &str = "spend";

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

fn mark_of(p: &Pages) -> Mark {
    let a = p.assoc.as_ref();
    Mark {
        number: p.block,
        hash: p.hash,
        cursor: Cursor {
            tree: p.tree.clone(),
            delivery: p.delivery_count,
            assoc: a.map_or_else(TreeState::empty, |a| a.head.tree.clone()),
            epoch: a.map_or(0, |a| a.head.epoch),
        },
    }
}

/// The fake moved on by `n` blocks (its storage unchanged), so that the blocks of earlier reads lie below the new final
/// block.
fn advance(c: &Fake, n: u64) {
    let mut cc = c.lock().unwrap();
    cc.finalized = FINAL + n;
    cc.head = HEAD + n;
}

/// Block `number` answered with another hash from now on: the block a checkpoint was read at reorganised away.
fn reorganise(c: &Fake, number: u64) {
    let prev = c.lock().unwrap().on_rpc.take();
    c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        if r["method"] == "eth_getBlockByNumber"
            && r["params"][0]
                .as_str()
                .and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
                == Some(number)
        {
            let mut b = block(cc, number);
            b["hash"] = json!(format!("0x{:064x}", 0xdead_0000u64 + number));
            return Some(json!({ "result": b }));
        }
        prev.as_ref().and_then(|f| f(cc, r))
    }));
}

fn scope_of(h: &Value, ua: &str) -> Scope {
    Scope::Pool {
        chain_uid: w32(h["chainUid"].as_str().unwrap()),
        ua: w32(ua),
        token: crate::op::addr20(&h["token"].as_str().unwrap().to_ascii_lowercase()).unwrap(),
    }
}

/// ZAP-0056 checkpoint vector: an exclusion behind the cursor with no deposit after it. The final read from the
/// checkpoint rereads the deposits from position 0 (the epoch moved) and gives the excluded flag at its position; at
/// the checkpoint's epoch nothing is read again.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_behind_cursor_shown() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    chain_derived(&c, &token, 0);
    let p = final_resume(&s, "local", &token, &[]).await.unwrap();
    let a = p
        .assoc
        .as_ref()
        .expect("CHAIN_DERIVED read at the final block");
    assert_eq!((a.start, a.deposits.len()), (0, 5));
    assert!(a.deposits.iter().all(|d| !d.excluded));
    let m = mark_of(&p);
    advance(&c, 2);
    // the same epoch: from the checkpoint's position, no deposit read again
    let q = final_resume(&s, "local", &token, std::slice::from_ref(&m))
        .await
        .unwrap();
    assert_eq!(q.resumed, Some(0));
    let qa = q.assoc.unwrap();
    assert_eq!((qa.start, qa.deposits.len()), (5, 0));
    // position 1 excluded behind the cursor, no deposit after it: the window restarted (epoch 1)
    let label = positions(&c, &token)[1].label;
    let slot = keyed("deposits[V].excluded", &label);
    let mut w = get_word(&c, &token, &slot);
    w[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(&c, &token, &slot, &w);
    chain_derived(&c, &token, 1);
    let r = final_resume(&s, "local", &token, std::slice::from_ref(&m))
        .await
        .expect("the reread at the new epoch");
    let ra = r.assoc.unwrap();
    assert_eq!(ra.start, 0, "reread from position 0 at the new epoch");
    assert_eq!(ra.head.epoch, 1);
    assert!(
        ra.deposits[1].excluded,
        "the exclusion behind the cursor shown"
    );
    assert!(ra
        .deposits
        .iter()
        .enumerate()
        .all(|(i, d)| d.excluded == (i == 1)));
}

/// ZAP-0056: a rereading whose pages do not give the block's association root is refused (the reread from 0 checked
/// like a head read).
#[tokio::test(flavor = "multi_thread")]
async fn reread_without_the_assoc_root_refused() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    chain_derived(&c, &token, 0);
    let m = mark_of(&final_resume(&s, "local", &token, &[]).await.unwrap());
    advance(&c, 2);
    // the epoch moved, one flag flipped, the window's root not recomputed
    let mut aw = [0u8; 32];
    aw[28..].copy_from_slice(&1u32.to_be_bytes());
    aw[24..28].copy_from_slice(&1u32.to_be_bytes());
    put_word(&c, &token, &pin_slot("assocEpoch"), &aw);
    let label = positions(&c, &token)[3].label;
    let slot = keyed("deposits[V].excluded", &label);
    let mut w = get_word(&c, &token, &slot);
    w[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(&c, &token, &slot, &w);
    let e = final_resume(&s, "local", &token, std::slice::from_ref(&m))
        .await
        .expect_err("a reread that does not give the block's association root");
    assert!(is_node_fault(&e), "{e:?}");
    // the control: the root recomputed for the flipped flag
    chain_derived(&c, &token, 1);
    final_resume(&s, "local", &token, &[m]).await.unwrap();
}

/// ZAP-0056 checkpoint vector: a checkpoint on a block reorganised away is discarded; the read resumes from the last
/// canonical one, or from 0; the store keeps the checkpoints up to it and the next.
#[tokio::test(flavor = "multi_thread")]
async fn reorganised_checkpoint_discarded() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "full", None).await;
    let first = Mark {
        number: 3,
        hash: w32(&crate::confidential::pool_read::tests::fake_chain::hash_of(
            3,
        )),
        cursor: Cursor::default(),
    };
    let p = final_resume(&s, "local", &token, std::slice::from_ref(&first))
        .await
        .unwrap();
    assert_eq!((p.resumed, p.leaves.len()), (Some(0), 10));
    let second = mark_of(&p);
    advance(&c, 2);
    let marks = [first.clone(), second.clone()];
    let q = final_resume(&s, "local", &token, &marks).await.unwrap();
    assert_eq!(
        (q.resumed, q.leaves.len()),
        (Some(1), 0),
        "from the newest canonical"
    );
    reorganise(&c, second.number);
    forget(&c);
    let q = final_resume(&s, "local", &token, &marks).await.unwrap();
    assert_eq!(q.resumed, Some(0), "the reorganised checkpoint passed over");
    assert_eq!((q.from.tree.next, q.leaves.len()), (0, 10));
    assert_eq!(q.root, p.root);
    reorganise(&c, first.number);
    let q = final_resume(&s, "local", &token, &marks).await.unwrap();
    assert_eq!(
        (q.resumed, q.leaves.len()),
        (None, 10),
        "none canonical: from 0"
    );
    // the store: the checkpoints after the resumed one discarded with the entries read past it
    let seed = "main";
    let scope = Scope::Ua { ua: [7; 32] };
    let e = |p: u64| Name::Entry {
        root: p,
        position: p,
        mark: 1,
    };
    let ck = |m: &Mark| Checkpoint::of(m, BTreeMap::new(), BTreeMap::new());
    for (i, m) in marks.iter().enumerate() {
        let (_, base) = checkpoints(&s, seed, &scope, TIER).await.unwrap();
        let staged = [(e(i as u64 + 4), format!("e{i}"))];
        commit(
            &s,
            seed,
            &scope,
            Commit {
                tier: TIER,
                base,
                keep: i,
                staged: &staged,
                removed: &[],
                next: ck(m),
            },
        )
        .await
        .unwrap();
    }
    let (held, base) = checkpoints(&s, seed, &scope, TIER).await.unwrap();
    assert_eq!(held, vec![ck(&first), ck(&second)]);
    assert_eq!(
        held[1].mark().unwrap(),
        second,
        "a checkpoint gives back its block and cursor"
    );
    let resumed = Mark {
        number: FINAL + 2,
        hash: [9; 32],
        cursor: Cursor::default(),
    };
    commit(
        &s,
        seed,
        &scope,
        Commit {
            tier: TIER,
            base,
            keep: 1,
            staged: &[],
            removed: &[e(5)],
            next: ck(&resumed),
        },
    )
    .await
    .unwrap();
    let (held, _) = checkpoints(&s, seed, &scope, TIER).await.unwrap();
    assert_eq!(
        held,
        vec![ck(&first), ck(&resumed)],
        "the reorganised one dropped"
    );
    // a commit on a revision another one replaced publishes nothing
    let refused = commit(
        &s,
        seed,
        &scope,
        Commit {
            tier: TIER,
            base,
            keep: 0,
            staged: &[],
            removed: &[],
            next: ck(&first),
        },
    )
    .await
    .expect_err("a commit on a replaced revision");
    assert_eq!(refused.code(), SdkError::StoreConflict.code());
    assert_eq!(
        checkpoints(&s, seed, &scope, TIER).await.unwrap().0.len(),
        2
    );
    assert_eq!(
        names(&s, seed, &scope).await.unwrap(),
        vec![e(4)],
        "what was read past it dropped"
    );
}

/// ZAP-0056 / ZAP-0074 (Codex L3L4 E-10): a kept opening is used again only after `ua-rs` matched it to the canonical leaf
/// at its index. History `replaced_leaf`: a note at position 1 kept from page set `first`; the checkpoint's block
/// reorganised away and position 1 now holds another leaf (`second`): the replay from 0 finds the entry stale, shows
/// no note there and drops the entry. The control: the same replay over `first` keeps the note and the entry.
#[tokio::test(flavor = "multi_thread")]
async fn replay_rechecks_kept_openings() {
    let h = history("replaced_leaf");
    let (s, c, token) = one(h, "first", None).await;
    let keys = crate::confidential::pool::rows_tests::load("ua/keys.json");
    let m = keys["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "bip39_test")
        .unwrap()
        .clone();
    let pass = "river-otter-7 ünï";
    let seed = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(m["words"].as_str().unwrap()),
            vault_passphrase: sec(pass),
        })
        .await
        .unwrap()
        .id;
    // the fixture's wallet takes the BIP-39 passphrase: a hidden set of the seed
    let set = s
        .vault()
        .open_hidden(
            seed,
            Unlock::Passphrase(sec(pass)),
            sec(m["passphrase"].as_str().unwrap()),
        )
        .await
        .unwrap()
        .id;
    let want = h["pageSets"][0]["expect"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["seed"] == "bip39_test" && !e["notes"].as_array().unwrap().is_empty())
        .unwrap();
    let ua = want["ua"].as_str().unwrap();
    let scope = scope_of(h, ua);
    let (_open, sp) = spend(
        &s,
        &set,
        w32(ua),
        w32(h["chainUid"].as_str().unwrap()),
        crate::op::addr20(&token).unwrap(),
    )
    .unwrap();
    let held = |n: &[Value]| -> Vec<u64> {
        n.iter()
            .filter(|n| n["v"].as_u64().unwrap_or(0) > 0)
            .map(|n| n["position"].as_u64().unwrap())
            .collect()
    };
    let p = final_resume(&s, "local", &token, &[]).await.unwrap();
    let first = scan(&sp, &[1], false, &p, &[]).unwrap();
    assert_eq!(held(&first.notes), vec![1]);
    assert_eq!(first.staged.len(), 1);
    let mark = mark_of(&p);
    commit(
        &s,
        &set,
        &scope,
        Commit {
            tier: TIER,
            base: None,
            keep: 0,
            staged: &first.staged,
            removed: &[],
            next: Checkpoint::of(&mark, BTreeMap::new(), BTreeMap::new()),
        },
    )
    .await
    .unwrap();
    let kept = |s: Arc<Sdk>, set: String, scope: Scope| async move {
        let sel = select(&s, &set, &scope, &(0..2).collect::<Vec<_>>(), &[], None)
            .await
            .unwrap();
        sel.entries
    };
    advance(&c, 2);
    // the control: the same leaf at position 1, the kept entry used, nothing stale
    reorganise(&c, mark.number);
    let r = final_resume(&s, "local", &token, std::slice::from_ref(&mark))
        .await
        .unwrap();
    assert_eq!(r.resumed, None);
    let again = scan(
        &sp,
        &[1],
        false,
        &r,
        &kept(s.clone(), set.clone(), scope).await,
    )
    .unwrap();
    assert_eq!(held(&again.notes), vec![1], "the kept note still shown");
    assert!(again.stale.is_empty() && again.staged.is_empty());
    // position 1 reused for another leaf on the new branch
    set_words(&c, h, "second");
    let r = final_resume(&s, "local", &token, std::slice::from_ref(&mark))
        .await
        .unwrap();
    let e = kept(s.clone(), set.clone(), scope).await;
    assert_eq!(e.len(), 1);
    let replay = scan(&sp, &[1], false, &r, &e).unwrap();
    assert!(
        held(&replay.notes).is_empty(),
        "no stale note, no value from it"
    );
    assert_eq!(replay.stale, vec![e[0].0.clone()], "the entry found stale");
    let (_, base) = checkpoints(&s, &set, &scope, TIER).await.unwrap();
    commit(
        &s,
        &set,
        &scope,
        Commit {
            tier: TIER,
            base,
            keep: 0,
            staged: &replay.staged,
            removed: &replay.stale,
            next: Checkpoint::of(&mark_of(&r), BTreeMap::new(), BTreeMap::new()),
        },
    )
    .await
    .unwrap();
    assert!(
        names(&s, &set, &scope).await.unwrap().is_empty(),
        "the stale entry removed"
    );
    assert!(get(&s, &set, &scope, &e[0].0).await.unwrap().is_none());
}

// --- ARCH-POS-0031 "Storage failure" ---

/// Which write of a store fails, and how.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    /// the `n`-th entry item written fails (nothing written)
    Entry(usize),
    /// the scope's index (the checkpoint's publication) fails, nothing written
    Publish,
}

/// A store over `inner` that fails one write as [`Fault`] says, once, and counts the publications that landed; with
/// `on_publish`, that runs once just before the next publication's write.
struct Faulty {
    inner: Arc<dyn SecureStore>,
    fault: Mutex<Option<Fault>>,
    entries: AtomicUsize,
    published: AtomicUsize,
    on_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Faulty {
    fn over(inner: Arc<dyn SecureStore>) -> Arc<Faulty> {
        Arc::new(Faulty {
            inner,
            fault: Mutex::default(),
            entries: AtomicUsize::default(),
            published: AtomicUsize::default(),
            on_publish: Mutex::default(),
        })
    }
    fn arm(&self, f: Fault) {
        self.entries.store(0, Ordering::SeqCst);
        *self.fault.lock().unwrap() = Some(f);
    }
}

#[async_trait::async_trait]
impl SecureStore for Faulty {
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
        let fault = *self.fault.lock().unwrap();
        if name.contains(".e.") {
            let n = self.entries.fetch_add(1, Ordering::SeqCst) + 1;
            if fault == Some(Fault::Entry(n)) {
                *self.fault.lock().unwrap() = None;
                return Err(StoreError::Io);
            }
        }
        if name.ends_with(".index") {
            if fault == Some(Fault::Publish) {
                *self.fault.lock().unwrap() = None;
                return Err(StoreError::Io);
            }
            let hook = self.on_publish.lock().unwrap().take();
            if let Some(h) = hook {
                h();
            }
            self.inner.put_if(name, prev, bytes, policy).await?;
            self.published.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        self.inner.put_if(name, prev, bytes, policy).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.inner.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(name).await
    }
    async fn settle(&self) -> Result<(), StoreError> {
        self.inner.settle().await
    }
}

async fn sdk_on(store: Arc<dyn SecureStore>) -> Arc<Sdk> {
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

fn ck(n: u64) -> Checkpoint {
    let mut cov = BTreeMap::new();
    cov.insert(format!("1:1:{}", "ab".repeat(32)), n);
    let mut ev = BTreeMap::new();
    ev.insert(
        format!("1:1:{}", "ab".repeat(32)),
        crate::text::hex(&[n as u8; 32]),
    );
    Checkpoint::of(
        &Mark {
            number: n,
            hash: [n as u8; 32],
            cursor: Cursor {
                tree: TreeState {
                    next: n,
                    frontier: [[n as u8; 32]; DEPTH],
                },
                ..Cursor::default()
            },
        },
        cov,
        ev,
    )
}

fn entries(from: u64, n: u64) -> Vec<(Name, String)> {
    (from..from + n)
        .map(|p| {
            (
                Name::Entry {
                    root: p,
                    position: p,
                    mark: 1,
                },
                format!("entry-{p}"),
            )
        })
        .collect()
}

/// What a scope holds: its checkpoints (with coverage and evidence) and its names.
async fn held(s: &Sdk, scope: &Scope) -> (Vec<Checkpoint>, Vec<Name>) {
    (
        checkpoints(s, "main", scope, TIER).await.unwrap().0,
        names(s, "main", scope).await.unwrap(),
    )
}

/// One scan's commit of `staged` on top of what the store holds, after the stored revision is read again.
async fn scan_commit(
    s: &Sdk,
    scope: &Scope,
    staged: &[(Name, String)],
    next: Checkpoint,
) -> Result<(), SdkError> {
    let (h, base) = checkpoints(s, "main", scope, TIER).await?;
    if h.last() == Some(&next) {
        // the revision already published: nothing outstanding
        return Ok(());
    }
    commit(
        s,
        "main",
        scope,
        Commit {
            tier: TIER,
            base,
            keep: h.len(),
            staged,
            removed: &[],
            next,
        },
    )
    .await
}

/// The prior revision: a checkpoint at 1 and its entry.
async fn prior(s: &Sdk, scope: &Scope) {
    scan_commit(s, scope, &entries(0, 1), ck(1)).await.unwrap();
}

/// A failure before publication: the error by name, no partial result, the prior revision in force (now and reopened);
/// the retry publishes once and matches the run that did not fail.
async fn before_publication(
    store: Arc<dyn SecureStore>,
    fault: Fault,
    staged: &[(Name, String)],
    same_session: bool,
) {
    let f = Faulty::over(store);
    let s = sdk_on(f.clone()).await;
    let scope = Scope::Ua { ua: [3; 32] };
    prior(&s, &scope).await;
    let before = held(&s, &scope).await;
    let published = f.published.load(Ordering::SeqCst);
    f.arm(fault);
    let e = scan_commit(&s, &scope, staged, ck(2)).await.unwrap_err();
    assert_eq!(
        e.code(),
        io(StoreError::Io).code(),
        "the store's error by name"
    );
    assert_eq!(
        f.published.load(Ordering::SeqCst),
        published,
        "nothing published"
    );
    let s = if same_session {
        s
    } else {
        sdk_on(f.clone()).await
    };
    assert_eq!(
        held(&s, &scope).await,
        before,
        "the prior revision in force"
    );
    scan_commit(&s, &scope, staged, ck(2)).await.unwrap();
    assert_eq!(
        f.published.load(Ordering::SeqCst),
        published + 1,
        "one publication, on the retry"
    );
    let (h, n) = held(&s, &scope).await;
    assert_eq!(h.last(), Some(&ck(2)));
    assert_eq!(n.len(), 1 + staged.len(), "each entry once");
}

/// ARCH-POS-0031 "Storage failure" on a plain store: entry 65,537 of one scan fails, then (apart) the checkpoint's
/// publication; each from its own fixture, retried once after a reopen and once in the same session.
#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_survives_store_failure() {
    let many = entries(1, 65_537);
    for same in [false, true] {
        before_publication(MemoryStore::new(), Fault::Entry(65_537), &many, same).await;
        before_publication(MemoryStore::new(), Fault::Publish, &entries(1, 3), same).await;
    }
    // the directory sync after the checkpoint's rename fails: the new revision stands; it is read again before the
    // retry, which publishes nothing twice
    for same in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "scaas-sdk-ckpt-{}-{same}-{:x}",
            std::process::id(),
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8)
        ));
        let fs = FileStore::new(&dir).unwrap();
        let f = Faulty::over(fs.clone());
        let s = sdk_on(f.clone()).await;
        let scope = Scope::Ua { ua: [4; 32] };
        prior(&s, &scope).await;
        *fs.sync_fails_after.lock().unwrap() = Some(format!("zether-pool.{}.index", scope.key()));
        let staged = entries(1, 3);
        let e = scan_commit(&s, &scope, &staged, ck(2)).await.unwrap_err();
        assert_eq!(e.code(), io(StoreError::Io).code());
        let published = f.published.load(Ordering::SeqCst);
        let s = if same { s } else { sdk_on(f.clone()).await };
        let (h, n) = held(&s, &scope).await;
        assert_eq!(
            h.last(),
            Some(&ck(2)),
            "the new revision verified on reopen"
        );
        assert_eq!(n.len(), 4);
        scan_commit(&s, &scope, &staged, ck(2)).await.unwrap();
        assert_eq!(
            f.published.load(Ordering::SeqCst),
            published,
            "no second publication"
        );
        assert_eq!(held(&s, &scope).await, (h, n));
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// The same over a profile (CLI-UPR-0019; `user-profile`): entry 65,537 of the Zether tree fails (65,536 seeded), and
/// the checkpoint's publication; then the anchor write fails after the manifest is published: the new revision stands,
/// and after the same-session retry, before any reopen or other write, the file anchor matches the surviving manifest
/// (CLI-UPR-0028).
#[cfg(feature = "user-profile")]
#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_survives_profile_failure() {
    use scaas_profile::{Core, CoreOpen, Head, PoolTree, ProfilePart};
    let profile = |tag: &str| {
        let dir = std::env::temp_dir().join(format!(
            "scaas-sdk-ckpt-p-{}-{tag}-{:x}",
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
        (dir, core, part)
    };
    // the same profile opened again (its open-time anchor rule run)
    let reopen = |dir: &std::path::Path, old: &Arc<Core>| {
        let core = Arc::new(
            Core::open(CoreOpen {
                dir: dir.to_path_buf(),
                id: "01a21ce0-6e7b-7e63-9b1d-f667cc7d8daa".into(),
                gen: 1,
                keys: old.keys(),
                keychain: None,
                envelope: Head::of(1, b"profile.envelope at rev 1"),
                migration_pending: false,
            })
            .unwrap(),
        );
        old.close();
        let part = crate::user_profile::PartStore::new(core.clone(), ProfilePart::Sdk).unwrap();
        (core, part)
    };
    for same in [false, true] {
        // 65,536 entries seeded in the Zether tree, with the index that names them and the prior checkpoint
        let (dir, core, part) = profile(&format!("seed-{same}"));
        let scope = Scope::Ua { ua: [5; 32] };
        let seeded = entries(0, 65_536);
        let mut items: Vec<(String, Vec<u8>)> = seeded
            .iter()
            .map(|(n, v)| {
                let it = Item {
                    rev: 1,
                    v: v.clone(),
                };
                (
                    item_name(&scope, n).unwrap(),
                    serde_json::to_vec(&it).unwrap(),
                )
            })
            .collect();
        let mut ix = Index {
            rev: 1,
            names: seeded.iter().map(|(n, _)| n.text().unwrap()).collect(),
            ckpts: BTreeMap::new(),
        };
        ix.ckpts.insert(TIER.into(), vec![ck(1)]);
        items.push((index_name(&scope), serde_json::to_vec(&ix).unwrap()));
        core.pool_seed(PoolTree::Zether, &items, &[]).unwrap();
        let f = Faulty::over(part);
        let s = sdk_on(f.clone()).await;
        let before = held(&s, &scope).await;
        f.arm(Fault::Entry(1));
        let staged = entries(65_536, 2);
        scan_commit(&s, &scope, &staged, ck(2)).await.unwrap_err();
        let s = if same { s } else { sdk_on(f.clone()).await };
        assert_eq!(
            held(&s, &scope).await,
            before,
            "the prior revision in force"
        );
        scan_commit(&s, &scope, &staged, ck(2)).await.unwrap();
        let (h, n) = held(&s, &scope).await;
        assert_eq!((h.last(), n.len()), (Some(&ck(2)), 65_538));
        std::fs::remove_dir_all(&dir).ok();
        // the publication fails
        let (dir, _core, part) = profile(&format!("pub-{same}"));
        before_publication(part, Fault::Publish, &entries(1, 3), same).await;
        std::fs::remove_dir_all(&dir).ok();
        // the anchor write after the manifest's publication fails
        let (dir, core, part) = profile(&format!("anchor-{same}"));
        let f = Faulty::over(part);
        let s = sdk_on(f.clone()).await;
        let scope = Scope::Ua { ua: [6; 32] };
        prior(&s, &scope).await;
        let staged = entries(1, 3);
        let c2 = core.clone();
        *f.on_publish.lock().unwrap() = Some(Box::new(move || c2.fail_next_anchor()));
        let anchor = dir.join("profile.head");
        let e = scan_commit(&s, &scope, &staged, ck(2)).await.unwrap_err();
        assert_eq!(e.code(), io(StoreError::Io).code());
        let stale_anchor = std::fs::read(&anchor).unwrap();
        let published = f.published.load(Ordering::SeqCst);
        let (s, core) = if same {
            (s, core)
        } else {
            drop(s);
            let (core, part) = reopen(&dir, &core);
            let f = Faulty::over(part);
            (sdk_on(f).await, core)
        };
        scan_commit(&s, &scope, &staged, ck(2)).await.unwrap();
        assert_eq!(
            f.published.load(Ordering::SeqCst),
            published,
            "no second publication"
        );
        assert_eq!(
            held(&s, &scope).await.0.last(),
            Some(&ck(2)),
            "the new revision verified"
        );
        let now = std::fs::read(&anchor).unwrap();
        assert_ne!(
            now, stale_anchor,
            "the anchor followed the surviving manifest"
        );
        core.settle_anchor().unwrap();
        assert_eq!(
            std::fs::read(&anchor).unwrap(),
            now,
            "the file anchor already the stored state's"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
