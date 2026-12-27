// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 6: checkpoints (ZAP-0056 "Checkpoints"; ARCH-POS-0031 "Storage failure"). Reads over the
//! fake chain of Task 4's tests; the store's failures injected in a wrapper, in `FileStore`'s directory sync and in a
//! user profile's anchor write. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::by_id::{
    checkpoint, commit, get, is_index, is_item, kept_pages, names, put, remove, select, shelf,
    Clear as Commit,
};
use super::*;
use crate::confidential::pool::spend;
use crate::confidential::pool_read::tests::fake_chain::{block, Fake};
use crate::confidential::pool_read::tests::{
    chain_derived, failed_read, forget, get as get_word, history, is_node_fault, keyed, one,
    pin_row, pin_slot, positions, put as put_word, set_words, w32, FINAL, HEAD,
};
use crate::confidential::pool_read::{final_resume, Pages};
use crate::confidential::pool_scan::scan;
use crate::vault::{
    io, FileStore, ImportWords, MemoryStore, SecureStore, StoreError, StoreLock, StorePolicy,
    StoredItem, Unlock,
};
use crate::{Limits, RuntimeChoice, Sdk, SdkConfig};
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
    Mark {
        number: p.block,
        hash: p.hash,
        cursor: p.cursor(),
    }
}

/// The fake moved on by `n` blocks (its storage unchanged), so that the blocks of earlier reads lie below the new final
/// block.
pub(crate) fn advance(c: &Fake, n: u64) {
    let mut cc = c.lock().unwrap();
    cc.finalized = FINAL + n;
    cc.head = HEAD + n;
}

/// Block `number` answered with another hash from now on: the block a checkpoint was read at reorganised away.
pub(crate) fn reorganise(c: &Fake, number: u64) {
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

pub(crate) fn scope_of(h: &Value, ua: &str) -> Scope {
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
    let p = final_resume(&s, "local", &token, None).await.unwrap();
    let a = p
        .assoc
        .as_ref()
        .expect("CHAIN_DERIVED read at the final block");
    assert_eq!((a.start, a.deposits.len()), (0, 5));
    assert!(a.deposits.iter().all(|d| !d.excluded));
    let m = mark_of(&p);
    advance(&c, 2);
    // the same epoch: from the checkpoint's position, no deposit read again
    let q = final_resume(&s, "local", &token, Some(&m)).await.unwrap();
    assert!(q.resumed);
    let qa = q.assoc.unwrap();
    assert_eq!((qa.start, qa.deposits.len()), (5, 0));
    // position 1 excluded behind the cursor, no deposit after it: the window restarted (epoch 1)
    let label = positions(&c, &token)[1].label;
    let slot = keyed("deposits[V].excluded", &label);
    let mut w = get_word(&c, &token, &slot);
    w[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(&c, &token, &slot, &w);
    chain_derived(&c, &token, 1);
    let r = final_resume(&s, "local", &token, Some(&m))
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
    let m = mark_of(&final_resume(&s, "local", &token, None).await.unwrap());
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
    let e = final_resume(&s, "local", &token, Some(&m))
        .await
        .expect_err("a reread that does not give the block's association root");
    assert!(is_node_fault(&e), "{e:?}");
    // the control: the root recomputed for the flipped flag
    chain_derived(&c, &token, 1);
    final_resume(&s, "local", &token, Some(&m)).await.unwrap();
}

/// ZAP-0056 checkpoint vector (owner 2026-12-22): a checkpoint on a block reorganised away is discarded and every list
/// reread from position 0; a canonical one is read on from (the control); the store keeps one checkpoint a tier, each
/// commit's in place of the last.
#[tokio::test(flavor = "multi_thread")]
async fn reorganised_checkpoint_discarded() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "full", None).await;
    let p = final_resume(&s, "local", &token, None).await.unwrap();
    assert_eq!((p.resumed, p.leaves.len()), (false, 10));
    let mark = mark_of(&p);
    advance(&c, 2);
    let q = final_resume(&s, "local", &token, Some(&mark))
        .await
        .unwrap();
    assert_eq!((q.resumed, q.leaves.len()), (true, 0), "from the canonical");
    reorganise(&c, mark.number);
    forget(&c);
    let q = final_resume(&s, "local", &token, Some(&mark))
        .await
        .unwrap();
    assert!(!q.resumed, "the reorganised checkpoint passed over");
    assert_eq!((q.from.tree.next, q.leaves.len()), (0, 10));
    assert_eq!((q.from.clone(), q.root), (Cursor::default(), p.root));
    // the store: the next checkpoint in place of the discarded one, with the entries read past it
    let seed = "main";
    let scope = Scope::Ua { ua: [7; 32] };
    let e = |p: u64| Name::Entry {
        root: p,
        position: p,
        mark: 1,
    };
    let ck = |m: &Mark| Checkpoint::of(m, BTreeMap::new(), BTreeMap::new());
    let put = |base, staged: Vec<(Name, String)>, removed: Vec<Name>, next| {
        let s = s.clone();
        async move {
            commit(
                &s,
                seed,
                &scope,
                Commit {
                    tier: TIER,
                    base,
                    staged: &staged,
                    removed: &removed,
                    next,
                },
            )
            .await
        }
    };
    let staged = vec![(e(4), "e4".to_owned()), (e(5), "e5".to_owned())];
    put(0, staged, vec![], ck(&mark)).await.unwrap();
    let (held, base) = checkpoint(&s, seed, &scope, TIER).await.unwrap();
    assert_eq!(held, Some(ck(&mark)));
    assert_eq!(
        held.unwrap().mark().unwrap(),
        mark,
        "a checkpoint gives back its block and cursor"
    );
    let later = Mark {
        number: FINAL + 2,
        hash: [9; 32],
        cursor: Cursor::default(),
    };
    put(base, vec![], vec![e(5)], ck(&later)).await.unwrap();
    // a commit on a revision another one replaced publishes nothing
    let refused = put(base, vec![], vec![], ck(&mark))
        .await
        .expect_err("a commit on a replaced revision");
    assert_eq!(refused.code(), SdkError::StoreConflict.code());
    assert_eq!(
        checkpoint(&s, seed, &scope, TIER).await.unwrap().0,
        Some(ck(&later)),
        "the discarded one dropped"
    );
    assert_eq!(
        names(&s, seed, &scope).await.unwrap(),
        vec![e(4)],
        "what was read past it dropped"
    );
}

/// ZAP-0078 "Behind" (re-review S2): a read whose final block lies below the checkpoint's is that node's failed read: no
/// page is returned from 0, so nothing is discarded on its word. The controls: the checkpoint's own final block, and one
/// of its number with another hash, which discards it.
#[tokio::test(flavor = "multi_thread")]
async fn final_block_below_the_checkpoint_is_a_failed_read() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "full", None).await;
    let mark = mark_of(&final_resume(&s, "local", &token, None).await.unwrap());
    c.lock().unwrap().finalized = FINAL - 2;
    let e = final_resume(&s, "local", &token, Some(&mark))
        .await
        .expect_err("a final block below the checkpoint's");
    assert!(failed_read(&e, scaas_rpc::FailureKind::BehindHead), "{e:?}");
    c.lock().unwrap().finalized = FINAL;
    assert!(
        final_resume(&s, "local", &token, Some(&mark))
            .await
            .unwrap()
            .resumed
    );
    reorganise(&c, mark.number);
    advance(&c, 1);
    assert!(
        !final_resume(&s, "local", &token, Some(&mark))
            .await
            .unwrap()
            .resumed
    );
}

/// ZAP-0078 "The leaf pages and the spend pages below the checkpoint are kept": whole over several items, read back only
/// when the items hold exactly the counts asked and each item's content is its name's; one record short, one item
/// missing or one changed: none.
#[tokio::test(flavor = "multi_thread")]
async fn kept_pages_are_whole_or_none() {
    let s = sdk_on(MemoryStore::new()).await;
    let scope = Scope::Ua { ua: [8; 32] };
    let w = |a: u8, i: u64| {
        let mut w = [a; 32];
        w[24..].copy_from_slice(&i.to_be_bytes());
        w
    };
    let leaves: Vec<W> = (0..5_000).map(|i| w(1, i)).collect();
    let spends: Vec<[W; 3]> = (0..4_100).map(|i| [w(2, i), w(3, i), w(4, i)]).collect();
    let deposits: Vec<[W; 4]> = (0..4_097)
        .map(|i| [w(5, i), w(6, i), w(7, i), w(8, i)])
        .collect();
    let mut all: Vec<Name> = vec![];
    let mut kept = Kept::default();
    // three scans' pages: the short last item written again longer, the full ones left
    for (l, sp, d) in [
        (0..10, 0..0, 0..1),
        (10..4_097, 0..4_096, 1..1),
        (4_097..5_000, 4_096..4_100, 1..4_097),
    ] {
        let (staged, removed) = kept.extend(&leaves[l], &spends[sp], &deposits[d], &all);
        for (n, t) in &staged {
            put(&s, "main", &scope, n, t).await.unwrap();
        }
        for n in &removed {
            remove(&s, "main", &scope, n).await.unwrap();
        }
        all = names(&s, "main", &scope).await.unwrap();
    }
    assert_eq!(all.len(), 6, "{all:?}");
    let read = |all: Vec<Name>, n: u64, m: u64, d: u64| {
        let s = s.clone();
        async move {
            kept_pages(&s, "main", &scope, &all, [n, m, d])
                .await
                .unwrap()
        }
    };
    let got = read(all.clone(), 5_000, 4_100, 4_097).await;
    assert_eq!(
        got,
        Some(Kept {
            leaves,
            spends,
            deposits
        })
    );
    for (n, m, d) in [
        (4_999, 4_100, 4_097),
        (5_001, 4_100, 4_097),
        (5_000, 4_099, 4_097),
        (5_000, 4_101, 4_097),
        (5_000, 4_100, 4_096),
        (5_000, 4_100, 4_098),
    ] {
        assert_eq!(read(all.clone(), n, m, d).await, None, "{n} {m} {d}");
    }
    for i in 0..all.len() {
        let mut short = all.clone();
        short.remove(i);
        assert_eq!(
            read(short, 5_000, 4_100, 4_097).await,
            None,
            "item {i} missing"
        );
    }
    let (n, t) = pages_item(List::Leaves.of(), 4_096, &[[5; 32]; 904]);
    assert!(!all.contains(&n));
    put(&s, "main", &scope, &all[1], &t).await.unwrap();
    assert_eq!(
        read(all, 5_000, 4_100, 4_097).await,
        None,
        "an item changed"
    );
}

/// ZAP-0078's `linesDigest` as a known answer over two fixed pairs (`u64be(2)`, then each record's and each entry's
/// keccak256; computed apart, by the reference in the comment); a third record changes it, and so does their order.
#[test]
fn lines_digest_known_answer() {
    let d = |v: &[(&'static str, &'static str)]| lines_digest(v.iter().copied());
    // clientkeys' noble keccak256 over the same bytes
    let two = d(&[("record-a", "entry-a"), ("record-b", "entry-b")]);
    assert_eq!(
        two,
        "0xad11643cdaf5217b500542fa32437446ef7c24851102b0303aa3d536a26ce211"
    );
    assert_eq!(
        d(&[]),
        "0x011b4d03dd8c01f1049143cf9c4c817e4b167f1d1b83e5c6f0f10d89ba1e7bce"
    );
    let three = d(&[
        ("record-a", "entry-a"),
        ("record-b", "entry-b"),
        ("record-c", "entry-c"),
    ]);
    assert_ne!(three, two);
    assert_ne!(d(&[("record-b", "entry-b"), ("record-a", "entry-a")]), two);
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
    let p = final_resume(&s, "local", &token, None).await.unwrap();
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
            base: 0,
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
    let r = final_resume(&s, "local", &token, Some(&mark))
        .await
        .unwrap();
    assert!(!r.resumed);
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
    let r = final_resume(&s, "local", &token, Some(&mark))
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
    let (_, base) = checkpoint(&s, &set, &scope, TIER).await.unwrap();
    commit(
        &s,
        &set,
        &scope,
        Commit {
            tier: TIER,
            base,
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
pub(crate) enum Fault {
    /// the `n`-th entry item written fails (nothing written)
    Entry(usize),
    /// the scope's index (the checkpoint's publication) fails, nothing written
    Publish,
    /// a deletion fails
    Delete,
}

type OnGet = Box<dyn Fn(&str) + Send>;

/// A store over `inner` that fails one write as [`Fault`] says, once, and counts the publications that landed; with
/// `on_publish`, that runs once just before the next publication's write; with `on_get`, that is told each item read.
pub(crate) struct Faulty {
    inner: Arc<dyn SecureStore>,
    fault: Mutex<Option<Fault>>,
    entries: AtomicUsize,
    published: AtomicUsize,
    on_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub(crate) on_get: Mutex<Option<OnGet>>,
}

impl Faulty {
    pub(crate) fn over(inner: Arc<dyn SecureStore>) -> Arc<Faulty> {
        Arc::new(Faulty {
            inner,
            fault: Mutex::default(),
            entries: AtomicUsize::default(),
            published: AtomicUsize::default(),
            on_publish: Mutex::default(),
            on_get: Mutex::default(),
        })
    }
    pub(crate) fn arm(&self, f: Fault) {
        self.entries.store(0, Ordering::SeqCst);
        *self.fault.lock().unwrap() = Some(f);
    }
}

#[async_trait::async_trait]
impl SecureStore for Faulty {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        if let Some(f) = &*self.on_get.lock().unwrap() {
            f(&name);
        }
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
        if is_item(&name) {
            let n = self.entries.fetch_add(1, Ordering::SeqCst) + 1;
            if fault == Some(Fault::Entry(n)) {
                *self.fault.lock().unwrap() = None;
                return Err(StoreError::Io);
            }
        }
        if is_index(&name) {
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
        if *self.fault.lock().unwrap() == Some(Fault::Delete) {
            *self.fault.lock().unwrap() = None;
            return Err(StoreError::Io);
        }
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
    let ev = [(n, crate::text::hex(&[n as u8; 32]))].into();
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

/// What a scope holds: its checkpoint (with coverage and evidence) and its names.
async fn held(s: &Sdk, scope: &Scope) -> (Option<Checkpoint>, Vec<Name>) {
    (
        checkpoint(s, "main", scope, TIER).await.unwrap().0,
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
    let (h, base) = checkpoint(s, "main", scope, TIER).await?;
    if h.as_ref() == Some(&next) {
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
    assert_eq!(h.as_ref(), Some(&ck(2)));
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
        *fs.sync_fails_after.lock().unwrap() = Some(shelf(&s, "main", &scope).await.index);
        let staged = entries(1, 3);
        let e = scan_commit(&s, &scope, &staged, ck(2)).await.unwrap_err();
        assert_eq!(e.code(), io(StoreError::Io).code());
        let published = f.published.load(Ordering::SeqCst);
        let s = if same { s } else { sdk_on(f.clone()).await };
        let (h, n) = held(&s, &scope).await;
        assert_eq!(
            h.as_ref(),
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
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_survives_profile_failure() {
    use scaas_profile::{Core, CoreOpen, Head, PoolTree, ProfilePart};
    let user_profile = |tag: &str| {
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
    // the same user profile opened again (its open-time anchor rule run)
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
        let (dir, core, part) = user_profile(&format!("seed-{same}"));
        let scope = Scope::Ua { ua: [5; 32] };
        let seeded = entries(0, 65_536);
        let f = Faulty::over(part);
        let s = sdk_on(f.clone()).await;
        let item = |n: &Name| match n {
            Name::Entry { position, .. } => format!("{position:032x}"),
            _ => unreachable!(),
        };
        let mut items: Vec<(String, Vec<u8>)> = seeded
            .iter()
            .map(|(n, v)| {
                let it = Item {
                    rev: 1,
                    v: v.clone(),
                };
                (item(n), serde_json::to_vec(&it).unwrap())
            })
            .collect();
        let at = shelf(&s, "main", &scope).await;
        let ix = super::by_id::edited(&at, |ix| {
            let name = |(n, _): &(Name, String)| (n.text().unwrap(), item(n));
            ix.names = seeded.iter().map(name).collect();
            let c = serde_json::to_string(&ck(1)).unwrap();
            ix.ckpts.insert(TIER.into(), c);
        });
        items.extend(ix.await);
        core.pool_seed(PoolTree::Zether, &items, &[]).unwrap();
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
        assert_eq!((h.as_ref(), n.len()), (Some(&ck(2)), 65_538));
        std::fs::remove_dir_all(&dir).ok();
        // the publication fails
        let (dir, _core, part) = user_profile(&format!("pub-{same}"));
        before_publication(part, Fault::Publish, &entries(1, 3), same).await;
        std::fs::remove_dir_all(&dir).ok();
        // the anchor write after the manifest's publication fails
        let (dir, core, part) = user_profile(&format!("anchor-{same}"));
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
            held(&s, &scope).await.0.as_ref(),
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

/// ARCH-POS-0031 "Storage failure": a scan that keeps a held name again (a line's record) leaves the earlier bytes in force
/// when its item or its publication fails, and when another scan published first, which writes nothing; the items it had
/// written go. The control: the publication puts the new bytes in place, the old item gone.
#[tokio::test(flavor = "multi_thread")]
async fn replaced_item_stands_until_the_publication() {
    let line = Name::Record {
        kind: 8,
        key: "line-0".into(),
    };
    let e = &entries(0, 1)[0].0;
    let one = |t: &str| {
        vec![
            (line.clone(), format!("line {t}")),
            (e.clone(), format!("entry {t}")),
        ]
    };
    for fault in [Some(Fault::Entry(1)), Some(Fault::Publish), None] {
        let f = Faulty::over(MemoryStore::new());
        let s = sdk_on(f.clone()).await;
        let scope = Scope::Ua { ua: [8; 32] };
        scan_commit(&s, &scope, &one("a"), ck(1)).await.unwrap();
        let (_, base) = checkpoint(&s, "main", &scope, TIER).await.unwrap();
        let at = shelf(&s, "main", &scope).await;
        let items = || async { stored(&at).await.unwrap().items };
        let before = items().await;
        let texts = || async {
            let l = get(&s, "main", &scope, &line).await.unwrap();
            (l, get(&s, "main", &scope, e).await.unwrap())
        };
        let was = texts().await;
        let commit_on = |base, t: &str| {
            let (staged, s) = (one(t), s.clone());
            async move {
                let c = Commit {
                    tier: TIER,
                    base,
                    staged: &staged,
                    removed: &[],
                    next: ck(2),
                };
                commit(&s, "main", &scope, c).await
            }
        };
        if let Some(fault) = fault {
            f.arm(fault);
            assert_eq!(
                commit_on(base, "b").await.unwrap_err().code(),
                io(StoreError::Io).code()
            );
            assert_eq!(texts().await, was, "{fault:?}: the earlier bytes");
            assert_eq!(items().await, before);
            continue;
        }
        commit_on(base, "b").await.unwrap();
        assert_eq!(
            texts().await,
            (Some("line b".into()), Some("entry b".into()))
        );
        for i in before.values() {
            assert!(
                f.get(i.clone(), String::new()).await.unwrap().is_none(),
                "the old item"
            );
        }
        // a scan that began on the replaced revision
        f.entries.store(0, Ordering::SeqCst);
        assert_eq!(
            commit_on(base, "c").await.unwrap_err().code(),
            "StoreConflict"
        );
        assert_eq!(
            texts().await,
            (Some("line b".into()), Some("entry b".into())),
            "the winner's"
        );
        assert_eq!(f.entries.load(Ordering::SeqCst), 0, "a loser wrote");
    }
}

/// ARCH-POS-0031 "Storage failure": once the names are published, a replaced item whose deletion fails takes nothing back:
/// the scan is done, and its caller tells its events.
#[tokio::test(flavor = "multi_thread")]
async fn failed_deletion_after_publication_is_no_failure() {
    let f = Faulty::over(MemoryStore::new());
    let s = sdk_on(f.clone()).await;
    let scope = Scope::Ua { ua: [4; 32] };
    prior(&s, &scope).await;
    f.arm(Fault::Delete);
    let again = vec![(entries(0, 1)[0].0.clone(), "another".to_owned())];
    scan_commit(&s, &scope, &again, ck(2)).await.unwrap();
    assert!(f.fault.lock().unwrap().is_none(), "a deletion failed");
    assert_eq!(held(&s, &scope).await.0, Some(ck(2)));
}

/// ZAP-0078: a request issued while a scan reads is kept and costs the scan nothing; an item a scan writes, replaced or
/// removed since, refuses its commit.
#[tokio::test(flavor = "multi_thread")]
async fn request_issued_during_a_scan_keeps_both() {
    use crate::confidential::pool_store::by_id::{get, put, remove};
    let issued = Name::Record {
        kind: 3,
        key: "issued-1".into(),
    };
    let line = Name::Record {
        kind: 8,
        key: "line-0".into(),
    };
    let entry = entries(0, 1)[0].0.clone();
    let scope = Scope::Ua { ua: [4; 32] };
    for (name, removed, want) in [
        (&issued, false, "Ok"),
        (&issued, true, "Ok"),
        (&line, false, "StoreConflict"),
        (&entry, false, "StoreConflict"),
        (&entry, true, "StoreConflict"),
    ] {
        let s = sdk_on(MemoryStore::new()).await;
        prior(&s, &scope).await;
        if removed {
            put(&s, "main", &scope, name, "was").await.unwrap();
        }
        let (_, base) = checkpoint(&s, "main", &scope, TIER).await.unwrap();
        match removed {
            true => remove(&s, "main", &scope, name).await.unwrap(),
            false => put(&s, "main", &scope, name, "now").await.unwrap(),
        }
        let staged = entries(5, 1);
        let c = Commit {
            tier: TIER,
            base,
            staged: &staged,
            removed: &[],
            next: ck(2),
        };
        let r = commit(&s, "main", &scope, c).await;
        assert_eq!(r.map_or_else(|e| e.code(), |_| "Ok"), want, "{name:?}");
        let now = get(&s, "main", &scope, name).await.unwrap();
        assert_eq!(now.is_none(), removed, "{name:?}");
    }
}
