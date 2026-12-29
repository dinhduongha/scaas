// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 7: `zether_anon_scan` and `zether_anon_notes` over the fake chain of Task 4's tests loaded
//! with `state.json`'s histories (ZAP-0056, ZAP-0078). UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::confidential::pool_read::tests::fake_chain::Fake;
use crate::confidential::pool_read::tests::{
    chain_derived, failed_read, forget, get as get_word, history, keyed, log, one, pin_row,
    pool_fake, positions, publish, put as put_word, register, sdk_over, sdk_with, set_words,
    token_slots, trace, FINAL,
};
use crate::confidential::pool_scan::{Scanned, ADVANCES};
use crate::confidential::pool_store::by_id::{
    get, is_index, is_item, kept_pages, names, session, shelf,
};
use crate::confidential::pool_store::ckpt_tests::{advance, reorganise, Faulty};
use crate::vault::{ImportWords, Unlock};
use scaas_rpc::FailureKind;
use scaas_ua::wallet::SecretBytes;
use std::sync::Arc;
use zeroize::Zeroizing;

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// `bip39_test`'s wallet (`ua/keys.json`), whose BIP-39 passphrase makes it a hidden set of its seed (CLI-SDK-0004).
const SPEND: &str = "spend";

async fn bip39_set(s: &Arc<Sdk>) -> String {
    // a `vectors` build makes no key handle before the test marker is taken
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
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
    s.vault()
        .open_hidden(
            seed,
            Unlock::Passphrase(sec(pass)),
            sec(m["passphrase"].as_str().unwrap()),
        )
        .await
        .unwrap()
        .id
}

/// The fixture's `bip39_test` UA with notes in page set `set` of `h`, and those notes.
fn expected(h: &Value, set: &str) -> (String, Vec<Value>) {
    let s = h["pageSets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == set)
        .unwrap();
    let e = s["expect"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["seed"] == "bip39_test" && !e["notes"].as_array().unwrap().is_empty())
        .unwrap();
    (
        e["ua"].as_str().unwrap().to_owned(),
        e["notes"].as_array().unwrap().clone(),
    )
}

fn req(set: &str, ua: &str, token: &str) -> ZetherAnonScanRequest {
    ZetherAnonScanRequest {
        seed: set.into(),
        ua: ua.into(),
        chain: "local".into(),
        token: token.into(),
        account: None,
        table_bits: None,
        bound_bits: None,
        asp: None,
    }
}

/// `r`'s UA has published its wallet's own keys of `versions`, and none other.
fn published(s: &Sdk, c: &Fake, r: &ZetherAnonScanRequest, versions: &[u64]) {
    let (scope, ua, token) = scope_of(s, r).unwrap();
    let Scope::Pool { chain_uid, .. } = scope else {
        unreachable!()
    };
    let h = spend(s, &r.seed, ua, chain_uid, token).unwrap().1;
    let own = |v: &u64| (*v, h.kem_pk_hash(*v).unwrap());
    publish(c, &ua, &versions.iter().map(own).collect::<Vec<_>>());
}

/// The received notes' `(root, value, kem version)`, in root order.
fn received(n: &ZetherAnonNotes) -> Vec<(u64, ZetherAnonAmount, Option<u64>)> {
    n.notes
        .iter()
        .filter(|x| x.kem_version.is_some())
        .map(|x| (x.root, x.value.clone(), x.kem_version))
        .collect()
}

fn value(v: u64) -> ZetherAnonAmount {
    ZetherAnonAmount::Value {
        amount: v.to_string(),
    }
}

/// The delivery pointers' code reads of the fake's log: a delivery opened again reads its code again.
fn code_reads(c: &Fake, token: &str) -> usize {
    log(c)
        .iter()
        .filter(|r| r["method"] == "eth_getCode")
        .filter(|r| r["params"][0].as_str().unwrap().to_ascii_lowercase() != token)
        .count()
}

/// ZAP-0078 "Kept", ZAP-0056: a fresh wallet's scan recovers the notes delivered to it (each received note at its root
/// with its value and payment KEM version, as `poolScan`'s fixture expects); `zether_anon_notes` answers the same from
/// the sealed store and sends nothing; a second scan over unchanged pages reads no leaf, no delivery record and no
/// pointed-to code again (no repeat decapsulation) and answers the same notes.
#[tokio::test(flavor = "multi_thread")]
async fn scan_recovers_the_fixture_notes() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    let set = bip39_set(&s).await;
    let (ua, want) = expected(h, "final");
    let r = req(&set, &ua, &token);
    published(&s, &c, &r, &[1]);
    let got = scan(&s, &r).await.unwrap();
    assert_eq!(got.block, Some(FINAL));
    let want: Vec<_> = want
        .iter()
        .map(|n| {
            (
                n["position"].as_u64().unwrap(),
                value(n["v"].as_u64().unwrap()),
                n["kemVersion"].as_u64(),
            )
        })
        .collect();
    assert_eq!(received(&got), want, "{got:?}");
    // the stored notes, nothing read
    forget(&c);
    assert_eq!(notes(&s, &r).await.unwrap(), got);
    assert!(log(&c).is_empty(), "zether_anon_notes sent {:?}", log(&c));
    // unchanged pages: nothing read past the checkpoint, the same notes
    let again = scan(&s, &r).await.unwrap();
    assert_eq!(again, got);
    assert_eq!(code_reads(&c, &token), 0, "a delivery's code read again");
    let leaves = (0..16u64)
        .map(|i| crate::text::hex(&keyed("leaves[U]", &crate::confidential::words::be(i))))
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        token_slots(&c, &token).0.is_disjoint(&leaves),
        "a leaf read again"
    );
}

/// A wallet of `bip39_test` over the fake holding page set `at` of history `h`.
struct W1 {
    s: Arc<Sdk>,
    c: Fake,
    set: String,
    r: ZetherAnonScanRequest,
    h: &'static Value,
}

impl W1 {
    async fn over(name: &str, at: &str) -> W1 {
        let h = history(name);
        let (s, c, token) = one(h, at, None).await;
        let set = bip39_set(&s).await;
        let (ua, _) = expected(history("lineage_bundle"), "final");
        let r = req(&set, &ua, &token);
        published(&s, &c, &r, &[1]);
        W1 { s, c, set, r, h }
    }
    /// The same for `pq_kat` on its main set, with its Zether account `account`.
    async fn pq_kat(name: &str, at: &str, account: Option<u32>) -> W1 {
        W1::pq_kat_in(crate::vault::store::MemoryStore::new(), name, at, account).await
    }
    /// The same with its items in `store`.
    async fn pq_kat_in(
        store: Arc<dyn crate::vault::store::SecureStore>,
        name: &str,
        at: &str,
        account: Option<u32>,
    ) -> W1 {
        // a `vectors` build makes no key handle before the test marker is taken
        #[cfg(feature = "vectors")]
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let h = history(name);
        let (c, token) = pool_fake(h, at, None).await;
        let url = crate::confidential::pool_read::tests::fake_chain::serve(c.clone()).await;
        let (class, policy) = (scaas_rpc::Class::Named, scaas_rpc::Policy::Failover);
        let uid = h["chainUid"].as_str().unwrap();
        let s = sdk_with(store, &[&url], class, policy, uid).await;
        let keys = crate::confidential::pool::rows_tests::load("ua/keys.json");
        let all = keys["mnemonics"].as_array().unwrap();
        let m = all.iter().find(|m| m["id"] == "pq_kat").unwrap();
        let import = ImportWords {
            label: "main".into(),
            words: sec(m["words"].as_str().unwrap()),
            vault_passphrase: sec("river-otter-7 ünï"),
        };
        let set = s.vault().import_words(import).await.unwrap().id;
        let k = crate::confidential::pool::open_set(&s, &set)
            .unwrap()
            .wallet
            .zether_key(crate::confidential::COIN_EVM, 0, USE_CONF)
            .unwrap();
        let mut r = req(&set, &crate::text::hex(&k.ua()), &token);
        r.account = account;
        if account.is_some() {
            (r.table_bits, r.bound_bits) = (Some(18), Some(20));
        }
        published(&s, &c, &r, &[1]);
        W1 { s, c, set, r, h }
    }
    async fn scan(&self) -> ZetherAnonNotes {
        scan(&self.s, &self.r).await.unwrap()
    }
    /// the pool moved on by two blocks, now holding page set `at`
    fn moves_to(&self, at: &str) {
        set_words(&self.c, self.h, at);
        let past = self.c.lock().unwrap().finalized - FINAL;
        advance(&self.c, past + 2);
    }
    fn scope(&self) -> Scope {
        scope_of(&self.s, &self.r).unwrap().0
    }
    fn spend(&self) -> scaas_ua::wallet::ZetherPoolSpend {
        let (scope, ua, token) = scope_of(&self.s, &self.r).unwrap();
        let Scope::Pool { chain_uid, .. } = scope else {
            unreachable!()
        };
        spend(&self.s, &self.set, ua, chain_uid, token).unwrap().1
    }
    /// the store's items, by name
    fn items(&self) -> std::collections::BTreeMap<String, String> {
        session(&self.s, &self.set, |m| m.clone())
    }
    fn put_back(&self, items: std::collections::BTreeMap<String, String>) {
        session(&self.s, &self.set, |m| *m = items)
    }
    async fn ckpt(&self) -> (Checkpoint, u64) {
        let (set, h, _) = super::own(&self.s, &self.r).unwrap();
        let on = spending(&self.s, &self.r, &set, &h, None).unwrap();
        let of = stored(&on.at).await.unwrap();
        (
            checkpoint(&on, &of)
                .unwrap()
                .expect("a checkpoint that opens"),
            of.base,
        )
    }
    /// `staged` and `removed` committed with `next` as the handle seals it, over the names it then holds
    async fn publish(&self, staged: &[(Name, String)], removed: &[Name], next: Checkpoint) {
        let (set, h, _) = super::own(&self.s, &self.r).unwrap();
        let on = spending(&self.s, &self.r, &set, &h, None).unwrap();
        let of = stored(&on.at).await.unwrap();
        let next = Checkpoint {
            names_digest: of
                .digest(staged.iter().map(|(n, _)| n), removed.iter())
                .unwrap(),
            ..next
        };
        let c = Commit {
            tier: SPEND,
            base: of.base,
            staged,
            removed,
            next: &seal(&h, CKPT_RECORD, &next).unwrap(),
        };
        commit(&on.at, c).await.unwrap();
    }
    async fn state(&self) -> State {
        let all = self.names().await;
        self.load(&all).await.unwrap().unwrap()
    }
    async fn load(&self, all: &BTreeSet<Name>) -> Result<Option<State>, SdkError> {
        let (set, h, _) = super::own(&self.s, &self.r)?;
        let on = spending(&self.s, &self.r, &set, &h, None)?;
        let of = stored(&on.at).await?;
        State::load(&on, &of, all).await
    }
    async fn names(&self) -> BTreeSet<Name> {
        names(&self.s, &self.set, &self.scope())
            .await
            .unwrap()
            .into_iter()
            .collect()
    }
    /// `st`'s lines and items in place of the stored ones, with the digest a commit of them writes
    async fn commit(&self, st: State) {
        let (c, _) = self.ckpt().await;
        let sealed: Vec<(Name, String)> = st
            .lines
            .iter()
            .flat_map(|(root, l)| seal_line(&self.spend(), Tier::Spend, *root, l, None).unwrap())
            .collect();
        let mut st = st;
        for (n, t) in sealed {
            st.write(n, t);
        }
        let staged: Vec<(Name, String)> = st
            .written
            .iter()
            .map(|n| (n.clone(), st.texts[n].clone()))
            .collect();
        let removed: Vec<Name> = st.gone.iter().cloned().collect();
        let next = Checkpoint {
            lines_digest: st.digest().unwrap(),
            ..c
        };
        self.publish(&staged, &removed, next).await;
    }
    /// every line and entry dropped, the checkpoint and the kept pages left: a reader of the same UA that holds nothing
    async fn holds_nothing(&self) {
        let mut st = self.state().await;
        for root in st.lines.keys().copied().collect::<Vec<_>>() {
            st.end_line(root);
        }
        for n in self.names().await {
            if matches!(n, Name::Entry { .. }) {
                st.remove(n);
            }
        }
        self.commit(st).await;
    }
    /// what a scan sends, in order
    async fn trace(&self) -> Vec<Value> {
        forget(&self.c);
        scan(&self.s, &self.r).await.unwrap();
        trace(&self.c)
    }
    /// whether the last scan read `label` at position `i`
    fn read(&self, label: &str, i: u64) -> bool {
        let slot = keyed(label, &crate::confidential::words::be(i));
        token_slots(&self.c, &self.r.token.to_ascii_lowercase())
            .0
            .contains(&crate::text::hex(&slot))
    }
}

async fn fresh(name: &str, at: &str) -> Vec<ZetherAnonNote> {
    W1::over(name, at).await.scan().await.notes
}

fn waiting(n: &ZetherAnonNotes) -> Vec<u64> {
    n.notes
        .iter()
        .filter(|x| x.state == ZetherAnonNoteState::Waiting)
        .map(|x| x.root)
        .collect()
}

/// ZAP-0056 "Checkpoints", ZAP-0053 (2), ZAP-0078's Change of 2026-12-22: scans from the checkpoint as the pool moves on
/// answer what a fresh wallet's single scan of the last pages answers, under `LINEAGE` and `CREATOR` (the deliveries
/// around a change among the evidence): a line spent several times between two scans followed through each spend, no leaf
/// and no delivery's code below the checkpoint read again.
#[tokio::test(flavor = "multi_thread")]
async fn scan_follows_lines_across_scans() {
    for (name, sets) in [
        ("import_lines", &["unspent", "full"][..]),
        (
            "import_lines",
            &["unspent", "importedAbsent", "lastAbsent", "full"][..],
        ),
        ("creator_lines", &["run1", "run2", "full"][..]),
        ("creator_lines", &["run1", "full"][..]),
    ] {
        let w = W1::over(name, sets[0]).await;
        let first = w.scan().await;
        let mut later = first.clone();
        for at in &sets[1..] {
            w.moves_to(at);
            let (c, _) = w.ckpt().await;
            forget(&w.c);
            later = w.scan().await;
            assert!(
                !w.read("leaves[U]", c.next - 1),
                "{name}: a leaf read again"
            );
            assert!(w.read("leaves[U]", c.next), "{name}: the control");
            assert!(!w.read("deliveries[U].leafIndex", 0), "{name}");
            assert_eq!(later.notes, fresh(name, at).await, "{name} at {at}");
            assert_eq!(notes(&w.s, &w.r).await.unwrap(), later);
        }
        assert_ne!(later.notes, first.notes, "{name}: the pool moved on");
        let st = w.state().await;
        let twice = st
            .lines
            .values()
            .filter(|l| fld(&l.line, "spends").as_array().unwrap().len() > 1);
        assert!(twice.count() > 0, "{name}: a line spent twice");
        // each spend with its ordinal in the spend pages
        for l in st.lines.values() {
            for s in fld(&l.line, "spends").as_array().unwrap() {
                let i = s["ordinal"].as_u64().unwrap();
                let slot = keyed("spends[U]", &crate::confidential::words::be(i));
                let nf = get_word(&w.c, &w.r.token, &slot);
                assert_eq!(s["nf"], crate::text::hex(&nf));
            }
        }
    }
}

/// The same for a wallet with its Zether account (`pq_kat`, on its main set over the plain store): a's own self-deposit
/// above the device's bound, a line of unknown value, spent twice between the scans and in further ones.
#[tokio::test(flavor = "multi_thread")]
async fn lines_of_unknown_value_followed_across_scans() {
    for (name, sets) in [
        (
            "import_lines",
            &["unspent", "importedAbsent", "lastAbsent", "full"][..],
        ),
        ("creator_lines", &["run1", "run2", "full"][..]),
    ] {
        let w = W1::pq_kat(name, sets[0], Some(0)).await;
        w.scan().await;
        let mut above = 0;
        for at in &sets[1..] {
            w.moves_to(at);
            forget(&w.c);
            let got = w.scan().await;
            assert!(!w.read("leaves[U]", 0), "{name} {at}: reread");
            let want = W1::pq_kat(name, at, Some(0)).await.scan().await;
            assert_eq!(got.notes, want.notes, "{name} {at}");
            above = got
                .notes
                .iter()
                .filter(|n| n.value == ZetherAnonAmount::AboveBound)
                .count();
        }
        assert!(above > 0, "{name}: a line of unknown value");
    }
}

/// Owner 2026-12-22: a discarded checkpoint rereads every list from position 0, under each delivery mode, by a wallet with
/// lines (one advanced past the discarded block) and by one with none: the same requests in the same order, the notes a
/// fresh wallet's on the canonical branch. The control: a canonical checkpoint is scanned from its own position.
#[tokio::test(flavor = "multi_thread")]
async fn discarded_checkpoint_rereads_from_zero_with_or_without_lines() {
    for (name, was, now) in [
        ("import_lines", "full", "lastAbsent"),
        ("import_lines", "full", "importedAbsent"),
        ("creator_lines", "full", "run2"),
    ] {
        let mut traces = vec![];
        for lines in [true, false] {
            let w = W1::over(name, was).await;
            w.scan().await;
            if !lines {
                w.holds_nothing().await;
            }
            let (c, _) = w.ckpt().await;
            advance(&w.c, 2);
            w.trace().await;
            assert!(!w.read("leaves[U]", 0), "the control: from its position");
            // the block the second scan's checkpoint was read at, reorganised away
            let (c2, _) = w.ckpt().await;
            assert_eq!(c2.number, c.number + 2);
            reorganise(&w.c, c2.number);
            w.moves_to(now);
            traces.push(w.trace().await);
            for l in ["leaves[U]", "spends[U]", "deliveries[U].leafIndex"] {
                assert!(w.read(l, 0), "{name}: {l} from 0");
            }
            let got = notes(&w.s, &w.r).await.unwrap().notes;
            assert_eq!(got, fresh(name, now).await, "{name}, lines {lines}");
        }
        assert_eq!(traces[0], traces[1], "{name}: the lines changed the reads");
    }
}

/// ZAP-0078 "A record behind its checkpoint" (`linesDigest`): the line records and entries of the scan before put back
/// under the newer checkpoint: nothing is shown from them, the scan rereads from 0 and shows each note as a fresh wallet
/// does (red without the digest: the spent notes shown live). The control: the untouched store, no reread.
#[tokio::test(flavor = "multi_thread")]
async fn scan_rereads_when_a_line_record_is_behind_its_checkpoint() {
    let w = W1::over("import_lines", "unspent").await;
    w.scan().await;
    let old = w.items();
    w.moves_to("full");
    let done = w.scan().await;
    let (good, want) = (w.items(), fresh("import_lines", "full").await);
    assert_eq!(done.notes, want);
    advance(&w.c, 4);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(!w.read("spends[U]", 0), "the control: no reread");
    // the earlier pairs, each genuine, beside the newer index
    let mut mixed = good.clone();
    let line = |k: &str| k.contains(".r.8.line-") || k.contains(".e.");
    mixed.extend(old.into_iter().filter(|(k, _)| line(k)));
    w.put_back(mixed);
    forget(&w.c);
    let shown = notes(&w.s, &w.r).await.unwrap();
    assert!(shown.notes.is_empty() && shown.block.is_none(), "{shown:?}");
    assert_eq!(w.scan().await.notes, want, "each note its state");
    assert!(w.read("leaves[U]", 0) && w.read("spends[U]", 0), "reread");
}

/// ARCH-POS-0031 "the sealed checkpoint": the store holds none of it in clear, and one changed, put in clear, or beside names
/// it was not kept with (a mark, pages dropped) is a discarded one: nothing shown, the next scan reads from 0 and shows each
/// note as before. The control: the untouched store reads nothing below its checkpoint.
#[tokio::test(flavor = "multi_thread")]
async fn edited_checkpoint_is_discarded() {
    let w = W1::over("import_lines", "full").await;
    let want = w.scan().await.notes;
    let good = w.items();
    let (c, _) = w.ckpt().await;
    let index = good.keys().find(|k| k.ends_with("index")).unwrap().clone();
    let prefix = index.trim_end_matches("index").to_owned();
    let clear = serde_json::to_string(&c).unwrap();
    for word in ["coverage", "frontier", &c.lines_digest] {
        assert!(
            clear.contains(word) && !good[&index].contains(word),
            "{word}"
        );
    }
    let edited = |f: &dyn Fn(&str) -> String| {
        let mut ix: Value = serde_json::from_str(&good[&index]).unwrap();
        let t = ix["ckpts"][SPEND].as_str().unwrap().to_owned();
        ix["ckpts"][SPEND] = json!(f(&t));
        (index.clone(), Some(ix.to_string()))
    };
    let changed = |t: &str| {
        let at = t.find("ct\":\"").unwrap() + 20;
        let c = if &t[at..=at] == "A" { "B" } else { "A" };
        format!("{}{c}{}", &t[..at], &t[at + 1..])
    };
    let page = good
        .keys()
        .find(|k| k.starts_with(&format!("{prefix}s.")))
        .unwrap();
    for (what, (k, to), reread) in [
        ("untouched", edited(&|t| t.to_owned()), false),
        ("changed", edited(&changed), true),
        ("in clear", edited(&|_| clear.clone()), true),
        (
            "a mark",
            (format!("{prefix}u.900.900.4"), Some("unused".into())),
            true,
        ),
        ("no spend pages", (page.clone(), None), true),
    ] {
        let mut now = good.clone();
        now.remove(&k);
        now.extend(to.map(|t| (k, t)));
        w.put_back(now);
        let shown = notes(&w.s, &w.r).await.unwrap().notes;
        assert_eq!(shown.is_empty(), reread, "{what}");
        forget(&w.c);
        assert_eq!(w.scan().await.notes, want, "{what}");
        assert_eq!(w.read("leaves[U]", 0), reread, "{what}: reread");
    }
}

/// ZAP-0078 (review S-3, owner 2026-12-25): a pool's index lost, changed or put back older on a plain store shows nothing, by
/// name; the next scan rebuilds it from the chain, every list from position 0, whatever items are still there, and reads on from
/// its own checkpoint after that. The control: the untouched index, no reread.
#[tokio::test(flavor = "multi_thread")]
async fn refused_index_is_rebuilt_from_the_chain() {
    let store = crate::vault::store::MemoryStore::new();
    let w = W1::pq_kat_in(store.clone(), "import_lines", "unspent", Some(0)).await;
    w.scan().await;
    let at = shelf(&w.s, &w.set, &w.scope()).await;
    let index = store.items().keys().find(|n| is_index(n)).cloned().unwrap();
    let older = store.items()[&index].clone();
    w.moves_to("full");
    let want = w.scan().await.notes;
    let good = store.items().clone();
    let mut changed = good[&index].clone();
    let i = changed.len() / 2;
    changed[i] = if changed[i] == b'A' { b'B' } else { b'A' };
    for (what, to) in [
        ("untouched", Some(good[&index].clone())),
        ("lost", None),
        ("changed", Some(changed)),
        ("older", Some(older)),
    ] {
        let refused = what != "untouched";
        *store.items() = good.clone();
        store.items().remove(&index);
        store.items().extend(to.map(|b| (index.clone(), b)));
        let shown = notes(&w.s, &w.r).await;
        match refused {
            true => assert_eq!(shown.unwrap_err().code(), "PoolIndexRefused", "{what}"),
            false => assert_eq!(shown.unwrap().notes, want, "{what}"),
        }
        forget(&w.c);
        assert_eq!(w.scan().await.notes, want, "{what}");
        assert_eq!(w.read("leaves[U]", 0), refused, "{what}: reread");
        assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, want, "{what}");
        // the items the refused index named are not taken up again
        let of = stored(&at).await.unwrap().items;
        let kept = of.values().filter(|i| good.contains_key(*i)).count();
        assert_eq!(kept == 0, refused, "{what}: {kept} of its items");
        forget(&w.c);
        assert_eq!(w.scan().await.notes, want, "{what}: again");
        assert!(!w.read("leaves[U]", 0), "{what}: from its checkpoint");
    }
}

/// The same for a line record or an entry deleted, and a record that does not open.
#[tokio::test(flavor = "multi_thread")]
async fn scan_rereads_when_a_line_record_is_missing() {
    let w = W1::over("import_lines", "full").await;
    let want = w.scan().await.notes;
    let good = w.items();
    let live = w.state().await;
    let (root, l) = live.lines.iter().find(|(_, l)| l.entry.is_some()).unwrap();
    let key = |n: &Name| {
        let k = match n {
            Name::Record { key, .. } => format!(".r.8.{key}"),
            Name::Entry {
                root,
                position,
                mark,
            } => format!(".e.{root}.{position}.{mark}"),
            _ => unreachable!(),
        };
        good.keys().find(|x| x.ends_with(&k)).unwrap().clone()
    };
    let (record, entry) = (
        key(&line_name(Tier::Spend, *root)),
        key(&l.entry_name(*root).unwrap()),
    );
    for (k, to) in [(&record, None), (&entry, None), (&record, Some("0x00"))] {
        let mut bad = good.clone();
        bad.remove(k);
        bad.extend(to.map(|t| (k.clone(), t.to_owned())));
        w.put_back(bad);
        assert!(notes(&w.s, &w.r).await.unwrap().notes.is_empty());
        forget(&w.c);
        assert_eq!(w.scan().await.notes, want, "{k}");
        assert!(w.read("leaves[U]", 0), "{k}: reread from 0");
    }
}

/// ZAP-0078: a store put back whole is consistent: its scan goes on from its own checkpoint, no list reread from 0, and
/// reaches a fresh wallet's notes.
#[tokio::test(flavor = "multi_thread")]
async fn whole_store_put_back_scans_on_from_its_checkpoint() {
    for (name, was, now) in [
        ("import_lines", "unspent", "full"),
        ("creator_lines", "run1", "full"),
    ] {
        let w = W1::over(name, was).await;
        w.scan().await;
        let old = w.items();
        w.moves_to(now);
        let later = w.scan().await;
        w.put_back(old);
        forget(&w.c);
        assert_eq!(w.scan().await.notes, later.notes, "{name}");
        assert!(!w.read("leaves[U]", 0), "{name}: reread");
        assert_eq!(later.notes, fresh(name, now).await);
    }
}

/// The lines of `w`'s store (its checkpoint at the last pages) with those of `from`'s taken back to their state at an
/// earlier scan and waiting from ordinal 0: what an import below the checkpoint commits (ZAP-0078: floor 0). The live
/// opening of that scan stands in for the imported one.
async fn waits_from_zero(w: &W1, from: &W1, roots: &[u64]) {
    let earlier = from.state().await;
    let mut st = w.state().await;
    for root in roots {
        let l = &earlier.lines[root];
        let n = l.entry_name(*root).unwrap();
        st.end_line(*root);
        let at = Some(0);
        st.lines.insert(*root, Line { at, ..l.clone() });
        st.write(n.clone(), earlier.texts[&n].clone());
    }
    w.commit(st).await;
}

/// The received roots of `w` held live at their root.
async fn at_roots(w: &W1) -> Vec<u64> {
    let st = w.state().await;
    let live = st
        .lines
        .iter()
        .filter(|(r, l)| l.entry.map(|e| e.0) == Some(**r));
    live.map(|(r, _)| *r).collect()
}

/// ZAP-0078 "What a match covers": a note below the checkpoint whose nullifier no scan compared is waiting, and the next
/// scan compares it from ordinal 0 through the kept pages: a spent one shown spent, never live, an unspent one live (the
/// control). No `poolSpends` and no `poolLeaves` request below the checkpoint; with the kept pages gone the scan rereads
/// from 0 (the control that the count can be non-zero). A version listed after its deliveries were passed the same.
#[tokio::test(flavor = "multi_thread")]
async fn gains_below_the_checkpoint_matched_from_kept_pages() {
    let want = fresh("import_lines", "full").await;
    let early = W1::over("import_lines", "unspent").await;
    early.scan().await;
    let roots = at_roots(&early).await;
    assert_eq!(roots.len(), 2);
    for unspent in [false, true] {
        let w = W1::over("import_lines", if unspent { "unspent" } else { "full" }).await;
        let live = w.scan().await.notes;
        waits_from_zero(&w, &early, &roots).await;
        assert_eq!(waiting(&notes(&w.s, &w.r).await.unwrap()), roots);
        advance(&w.c, 2);
        forget(&w.c);
        assert_eq!(w.scan().await.notes, live, "unspent {unspent}");
        for l in ["spends[U]", "leaves[U]", "deliveries[U].leafIndex"] {
            assert!(!w.read(l, 0), "{l} below the checkpoint read");
        }
        if unspent {
            assert!(live
                .iter()
                .any(|n| n.state == ZetherAnonNoteState::Spendable));
        }
    }
    // the kept pages gone
    let w = W1::over("import_lines", "full").await;
    w.scan().await;
    waits_from_zero(&w, &early, &roots).await;
    let mut items = w.items();
    items.retain(|k, _| !k.contains(".s.0."));
    w.put_back(items);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(w.read("spends[U]", 0) && w.read("leaves[U]", 0));
    // a version listed later
    let w = W1::over("import_lines", "full").await;
    published(&w.s, &w.c, &w.r, &[]);
    assert!(received(&w.scan().await).is_empty());
    published(&w.s, &w.c, &w.r, &[1]);
    advance(&w.c, 2);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want, "its deliveries found, spent");
    assert!(
        w.read("deliveries[U].leafIndex", 0),
        "the deliveries from 0"
    );
    assert!(!w.read("spends[U]", 0) && !w.read("leaves[U]", 0));
    advance(&w.c, 4);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(
        !w.read("deliveries[U].leafIndex", 0),
        "covered from then on"
    );
}

/// ZAP-0078 "The loop ends" and its stated limit: under `CREATOR` a note spent below the checkpoint whose change only a
/// delivery record below it settles: matched once a scan, returned with the same nullifier, shown waiting and never live;
/// the next reread from position 0 follows it. Under `LINEAGE` the same is followed at once (the test above, the control).
#[tokio::test(flavor = "multi_thread")]
async fn scan_ends_on_a_line_returned_waiting() {
    let over = |at| W1::pq_kat("creator_lines", at, Some(0));
    let want = over("full").await.scan().await.notes;
    let early = over("run1").await;
    early.scan().await;
    let w = over("full").await;
    w.scan().await;
    // the lines run1 holds live, spent on by `full`
    let (was, now) = (early.state().await, w.state().await);
    let moved = |r: &u64| {
        now.lines
            .get(r)
            .is_some_and(|l| l.entry != was.lines[r].entry)
    };
    let live = was.lines.iter().filter(|(_, l)| l.entry.is_some());
    let roots: Vec<u64> = live.map(|(r, _)| *r).filter(moved).collect();
    assert!(!roots.is_empty(), "{want:?}");
    waits_from_zero(&w, &early, &roots).await;
    for n in 1..=2 {
        advance(&w.c, 2 * n);
        forget(&w.c);
        let before = ADVANCES.with(|n| n.get());
        let got = w.scan().await;
        let made = ADVANCES.with(|n| n.get()) - before;
        let stuck = waiting(&got);
        assert!(!stuck.is_empty(), "{got:?}");
        assert!(stuck.iter().all(|r| roots.contains(r)));
        let (c, _) = w.ckpt().await;
        assert!(made as u64 <= 2 * c.spend, "{made} continuations");
        if n == 2 {
            assert_eq!(made, stuck.len(), "each matched once a scan");
        }
        assert!(!w.read("deliveries[U].leafIndex", 0));
    }
    let (c, _) = w.ckpt().await;
    reorganise(&w.c, c.number);
    w.moves_to("full");
    assert_eq!(w.scan().await.notes, want, "the reread from 0 follows it");
}

/// ZAP-0078 "What a scan may read" (ARCH-POS-0031): over stores that hold lines (live and spent in the new pages, waiting
/// from ordinal 0, a waiting line under `CREATOR`) the requests are, in order, those of a reader of the same UA and
/// checkpoint that holds nothing, and the token's slots those of the read's counts alone; a planted read of `poolSpends`
/// position 0 is seen (the control). After each scan the kept pages' counts are the checkpoint's.
#[tokio::test(flavor = "multi_thread")]
async fn scan_requests_are_a_function_of_public_inputs() {
    for (name, was, now, wait) in [
        ("import_lines", "unspent", "full", None),
        ("import_lines", "full", "full", Some("unspent")),
        ("creator_lines", "run1", "full", None),
        ("creator_lines", "full", "full", Some("run2")),
    ] {
        let mut traces = vec![];
        for holds in [true, false] {
            let w = W1::over(name, was).await;
            w.scan().await;
            match wait {
                Some(at) if holds => {
                    let early = W1::over(name, at).await;
                    early.scan().await;
                    let mut roots = at_roots(&early).await;
                    let st = w.state().await;
                    roots.retain(|r| st.lines.contains_key(r));
                    waits_from_zero(&w, &early, &roots).await;
                }
                _ if !holds => w.holds_nothing().await,
                _ => {}
            }
            w.moves_to(now);
            let (c, _) = w.ckpt().await;
            let mut t = w.trace().await;
            let n = |l: &str| (0..64).filter(|i| w.read(l, *i)).collect::<Vec<u64>>();
            let (d, _) = w.ckpt().await;
            assert_eq!(n("leaves[U]"), (c.next..d.next).collect::<Vec<_>>());
            let new: Vec<u64> = (c.spend..d.spend).collect();
            assert_eq!(n("spends[U]"), new, "the new spends alone");
            assert_eq!(
                n("deliveries[U].leafIndex"),
                (c.delivery..d.delivery).collect::<Vec<_>>()
            );
            let all: Vec<Name> = w.names().await.into_iter().collect();
            let k = kept_pages(&w.s, &w.set, &w.scope(), &all, [d.next, d.spend, d.deposit]).await;
            assert!(k.unwrap().is_some(), "the kept pages' counts");
            traces.push(t.clone());
            if !holds {
                let slot = keyed("spends[U]", &crate::confidential::words::be(0));
                t.push(json!([
                    "eth_getStorageAt",
                    [w.r.token, crate::text::hex(&slot)]
                ]));
                assert_ne!(traces[0], t, "a planted read is seen");
            }
        }
        assert_eq!(
            traces[0], traces[1],
            "{name} {wait:?}: the lines are in the reads"
        );
    }
}

/// ZAP-0078 "The kept pages are used only when their record counts equal the checkpoint's" (re-review S3): one spend record
/// short, one leaf short: the scan rereads from 0. The control: the whole set, from its checkpoint.
#[tokio::test(flavor = "multi_thread")]
async fn kept_pages_short_of_the_checkpoint_reread_from_zero() {
    let w = W1::over("import_lines", "full").await;
    let want = w.scan().await.notes;
    let (good, (c, _)) = (w.items(), w.ckpt().await);
    let all: Vec<Name> = w.names().await.into_iter().collect();
    let k = kept_pages(&w.s, &w.set, &w.scope(), &all, [c.next, c.spend, c.deposit])
        .await
        .unwrap()
        .unwrap();
    for (l, s, d) in [(0, 0, 0), (0, 1, 0), (1, 0, 0), (0, 0, 1)] {
        w.put_back(good.clone());
        let mut short = Kept::default();
        let (staged, _) = short.extend(
            &k.leaves[..k.leaves.len() - l],
            &k.spends[..k.spends.len() - s],
            &k.deposits[..k.deposits.len() - d],
            &[],
        );
        let pages = all.iter().filter(|n| matches!(n, Name::Pages { .. }));
        let removed: Vec<Name> = pages
            .filter(|n| !staged.iter().any(|(m, _)| m == *n))
            .cloned()
            .collect();
        w.publish(&staged, &removed, c.clone()).await;
        forget(&w.c);
        assert_eq!(w.scan().await.notes, want);
        assert_eq!(w.read("spends[U]", 0), l + s + d > 0, "{l} {s} {d}");
        assert_eq!(w.read("leaves[U]", 0), l + s + d > 0, "{l} {s} {d}");
    }
}

/// ZAP-0078 "A read's own pages are whole": under `CREATOR` a delivery list, a spend list or a deposit list that stops
/// below its own count is a failed read, for a wallet that holds the spent line and for one that holds none alike:
/// nothing committed; the complete read is followed (the control).
#[tokio::test(flavor = "multi_thread")]
async fn short_delivery_pages_commit_nothing_for_every_reader() {
    for lines in [true, false] {
        let w = W1::over("creator_lines", "run1").await;
        w.scan().await;
        if !lines {
            w.holds_nothing().await;
        }
        w.moves_to("full");
        let (before, zero) = (w.items(), [0; 32]);
        // the ordinals of `full`'s last records
        let done = W1::over("creator_lines", "full").await;
        done.scan().await;
        let (d, _) = done.ckpt().await;
        let (c, _) = w.ckpt().await;
        for (label, at) in [
            ("deliveries[U].leafIndex", d.delivery - 1),
            // the first new one: no record before it in this read whose leaf it could fall behind
            ("deliveries[U].leafIndex", c.delivery),
            ("spends[U]", d.spend - 1),
        ] {
            let slot = keyed(label, &crate::confidential::words::be(at));
            let word = get_word(&w.c, &w.r.token, &slot);
            assert_ne!(word, zero, "{label}");
            put_word(&w.c, &w.r.token, &slot, &zero);
            let e = scan(&w.s, &w.r).await.expect_err(label);
            assert!(
                failed_read(&e, FailureKind::AnswerMalformed),
                "{label}: {e:?}"
            );
            assert_eq!(w.items(), before, "{label}: committed, lines {lines}");
            put_word(&w.c, &w.r.token, &slot, &word);
        }
        let got = w.scan().await.notes;
        if lines {
            assert_eq!(got, fresh("creator_lines", "full").await);
        }
    }
}

/// ZAP-0078 "Behind" (re-review S2): a read whose final block is below the checkpoint's changes nothing: the store's items
/// equal, the notes shown as before. The control: the block of the checkpoint's number with another hash discards it.
#[tokio::test(flavor = "multi_thread")]
async fn read_behind_the_checkpoint_changes_nothing() {
    let w = W1::over("import_lines", "full").await;
    let shown = w.scan().await;
    let before = w.items();
    set_words(&w.c, w.h, "unspent");
    w.c.lock().unwrap().finalized = FINAL - 2;
    let e = scan(&w.s, &w.r).await.expect_err("a read behind");
    let behind = failed_read(&e, FailureKind::BehindHead);
    assert!(behind, "said to be behind: {e:?}");
    assert_eq!(w.items(), before);
    assert_eq!(notes(&w.s, &w.r).await.unwrap(), shown);
    reorganise(&w.c, FINAL);
    advance(&w.c, 1);
    assert_eq!(w.scan().await.notes, fresh("import_lines", "unspent").await);
    assert_ne!(w.items(), before);
}

/// ZAP-0078 "Not yet visible is not stale" (re-review S2): an entry with its line, waiting, at a position the read's leaf
/// count does not reach (an opening taken just after its deposit landed, then a node a little behind): handed to no call,
/// both unchanged and the note waiting; a later read past its position shows it as a fresh wallet does.
#[tokio::test(flavor = "multi_thread")]
async fn entry_above_a_lagging_reads_leaf_count_is_kept() {
    let ahead = W1::over("creator_lines", "run2").await;
    ahead.scan().await;
    let w = W1::over("creator_lines", "run1").await;
    w.scan().await;
    let (c, _) = w.ckpt().await;
    let mut roots = at_roots(&ahead).await;
    roots.retain(|r| *r >= c.next);
    assert!(!roots.is_empty());
    waits_from_zero(&w, &ahead, &roots).await;
    let kept = |w: &W1| {
        let ours = |k: &str| {
            let at = |r: &u64| k.contains(&format!(".line-{r}")) || k.contains(&format!(".e.{r}."));
            roots.iter().any(at)
        };
        let all = w.items().into_iter();
        all.filter(|(k, _)| ours(k)).collect::<Vec<_>>()
    };
    let before = kept(&w);
    assert_eq!(before.len(), 2 * roots.len());
    advance(&w.c, 2);
    assert_eq!(waiting(&w.scan().await), roots, "shown waiting");
    assert_eq!(kept(&w), before, "neither the entry nor its line changed");
    w.moves_to("run2");
    assert_eq!(w.scan().await.notes, fresh("creator_lines", "run2").await);
}

/// ZAP-0078's Change of 2026-12-27: a head past the checkpoint (kept while a lagging read did not reach it) whose position the
/// next read holds another leaf at waits, with no live value, in that scan and in the next, and nothing is read for it: no list
/// from 0; the same where a spend record of that read names the head's nullifier. The control: the leaf there as it was, the
/// line as a fresh wallet finds it.
#[tokio::test(flavor = "multi_thread")]
async fn head_contradicted_by_the_read_waits() {
    let over = |at| W1::pq_kat("creator_lines", at, Some(0));
    let ahead = over("full").await;
    ahead.scan().await;
    let st = ahead.state().await;
    // the line whose head is `full`'s last leaf, the one `replaced` holds another leaf at
    let (d, _) = ahead.ckpt().await;
    let last = |l: &Line| l.entry.is_some_and(|(at, _)| at == d.next - 1);
    let roots: Vec<u64> = st
        .lines
        .iter()
        .filter(|(_, l)| last(l))
        .map(|(r, _)| *r)
        .collect();
    assert_eq!(roots.len(), 1);
    let nf = st.lines[&roots[0]].nullifier().unwrap();
    for (at, spent) in [("replaced", false), ("replaced", true), ("full", false)] {
        let w = over("run1").await;
        w.scan().await;
        waits_from_zero(&w, &ahead, &roots).await;
        let (c, _) = w.ckpt().await;
        w.moves_to(at);
        if spent {
            // the first spend after the checkpoint made the head's
            let first = keyed("spends[U]", &crate::confidential::words::be(c.spend));
            let was = get_word(&w.c, &w.r.token, &first);
            let rec = get_word(&w.c, &w.r.token, &keyed("nullifiers[V]", &was));
            assert_ne!(rec, [0; 32]);
            put_word(&w.c, &w.r.token, &first, &nf);
            put_word(&w.c, &w.r.token, &keyed("nullifiers[V]", &nf), &rec);
        }
        for n in 1..=2 {
            forget(&w.c);
            let got = w.scan().await;
            assert!(!w.read("leaves[U]", 0), "{at} {n} {spent}: read from 0");
            assert!(!w.read("spends[U]", 0), "{at} {n} {spent}: read from 0");
            if at == "full" {
                assert_eq!(got.notes, over(at).await.scan().await.notes);
            } else {
                assert_eq!(waiting(&got), roots, "{n}, spent {spent}");
                let l = got.notes.iter().find(|l| l.root == roots[0]).unwrap();
                assert_eq!(l.live_value, ZetherAnonAmount::Unknown);
            }
            advance(&w.c, 2 + 2 * n);
        }
    }
}

/// `w`'s deliveries open for nobody from now on: a reader of the same UA whose notes they are not.
fn opens_for_nobody(w: &W1) {
    let mut c = w.c.lock().unwrap();
    for code in c.code.values_mut().filter(|v| v.len() == 2 + 2 * 1_695) {
        // its `sealedNote`'s last byte
        let last = if code.ends_with("00") { "01" } else { "00" };
        code.replace_range(code.len() - 2.., last);
    }
}

/// ZAP-0078's Change of 2026-12-27 (PQP-0117's, points 1, 2 and 6): one false spend record, its change at or below the leaf it
/// spends, which no public word contradicts: the requests of the scan that reads it and of the next one are equal, one for one,
/// where the spend is the wallet's and where it is not, on the spend handle and on a full view handle. The wallet's line waits
/// with no live value and the checkpoint advances.
#[tokio::test(flavor = "multi_thread")]
async fn refused_spend_record_asks_what_any_reader_asks() {
    let w = W1::over("dummy_lineage", "unspent").await;
    w.scan().await;
    let nf = w.state().await.lines[&1].nullifier().unwrap();
    for (full, change) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
        let mut sent = vec![];
        let mut got = vec![];
        for ours in [true, false] {
            let w = W1::over("dummy_lineage", "spent").await;
            if !ours {
                opens_for_nobody(&w);
            }
            // the pool's one spend made the one of the wallet's note at 1
            let first = keyed("spends[U]", &[0; 32]);
            let was = get_word(&w.c, &w.r.token, &first);
            let mut rec = get_word(&w.c, &w.r.token, &keyed("nullifiers[V]", &was));
            assert_eq!(rec[27..31], [0, 0, 0, 2]);
            rec[30] = change;
            put_word(&w.c, &w.r.token, &first, &nf);
            put_word(&w.c, &w.r.token, &keyed("nullifiers[V]", &nf), &rec);
            let h = full.then(|| view_of(&w, 2));
            for n in 1..=2 {
                forget(&w.c);
                got.push(match &h {
                    Some(h) => scan_view(&w.s, &w.r, h, None).await,
                    None => scan(&w.s, &w.r).await,
                });
                sent.push(sends(&w));
                let from_0 = w.read("spends[U]", 0);
                assert_eq!(
                    from_0,
                    n == 1,
                    "full {full}, {change}, ours {ours}: scan {n}"
                );
                advance(&w.c, 2 * n);
            }
        }
        assert!(sent[0] == sent[2], "full {full}, {change}: this scan");
        assert!(sent[1] == sent[3], "full {full}, {change}: the next scan");
        for (i, g) in got.into_iter().enumerate() {
            let g = g.unwrap();
            assert_eq!(g.block, Some(FINAL + 2 * (i as u64 % 2)));
            assert_eq!(waiting(&g), if i < 2 { vec![1] } else { vec![] });
            assert_eq!(g.notes.len(), usize::from(i < 2), "{g:?}");
            for n in &g.notes {
                assert_eq!(n.live_value, ZetherAnonAmount::Unknown);
            }
        }
    }
}

/// ZAP-0078's Change of 2026-12-27, its test of a resumed read: each word and each code the read takes altered in turn, for a
/// wallet that holds lines and for one of the same UA and checkpoint that holds none: the requests of that scan and of the next
/// one are equal, and no list starts at 0 but the deposits' (another `assocEpoch`, public). The control: a planted read of
/// `poolSpends` position 0 is seen.
#[tokio::test(flavor = "multi_thread")]
async fn altered_word_of_a_resumed_read_asks_what_any_reader_asks() {
    for (name, was, now) in [
        ("import_lines", "unspent", "full"),
        ("creator_lines", "run1", "full"),
    ] {
        let w = W1::over(name, was).await;
        w.scan().await;
        let (c, _) = w.ckpt().await;
        let holds = w.items();
        w.holds_nothing().await;
        let nothing = w.items();
        w.moves_to(now);
        let at = w.c.lock().unwrap().finalized - FINAL;
        forget(&w.c);
        w.put_back(holds.clone());
        w.scan().await;
        let token = w.r.token.to_ascii_lowercase();
        let (slots, _) = token_slots(&w.c, &token);
        let (storage, code) = {
            let c = w.c.lock().unwrap();
            (c.storage.clone(), c.code.clone())
        };
        let read: Vec<String> = log(&w.c)
            .iter()
            .filter(|r| r["method"] == "eth_getCode")
            .map(|r| r["params"][0].as_str().unwrap().to_ascii_lowercase())
            .filter(|a| *a != token)
            .collect();
        // the byte of a word that ends it, and the lowest of a record's change index and of a pointer
        let mut cases: Vec<(String, Option<usize>)> = vec![];
        for s in slots {
            cases.extend([(s.clone(), Some(31)), (s, Some(30))]);
        }
        cases.extend(read.into_iter().map(|a| (a, None)));
        let (mut refused, mut taken) = (0, 0);
        for (what, byte) in cases {
            let mut sent = vec![];
            for items in [&holds, &nothing] {
                w.put_back(items.clone());
                {
                    let mut c = w.c.lock().unwrap();
                    (c.storage, c.code) = (storage.clone(), code.clone());
                    if byte.is_none() {
                        let b = c.code.get_mut(&what).unwrap();
                        let last = if b.ends_with("00") { "01" } else { "00" };
                        b.replace_range(b.len() - 2.., last);
                    }
                }
                if let Some(i) = byte {
                    let slot = crate::text::unhex(&what).unwrap().try_into().unwrap();
                    let mut x = get_word(&w.c, &token, &slot);
                    x[i] ^= 1;
                    put_word(&w.c, &token, &slot, &x);
                }
                for n in 0..2 {
                    advance(&w.c, at + 2 * n);
                    forget(&w.c);
                    match scan(&w.s, &w.r).await {
                        Ok(_) => taken += 1,
                        Err(e) => {
                            assert!(
                                matches!(e, SdkError::Rpc(_)),
                                "{name} {what} {byte:?}: {e:?}"
                            );
                            refused += 1;
                        }
                    }
                    for (l, below) in [
                        ("leaves[U]", c.next),
                        ("spends[U]", c.spend),
                        ("deliveries[U].leafIndex", c.delivery),
                    ] {
                        let from_0 = below > 0 && w.read(l, 0);
                        assert!(!from_0, "{name} {what} {byte:?}: {l} from 0");
                    }
                    sent.push(sends(&w));
                }
            }
            assert!(sent[0] == sent[2], "{name} {what} {byte:?}: this scan");
            assert!(sent[1] == sent[3], "{name} {what} {byte:?}: the next scan");
            let mut planted = sent[0].clone();
            planted.push(json!([
                "eth_getStorageAt",
                [token, crate::text::hex(&keyed("spends[U]", &[0; 32]))]
            ]));
            assert_ne!(planted, sent[2]);
        }
        assert!(refused > 0 && taken > 0, "{name}: {refused} {taken}");
    }
}

/// ZAP-0078 "A mismatch and a discarded checkpoint delete only what a reread writes again": an outgoing entry, an imported
/// one not yet visible and another record of the scope stay with their bytes; the lines and heads are written again.
#[tokio::test(flavor = "multi_thread")]
async fn digest_mismatch_keeps_imported_and_outgoing_entries() {
    let w = W1::over("import_lines", "full").await;
    let want = w.scan().await.notes;
    let mut st = w.state().await;
    let others = [
        (Name::Outgoing("ab".repeat(32)), "outgoing"),
        (
            Name::Entry {
                root: 900,
                position: 900,
                mark: POOL_MARK_IMPORTED,
            },
            "imported",
        ),
        (
            Name::Record {
                kind: 2,
                key: "paid-1".into(),
            },
            "paid",
        ),
    ];
    for (n, t) in &others {
        st.write(n.clone(), (*t).into());
    }
    w.commit(st).await;
    advance(&w.c, 2);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(!w.read("leaves[U]", 0), "the control: no mismatch");
    let (c, _) = w.ckpt().await;
    let next = Checkpoint {
        lines_digest: "0x00".into(),
        ..c
    };
    w.publish(&[], &[], next).await;
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(w.read("leaves[U]", 0), "reread");
    for (n, t) in &others {
        let now = get(&w.s, &w.set, &w.scope(), n).await.unwrap();
        assert_eq!(now.as_deref(), Some(*t), "{n:?} kept");
    }
}

/// ZAP-0078 "Proven stale" and "The mark" over `replaced_leaf` (position 1 held by another leaf after a reorganisation): a
/// received note's reopenable entry is dropped, an entry named imported kept with its bytes and marked unused, its note
/// not shown; a scan from the checkpoint leaves the mark; a reread from 0 whose pages hold the leaf again clears it and
/// shows the note, one whose pages do not leaves it (the control).
#[tokio::test(flavor = "multi_thread")]
async fn unused_mark_cleared_only_by_a_reread_from_zero() {
    let named = |mark| Name::Entry {
        root: 1,
        position: 1,
        mark,
    };
    let mark = unused(&named(POOL_MARK_IMPORTED)).unwrap();
    let w = W1::over("replaced_leaf", "first").await;
    let shown = w.scan().await.notes;
    let at_one = |n: &[ZetherAnonNote]| {
        n.iter()
            .filter(|x| x.root == 1)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(at_one(&shown).len(), 1);
    let mut st = w.state().await;
    let text = st.texts[&named(POOL_MARK_REOPENABLE)].clone();
    st.write(named(POOL_MARK_IMPORTED), text.clone());
    w.commit(st).await;
    // reread twice over the other branch: marked, and still marked
    for _ in 0..2 {
        let (c, _) = w.ckpt().await;
        reorganise(&w.c, c.number);
        w.moves_to("second");
        assert!(at_one(&w.scan().await.notes).is_empty());
        let now = w.names().await;
        assert!(!now.contains(&named(POOL_MARK_REOPENABLE)), "dropped");
        assert!(now.contains(&mark), "marked");
        let kept = get(&w.s, &w.set, &w.scope(), &named(POOL_MARK_IMPORTED)).await;
        assert_eq!(kept.unwrap(), Some(text.clone()), "its bytes unchanged");
        // from the checkpoint: the mark stays, the entry handed to no run
        let past = w.c.lock().unwrap().finalized - FINAL;
        advance(&w.c, past + 2);
        forget(&w.c);
        let before = ADVANCES.with(|n| n.get());
        assert!(at_one(&w.scan().await.notes).is_empty());
        assert!(!w.read("leaves[U]", 0), "from the checkpoint");
        let made = ADVANCES.with(|n| n.get()) - before;
        assert_eq!(made, 0, "a marked entry handed to a run");
        assert!(w.names().await.contains(&mark));
    }
    let (c, _) = w.ckpt().await;
    reorganise(&w.c, c.number);
    w.moves_to("first");
    assert_eq!(at_one(&w.scan().await.notes), at_one(&shown), "shown again");
    assert!(!w.names().await.contains(&mark), "the mark gone");
}

/// ZAP-0078: the live nullifiers rest in the sealed line records alone: in no request of a scan that matched them, in no
/// other item of the store and in no public answer; a planted one is found (the control).
#[tokio::test(flavor = "multi_thread")]
async fn live_nullifier_in_no_log_or_request() {
    let w = W1::over("import_lines", "unspent").await;
    w.scan().await;
    w.moves_to("full");
    let mut t = w.trace().await;
    let st = w.state().await;
    let live: Vec<String> = st
        .lines
        .values()
        .filter_map(Line::nullifier)
        .map(|n| crate::text::hex(&n).trim_start_matches("0x").to_owned())
        .collect();
    assert!(!live.is_empty());
    let shown = serde_json::to_string(&notes(&w.s, &w.r).await.unwrap()).unwrap();
    let held = serde_json::to_string(&w.items()).unwrap();
    let found = |x: &str| {
        live.iter()
            .any(|n| x.to_ascii_lowercase().contains(n.as_str()))
    };
    assert!(!found(&serde_json::to_string(&t).unwrap()));
    assert!(!found(&shown) && !found(&held));
    t.push(json!(["eth_getStorageAt", [format!("0x{}", live[0])]]));
    assert!(found(&serde_json::to_string(&t).unwrap()), "the control");
}

/// `w`'s own view key of `tier` (2 full; 1 incoming, shared) exported and imported again, as a watching device holds it.
fn view_of(w: &W1, tier: u8) -> ZetherPoolViewHandle {
    use scaas_ua::wallet::{zether_pool_view_import, KemRecordPair, ViewKeyNamed};
    let h = w.spend();
    let (ua, set) = (
        h.ua(),
        crate::confidential::pool::open_set(&w.s, &w.set).unwrap(),
    );
    let rec = KemRecordPair {
        version: 1,
        kem_pk_hash: set.wallet.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash(),
    };
    let export = |check: Option<&W>| {
        h.view_key_export(tier, None, &[], Some(&[1]), check)
            .unwrap()
    };
    let shown = export(None).terms.check;
    let bytes = export(Some(&shown)).bytes.unwrap().to_vec();
    let named = ViewKeyNamed {
        ua,
        chain_uid: h.chain_uid(),
        token: h.token(),
        tier,
        scope: 0,
        version: None,
    };
    zether_pool_view_import(&bytes, &named, &[rec])
        .unwrap()
        .handle
}

/// ZAP-0078 "Scans by tier": a full view handle follows every line the spend handle does, across scans from its own
/// checkpoint, with the same requests in the same order; a live note is shown watched, never spendable. An own hidden
/// deposit's value is `unknown` and stays so past its spends, a received credit's too; with no `Y` neither is shown, and
/// another UA's `Y` is refused. The control: the spend handle's scan of the same pages with its Zether account.
#[tokio::test(flavor = "multi_thread")]
async fn full_view_handle_shows_the_lines_watched() {
    use ZetherAnonNoteState as S;
    let mut hidden = 0;
    for (name, sets, pq) in [
        ("import_lines", ["unspent", "full"], false),
        ("import_lines", ["unspent", "full"], true),
        ("creator_lines", ["run1", "full"], false),
    ] {
        let over = |at| async move {
            match pq {
                true => W1::pq_kat(name, at, Some(0)).await,
                false => W1::over(name, at).await,
            }
        };
        let (w, mut v) = (over(sets[0]).await, over(sets[0]).await);
        let h = view_of(&v, 2);
        let y = zether_y(&v);
        v.r.account = None;
        for at in sets {
            w.moves_to(at);
            v.moves_to(at);
            let sent = w.trace().await;
            forget(&v.c);
            let got = scan_view(&v.s, &v.r, &h, Some(y.clone())).await.unwrap();
            assert_eq!(sends(&v), sent, "{name} {at}: the reads tell the tier");
            assert_eq!(notes_view(&v.s, &v.r, &h).await.unwrap(), got);
            let spend = notes(&w.s, &w.r).await.unwrap().notes;
            assert_eq!(got.notes.len(), spend.len(), "{name} {at}");
            for (f, n) in got.notes.iter().zip(&spend) {
                assert_ne!(f.state, S::Spendable, "{f:?}");
                let mut want = n.clone();
                if f.value == ZetherAnonAmount::Unknown {
                    // the own hidden deposit, whose value the Zether account reads: undetermined until a spend of it
                    assert!(pq && n.kem_version.is_none(), "{f:?}");
                    assert_eq!(f.live_value, ZetherAnonAmount::Unknown);
                    assert!(matches!(f.state, S::Undetermined | S::Watched), "{f:?}");
                    assert_eq!((f.root, &f.label), (n.root, &n.label));
                    hidden += 1;
                    continue;
                }
                if want.state == S::Spendable {
                    want.state = S::Watched;
                }
                assert_eq!(f, &want, "{name} {at}");
            }
        }
    }
    assert!(hidden > 0, "an own hidden deposit");
    // the received credits, `unknown`; without `Y` none; another UA's `Y` refused
    let w = W1::over("bound_bundle", "final").await;
    let (h, y) = (view_of(&w, 2), zether_y(&w));
    let got = scan_view(&w.s, &w.r, &h, Some(y)).await.unwrap();
    assert!(!got.credits.is_empty(), "{got:?}");
    for c in &got.credits {
        assert_eq!(c.amount, ZetherAnonAmount::Unknown);
    }
    let w = W1::pq_kat("import_lines", "full", None).await;
    let theirs = zether_y(&W1::over("import_lines", "full").await);
    let h = view_of(&w, 2);
    let none = scan_view(&w.s, &w.r, &h, None).await.unwrap();
    assert!(none
        .notes
        .iter()
        .all(|n| n.value != ZetherAnonAmount::Unknown));
    let e = scan_view(&w.s, &w.r, &h, Some(theirs)).await;
    assert!(e.is_err(), "another UA's Y: {e:?}");
}

/// What a scan sent since the log was cleared.
fn sends(w: &W1) -> Vec<Value> {
    trace(&w.c)
}

/// The public Zether key of `w`'s account 0, whose UA its request names.
fn zether_y(w: &W1) -> Vec<u8> {
    let set = crate::confidential::pool::open_set(&w.s, &w.set).unwrap();
    let k = set
        .wallet
        .zether_key(crate::confidential::COIN_EVM, 0, USE_CONF)
        .unwrap();
    assert_eq!(crate::text::hex(&k.ua()), w.r.ua);
    k.y()
}

/// ZAP-0078 "Scans by tier": an incoming handle shows the received notes as received, with no live value, spent ones
/// alike (it reads no spend status), across scans from its own checkpoint and after a discarded one, with the spend
/// handle's requests; it keeps no line record and no nullifier. The control: the spend handle's own line records.
#[tokio::test(flavor = "multi_thread")]
async fn incoming_handle_keeps_no_line_record() {
    use ZetherAnonNoteState as S;
    let lines = |w: &W1| w.items().keys().filter(|k| k.contains(".r.8.")).count();
    for (name, sets, state) in [
        ("import_lines", ["unspent", "full"], S::Received),
        ("creator_lines", ["run1", "full"], S::Revocable),
    ] {
        let (w, v) = (W1::over(name, sets[0]).await, W1::over(name, sets[0]).await);
        let h = view_of(&v, 1);
        let mut first = vec![];
        for (i, at) in sets.into_iter().enumerate() {
            w.moves_to(at);
            v.moves_to(at);
            let spend = w.trace().await;
            forget(&v.c);
            let got = scan_view(&v.s, &v.r, &h, None).await.unwrap();
            assert_eq!(sends(&v), spend, "{name} {at}: the reads tell the tier");
            assert_eq!(notes_view(&v.s, &v.r, &h).await.unwrap(), got);
            let theirs = notes(&w.s, &w.r).await.unwrap().notes;
            let received: Vec<_> = theirs.iter().filter(|n| n.kem_version.is_some()).collect();
            assert_eq!(got.notes.len(), received.len());
            for (n, r) in got.notes.iter().zip(received) {
                assert_eq!((n.root, &n.value, &n.label), (r.root, &r.value, &r.label));
                assert_eq!(
                    (n.state, &n.live_value),
                    (state, &ZetherAnonAmount::Unknown)
                );
                assert_eq!(n.position, Some(n.root), "{name}: no spend followed");
            }
            if i == 0 {
                first = got.notes;
            } else {
                assert!(first.iter().all(|n| got.notes.contains(n)), "{name}: kept");
            }
        }
        assert_eq!(lines(&v), 0);
        assert!(lines(&w) > 0, "the control");
        // discarded: read again from 0, the same notes
        let before = notes_view(&v.s, &v.r, &h).await.unwrap().notes;
        let at = v.c.lock().unwrap().finalized;
        reorganise(&v.c, at);
        v.moves_to(sets[1]);
        forget(&v.c);
        let again = scan_view(&v.s, &v.r, &h, None).await.unwrap().notes;
        assert!(v.read("leaves[U]", 0));
        assert_eq!(again, before, "{name}");
    }
}

/// ZAP-0056 "matching is local", ARCH-POS-0031 "never select reads by a match", "a completed trial that finds no match
/// counts": from one checkpoint, each new delivery the reader's own, or one of the same length for another UA: the same
/// requests, the coverage past them either way, no note and no event of the foreign ones. The control: the own ones yield
/// their notes.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_delivery_reads_as_an_own_one() {
    let mut got = vec![];
    for own in [true, false] {
        let w = W1::over("creator_lines", "run1").await;
        w.scan().await;
        w.moves_to("run2");
        for i in [1, 2].into_iter().filter(|_| !own) {
            // the record word's pointer in bytes 8..28 (leaf index, then the pointer, right-aligned)
            let slot = keyed(
                "deliveries[U].leafIndex",
                &crate::confidential::words::be(i),
            );
            let word = get_word(&w.c, &w.r.token, &slot);
            let ptr = crate::text::hex(&word[8..28]);
            let mut cc = w.c.lock().unwrap();
            let code = cc.code.get_mut(&ptr).expect("the delivery's code");
            let mut b = crate::text::unhex(code).unwrap();
            for x in b.iter_mut().skip(2) {
                *x ^= 0x5a;
            }
            *code = crate::text::hex(&b);
        }
        let mut events = w.s.events.subscribe();
        let sent = w.trace().await;
        assert!(events.try_recv().is_err(), "an event of a scan");
        let (c, _) = w.ckpt().await;
        assert_eq!(c.delivery, 3);
        let key = version_key(1, &w.spend().kem_pk_hash(1).unwrap());
        assert_eq!(c.coverage, [(key, 3)].into(), "own {own}");
        got.push((sent, notes(&w.s, &w.r).await.unwrap().notes));
    }
    assert_eq!(got[0].0, got[1].0, "the requests tell the match");
    assert_eq!(got[0].1.len(), got[1].1.len() + 2, "the own ones' notes");
}

/// ZAP-0056 "Before showing": a note found below the checkpoint (its delivery under a version listed since) whose deposit
/// record is not read again carries its label's `excluded` flag as of the checkpoint: locked for another owner with the
/// cooperative exit (`LINEAGE`, received), never spendable, on this scan and the next. The control: the other notes'
/// states, and the same scan with no exclusion.
#[tokio::test(flavor = "multi_thread")]
async fn note_found_below_the_checkpoint_of_an_excluded_label_shown_excluded() {
    use ZetherAnonNoteState as S;
    for excluded in [true, false] {
        let w = W1::over("lineage_bundle", "final").await;
        chain_derived(&w.c, &w.r.token, 0);
        let all = w.scan().await.notes;
        let n = all
            .iter()
            .find(|n| n.kem_version.is_some() && n.state == S::Spendable)
            .expect("a received note")
            .clone();
        let w = W1::over("lineage_bundle", "final").await;
        if excluded {
            let label = crate::confidential::pool_notes::hex_of(&n.label).unwrap();
            let at = positions(&w.c, &w.r.token);
            assert!(at.iter().any(|d| d.label == label));
            let slot = keyed("deposits[V].excluded", &label);
            let mut x = get_word(&w.c, &w.r.token, &slot);
            x[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
            put_word(&w.c, &w.r.token, &slot, &x);
        }
        chain_derived(&w.c, &w.r.token, 1);
        published(&w.s, &w.c, &w.r, &[]);
        assert!(received(&w.scan().await).is_empty());
        published(&w.s, &w.c, &w.r, &[1]);
        for _ in 0..2 {
            let past = w.c.lock().unwrap().finalized - FINAL;
            advance(&w.c, past + 2);
            forget(&w.c);
            let got = w.scan().await.notes;
            // from the kept labels: no list read again for them
            assert!(!w.read("leaves[U]", 0), "excluded {excluded}: reread");
            for g in &got {
                let theirs = all.iter().find(|a| a.root == g.root).unwrap();
                let hit = excluded && g.root == n.root;
                let want = if hit {
                    S::LockedForAnotherOwner
                } else {
                    theirs.state
                };
                assert_eq!(g.state, want, "excluded {excluded}: {g:?}");
                assert_eq!(g.exit == Some(ZetherAnonExit::Cooperative), hit);
            }
            assert!(got.iter().any(|g| g.root == n.root));
        }
    }
}

/// A view handle's scan is of its own pool and UA alone and names no Zether account: each `Argument`, nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn view_scan_of_another_pool_or_account_refused() {
    let w = W1::over("import_lines", "full").await;
    let h = view_of(&w, 2);
    let mut other_ua = w.r.clone();
    other_ua.ua = format!("0x{}", "11".repeat(32));
    let mut account = w.r.clone();
    account.account = Some(0);
    forget(&w.c);
    for (what, r) in [("another UA", other_ua), ("an account", account)] {
        let e = scan_view(&w.s, &r, &h, None).await.expect_err(what);
        assert!(matches!(e, SdkError::Argument), "{what}: {e:?}");
    }
    assert!(log(&w.c).is_empty());
    scan_view(&w.s, &w.r, &h, None).await.unwrap();
}

/// The delivery record of ordinal `i` of the token `w` reads: its slot word's pointer, its leaf index and its code.
fn delivery(w: &W1, i: u64) -> (String, u64, Vec<u8>) {
    let slot = keyed(
        "deliveries[U].leafIndex",
        &crate::confidential::words::be(i),
    );
    let word = get_word(&w.c, &w.r.token, &slot);
    let ptr = crate::text::hex(&word[8..28]);
    let code = crate::text::unhex(&w.c.lock().unwrap().code[&ptr]).unwrap();
    let leaf = u32::from_be_bytes(word[28..].try_into().unwrap());
    (ptr, leaf.into(), code)
}

/// The resend of that record as it stands (ZAP-0076's form), and the record made one that opens for nobody: the payee's
/// scan misses the note until the payer's resend is imported.
fn lost(w: &W1, i: u64) -> Value {
    let (ptr, leaf, code) = delivery(w, i);
    let x = crate::text::hex;
    let r = json!({"chainUid": x(&w.spend().chain_uid()), "token": x(&w.spend().token()),
        "leafIndex": x(&leaf.to_be_bytes()), "kemVersion": x(&1u64.to_be_bytes()),
        "kemCt": x(&code[2..1602]), "sealedNote": x(&code[1602..1695])});
    let bad: Vec<u8> = code
        .iter()
        .enumerate()
        .map(|(i, b)| if i < 2 { *b } else { b ^ 0x5a })
        .collect();
    w.c.lock().unwrap().code.insert(ptr, x(&bad));
    r
}

/// The ordinal of a delivery of `w`'s pool that opens for its reader as the note `root`.
fn ordinal_of(w: &W1, root: u64) -> u64 {
    (0..8).find(|i| delivery(w, *i).1 == root).unwrap()
}

async fn take(w: &W1, r: &Value) -> Result<ZetherAnonNote, SdkError> {
    import_opening(&w.s, &w.r, &r.to_string()).await
}

/// ZAP-0054 "Importing a replacement opening", ZAP-0078: an opening whose delivery the scan could not open, imported
/// before, at and after its note's spend: the note is what a fresh wallet over the genuine records shows (unspent: live;
/// spent below the checkpoint: followed to its live change at once, never at its old value), later scans go on from the
/// checkpoint with no leaf read again and find its spends; the same opening twice, or one the scan already found, is one
/// note and changes no item.
#[tokio::test(flavor = "multi_thread")]
async fn imported_opening_is_merged_and_followed() {
    for (name, was, now) in [
        ("import_lines", "unspent", "full"),
        ("import_lines", "full", "full"),
        ("creator_lines", "run1", "full"),
    ] {
        let want = fresh(name, was).await;
        let root = want.iter().find(|n| n.kem_version.is_some()).unwrap().root;
        let w = W1::over(name, was).await;
        let i = ordinal_of(&w, root);
        let r = lost(&w, i);
        let missed = w.scan().await.notes;
        assert!(missed.iter().all(|n| n.root != root), "{name}: missed");
        advance(&w.c, 2);
        let got = take(&w, &r).await.unwrap();
        let theirs = want.iter().find(|n| n.root == root).unwrap();
        assert_eq!(&got, theirs, "{name} {was}");
        assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, want);
        let imported =
            |n: &Name| matches!(n, Name::Entry { mark, .. } if *mark == POOL_MARK_IMPORTED);
        assert_eq!(w.names().await.iter().filter(|n| imported(n)).count(), 1);
        // twice: one note, the lines and entries as they were
        let lines = |w: &W1| {
            let mut m = w.items();
            m.retain(|k, _| !k.ends_with(".index"));
            m
        };
        let before = lines(&w);
        advance(&w.c, 4);
        assert_eq!(&take(&w, &r).await.unwrap(), theirs, "{name}: twice");
        assert_eq!(lines(&w), before, "{name}: twice");
        // the pool goes on: from the checkpoint
        w.moves_to(now);
        lost(&w, i);
        forget(&w.c);
        assert_eq!(w.scan().await.notes, fresh(name, now).await, "{name}");
        assert!(!w.read("leaves[U]", 0), "{name} {was}: leaves reread");
        // (a pool with no spend at the checkpoint reads its first)
        assert!(
            was != now || !w.read("spends[U]", 0),
            "{name}: spends reread"
        );
        // one the scan found itself
        let own = W1::over(name, was).await;
        own.scan().await;
        let before = lines(&own);
        advance(&own.c, 2);
        assert_eq!(&take(&own, &r).await.unwrap(), theirs);
        assert_eq!(lines(&own), before, "{name}: found by the scan");
    }
}

/// `OpeningRefused` (ZAP-0077): an opening with its amount or label changed, at another position, past the leaf count, of
/// another pool or key version, or of no resend's shape: refused, the note not shown, no entry and no line made; and the
/// requests are the accepted import's, in order. A text that is no JSON is refused with none sent, whatever the wallet
/// holds.
#[tokio::test(flavor = "multi_thread")]
async fn refused_import_reads_as_an_accepted_one() {
    let start = || async {
        let w = W1::over("import_lines", "unspent").await;
        let r = lost(&w, 0);
        w.scan().await;
        advance(&w.c, 2);
        forget(&w.c);
        (w, r)
    };
    let (w, r) = start().await;
    take(&w, &r).await.unwrap();
    let sent = sends(&w);
    assert!(!sent.is_empty());
    let with = |k: &str, v: String| {
        let mut b = r.clone();
        b[k] = json!(v);
        b
    };
    let flip = |k: &str| {
        let mut b = crate::text::unhex(r[k].as_str().unwrap()).unwrap();
        b[3] ^= 1;
        with(k, crate::text::hex(&b))
    };
    let at = |i: u64| with("leafIndex", crate::text::hex(&i.to_be_bytes()));
    let leaf = u64::from_str_radix(&r["leafIndex"].as_str().unwrap()[2..], 16).unwrap();
    for (name, bad) in [
        ("the sealed note changed", flip("sealedNote")),
        ("the ciphertext changed", flip("kemCt")),
        ("another position", at((leaf + 1) % 3)),
        ("past the leaf count", at(1 << 20)),
        ("the last index", at(u64::MAX)),
        ("another token", flip("token")),
        ("another chain", flip("chainUid")),
        (
            "another version",
            with("kemVersion", crate::text::hex(&9u64.to_be_bytes())),
        ),
        ("no shape", json!({"leafIndex": r["leafIndex"]})),
    ] {
        let (w, _) = start().await;
        let shown = notes(&w.s, &w.r).await.unwrap().notes;
        let held = w.names().await;
        let e = take(&w, &bad).await.expect_err(name);
        assert!(matches!(e, SdkError::OpeningRefused), "{name}: {e:?}");
        assert_eq!(sends(&w), sent, "{name}: the requests tell the refusal");
        assert_eq!(w.names().await, held, "{name}: something kept");
        assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, shown, "{name}");
    }
    let (w, _) = start().await;
    for t in ["", "{", &"[".repeat(5_000), &" ".repeat(OPENING_MAX + 1)] {
        let e = import_opening(&w.s, &w.r, t).await.unwrap_err();
        assert!(matches!(e, SdkError::OpeningRefused));
    }
    assert!(sends(&w).is_empty());
}

/// ZAP-0056 "Before showing": an imported note whose label is excluded, its deposit below the checkpoint, is shown locked
/// for another owner, never spendable; with no exclusion the control's state.
#[tokio::test(flavor = "multi_thread")]
async fn imported_note_with_excluded_label_shown_excluded() {
    use ZetherAnonNoteState as S;
    for excluded in [true, false] {
        let w = W1::over("lineage_bundle", "final").await;
        let r = lost(&w, 0);
        let root = delivery(&w, 0).1;
        let label = positions(&w.c, &w.r.token)
            .into_iter()
            .map(|d| d.label)
            .collect::<Vec<_>>();
        // a deposit's label is its leaf's: the ordinal of the deposit whose record names this leaf
        let label = label
            .into_iter()
            .find(|l| {
                let slot = keyed("deposits[V].leafIndex", l);
                let word = get_word(&w.c, &w.r.token, &slot);
                let at = 32 - pin_row("deposits[V].leafIndex").2 as usize;
                u32::from_be_bytes(word[at - 4..at].try_into().unwrap()) as u64 == root
            })
            .expect("the note's deposit");
        if excluded {
            let slot = keyed("deposits[V].excluded", &label);
            let mut x = get_word(&w.c, &w.r.token, &slot);
            x[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
            put_word(&w.c, &w.r.token, &slot, &x);
        }
        chain_derived(&w.c, &w.r.token, 1);
        w.scan().await;
        advance(&w.c, 2);
        let got = take(&w, &r).await.unwrap();
        assert_eq!(got.root, root);
        let want = if excluded {
            S::LockedForAnotherOwner
        } else {
            S::Spendable
        };
        assert_eq!(got.state, want);
    }
}

/// ZAP-0077, ZAP-0078: a view handle keeps an import as its scan keeps its notes: received (incoming), watched (full), the
/// same requests; a scan after it from its checkpoint shows it still.
#[tokio::test(flavor = "multi_thread")]
async fn view_handles_keep_an_import() {
    use ZetherAnonNoteState as S;
    for (tier, state, live) in [
        (1, S::Received, ZetherAnonAmount::Unknown),
        (
            2,
            S::Watched,
            ZetherAnonAmount::Value {
                amount: String::new(),
            },
        ),
    ] {
        let w = W1::over("import_lines", "unspent").await;
        let r = lost(&w, 0);
        let h = view_of(&w, tier);
        let before = scan_view(&w.s, &w.r, &h, None).await.unwrap().notes;
        advance(&w.c, 2);
        let got = import_view(&w.s, &w.r, &h, None, &r.to_string())
            .await
            .unwrap();
        assert_eq!(got.state, state);
        match live {
            ZetherAnonAmount::Unknown => assert_eq!(got.live_value, live),
            _ => assert_eq!(got.live_value, got.value),
        }
        advance(&w.c, 4);
        forget(&w.c);
        let after = scan_view(&w.s, &w.r, &h, None).await.unwrap().notes;
        assert!(!w.read("leaves[U]", 0));
        assert_eq!(after.len(), before.len() + 1);
        assert!(after.contains(&got));
    }
}

/// The payment of `b`'s note `n` as its payer keeps it: `b`'s request at the note's `k`, and the opening's source.
fn paid(b: &W1, n: &ZetherAnonNote, k: u32, from: Value) -> Paid {
    let h = b.spend();
    let set = crate::confidential::pool::open_set(&b.s, &b.set).unwrap();
    let key = set.wallet.payment_kem_key(h.ua(), 1, 1).unwrap();
    let request = h.issue_request(1, k, &key.kem_pk_hash()).unwrap();
    assert!(n.kem_version == Some(1));
    Paid {
        request,
        kem_pk_hash: crate::text::hex(&key.kem_pk_hash()),
        from,
        creator_memo: None,
    }
}

/// Keeps `p` alone as the payment at the leaf `at`, as an in-pool transfer's is kept.
async fn kept_at(a: &W1, at: u64, p: &Paid) -> Result<(), SdkError> {
    let set = crate::confidential::pool::open_set(&a.s, &a.set)?;
    let shelf = Shelf::of(&a.s, &a.r.seed, &set, &scope_of(&a.s, &a.r)?.0)?;
    let sealed = seal(&a.spend(), PAID_RECORD, &[p])?;
    crate::confidential::pool_store::put(&shelf, &paid_name(&at.to_string()), &sealed).await
}

/// The `k` of the received line `root` of `w`.
async fn k_of(w: &W1, root: u64) -> u32 {
    let k = fld(&w.state().await.lines[&root].line, "k")
        .as_u64()
        .unwrap();
    k.try_into().unwrap()
}

/// ZAP-0054, ZAP-0076 "What the payer resends": the payer's public deposit for `b` resent from the record kept with it, by
/// a store opened again, with exactly the requests of its scan (nothing keyed by the payee); `b`, whose scan could not
/// open the delivery, imports it. `Argument`: a position with no payment kept, a request or key hash changed, another
/// value than the leaf's.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_for_another_owner_resent_and_imported() {
    let b = W1::over("import_lines", "unspent").await;
    let seen = b.scan().await.notes;
    // the payer: `pq_kat`'s native id made the public deposits
    let native = |w: &mut W1| {
        let set = crate::confidential::pool::open_set(&w.s, &w.set).unwrap();
        let k = set
            .wallet
            .native_key(scaas_ua::wallet::Network::Evm, 0, None)
            .unwrap();
        let a = k.address().unwrap();
        w.r.ua = format!("0x{}{}", "0".repeat(24), a[2..].to_ascii_lowercase());
    };
    let mut a = W1::pq_kat("import_lines", "unspent", None).await;
    native(&mut a);
    a.scan().await;
    let ua = a.spend().ua();
    let d = positions(&a.c, &a.r.token);
    let (n, from) = seen
        .iter()
        .find_map(|n| {
            let label: W = hex_of(&n.label).unwrap();
            assert!(d.iter().any(|d| d.label == label));
            let at = |l: &str| get_word(&a.c, &a.r.token, &keyed(l, &label));
            let (r, h) = (at("deposits[V].ref"), a.spend());
            let of = |i| {
                zether_prover::pool::label(
                    &h.chain_uid(),
                    &h.token(),
                    &ua,
                    DepositSource::Public,
                    i,
                )
            };
            let nonce = (0..64).find(|i| of(*i) == label)?;
            let v = u64::from_be_bytes(r[..8].try_into().unwrap());
            let from = json!({"deposit": {"v": v, "source": 2, "nonce": nonce,
                "salt": crate::text::hex(&r[8..24])}});
            Some((n, from))
        })
        .expect("a public deposit for b");
    let good = paid(&b, n, k_of(&b, n.root).await, from);
    kept_at(&a, n.root, &good).await.unwrap();
    advance(&a.c, 2);
    // the scan's own requests: a wallet that holds no payment
    let mut plain = W1::pq_kat("import_lines", "unspent", None).await;
    native(&mut plain);
    plain.scan().await;
    advance(&plain.c, 2);
    let sent = plain.trace().await;
    forget(&a.c);
    let text = resend_opening(&a.s, &a.r, n.root).await.unwrap();
    assert_eq!(sends(&a), sent, "a read beside the scan's");
    // the same from a store no scan wrote yet: the payment is kept by its position
    let mut early = W1::pq_kat("import_lines", "unspent", None).await;
    native(&mut early);
    kept_at(&early, n.root, &good).await.unwrap();
    let first = resend_opening(&early.s, &early.r, n.root).await.unwrap();
    for (what, text) in [("after a scan", &text), ("before one", &first)] {
        let payee = W1::over("import_lines", "unspent").await;
        lost(&payee, ordinal_of(&payee, n.root));
        payee.scan().await;
        advance(&payee.c, 2);
        let got = import_opening(&payee.s, &payee.r, text).await.unwrap();
        assert_eq!(&got, n, "{what}: the note as b's own scan shows it");
    }
    // refused
    let e = resend_opening(&a.s, &a.r, n.root + 1).await;
    assert!(matches!(e, Err(SdkError::Argument)), "no payment: {e:?}");
    let mut other = good.clone();
    other.from["deposit"]["v"] = json!(999);
    let mut key = good.clone();
    key.kem_pk_hash = format!("0x{}", "11".repeat(32));
    let mut request = good.clone();
    let mut a_k = crate::text::unhex(request.request["aK"].as_str().unwrap()).unwrap();
    a_k[31] ^= 1;
    request.request["aK"] = json!(crate::text::hex(&a_k));
    for (what, p) in [("value", other), ("key", key), ("address", request)] {
        kept_at(&a, n.root, &p).await.unwrap();
        let e = resend_opening(&a.s, &a.r, n.root).await;
        assert!(e.is_err(), "{what}: {e:?}");
    }
}

/// A resend before the wallet's first scan of the pool: no checkpoint is no damage. With no payment kept it is `Argument`, nothing
/// read of the chain and nothing written.
#[tokio::test(flavor = "multi_thread")]
async fn resend_before_any_scan_is_refused_by_name() {
    let a = W1::over("import_lines", "unspent").await;
    let was = a.items();
    forget(&a.c);
    let e = resend_opening(&a.s, &a.r, 0).await;
    assert!(matches!(e, Err(SdkError::Argument)), "{e:?}");
    assert_eq!(sends(&a), Vec::<Value>::new(), "a read");
    assert!(a.items() == was, "a write");
}

/// ZAP-0077 (Codex A-1, B-25): under `CREATOR` the change of an in-pool transfer is resent at the landed spend record's
/// change index, from its value, its line's label and the spent note's nullifier; `b` imports it and follows its later
/// spend. An attempt that did not land (another fee, so another change value) gives no resend.
#[tokio::test(flavor = "multi_thread")]
async fn in_pool_change_resent_and_imported() {
    let b = W1::over("creator_lines", "full").await;
    let seen = b.scan().await.notes;
    let a = W1::pq_kat("creator_lines", "full", Some(0)).await;
    let own = a.scan().await.notes;
    let lines = a.state().await.lines;
    // the spend of an own line whose change is b's note
    let (n, nf) = seen
        .iter()
        .find_map(|n| {
            let l = own
                .iter()
                .find(|x| x.label == n.label && x.root != n.root)?;
            let spends = fld(&lines[&l.root].line, "spends").as_array().unwrap();
            let s = spends.iter().find(|s| s["changeIndex"] == json!(n.root))?;
            Some((n, s["nf"].clone()))
        })
        .expect("an in-pool transfer to b");
    let ZetherAnonAmount::Value { amount } = &n.value else {
        panic!("{n:?}");
    };
    let v: u64 = amount.parse().unwrap();
    let k = k_of(&b, n.root).await;
    let change = |v: u64| json!({"change": {"v": v, "label": n.label, "nf": nf}});
    // the losing attempt first
    kept_at(&a, n.root, &paid(&b, n, k, change(v - 3)))
        .await
        .unwrap();
    let e = resend_opening(&a.s, &a.r, n.root).await;
    assert!(e.is_err(), "an attempt that did not land: {e:?}");
    kept_at(&a, n.root, &paid(&b, n, k, change(v)))
        .await
        .unwrap();
    let text = resend_opening(&a.s, &a.r, n.root).await.unwrap();
    let payee = W1::over("creator_lines", "full").await;
    lost(&payee, ordinal_of(&payee, n.root));
    let missed = payee.scan().await.notes;
    assert!(missed.iter().all(|x| x.root != n.root));
    advance(&payee.c, 2);
    let got = import_opening(&payee.s, &payee.r, &text).await.unwrap();
    assert_eq!(&got, n, "spent and followed as b's own scan shows it");
}

/// ARCH-POS-0031 "Read policy for delivery replay" (its majority restart): a checkpoint and the pages kept with it are used
/// only while the current list and policy would take the reads behind them. Over one chain, one store and several node
/// lists: one source to the strict majority, or the source gone from the list, rereads every list from 0; the majority to
/// one of its members, or another node first with the source still listed, does not. A node that alone gave a changed
/// spend record, so a spent note shown live, is corrected by the reread and by no kept page of it; where no majority
/// answers, nothing is committed and nothing shown.
#[tokio::test(flavor = "multi_thread")]
async fn cached_inputs_held_to_the_read_policy() {
    use scaas_rpc::Policy::{Failover, StrictMajority};
    let h = history("import_lines");
    let (a, token) = pool_fake(h, "full", None).await;
    let (b, _) = pool_fake(h, "full", None).await;
    let (c, _) = pool_fake(h, "full", None).await;
    let serve = crate::confidential::pool_read::tests::serve;
    let (ua, ub, uc) = (
        serve(a.clone()).await,
        serve(b.clone()).await,
        serve(c.clone()).await,
    );
    let uid = h["chainUid"].as_str().unwrap();
    let over = |urls: Vec<String>, policy| async move {
        let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
        sdk_over(&urls, scaas_rpc::Class::Named, policy, uid).await
    };
    // the wallet open throughout, its chain's list and policy set again
    let relist = |w: &W1, urls: &[&String], policy| {
        let (s, next) = (
            w.s.clone(),
            over(urls.iter().map(|u| u.to_string()).collect(), policy),
        );
        async move {
            let chains = next.await.chains.read().unwrap().clone();
            *s.chains.write().unwrap() = chains;
        }
    };
    let s = over(vec![ua.clone()], Failover).await;
    let set = bip39_set(&s).await;
    let (ua_text, _) = expected(history("lineage_bundle"), "final");
    let w = W1 {
        s,
        c: a.clone(),
        r: req(&set, &ua_text, &token),
        set,
        h,
    };
    [&a, &b, &c]
        .into_iter()
        .for_each(|c| published(&w.s, c, &w.r, &[1]));
    let want = fresh("import_lines", "full").await;
    // A alone gives the last spend of the reader's under another nullifier
    let slot = |w: &W1, i: u64| {
        let slot = keyed("spends[U]", &crate::confidential::words::be(i));
        (slot, get_word(&w.c, &token, &slot))
    };
    w.scan().await;
    let nf = w
        .state()
        .await
        .lines
        .values()
        .filter(|l| fld(&l.line, "outcome").get("received").is_some())
        .find_map(|l| {
            fld(&l.line, "spends").as_array()?.last()?["nf"]
                .as_str()
                .map(str::to_owned)
        })
        .unwrap();
    let (at, honest) = (0..8)
        .map(|i| slot(&w, i))
        .find(|(_, x)| crate::text::hex(x) == nf)
        .unwrap();
    w.put_back(Default::default());
    let mut bad = honest;
    bad[31] ^= 1;
    put_word(&a, &token, &at, &bad);
    // its record and memo words under that nullifier, as a node that hides the spend would give them
    for l in ["nullifiers[V]", "withdrawMemos[V]"] {
        let x = get_word(&a, &token, &keyed(l, &honest));
        put_word(&a, &token, &keyed(l, &bad), &x);
    }
    let clear = || [&a, &b, &c].into_iter().for_each(forget);
    let step = |n: u64| [&a, &b, &c].into_iter().for_each(|f| advance(f, n));
    let from_zero = |f: &Fake| {
        let slot = keyed("leaves[U]", &crate::confidential::words::be(0));
        token_slots(f, &token).0.contains(&crate::text::hex(&slot))
    };
    let lied = w.scan().await.notes;
    assert_ne!(lied, want, "the control: A's word alone");
    // another node first, A still listed: read on
    step(2);
    relist(&w, &[&ub, &ua], Failover).await;
    clear();
    assert_eq!(w.scan().await.notes, lied, "A still listed");
    assert!(!from_zero(&b), "A still listed");
    // the store now holds A's pages and B's: with A gone neither stands for a read
    let held = w.items();
    step(3);
    relist(&w, &[&ub], Failover).await;
    clear();
    assert_eq!(w.scan().await.notes, want, "A's kept page used");
    assert!(from_zero(&b));
    w.put_back(held);
    // the majority: nothing of A's shown before the reread, then the genuine notes
    step(4);
    relist(&w, &[&ua, &ub, &uc], StrictMajority).await;
    assert!(notes(&w.s, &w.r).await.unwrap().notes.is_empty());
    // no two agree: refused, the store as it was
    let held = w.items();
    let c_word = get_word(&c, &token, &at);
    let mut other = c_word;
    other[30] ^= 1;
    put_word(&c, &token, &at, &other);
    let e = scan(&w.s, &w.r).await.unwrap_err();
    let none = matches!(
        e,
        SdkError::Rpc(scaas_rpc::RpcError::EndpointNoMajority { .. })
    );
    assert!(none, "{e:?}");
    assert_eq!(w.items(), held, "committed with no majority");
    put_word(&c, &token, &at, &c_word);
    clear();
    assert_eq!(w.scan().await.notes, want, "by B and C");
    assert!(from_zero(&b) && from_zero(&c), "one source to the majority");
    step(6);
    clear();
    assert_eq!(w.scan().await.notes, want);
    assert!(!from_zero(&b), "the same majority");
    // the same nodes, one answer enough: read on, whichever two agreed before
    step(8);
    relist(&w, &[&ua, &ub, &uc], Failover).await;
    clear();
    assert_eq!(w.scan().await.notes, want);
    let any = [&a, &b, &c].into_iter().any(from_zero);
    assert!(!any, "the majority to one of its nodes");
    // A alone: B and C gave the first read after the reread
    step(10);
    relist(&w, &[&ua], Failover).await;
    put_word(&a, &token, &at, &honest);
    clear();
    assert_eq!(w.scan().await.notes, want);
    assert!(from_zero(&a), "the source gone from the list");
}

/// Codex L4 row 8: a kept line prints neither the live note's nullifier nor its position: its name alone.
#[test]
fn a_kept_line_prints_no_nullifier() {
    let nf = format!("0x{}", "ab".repeat(32));
    let l = Line {
        line: json!({"root": 3, "liveV": {"value": 5}, "nullifier": nf}),
        entry: Some((4, 1)),
        at: None,
        label: LabelState::Open,
        creator: false,
        depositor: None,
    };
    assert_eq!(format!("{l:?}"), "Line");
    assert!(l.nullifier().is_some(), "the control");
}

/// CLI-SDK-0002: what a log line would show of a value that holds a hidden amount, a paid request, a reference or the deposit of a
/// spend is its name, inside another value too.
#[test]
fn a_log_line_holds_no_hidden_value() {
    use crate::confidential::pool_audit::*;
    use crate::confidential::pool_deposit::*;
    use crate::confidential::pool_ragequit::*;
    use crate::confidential::pool_store::Selection;
    use crate::confidential::pool_withdraw::*;
    use scaas_ua::facade::pay_request::InvoiceTax;
    use scaas_ua::facade::zether::ZetherCmd;
    use scaas_ua::facade::zether_pool::link::LinkLabel;
    use scaas_ua::facade::zether_pool::tree::{TreeState, DEPTH};
    use scaas_ua::pay::PayMeta;
    use scaas_ua::tax::{FeeLeg, StatedTax, TaxedAmounts};
    use scaas_ua::wallet::{LineEnd, LineRoot, PoolAmount, RagequitShown, RecoveredLine};
    const AMOUNT: &str = "987654321";
    let secret = crate::text::hex(&[0xe7; 32]);
    fn of<T: serde::de::DeserializeOwned + std::fmt::Debug>(v: Value) -> String {
        format!("{:?}", serde_json::from_value::<T>(v).unwrap())
    }
    let known = json!({"Value": {"amount": AMOUNT}});
    let scan = json!({"seed": "s", "ua": "u", "chain": "c", "token": "t"});
    let relayer = json!({"gateway": 0, "relayer": "r", "fee": "1"});
    let terms = json!({"depositor": "d", "value": AMOUNT});
    let handoff = json!({"label": "l", "leafIndex": 1, "amount": 987_654_321u64, "nullifier": secret,
        "validUntilBlock": 9, "proof": "0x"});
    let paid = json!({"request": {"amount": AMOUNT}, "kem_pk_hash": secret, "from": {"v": AMOUNT}});
    let line = json!({"root": 3, "liveV": {"value": 987_654_321u64}, "nullifier": secret});
    let (net, tax) = (987_654_321, 987_654_321);
    let leg = FeeLeg {
        amount: net,
        rate_lo: 1,
        floor: 2,
    };
    let all = TaxedAmounts {
        net,
        tax,
        fee_leg: Some(leg),
        fee: 0,
    };
    let stated = StatedTax::Amount {
        net: 987_654_321,
        tax: 987_654_321,
    };
    let meta = PayMeta {
        salt: [231; 32],
        pay_no: [231; 32],
        save: false,
        schema: 0,
        body: vec![],
    };
    let key = json!({"Ua": {"seed": "s", "kind": 1, "account": 0, "index": 0}});
    let attempt = of::<ZetherAnonAttempt>(
        json!({"op": "op-1", "state": {"Expired": {"basis": "Majority"}}, "relayer": "r-1",
        "fee": "1", "valid_until_block": 9, "job": "dead", "job_reason": "why", "amount": AMOUNT,
        "change": AMOUNT}),
    );
    let choice: Choice = serde_json::from_value(json!({"op": "o", "scan": scan,
        "note": {"Root": {"root": 1}}, "position": 1, "payout": {"Public": "Public"},
        "recipient": "r", "amount": 987_654_321u64, "relayers": [relayer], "request": {"v": AMOUNT},
        "confirmed": null, "change": 987_654_321u64, "valid_blocks": 9, "rest": 987_654_321u64}))
    .unwrap();
    let envelope = json!({"valid_until": 1, "mode": 0, "relayer": null, "fee": "0",
        "fee_recipient": null});
    let leg_to = json!({"to_ua": "p", "amount": AMOUNT});
    let transfer = json!({"seed": "s", "account": 0, "chain": "c", "token": "t", "batch": "b",
        "to_ua": "p", "amount": AMOUNT, "valid_until_block": 9, "envelope": envelope,
        "table_bits": null, "bound_bits": null});
    // which legs are real, and how many are not
    let multi = json!({"seed": "s", "account": 0, "chain": "c", "token": "t", "batch": "b",
        "recipients": [leg_to], "decoys": 987_654_321u64, "decoy_fee": "0", "ua_signer_gas": 0,
        "valid_until_block": 9, "envelope": envelope, "table_bits": null, "bound_bits": null});
    let cmd = json!({"amount": AMOUNT}).to_string();
    let recovered = RecoveredLine {
        root: Some(987_654_321),
        from: Some(987_654_321),
        label: Some([231; 32]),
        v: PoolAmount::Unknown,
        passed: false,
        k: 0,
        outcome: LineRoot::Own,
        spends: vec![],
        end: LineEnd::Live(1),
        live_v: PoolAmount::Unknown,
        nullifier: None,
    };
    let name = Name::Entry {
        root: 987_654_321,
        position: 987_654_321,
        mark: 1,
    };
    let kept = Selection {
        entries: vec![(name, String::new())],
        next: Some((987_654_321, 987_654_321, 1)),
    };
    // a path is its leaf's place in the tree
    let path = crate::confidential::pool_read::HeadAssoc {
        root: [0; 32],
        path: Some([[231; 32]; DEPTH]),
        tree: TreeState::empty(),
        epoch: 0,
        positions: vec![],
    };
    let shown = [
        of::<ZetherAnonAmount>(known.clone()),
        of::<ZetherAnonAmount>(json!({"Unverified": {"amount": AMOUNT}})),
        of::<ZetherAnonCredit>(json!({"nf": secret, "amount": known})),
        of::<ZetherAnonTaxReference>(
            json!({"Opened": {"reference": {"salt": secret, "pay_no": secret}}}),
        ),
        of::<Paid>(paid),
        of::<ZetherAnonAuditAmount>(known.clone()),
        of::<ZetherAnonAuditSpend>(json!({"position": 1, "nf": "n", "kind": 4, "fee": "0",
            "payout": {"Taxed": {"legs": [{"to": "p", "amount": known}]}},
            "link": {"Label": {"label": secret}}})),
        of::<ZetherAnonWithdraw>(json!({"scan": scan, "note": {"Root": {"root": 1}},
            "position": 1, "leg": "Public", "recipient": "r", "amount": "1", "relayers": [relayer],
            "change": AMOUNT, "valid_blocks": 9})),
        of::<ZetherAnonWithdrawHidden>(json!({"scan": scan, "note": {"Root": {"root": 1}},
            "position": 1, "recipient": "r", "y_rcpt": "y", "amount": AMOUNT, "relayers": [relayer],
            "valid_blocks": 9})),
        of::<ZetherAnonDepositHidden>(
            json!({"seed": "s", "account": 0, "chain": "c", "token": "t",
            "amount": AMOUNT, "payee": {"Request": {"request": secret}}, "valid_until_block": 9,
            "relayer": relayer}),
        ),
        of::<crate::confidential::AnonPayee>(json!({"Request": {"request": secret}})),
        of::<ZetherAnonRagequitProve>(json!({"scan": scan, "note": {"Root": {"root": 1}},
            "confirmed": terms, "valid_until_block": 9})),
        of::<ZetherAnonRagequitHandoff>(handoff.clone()),
        of::<ZetherAnonRagequitSign>(json!({"scan": scan, "key": key, "handoff": handoff,
            "value": AMOUNT})),
        attempt.clone(),
        format!("{choice:?}"),
        format!(
            "{:?}",
            Roots {
                lines: [(3, line.clone())].into(),
                ..Roots::default()
            }
        ),
        of::<super::super::ZetherBalance>(json!({"amount": AMOUNT, "block": 1, "acc_seq": 1})),
        of::<super::super::ZetherTransfer>(transfer),
        of::<super::super::ZetherLeg>(leg_to.clone()),
        of::<super::super::ZetherTransferMulti>(multi),
        format!(
            "{:?}",
            ZetherCmd::from_json("encrypt", cmd.as_bytes()).unwrap()
        ),
        format!(
            "{:?}",
            RagequitShown {
                depositor: [1; 32],
                value: 987_654_321
            }
        ),
        format!("{:?}", LinkLabel::Present(Some([231; 32]))),
        // which records are the wallet's: a line's root, label and live position, the nullifiers of its spends
        of::<ZetherAnonNote>(
            json!({"root": 987_654_321u64, "position": 987_654_321u64, "label": secret,
            "depositor": secret, "value": "Unknown", "live_value": "Unknown", "state": "Spendable",
            "exit": null, "kem_version": null}),
        ),
        format!("{recovered:?}"),
        of::<ZetherAnonNoteRef>(json!({"Root": {"root": 987_654_321u64}})),
        of::<ZetherAnonNoteRef>(json!({"Label": {"label": secret}})),
        of::<crate::op::row::Ends>(json!({"Ragequit": {"nf": secret}})),
        of::<crate::confidential::zether_tax_read::Built>(
            json!({"salt": secret, "statement": secret, "note": 987_654_321u64}),
        ),
        format!("{:?}{kept:?}{path:?}", kept.entries[0].0),
        format!("{:?}", {
            let (root, position, mark) = (987_654_321, 987_654_321, 0);
            [
                Name::Entry {
                    root,
                    position,
                    mark,
                },
                Name::Unused {
                    root,
                    position,
                    mark,
                },
            ]
        }),
        of::<crate::wallet::PayMeta>(json!({"salt": secret, "pay_no": secret, "save": false,
            "body": "None"})),
        format!("{leg:?}{all:?}{meta:?}"),
        format!("{:?}{:?}", stated, InvoiceTax::Amount(987_654_321)),
        format!(
            "{:?}",
            Scanned {
                notes: vec![line.clone()],
                ..Scanned::default()
            }
        ),
        format!(
            "{:?}",
            Line {
                line,
                entry: None,
                at: None,
                label: LabelState::Open,
                creator: false,
                depositor: None,
            }
        ),
    ];
    let tells =
        |s: &&String| s.contains(AMOUNT) || s.contains(&secret[2..]) || s.contains("231, 231");
    let told: Vec<_> = shown.iter().filter(tells).collect();
    assert!(
        told.is_empty(),
        "{} of {}: {told:#?}",
        told.len(),
        shown.len()
    );
    // what a log needs of an attempt that does not land
    for told in ["op-1", "Expired", "r-1", "dead", "why"] {
        assert!(attempt.contains(told), "{told}: {attempt}");
    }
}

/// The same of a PQZ payment and balance: neither the amount nor how many legs are decoys.
#[cfg(feature = "pqz")]
#[test]
fn a_log_line_holds_no_hidden_value_of_pqz() {
    use super::super::{PqzBalance, PqzBalanceAll, PqzLeg, PqzTransfer, PqzTransferMulti};
    const AMOUNT: &str = "987654321";
    fn of<T: serde::de::DeserializeOwned + std::fmt::Debug>(v: Value) -> String {
        format!("{:?}", serde_json::from_value::<T>(v).unwrap())
    }
    let balance = json!({"amount": AMOUNT, "block": 1, "p": 1, "send_counter": 1});
    let leg = json!({"to_ua": "p", "amount": AMOUNT});
    let mut one = json!({"signer": {"Ua": {"seed": "s", "kind": 1, "account": 0, "index": 0}},
        "chain": "c", "token": "t", "batch": "b", "key_version": 0, "valid_until_block": 9,
        "envelope": {"valid_until": 1, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null}});
    let mut multi = one.clone();
    one["to_ua"] = json!("p");
    one["amount"] = json!(AMOUNT);
    multi["legs"] = json!([leg]);
    multi["decoys"] = json!(987_654_321);
    multi["decoy_fee"] = json!("0");
    let shown = [
        of::<PqzBalance>(balance.clone()),
        of::<PqzBalanceAll>(json!({"amount": AMOUNT, "versions": [balance]})),
        of::<PqzTransfer>(one),
        of::<PqzLeg>(leg),
        of::<PqzTransferMulti>(multi),
    ];
    let told: Vec<_> = shown.iter().filter(|s| s.contains(AMOUNT)).collect();
    assert!(told.is_empty(), "{told:#?}");
}

/// A kept record's plaintext (amounts, a request, a reference) and a command that carries one are bytes in buffers cleared on drop
/// (`json_bytes`): the door's JSON commands for a record make copies that nothing clears, and so does each plain `to_vec` or
/// `to_string` of a file here, but the ones named: what is public, and what a call returns as text.
#[test]
fn a_kept_plaintext_is_in_no_command() {
    /// Its file, what it writes, and why it is public.
    const PUBLIC: [(&str, &str); 17] = [
        // storage words as the chain holds them
        ("zether_received.rs", "serde_json::to_vec(&v)"),
        ("zether_tax_sent.rs", "serde_json::to_vec(&v)"),
        ("zether_tax.rs", "serde_json::to_vec(&words)"),
        ("pqz_tax.rs", "serde_json::to_vec(&debit)"),
        // what the store holds: sealed boxes and the index's sealed names
        ("pool_shelf.rs", "serde_json::to_vec(t)"),
        ("pool_shelf.rs", "serde_json::to_string(&ix)"),
        ("pool_by_id.rs", "serde_json::to_vec(&i)"),
        ("pool_by_id.rs", "serde_json::to_string(&c.next)"),
        // what a verifier is asked, as sent
        ("verifier.rs", "self.request.to_string().into_bytes()"),
        // the same request as the verifier's store lists it, as sent
        ("verifier.rs", "row.to_string().into_bytes()"),
        // the PQZ pool's lists as every reader has them, and the place of the read in them
        ("kept.rs", "serde_json::to_string(v)"),
        // the evidence of the auditor links: landed calldata
        ("audit.rs", "serde_json::to_vec(&all)"),
        // a token's terms and keys, as read
        ("tax_read.rs", "serde_json::to_vec(k)"),
        ("tax_read.rs", "serde_json::to_string(v)"),
        ("zether_tax_read.rs", "serde_json::to_string(v)"),
        // not public: the terms a member reads before it attests, which are what the call returns
        ("pool_custody.rs", "serde_json::to_string(&shown)"),
        ("custody.rs", "serde_json::to_string(&shown)"),
    ];
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/confidential")];
    let mut met = std::collections::BTreeSet::new();
    let mut told = vec![];
    while let Some(d) = dirs.pop() {
        for f in std::fs::read_dir(d).unwrap() {
            let p = f.unwrap().path();
            let name = p.file_name().unwrap().to_str().unwrap().to_owned();
            if p.is_dir() {
                dirs.push(p);
                continue;
            }
            if name.contains("tests") || !name.ends_with(".rs") {
                continue;
            }
            for (i, l) in std::fs::read_to_string(&p).unwrap().lines().enumerate() {
                let plain = [
                    "poolSealRecord",
                    "poolOpenRecord",
                    "serde_json::to_vec",
                    "serde_json::to_string",
                    ".to_string().as_bytes()",
                    ".to_string().into_bytes()",
                ];
                if l.trim_start().starts_with("//") || !plain.iter().any(|c| l.contains(c)) {
                    continue;
                }
                match PUBLIC.iter().position(|(f, w)| *f == name && l.contains(w)) {
                    Some(k) => _ = met.insert(k),
                    None => told.push(format!("{name}:{}: {}", i + 1, l.trim())),
                }
            }
        }
    }
    assert!(told.is_empty(), "{told:#?}");
    assert_eq!(met.len(), PUBLIC.len(), "each named one is there: {met:?}");
    // the tag of a payment and the debit of the PQZ pool's step 1, below the SDK
    let seal = include_str!("../../../ua-rs/src/wallet/store_seal.rs");
    assert_eq!(
        seal.matches("data].concat()").count(),
        seal.matches("Zeroizing::new([&r[..], data].concat())")
            .count()
    );
    assert!(seal.contains("data].concat()"));
    let step1 = include_str!("../../../ua-rs/src/facade/pqz/step1.rs");
    assert!(step1.contains("let debit = crate::facade::json_bytes("));
}

/// The states a line takes by tier (ZAP-0078): an unpassed delivery is "unpassed" on every tier; a waiting line, an
/// excluded label and a revocable note keep their names; only the last row differs by tier.
#[test]
fn note_states_by_tier() {
    use ZetherAnonNoteState as S;
    let line = |passed: bool, creator: bool, label: LabelState, at: Option<u64>| Line {
        line: json!({"root": 3, "label": "0x01", "v": {"value": 5}, "liveV": {"value": 5}, "passed": passed,
            "outcome": {"received": 1}, "end": {"live": 3}, "spends": [], "nullifier": null}),
        entry: Some((3, POOL_MARK_REOPENABLE)),
        at,
        label,
        creator,
        depositor: None,
    };
    for (l, want) in [
        (line(false, true, LabelState::Open, None), [S::Unpassed; 3]),
        (line(true, true, LabelState::Open, None), [S::Revocable; 3]),
        (
            line(true, false, LabelState::Excluded, None),
            [S::LockedForAnotherOwner; 3],
        ),
        (
            line(true, true, LabelState::Excluded, None),
            [S::Excluded; 3],
        ),
        (
            line(true, false, LabelState::NoWitness, None),
            [S::NoVerifiedWitness; 3],
        ),
        (
            line(true, false, LabelState::Open, Some(4)),
            [S::Waiting; 3],
        ),
        (
            line(false, false, LabelState::Open, None),
            [S::Spendable, S::Watched, S::Received],
        ),
        (
            line(false, false, LabelState::OlderRoot, None),
            [S::SpendableOlderRoot, S::Watched, S::Received],
        ),
    ] {
        let got =
            [Tier::Spend, Tier::Full, Tier::Incoming].map(|t| note(t, &l, CAPACITY - 1).state);
        assert_eq!(got, want, "{l:?}");
    }
    // ZAP-0069: at a full tree no withdraw passes. A received `LINEAGE` note is locked, its exit the cooperative one; an
    // own one keeps its ragequit; a received `CREATOR` one stays the depositor's to revoke. The control: one leaf less
    let mut own = line(false, false, LabelState::Open, None);
    own.line["outcome"] = json!("own");
    for (l, state, exit) in [
        (
            line(false, false, LabelState::Open, None),
            [
                S::LockedForAnotherOwner,
                S::LockedForAnotherOwner,
                S::Received,
            ],
            Some(ZetherAnonExit::Cooperative),
        ),
        (
            own,
            [S::Spendable, S::Watched, S::Received],
            Some(ZetherAnonExit::Ragequit),
        ),
        (
            line(true, true, LabelState::Open, None),
            [S::Revocable; 3],
            None,
        ),
    ] {
        for (tier, state) in [Tier::Spend, Tier::Full, Tier::Incoming]
            .into_iter()
            .zip(state)
        {
            let got = note(tier, &l, CAPACITY);
            assert_eq!((got.state, got.exit), (state, exit), "{l:?}");
            assert_eq!(note(tier, &l, CAPACITY - 1).exit, None, "the control");
        }
    }
}

/// ZAP-0056 "Which block", ZAP-0078: a note in a block above the final one is in no shown state; once that block is
/// final the scan shows it.
#[tokio::test(flavor = "multi_thread")]
async fn note_above_the_final_block_not_shown() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "unspent", Some("full")).await;
    let set = bip39_set(&s).await;
    let (ua, _) = expected(h, "unspent");
    let r = req(&set, &ua, &token);
    published(&s, &c, &r, &[1]);
    let at_final = scan(&s, &r).await.unwrap();
    let (s2, c2, _) = one(h, "unspent", None).await;
    let r2 = req(&bip39_set(&s2).await, &ua, &token);
    published(&s2, &c2, &r2, &[1]);
    let fresh = scan(&s2, &r2).await.unwrap();
    assert_eq!(at_final.notes, fresh.notes, "the head's pages not shown");
}

/// The notes no delivery brought (`kem_version` none): each one's value and live value.
fn own(n: &ZetherAnonNotes) -> Vec<(ZetherAnonAmount, ZetherAnonAmount)> {
    n.notes
        .iter()
        .filter(|x| x.kem_version.is_none())
        .map(|x| (x.value.clone(), x.live_value.clone()))
        .collect()
}

/// ZAP-0053 (1), the spend tier (ZAP-0078 "Display states"): b's own hidden self-deposit on `lineage_bundle` (1000,
/// spent by a hidden-amount withdraw of 150 to a) shows the chain-confirmed value from transfer recovery with the
/// Zether account's key, its live note 850; the same scan without the account matches no transfer to the sink, so no
/// own hidden deposit (control).
/// The reads are the same in both: every hidden deposit's transfer words, whole pages (ZAP-0056 "Privacy").
#[tokio::test(flavor = "multi_thread")]
async fn own_hidden_deposit_value_from_the_zether_account() {
    let h = history("lineage_bundle");
    let (ua, _) = expected(h, "final");
    let mut traces = vec![];
    let mut got = vec![];
    for account in [Some(0), None] {
        let (s, c, token) = one(h, "final", None).await;
        let set = bip39_set(&s).await;
        let mut r = req(&set, &ua, &token);
        published(&s, &c, &r, &[1]);
        r.account = account;
        (r.table_bits, r.bound_bits) = (Some(18), Some(20));
        got.push(scan(&s, &r).await.unwrap());
        traces.push(token_slots(&c, &token).0);
    }
    assert_eq!(
        own(&got[0]),
        vec![(value(1000), value(850))],
        "{:?}",
        got[0]
    );
    assert_eq!(own(&got[1]), vec![], "{:?}", got[1]);
    assert_eq!(traces[0], traces[1], "the account changed the reads");
}

/// ZAP-0053 (3): b's received hidden credits on `bound_bundle` (2^20 and 2^20 + 1) read from the slots of
/// `poolCredits[nf]` with the Zether account's key: the first recovered, the second `above bound` (ZAP-0078: distinct
/// from `unknown`); kept with the notes (`zether_anon_notes` answers them, nothing read). Without the account none is
/// read. A Zether account of another UA is refused (`Argument`), nothing committed.
#[tokio::test(flavor = "multi_thread")]
async fn received_hidden_credits_from_the_slots() {
    let h = history("bound_bundle");
    // b's Zether UA, as `lineage_bundle`'s (the fixture's seeds are one per history)
    let (ua, _) = expected(history("lineage_bundle"), "final");
    let (s, c, token) = one(h, "final", None).await;
    let set = bip39_set(&s).await;
    let mut r = req(&set, &ua, &token);
    (r.table_bits, r.bound_bits) = (Some(18), Some(20));
    r.account = Some(1);
    assert!(matches!(scan(&s, &r).await, Err(SdkError::Argument)));
    assert!(
        log(&c).is_empty(),
        "a page was read for another UA's account"
    );
    r.account = Some(0);
    let got = scan(&s, &r).await.unwrap();
    let mut w: Vec<ZetherAnonAmount> = got.credits.iter().map(|x| x.amount.clone()).collect();
    w.sort_by_key(|x| serde_json::to_string(x).unwrap());
    assert_eq!(
        w,
        vec![ZetherAnonAmount::AboveBound, value(1 << 20)],
        "{got:?}"
    );
    forget(&c);
    assert_eq!(notes(&s, &r).await.unwrap(), got);
    assert!(log(&c).is_empty());
    let (s2, _c2, _) = one(h, "final", None).await;
    let set2 = bip39_set(&s2).await;
    let bare = scan(&s2, &req(&set2, &ua, &token)).await.unwrap();
    assert!(bare.credits.is_empty(), "{bare:?}");
}

/// ZAP-0053 (1), (3): a scan without the account reads past the own hidden deposits and credits; the next scan with it
/// reads from position 0 again and shows what a fresh wallet's shows, so nothing passed without the key is missed.
#[tokio::test(flavor = "multi_thread")]
async fn account_named_later_reads_from_zero() {
    for name in ["lineage_bundle", "lineage_compact", "bound_bundle"] {
        let h = history(name);
        let (ua, _) = expected(history("lineage_bundle"), "final");
        let (s, c, token) = one(h, "final", None).await;
        let set = bip39_set(&s).await;
        let bare = req(&set, &ua, &token);
        published(&s, &c, &bare, &[1]);
        let mut keyed = bare.clone();
        (keyed.account, keyed.table_bits, keyed.bound_bits) = (Some(0), Some(18), Some(20));
        scan(&s, &bare).await.unwrap();
        let later = scan(&s, &keyed).await.unwrap();
        let (s2, c2, _) = one(h, "final", None).await;
        keyed.seed = bip39_set(&s2).await;
        published(&s2, &c2, &keyed, &[1]);
        let fresh = scan(&s2, &keyed).await.unwrap();
        assert_eq!(later, fresh, "{name}: the account's amounts missed");
        // from here on the checkpoint is the account's: the same answer, resumed
        assert_eq!(scan(&s2, &keyed).await.unwrap(), fresh, "{name}");
    }
}

#[path = "pool_asp_tests.rs"]
mod asp;

#[path = "pool_long_tests.rs"]
mod long;

#[path = "pool_state_tests.rs"]
mod state;

/// ZAP-0078: a line of more spends than one record holds is kept in records of [`SPENDS_MAX`] of them, read back whole; a
/// scan that adds one writes the line's record and the last of them alone; one of them missing or another's is a store fault.
#[tokio::test(flavor = "multi_thread")]
async fn line_of_many_spends_is_kept_in_records() {
    let w = W1::over("import_lines", "full").await;
    w.scan().await;
    let mut st = w.state().await;
    let (root, l) = st
        .lines
        .iter()
        .find(|(_, l)| !spends(l).is_empty())
        .expect("a line with a spend");
    let (root, mut l) = (*root, l.clone());
    let one = spends(&l)[0].clone();
    let many = |n: usize| json!(vec![one.clone(); n]);
    let n = 3 * SPENDS_MAX + 500;
    super::super::set(&mut l.line, "spends", many(n)).unwrap();
    let was = l.clone();
    st.lines.insert(root, l.clone());
    w.commit(st).await;
    let of_line = |n: &Name| matches!(n, Name::Record { key, .. } if key.starts_with(&format!("spends-{root}-")));
    assert_eq!(w.names().await.iter().filter(|n| of_line(n)).count(), 4);
    let st = w.state().await;
    assert!(spends(&st.lines[&root]) == spends(&was), "read back whole");
    // one more
    super::super::set(&mut l.line, "spends", many(n + 1)).unwrap();
    let out = seal_line(&w.spend(), Tier::Spend, root, &l, Some(&was)).unwrap();
    let names: Vec<Name> = out.into_iter().map(|(n, _)| n).collect();
    let last = spends_name(Tier::Spend, root, 3);
    assert_eq!(names, [last.clone(), line_name(Tier::Spend, root)]);
    // the last with one spend that is not the line's, then missing
    let (items, all) = (w.items(), w.names().await);
    let scope = w.scope();
    let mut other = vec![one.clone(); 500];
    other[7]["nf"] = json!(crate::text::hex(&[7; 32]));
    let other = seal(&w.spend(), LINE_RECORD, &other).unwrap();
    crate::confidential::pool_store::by_id::put(&w.s, &w.set, &scope, &last, &other)
        .await
        .unwrap();
    assert!(w.load(&all).await.unwrap().is_none(), "another's spends");
    w.put_back(items);
    assert!(w.load(&all).await.unwrap().is_some(), "control");
    crate::confidential::pool_store::by_id::remove(&w.s, &w.set, &scope, &last)
        .await
        .unwrap();
    assert!(w.load(&all).await.unwrap().is_none(), "a missing record");
}
