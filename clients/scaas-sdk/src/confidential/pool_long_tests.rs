// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A history longer than one read (ZAP-0056's Change of 2026-12-23): `state.json`'s pools followed by leaves of nobody, read in
//! runs, the pinned block pruned between them; and the payment KEM versions a scan tries. UNAUDITED.
use super::*;
use crate::confidential::pool_read::tests::{fake_chain, note_root};
use crate::confidential::pool_read::RUN;
use crate::confidential::pool_receive::tests::code;
use crate::confidential::words::be;

/// `w` with its byte field `label` holding `v`.
pub(super) fn with_field(mut w: W, label: &str, v: u64) -> W {
    let (_, _, byte, width) = pin_row(label);
    let (byte, width) = (byte as usize, width as usize);
    w[32 - byte - width..32 - byte].copy_from_slice(&v.to_be_bytes()[8 - width..]);
    w
}

pub(super) fn token(w: &W1) -> String {
    w.r.token.to_ascii_lowercase()
}

pub(super) fn slot(label: &str) -> W {
    crate::confidential::pool_read::tests::pin_slot(label)
}

/// `w`'s pool holds `n` leaves: those of its page set, then `filler`'s; its newest root theirs.
pub(super) fn lengthen(w: &W1, n: u64, filler: impl Fn(u64) -> u64) {
    let t = token(w);
    let counters = get_word(&w.c, &t, &slot("nextIndex"));
    let own = u64::from_be_bytes({
        let (_, _, byte, width) = pin_row("nextIndex");
        let mut b = [0u8; 8];
        let (byte, width) = (byte as usize, width as usize);
        b[8 - width..].copy_from_slice(&counters[32 - byte - width..32 - byte]);
        b
    });
    let own = own.min(OWN.with(|o| o.get()).unwrap_or(own));
    OWN.with(|o| o.set(Some(own)));
    let mut leaves: Vec<W> = (0..own)
        .map(|i| get_word(&w.c, &t, &keyed("leaves[U]", &be(i))))
        .collect();
    for i in own..n {
        let leaf = be(1_000_000 + filler(i));
        put_word(&w.c, &t, &keyed("leaves[U]", &be(i)), &leaf);
        leaves.push(leaf);
    }
    put_word(&w.c, &t, &slot("roots[0]"), &note_root(&leaves));
    let c = with_field(counters, "nextIndex", n);
    put_word(&w.c, &t, &slot("nextIndex"), &with_field(c, "rootCount", 1));
}

/// The count `label` of `w`'s pool one lower.
fn one_fewer(w: &W1, label: &str) {
    let (t, at) = (token(w), slot(label));
    let c = get_word(&w.c, &t, &at);
    let (n, _) = crate::confidential::pool_deposit::tests::counted(c, label);
    put_word(&w.c, &t, &at, &with_field(c, label, n - 1));
}

thread_local! {
    /// the leaves of the page set this thread's pool began with
    static OWN: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
}

pub(super) async fn long(name: &str, at: &str, n: u64) -> W1 {
    OWN.with(|o| o.set(None));
    let w = W1::over(name, at).await;
    lengthen(&w, n, |i| i);
    w
}

/// At the `k`-th request for the leaf `leaf`, the block it names and every one below are gone from the node and its final
/// block is two higher; `then` changes the chain with it.
fn prune_at(
    w: &W1,
    leaf: u64,
    k: usize,
    then: impl Fn(&mut crate::confidential::pool_read::tests::fake_chain::Chain) + Send + Sync + 'static,
) {
    prune_when(w, &keyed("leaves[U]", &be(leaf)), k, then)
}

/// [`prune_at`] at the `k`-th request for the word `at`.
fn prune_when(
    w: &W1,
    at: &W,
    k: usize,
    then: impl Fn(&mut crate::confidential::pool_read::tests::fake_chain::Chain) + Send + Sync + 'static,
) {
    let at = crate::text::hex(at);
    let prev = w.c.lock().unwrap().on_rpc.take();
    let state = std::sync::Mutex::new((0usize, 0u64));
    w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        let i = match r["method"].as_str()? {
            "eth_getStorageAt" => 2,
            "eth_getCode" => 1,
            _ => return prev.as_ref().and_then(|f| f(cc, r)),
        };
        let n = r["params"][i]["blockHash"]
            .as_str()
            .and_then(crate::confidential::pool_read::tests::number_of_hash);
        let mut s = state.lock().unwrap();
        if i == 2 && s.1 == 0 {
            let asked = r["params"][1]
                .as_str()?
                .trim_start_matches("0x")
                .to_ascii_lowercase();
            if format!("0x{asked:0>64}") == at {
                s.0 += 1;
                if s.0 == k {
                    s.1 = n?;
                    cc.finalized += 2;
                    cc.head += 2;
                    then(cc);
                }
            }
        }
        if n.is_some_and(|n| n <= s.1) {
            return Some(json!({"error": {"code": -32000, "message": "missing trie node"}}));
        }
        prev.as_ref().and_then(|f| f(cc, r))
    }));
}

/// How often the word `at` was asked for.
fn times(w: &W1, at: &W) -> usize {
    let at = crate::text::hex(at);
    let of = |r: &&Value| {
        r["method"] == "eth_getStorageAt"
            && r["params"][1].as_str().is_some_and(|s| {
                format!("0x{:0>64}", s.trim_start_matches("0x").to_ascii_lowercase()) == at
            })
    };
    log(&w.c).iter().filter(of).count()
}

/// How often the leaf `i` was asked for.
fn asked(w: &W1, i: u64) -> usize {
    times(w, &keyed("leaves[U]", &be(i)))
}

/// A pool of 65,537 leaves, one more than a read took before: its notes are the short pool's, the checkpoint stands at its
/// end, and the next scan goes on from there.
#[tokio::test(flavor = "multi_thread")]
async fn history_above_one_read_is_read_in_runs() {
    let want = fresh("import_lines", "full").await;
    let w = long("import_lines", "full", 65_537).await;
    assert_eq!(w.scan().await.notes, want);
    let (c, _) = w.ckpt().await;
    assert_eq!((c.next, c.number), (65_537, FINAL));
    assert_eq!((asked(&w, 0), asked(&w, 65_536)), (1, 1));
    let runs = times(&w, &slot("nextIndex"));
    assert_eq!(runs, 129, "runs of {RUN} leaves");
    advance(&w.c, 2);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(!w.read("leaves[U]", 65_536), "from the checkpoint");
}

/// ZAP-0056 "a reader never refuses an honest history for its length": a run's words are asked for together, so it needs few
/// round trips of its deadline. The node answers no more once a leaf is asked for, whichever comes first: at most the four its threads
/// were at by then, so never a whole group of 32, and the next one is not asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runs_words_are_asked_for_together() {
    let w = long("import_lines", "full", RUN).await;
    let leaves: Vec<_> = (0..RUN)
        .map(|i| crate::text::hex(&keyed("leaves[U]", &be(i))))
        .collect();
    w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        let at = r["params"][1].as_str()?.trim_start_matches("0x");
        cc.stall |= leaves.contains(&format!("0x{:0>64}", at.to_ascii_lowercase()));
        None
    }));
    let asked = || (0..RUN).filter(|i| self::asked(&w, *i) > 0).count();
    let ask = w.r.clone();
    let s = w.s.clone();
    let scan = tokio::spawn(async move { scan(&s, &ask).await.map(|_| ()) });
    for _ in 0..6_000 {
        if asked() >= 32 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(asked(), 32);
    scan.abort();
}

/// The pinned block pruned in the middle of the second run, and the newer one in the third: the runs already read stay (their
/// leaves asked once), the read ends at the last block, and the notes are the short pool's.
#[tokio::test(flavor = "multi_thread")]
async fn pruned_block_keeps_the_runs_read() {
    for name in ["import_lines", "creator_lines"] {
        let want = fresh(name, "full").await;
        let w = long(name, "full", 3 * RUN + 7).await;
        prune_at(&w, RUN + 9, 1, |_| {});
        prune_at(&w, 2 * RUN + 3, 1, |_| {});
        assert_eq!(w.scan().await.notes, want, "{name}");
        assert_eq!(w.ckpt().await.0.number, FINAL + 4, "{name}: the last block");
        for i in [0, RUN - 1, RUN + 8, 2 * RUN + 2, 3 * RUN + 6] {
            // the pruned run's own first part is asked again with it
            let again = usize::from(i == RUN + 8 || i == 2 * RUN + 2);
            assert_eq!(asked(&w, i), 1 + again, "{name}: leaf {i}");
        }
        assert_eq!(notes(&w.s, &w.r).await.unwrap().notes, want);
    }
}

/// Nothing is kept before the last run: with no block served any more the scan fails, and the store holds what it held.
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_read_commits_nothing() {
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    // the newer block too, at once
    prune_at(&w, RUN, 1, |cc| {
        cc.finalized -= 2;
    });
    let e = scan(&w.s, &w.r).await.unwrap_err();
    assert_eq!(e.code(), "EndpointAllFailed", "{e:?}");
    assert!(w.items().is_empty(), "{:?}", w.items().keys());
    assert!(notes(&w.s, &w.r).await.unwrap().notes.is_empty());
}

/// A newer block that does not hold the runs read as its prefix (another leaf below them, fewer leaves, another block at the
/// height they were read at; the same leaves, which their root says, and one delivery, spend or deposit fewer, which no root
/// does): the read starts again from position 0 at that block, and shows its notes.
#[tokio::test(flavor = "multi_thread")]
async fn newer_block_of_another_prefix_restarts_the_read() {
    use core::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let want = fresh("import_lines", "full").await;
    for what in [
        "another leaf",
        "shorter",
        "another block",
        "a delivery fewer",
        "a spend fewer",
        "a deposit fewer",
    ] {
        let w = long("import_lines", "full", 2 * RUN + 1).await;
        // the other branch's words, taken from a pool of its own
        let other = long("import_lines", "full", 2 * RUN + 1).await;
        match what {
            "shorter" => lengthen(&other, 20, |i| i),
            "another leaf" => lengthen(&other, 2 * RUN + 1, |i| i + u64::from(i == 100)),
            "a delivery fewer" => one_fewer(&other, "deliveryCount"),
            "a spend fewer" => one_fewer(&other, "spendCount"),
            "a deposit fewer" => {
                let n = positions(&other.c, &token(&other)).len() as u64;
                let at = slot("depositLabels.length");
                put_word(&other.c, &token(&other), &at, &be(n - 1));
            }
            _ => {}
        }
        // what a read of that branch alone shows
        let want = match what.ends_with("fewer") {
            true => other.scan().await.notes,
            false => want.clone(),
        };
        let words = other.c.lock().unwrap().storage.clone();
        let undone = Arc::new(AtomicBool::new(false));
        let now = undone.clone();
        let named = format!("0x{FINAL:x}");
        w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
            let of = r["method"] == "eth_getBlockByNumber" && r["params"][0] == named.as_str();
            (of && now.load(SeqCst)).then(|| {
                let mut b = fake_chain::block(cc, FINAL);
                b["hash"] = json!(fake_chain::hash_of(FINAL - 1));
                json!({ "result": b })
            })
        }));
        prune_at(&w, RUN + 9, 1, move |cc| {
            cc.storage = words.clone();
            undone.store(what == "another block", SeqCst);
        });
        assert_eq!(w.scan().await.notes, want, "{what}");
        assert_eq!(asked(&w, 0), 2, "{what}: from position 0");
        let (c, _) = w.ckpt().await;
        let end = if what == "shorter" { 20 } else { 2 * RUN + 1 };
        assert_eq!((c.next, c.number), (end, FINAL + 2), "{what}");
    }
}

/// Under `CHAIN_DERIVED` an exclusion between two runs moves the epoch: the deposit pages are read again from position 0 at the
/// newer block, and the note under the excluded label is shown so.
#[tokio::test(flavor = "multi_thread")]
async fn epoch_moved_between_runs_rereads_the_deposits() {
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    let t = token(&w);
    chain_derived(&w.c, &t, 0);
    let plain = w.scan().await.notes;
    let under = |l: &W| plain.iter().any(|n| n.label == crate::text::hex(l));
    let all = positions(&w.c, &t);
    let label = all.iter().map(|d| d.label).find(under);
    let label = label.expect("a note under a deposit's label");
    let v = long("import_lines", "full", 2 * RUN + 1).await;
    chain_derived(&v.c, &t, 0);
    // the same pool with that deposit excluded
    let x = long("import_lines", "full", 2 * RUN + 1).await;
    let s = keyed("deposits[V].excluded", &label);
    let mut b = get_word(&x.c, &t, &s);
    b[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(&x.c, &t, &s, &b);
    chain_derived(&x.c, &t, 1);
    let words = x.c.lock().unwrap().storage.clone();
    let want = x.scan().await.notes;
    assert_ne!(want, plain, "the exclusion shows");
    prune_at(&v, RUN + 9, 1, move |cc| cc.storage = words.clone());
    assert_eq!(v.scan().await.notes, want);
    assert_eq!(asked(&v, 0), 1, "the leaves of the first run stay");
    let (c, _) = v.ckpt().await;
    assert_eq!((c.epoch, c.number), (1, FINAL + 2));
}

/// Every run stands at the first one's block while the node serves it, though the chain goes on between them.
#[tokio::test(flavor = "multi_thread")]
async fn runs_stand_at_one_block() {
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    let c = w.c.clone();
    let at = crate::text::hex(&keyed("leaves[U]", &be(RUN)));
    w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        let s = r["params"][1].as_str().unwrap_or_default();
        if format!("0x{:0>64}", s.trim_start_matches("0x").to_ascii_lowercase()) == at {
            (cc.finalized, cc.head) = (cc.finalized + 2, cc.head + 2);
        }
        None
    }));
    w.scan().await;
    assert!(c.lock().unwrap().finalized > FINAL, "the chain went on");
    assert_eq!(w.ckpt().await.0.number, FINAL);
    let blocks: BTreeSet<String> = log(&w.c)
        .iter()
        .filter(|r| r["method"] == "eth_getStorageAt")
        .map(|r| r["params"][2]["blockHash"].to_string())
        .collect();
    assert_eq!(blocks.len(), 1, "{blocks:?}");
}

/// The pinned number under another hash after the first run (a chain that replaced its final block): the read fails and commits
/// nothing, by the hash the later run is held to (the first run ended with its own check good). The control, the same hook
/// with the block's own hash, reads the whole.
#[tokio::test(flavor = "multi_thread")]
async fn another_block_at_the_pinned_number_is_a_failed_read() {
    for replaced in [true, false] {
        let w = long("import_lines", "full", 2 * RUN + 1).await;
        let at = crate::text::hex(&keyed("leaves[U]", &be(RUN - 1)));
        // the headers of the pinned number asked for since the first run's last leaf: its closing check is the first
        let after = core::sync::atomic::AtomicU64::new(0);
        w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
            let order = core::sync::atomic::Ordering::SeqCst;
            if r["method"] == "eth_getStorageAt" {
                let s = r["params"][1].as_str()?.trim_start_matches("0x");
                if format!("0x{:0>64}", s.to_ascii_lowercase()) == at {
                    after.store(1, order);
                }
            }
            let named = format!("0x{FINAL:x}");
            if r["method"] != "eth_getBlockByNumber" || r["params"][0] != named.as_str() {
                return None;
            }
            let mut b = fake_chain::block(cc, FINAL);
            let since = after.load(order);
            after.store(since + u64::from(since > 0), order);
            if replaced && since > 1 {
                b["hash"] = json!(fake_chain::hash_of(FINAL - 1));
            }
            Some(json!({ "result": b }))
        }));
        let got = scan(&w.s, &w.r).await;
        assert_eq!(asked(&w, 0), 1, "the first run was read");
        if replaced {
            let e = got.unwrap_err();
            assert_eq!(e.code(), "EndpointAllFailed", "{e:?}");
            assert!(w.items().is_empty(), "{:?}", w.items().keys());
        } else {
            got.unwrap();
            assert_eq!(w.ckpt().await.0.next, 2 * RUN + 1);
        }
    }
}

/// The blocks, the runs and their order say nothing of what the wallet holds: the same requests, one for one, whether the
/// pool's deliveries open for it or not, with a block pruned on the way.
#[tokio::test(flavor = "multi_thread")]
async fn runs_do_not_tell_what_the_wallet_holds() {
    let mut traces = vec![];
    for opens in [true, false] {
        let w = long("import_lines", "full", 2 * RUN + 1).await;
        if !opens {
            let mut c = w.c.lock().unwrap();
            for code in c.code.values_mut().filter(|v| v.len() == 2 + 2 * 1_695) {
                // its `sealedNote`'s last byte
                let last = if code.ends_with("00") { "01" } else { "00" };
                code.replace_range(code.len() - 2.., last);
            }
        }
        prune_at(&w, RUN + 9, 1, |_| {});
        let got = w.scan().await.notes;
        assert_eq!(got.iter().any(|n| n.kem_version.is_some()), opens);
        let all: Vec<Value> = trace(&w.c);
        traces.push(all);
    }
    assert!(traces[0].len() as u64 > 2 * RUN);
    assert!(traces[0] == traces[1], "the requests differ");
}

/// Each leaf of `w`'s pool from `from` to `to` a public deposit of nobody's with a delivery nobody opens.
pub(super) fn crowd(w: &W1, from: u64, to: u64) {
    let t = token(w);
    let len = slot("depositLabels.length");
    let n = u64::from_be_bytes(get_word(&w.c, &t, &len)[24..].try_into().unwrap());
    let counters = get_word(&w.c, &t, &slot("nextIndex"));
    let (_, _, byte, width) = pin_row("deliveryCount");
    let b = &counters[32 - (byte + width) as usize..32 - byte as usize];
    let d = b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let ptr = [0xd5u8; 20];
    let code = format!("0x{}", "01".repeat(1_695));
    w.c.lock()
        .unwrap()
        .code
        .insert(crate::text::hex(&ptr), code);
    let data = scaas_ua::keccak256(&len);
    for (i, leaf) in (from..to).enumerate() {
        let i = i as u64;
        let label = be(5_000_000 + leaf);
        put_word(
            &w.c,
            &t,
            &crate::confidential::words::add(&data, n + i),
            &label,
        );
        put_word(
            &w.c,
            &t,
            &keyed("deposits[V].depositor", &label),
            &[0xee; 32],
        );
        put_word(&w.c, &t, &keyed("deposits[V].ref", &label), &be(1));
        let r = with_field([0; 32], "deposits[V].leafIndex", leaf);
        let r = with_field(r, "deposits[V].source", 2);
        put_word(&w.c, &t, &keyed("deposits[V].excluded", &label), &r);
        let mut r = with_field([0; 32], "deliveries[U].leafIndex", leaf);
        r[8..28].copy_from_slice(&ptr);
        put_word(&w.c, &t, &keyed("deliveries[U].leafIndex", &be(d + i)), &r);
    }
    put_word(&w.c, &t, &len, &be(n + to - from));
    let c = with_field(counters, "deliveryCount", d + to - from);
    put_word(&w.c, &t, &slot("nextIndex"), &c);
}

/// Where in the requests the word `at` was first asked for.
fn first(w: &W1, at: &W) -> usize {
    let at = crate::text::hex(at);
    let of = |r: &Value| {
        r["method"] == "eth_getStorageAt"
            && r["params"][1].as_str().is_some_and(|s| {
                format!("0x{:0>64}", s.trim_start_matches("0x").to_ascii_lowercase()) == at
            })
    };
    log(&w.c).iter().position(of).expect("asked")
}

/// More records behind the checkpoint than one run takes: an epoch that moved reads every deposit again and a version listed
/// since is tried on every delivery from ordinal 0, a run of them at a time, each once and before any new leaf; the
/// exclusion is shown, the checkpoint stands at the pool's end, and a version's evidence is the same in however many runs.
#[tokio::test(flavor = "multi_thread")]
async fn records_behind_the_checkpoint_come_in_runs() {
    for versions in [&[1][..], &[1, 2]] {
        let w = long("import_lines", "full", 10).await;
        let end = RUN + 60;
        lengthen(&w, end, |i| i);
        crowd(&w, 10, end);
        let t = token(&w);
        chain_derived(&w.c, &t, 0);
        let plain = w.scan().await.notes;
        let (c, _) = w.ckpt().await;
        assert_eq!((c.next, c.assoc_next), (end, c.deposit));
        assert!(c.deposit > RUN && c.delivery > RUN);
        // a deposit of a note excluded behind the cursor, and one leaf more
        let under = |l: &W| plain.iter().any(|n| n.label == crate::text::hex(l));
        let label = positions(&w.c, &t).iter().map(|d| d.label).find(under);
        let label = label.expect("a note under a deposit's label");
        let s = keyed("deposits[V].excluded", &label);
        let b = with_field(get_word(&w.c, &t, &s), "deposits[V].excluded", 1);
        put_word(&w.c, &t, &s, &b);
        lengthen(&w, end + 1, |i| i);
        chain_derived(&w.c, &t, 1);
        advance(&w.c, 2);
        forget(&w.c);
        published(&w.s, &w.c, &w.r, versions);
        let got = w.scan().await.notes;
        assert_eq!(got.len(), plain.len());
        assert_ne!(got, plain, "the exclusion shows");
        let (d, _) = w.ckpt().await;
        assert_eq!((d.next, d.epoch, d.number), (end + 1, 1, FINAL + 2));
        assert_eq!(
            (d.delivery, d.deposit, d.assoc_next),
            (c.delivery, c.deposit, c.deposit)
        );
        assert!(!w.read("leaves[U]", 0));
        let data = scaas_ua::keccak256(&slot("depositLabels.length"));
        let last = crate::confidential::words::add(&data, c.deposit - 1);
        let new_leaf = first(&w, &keyed("leaves[U]", &be(end)));
        assert!(
            first(&w, &last) < new_leaf,
            "a new leaf before the deposits behind it"
        );
        assert_eq!(times(&w, &slot("nextIndex")), 2, "two runs");
        for i in [0, RUN - 1, RUN, c.delivery - 1] {
            // tried for a version listed since alone; the record a full run stops at is asked again by the next
            let want = (versions.len() - 1) * (1 + usize::from(i == RUN));
            let at = keyed("deliveries[U].leafIndex", &be(i));
            assert_eq!(times(&w, &at), want, "delivery {i}");
        }
        let key = |v: u64| version_key(v, &w.spend().kem_pk_hash(v).unwrap());
        for v in versions {
            assert_eq!(d.coverage[&key(*v)], c.delivery, "version {v}");
        }
        assert_eq!(d.evidence, c.evidence);
        let at: Vec<u64> = c.evidence.keys().copied().collect();
        assert_eq!(at, [c.delivery], "one value a covered prefix, however long");
        // the deposits read again behind the cursor are kept once
        let all: Vec<Name> = w.names().await.into_iter().collect();
        let k = kept_pages(&w.s, &w.set, &w.scope(), &all, [d.next, d.spend, d.deposit]).await;
        assert!(k.unwrap().is_some(), "the kept pages' counts");
    }
}

/// ARCH-POS-0031 over more leaves than a run: a record of the first run whose bytes changed is told by the evidence at the end
/// of the prefix, runs later, and still before any run's trial is skipped: its note is found.
#[tokio::test(flavor = "multi_thread")]
async fn bytes_changed_in_an_earlier_run_are_tried_again() {
    let w = long("import_lines", "unspent", RUN + 60).await;
    crowd(&w, 10, RUN + 60);
    let (ptr, root, _) = delivery(&w, 0);
    assert!(root < RUN);
    let genuine = w.c.lock().unwrap().code[&ptr].clone();
    lost(&w, 0);
    let there = |n: &[ZetherAnonNote]| n.iter().any(|n| n.root == root);
    assert!(!there(&w.scan().await.notes), "missed");
    w.c.lock().unwrap().code.insert(ptr, genuine);
    published(&w.s, &w.c, &w.r, &[1, 2]);
    advance(&w.c, 4);
    assert!(there(&w.scan().await.notes), "not tried again");
}

/// An opening of a note whose leaf the second run holds, imported by a wallet's first read of the pool: taken in that run.
/// The control: at a leaf of nobody's beside it, refused.
#[tokio::test(flavor = "multi_thread")]
async fn opening_in_a_later_run_is_imported_in_it() {
    // each on a wallet of its own: a refused one leaves its scan's checkpoint, and the next read starts behind the leaf
    for (leaf, want) in [(RUN + 6, "OpeningRefused"), (RUN + 5, "Ok")] {
        let w = long("import_lines", "unspent", 2 * RUN).await;
        let mut r = lost(&w, 0);
        let t = token(&w);
        let at = |i: u64| keyed("leaves[U]", &be(i));
        let own = u64::from_str_radix(&r["leafIndex"].as_str().unwrap()[2..], 16).unwrap();
        put_word(&w.c, &t, &at(RUN + 5), &get_word(&w.c, &t, &at(own)));
        let leaves: Vec<W> = (0..2 * RUN).map(|i| get_word(&w.c, &t, &at(i))).collect();
        put_word(&w.c, &t, &slot("roots[0]"), &note_root(&leaves));
        r["leafIndex"] = json!(crate::text::hex(&leaf.to_be_bytes()));
        let got = take(&w, &r).await.inspect(|n| assert_eq!(n.root, leaf));
        assert_eq!(code(got), want, "in the second run");
    }
}

/// A note of 7 paid to `w`'s UA under its payment KEM key of `version`, the leaf `leaf` of a [`crowd`]: the leaf, the delivery
/// record and its code in place of nobody's, the newest root the new leaves'.
pub(super) fn pay(w: &W1, leaf: u64, version: u64) {
    use scaas_ua::facade::zether_pool::wire::request_check;
    let (t, h) = (token(w), w.spend());
    let hash = h.kem_pk_hash(version).unwrap();
    let req = h.issue_request(version, 1, &hash).unwrap();
    let req = request_check(&req, &h.chain_uid(), &h.token()).unwrap();
    let label = positions(&w.c, &t)[0].label;
    let d = h.seal_delivery(&req, 7, &label, false, 0, 9, false);
    let d = d.unwrap();
    put_word(&w.c, &t, &keyed("leaves[U]", &be(leaf)), &d.leaf);
    let code = [&[0, 1][..], &d.delivery.kem_ct, &d.delivery.sealed_note].concat();
    let ptr = [version as u8; 20];
    let code = crate::text::hex(&code);
    (w.c.lock().unwrap().code).insert(crate::text::hex(&ptr), code);
    let at = |i: u64| keyed("deliveries[U].leafIndex", &be(i));
    let of = |i: &u64| get_word(&w.c, &t, &at(*i))[28..] == (leaf as u32).to_be_bytes();
    let i = (0..).find(of).unwrap();
    let mut r = get_word(&w.c, &t, &at(i));
    r[8..28].copy_from_slice(&ptr);
    put_word(&w.c, &t, &at(i), &r);
    reroot(w);
}

/// The newest root of `w`'s pool as its leaves give it.
pub(super) fn reroot(w: &W1) {
    let t = token(w);
    let (_, _, byte, width) = pin_row("nextIndex");
    let c = get_word(&w.c, &t, &slot("nextIndex"));
    let n = &c[32 - (byte + width) as usize..32 - byte as usize];
    let n = n.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let at = |i: u64| get_word(&w.c, &t, &keyed("leaves[U]", &be(i)));
    let root = note_root(&(0..n).map(at).collect::<Vec<_>>());
    put_word(&w.c, &t, &slot("roots[0]"), &root);
}

/// `import_lines` with a note under version 2 at leaf 10 of 12.
async fn under_two() -> W1 {
    let w = long("import_lines", "full", 12).await;
    crowd(&w, 10, 12);
    pay(&w, 10, 2);
    w
}

/// The leaf and version of each received note of a scan.
fn versions_of(n: &[ZetherAnonNote]) -> Vec<(u64, u64)> {
    n.iter()
        .filter_map(|n| Some((n.root, n.kem_version?)))
        .collect()
}

/// `ws`' nodes, each its own copy of the pool, read by one new wallet under `policy`; the first one's chain is its `c`.
async fn over_nodes(ws: &[&W1], policy: scaas_rpc::Policy) -> W1 {
    let mut urls = vec![];
    for w in ws {
        urls.push(crate::confidential::pool_read::tests::serve(w.c.clone()).await);
    }
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let uid = ws[0].h["chainUid"].as_str().unwrap();
    let s = sdk_over(&urls, scaas_rpc::Class::Named, policy, uid).await;
    let set = bip39_set(&s).await;
    let r = ZetherAnonScanRequest {
        seed: set.clone(),
        ..ws[0].r.clone()
    };
    W1 {
        s,
        c: ws[0].c.clone(),
        set,
        r,
        h: ws[0].h,
    }
}

/// ZAP-0056's Change of 2026-12-22: the scan names no version and tries those the UA's registry lists: a note under version 2
/// is found once it is published, one listed since the last scan as well, from the first delivery record and no leaf again;
/// not listed, it is not found (the control).
#[tokio::test(flavor = "multi_thread")]
async fn every_published_version_is_tried() {
    let w = under_two().await;
    let one = w.scan().await.notes;
    assert!(versions_of(&one).iter().all(|(_, v)| *v == 1), "{one:?}");
    published(&w.s, &w.c, &w.r, &[1, 2]);
    advance(&w.c, 2);
    forget(&w.c);
    let two = w.scan().await.notes;
    assert!(versions_of(&two).contains(&(10, 2)), "{two:?}");
    assert_eq!(two.len(), one.len() + 1);
    assert!(w.read("deliveries[U].leafIndex", 0) && !w.read("leaves[U]", 0));
    let f = under_two().await;
    published(&f.s, &f.c, &f.r, &[1, 2]);
    assert_eq!(f.scan().await.notes, two, "a fresh wallet's");
}

/// A listed version of another seed (a member of a group UA) is skipped with no fault, the own ones tried, and it does not make
/// the next scan read the deliveries again.
#[tokio::test(flavor = "multi_thread")]
async fn version_of_another_seed_skipped() {
    let w = under_two().await;
    let own = |v| (v, w.spend().kem_pk_hash(v).unwrap());
    let (_, ua, _) = scope_of(&w.s, &w.r).unwrap();
    publish(&w.c, &ua, &[(3, [0x77; 32]), own(1), own(2)]);
    let got = w.scan().await.notes;
    assert!(versions_of(&got).contains(&(10, 2)), "{got:?}");
    let (c, _) = w.ckpt().await;
    assert_eq!(c.coverage.len(), 2);
    assert_eq!(c.skipped, [version_key(3, &[0x77; 32])].into());
    advance(&w.c, 2);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, got);
    assert!(!w.read("deliveries[U].leafIndex", 0));
}

/// A list above the bound refuses the scan, nothing read past its length and nothing kept; at the bound it is scanned.
#[tokio::test(flavor = "multi_thread")]
async fn version_list_above_the_bound_refused_before_any_element() {
    let w = long("import_lines", "full", 10).await;
    let (_, ua, _) = scope_of(&w.s, &w.r).unwrap();
    let max = scaas_ua::wallet::POOL_KNOWN_VERSIONS_MAX as u64;
    let foreign = (2..=max + 1).map(|v| (v, be(v)));
    let own = (1, w.spend().kem_pk_hash(1).unwrap());
    let all: Vec<(u64, W)> = [own].into_iter().chain(foreign).collect();
    publish(&w.c, &ua, &all);
    let e = scan(&w.s, &w.r).await.unwrap_err();
    assert!(matches!(e, SdkError::Argument), "{e:?}");
    let reg = |w: &W1| {
        let of = |r: &&Value| {
            let to = r["params"][0].as_str().map(str::to_ascii_lowercase);
            r["method"] == "eth_getStorageAt"
                && to.as_deref() == Some(crate::confidential::pool_read::tests::REGISTRY)
        };
        log(&w.c).iter().filter(of).count() as u64
    };
    assert_eq!(reg(&w), 1, "the length alone");
    assert!(!w.read("leaves[U]", 0) && w.items().is_empty());
    publish(&w.c, &ua, &all[..max as usize]);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, fresh("import_lines", "full").await);
    assert_eq!(
        reg(&w),
        1 + 2 * max + 1,
        "the elements and the UA's own record"
    );
}

/// The list decides which keys a scan tries, so it is read under the decryption-read rule: a node that leaves version 2 out is
/// outvoted; alone, the note is not found and no fault is shown (the stated limit).
#[tokio::test(flavor = "multi_thread")]
async fn version_list_read_under_the_decryption_read_rule() {
    use scaas_rpc::Policy::{Failover, StrictMajority};
    let ws = [under_two().await, under_two().await, under_two().await];
    // one pool on the three nodes (a delivery is sealed with fresh randomness): they differ in the list alone
    let (words, code) = {
        let c = ws[0].c.lock().unwrap();
        (c.storage.clone(), c.code.clone())
    };
    for w in &ws[1..] {
        {
            let mut c = w.c.lock().unwrap();
            (c.storage, c.code) = (words.clone(), code.clone());
        }
        published(&w.s, &w.c, &w.r, &[1, 2]);
    }
    let all: Vec<&W1> = ws.iter().collect();
    let got = over_nodes(&all, StrictMajority).await.scan().await.notes;
    assert!(versions_of(&got).contains(&(10, 2)), "{got:?}");
    let got = over_nodes(&all[..1], Failover).await.scan().await.notes;
    assert!(!versions_of(&got).is_empty());
    assert!(!versions_of(&got).contains(&(10, 2)), "{got:?}");
}

/// A version published between two pins of one read, its note in a run already dropped: the deliveries are read again from the
/// first at the newer block and tried, the leaves are not.
#[tokio::test(flavor = "multi_thread")]
async fn version_listed_between_two_pins_is_tried_on_the_runs_before() {
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    crowd(&w, 10, 12);
    pay(&w, 10, 2);
    let before = w.c.lock().unwrap().storage.clone();
    published(&w.s, &w.c, &w.r, &[1, 2]);
    let after = std::mem::replace(&mut w.c.lock().unwrap().storage, before);
    prune_at(&w, RUN + 9, 1, move |cc| cc.storage = after.clone());
    let got = w.scan().await.notes;
    assert!(versions_of(&got).contains(&(10, 2)), "{got:?}");
    assert_eq!(asked(&w, 0), 1, "the first run's leaves stay");
    let first = keyed("deliveries[U].leafIndex", &be(0));
    assert_eq!(times(&w, &first), 2, "the deliveries from the first");
    let (c, _) = w.ckpt().await;
    assert!(c.coverage.values().all(|n| *n == c.delivery) && c.coverage.len() == 2);
}

/// Under the strict majority every run comes from the group that agreed on the first one, over newer pins too, and no page is read
/// twice; the third node, first in the list and disagreeing once, is asked for none of them after it.
#[tokio::test(flavor = "multi_thread")]
async fn one_agreeing_group_serves_every_run() {
    let n = 5 * RUN + 7;
    let mut ws = vec![];
    for _ in 0..3 {
        ws.push(long("import_lines", "full", n).await);
    }
    // the first node alone holds another leaf in the first run
    let t = token(&ws[0]);
    let odd = keyed("leaves[U]", &be(3));
    put_word(&ws[0].c, &t, &odd, &be(99));
    for w in &ws[1..] {
        prune_at(w, 2 * RUN + 9, 1, |_| {});
        prune_at(w, 4 * RUN + 9, 1, |_| {});
    }
    let w = over_nodes(
        &ws.iter().collect::<Vec<_>>(),
        scaas_rpc::Policy::StrictMajority,
    )
    .await;
    let got = w.scan().await.notes;
    assert_eq!(got, fresh("import_lines", "full").await);
    assert_eq!(w.ckpt().await.0.number, FINAL + 4);
    assert_eq!(asked(&ws[0], RUN + 1), 0, "another node's word taken");
    for w in &ws[1..] {
        for i in [0, RUN + 1, 2 * RUN + 9, 3 * RUN + 1, 5 * RUN + 6] {
            let again = usize::from(i == 2 * RUN + 9);
            assert_eq!(asked(w, i), 1 + again, "leaf {i}");
        }
    }
}

/// A source that serves its pinned block no more and no newer one is left for the next of the list: nothing it gave counts, the
/// deliveries among it, and its successor's pages are read from the checkpoint on. The control: an honest first node, no
/// other asked.
#[tokio::test(flavor = "multi_thread")]
async fn failed_source_is_left_with_all_it_gave() {
    let want = fresh("import_lines", "full").await;
    for fails in [true, false] {
        let a = long("import_lines", "full", 2 * RUN + 1).await;
        let b = long("import_lines", "full", 2 * RUN + 1).await;
        // how often `a` was asked for its final block since it failed
        let asks = Arc::new(std::sync::Mutex::new(None));
        if fails {
            for code in a.c.lock().unwrap().code.values_mut() {
                if code.len() == 2 + 2 * 1_695 {
                    let last = if code.ends_with("00") { "01" } else { "00" };
                    code.replace_range(code.len() - 2.., last);
                }
            }
            let gone = asks.clone();
            prune_at(&a, RUN + 9, 1, move |cc| {
                cc.finalized -= 2;
                *gone.lock().unwrap() = Some(0);
            });
            // asked a second time it serves again: a scan that comes back to it ends, and is told by the count
            let prev = a.c.lock().unwrap().on_rpc.take();
            let n = asks.clone();
            a.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
                let last = r["method"] == "eth_getBlockByNumber" && r["params"][0] == "finalized";
                let again = n.lock().unwrap().as_mut().is_some_and(|n| {
                    *n += usize::from(last);
                    *n > 1
                });
                match again {
                    true => None,
                    false => prev.as_ref().and_then(|f| f(cc, r)),
                }
            }));
        }
        let w = over_nodes(&[&a, &b], scaas_rpc::Policy::Failover).await;
        let got = w.scan().await.notes;
        let n = *asks.lock().unwrap();
        assert_eq!(n, fails.then_some(1), "asks of the failed source");
        assert_eq!(got, want, "fails {fails}");
        assert_eq!(asked(&b, 0), usize::from(fails));
    }
}

/// The deliveries to try again for a version listed since are work that shrinks: with every list read to its end and one run of
/// them at a pin, more pins than a standstill has, the one source is not left and the scan ends (ZAP-0056 (6)).
#[tokio::test(flavor = "multi_thread")]
async fn replay_of_old_deliveries_is_progress() {
    let end = 5 * RUN + 60;
    let w = long("import_lines", "full", end).await;
    crowd(&w, 10, end);
    published(&w.s, &w.c, &w.r, &[]);
    assert!(versions_of(&w.scan().await.notes).is_empty());
    let (c, _) = w.ckpt().await;
    assert!(c.next == end && c.delivery > 5 * RUN && c.coverage.is_empty());
    advance(&w.c, 2);
    forget(&w.c);
    published(&w.s, &w.c, &w.r, &[1]);
    for i in 1..6 {
        let at = keyed("deliveries[U].leafIndex", &be(i * RUN + 9));
        prune_when(&w, &at, 1, |_| {});
    }
    assert!(!versions_of(&w.scan().await.notes).is_empty());
    let (d, _) = w.ckpt().await;
    assert_eq!((d.delivery, d.number), (c.delivery, FINAL + 2 + 2 * 5));
    assert!(d.coverage.values().all(|n| *n == c.delivery) && d.coverage.len() == 1);
    assert_eq!(asked(&w, 0), 0, "no leaf again");
}

/// A node under which what is left to read does not shrink for three pins in a row is a failed source, and with no other the scan
/// ends by the reading layer's refusal, nothing kept. The control: the same pins on a pool that stands still.
#[tokio::test(flavor = "multi_thread")]
async fn source_without_progress_over_three_pins_is_left() {
    for grows in [true, false] {
        let w = long("import_lines", "full", 7 * RUN).await;
        // the leaves are there, the counter behind them
        let t = token(&w);
        let at = (t.clone(), crate::text::hex(&slot("nextIndex")));
        let word = get_word(&w.c, &t, &slot("nextIndex"));
        let count = move |n: u64| crate::text::hex(&with_field(word, "nextIndex", n));
        if grows {
            w.c.lock()
                .unwrap()
                .storage
                .insert(at.clone(), count(2 * RUN));
        }
        for i in 1..5 {
            let (at, to) = (at.clone(), count((2 + i) * RUN));
            prune_at(&w, i * RUN + 9, 1, move |cc| {
                if grows {
                    cc.storage.insert(at.clone(), to.clone());
                }
            });
        }
        let got = scan(&w.s, &w.r).await;
        if grows {
            let e = got.unwrap_err();
            assert_eq!(e.code(), "EndpointAllFailed", "{e:?}");
            assert!(w.items().is_empty());
            // the first newer pin did shrink it, by the short pool's own records, read with the first run; the three after not
            assert_eq!(asked(&w, 4 * RUN + 1), 2, "the third of them");
            assert_eq!(asked(&w, 5 * RUN + 1), 0, "and no more");
        } else {
            got.unwrap();
            assert_eq!(w.ckpt().await.0.next, 7 * RUN);
        }
    }
}

/// ZAP-0078 "What a scan may read": every request of a scan, a `NAMED_ASP` window's included, leaves before anything is
/// tried or opened, however many runs the read takes: no request's moment tells what matched.
#[tokio::test(flavor = "multi_thread")]
async fn requests_leave_before_anything_is_tried() {
    use std::sync::atomic::Ordering::SeqCst;
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    let m = slot("associationMode");
    let named = with_field(get_word(&w.c, &token(&w), &m), "associationMode", 2);
    put_word(&w.c, &token(&w), &m, &named);
    let (s, seen) = (w.s.clone(), Arc::new(std::sync::Mutex::new(vec![])));
    let at = seen.clone();
    w.c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
        let what = r["params"][1].as_str().unwrap_or_default().to_owned();
        at.lock().unwrap().push((s.trials.load(SeqCst), what));
        None
    }));
    assert!(!w.scan().await.notes.is_empty());
    let seen = seen.lock().unwrap();
    assert!(seen.len() as u64 > 2 * RUN);
    let window = crate::text::hex(&slot("aspRoots[0]"));
    assert!(seen.iter().any(|(_, s)| *s == window), "the window read");
    assert!(seen.iter().all(|(n, _)| *n == 0), "a request after a trial");
    assert!(w.s.trials.load(SeqCst) > 0, "control: they were tried");
}
