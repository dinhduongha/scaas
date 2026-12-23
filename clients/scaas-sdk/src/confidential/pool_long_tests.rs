// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A history longer than one read (ZAP-0056's Change of 2026-12-23): `state.json`'s pools followed by leaves of nobody, read in
//! runs at one block. UNAUDITED.
use super::*;
use crate::confidential::pool_read::tests::{fake_chain, note_root};
use crate::confidential::pool_read::RUN;
use crate::confidential::words::be;

/// `w` with its byte field `label` holding `v`.
fn with_field(mut w: W, label: &str, v: u64) -> W {
    let (_, _, byte, width) = pin_row(label);
    let (byte, width) = (byte as usize, width as usize);
    w[32 - byte - width..32 - byte].copy_from_slice(&v.to_be_bytes()[8 - width..]);
    w
}

fn token(w: &W1) -> String {
    w.r.token.to_ascii_lowercase()
}

fn slot(label: &str) -> W {
    crate::confidential::pool_read::tests::pin_slot(label)
}

/// `w`'s pool holds `n` leaves: those of its page set, then `filler`'s; its newest root theirs.
fn lengthen(w: &W1, n: u64, filler: impl Fn(u64) -> u64) {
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

thread_local! {
    /// the leaves of the page set this thread's pool began with
    static OWN: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
}

async fn long(name: &str, at: &str, n: u64) -> W1 {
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
    let at = crate::text::hex(&keyed("leaves[U]", &be(leaf)));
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
    assert_eq!(times(&w, &slot("nextIndex")), 17, "runs of {RUN} leaves");
    advance(&w.c, 2);
    forget(&w.c);
    assert_eq!(w.scan().await.notes, want);
    assert!(!w.read("leaves[U]", 65_536), "from the checkpoint");
}

/// The pinned block no longer served in the middle of the second run: the read fails, and nothing of the first run is kept or
/// shown; served again, the next scan reads the whole (the control).
#[tokio::test(flavor = "multi_thread")]
async fn unfinished_read_commits_nothing() {
    let want = fresh("import_lines", "full").await;
    let w = long("import_lines", "full", 2 * RUN + 1).await;
    prune_at(&w, RUN + 9, 1, |_| {});
    let e = scan(&w.s, &w.r, &[1]).await.unwrap_err();
    assert_eq!(e.code(), "EndpointAllFailed", "{e:?}");
    assert_eq!(asked(&w, 0), 1, "the first run was read");
    assert!(w.items().is_empty(), "{:?}", w.items().keys());
    assert!(notes(&w.s, &w.r).await.unwrap().notes.is_empty());
    assert_eq!(w.scan().await.notes, want);
    assert_eq!(asked(&w, 0), 2);
}

/// Every run stands at the first one's block, though the chain goes on between them.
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
/// nothing. The control, the same hook with the block's own hash, reads the whole.
#[tokio::test(flavor = "multi_thread")]
async fn another_block_at_the_pinned_number_is_a_failed_read() {
    for replaced in [true, false] {
        let w = long("import_lines", "full", 2 * RUN + 1).await;
        let at = crate::text::hex(&keyed("leaves[U]", &be(RUN - 1)));
        let after = core::sync::atomic::AtomicBool::new(false);
        w.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
            let order = core::sync::atomic::Ordering::SeqCst;
            if r["method"] == "eth_getStorageAt" {
                let s = r["params"][1].as_str()?.trim_start_matches("0x");
                if format!("0x{:0>64}", s.to_ascii_lowercase()) == at {
                    after.store(true, order);
                }
            }
            let named = format!("0x{FINAL:x}");
            if r["method"] != "eth_getBlockByNumber" || r["params"][0] != named.as_str() {
                return None;
            }
            let mut b = fake_chain::block(cc, FINAL);
            if replaced && after.load(order) {
                b["hash"] = json!(fake_chain::hash_of(FINAL - 1));
            }
            Some(json!({ "result": b }))
        }));
        let got = scan(&w.s, &w.r, &[1]).await;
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

/// The runs and their order say nothing of what the wallet holds: the same requests, one for one, whether the pool's
/// deliveries open for it or not.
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
        let got = w.scan().await.notes;
        assert_eq!(got.iter().any(|n| n.kem_version.is_some()), opens);
        let all: Vec<Value> = log(&w.c)
            .iter()
            .map(|x| json!([x["method"], x["params"]]))
            .collect();
        traces.push(all);
    }
    assert!(traces[0].len() as u64 > 2 * RUN);
    assert!(traces[0] == traces[1], "the requests differ");
}

/// Each leaf of `w`'s pool from `from` to `to` a public deposit of nobody's with a delivery nobody opens.
fn crowd(w: &W1, from: u64, to: u64) {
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
        let got = scan(&w.s, &w.r, versions).await.unwrap().notes;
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
        for v in versions {
            let key = format!("1:{v}");
            assert_eq!(d.evidence[&key], c.evidence["1:1"], "version {v}");
        }
    }
}

/// An opening of a note whose leaf the second run holds, imported by a wallet's first read of the pool: taken in that run.
/// The control: at a leaf of nobody's beside it, refused.
#[tokio::test(flavor = "multi_thread")]
async fn opening_in_a_later_run_is_imported_in_it() {
    let w = long("import_lines", "unspent", 2 * RUN).await;
    let mut r = lost(&w, 0);
    let t = token(&w);
    let at = |i: u64| keyed("leaves[U]", &be(i));
    let own = u64::from_str_radix(&r["leafIndex"].as_str().unwrap()[2..], 16).unwrap();
    put_word(&w.c, &t, &at(RUN + 5), &get_word(&w.c, &t, &at(own)));
    let leaves: Vec<W> = (0..2 * RUN).map(|i| get_word(&w.c, &t, &at(i))).collect();
    put_word(&w.c, &t, &slot("roots[0]"), &note_root(&leaves));
    r["leafIndex"] = json!(crate::text::hex(&(RUN + 6).to_be_bytes()));
    let e = take(&w, &r).await.unwrap_err();
    assert!(matches!(e, SdkError::OpeningRefused), "{e:?}");
    r["leafIndex"] = json!(crate::text::hex(&(RUN + 5).to_be_bytes()));
    assert_eq!(take(&w, &r).await.unwrap().root, RUN + 5);
}
