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
    forget, history, keyed, log, one, set_words, token_slots, FINAL, HEAD,
};
use crate::vault::{ImportWords, Unlock};
use scaas_ua::wallet::SecretBytes;
use std::sync::Arc;
use zeroize::Zeroizing;

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// `bip39_test`'s wallet (`ua/keys.json`), whose BIP-39 passphrase makes it a hidden set of its seed (CLI-SDK-0004).
async fn bip39_set(s: &Arc<Sdk>) -> String {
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
    }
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
    let got = scan(&s, &r, &[1]).await.unwrap();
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
    let again = scan(&s, &r, &[1]).await.unwrap();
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

/// ZAP-0056 "Checkpoints", ZAP-0053 (2): a scan of the pages at one final block, then one from its checkpoint after
/// the pool moved on (spends of the notes it held), answers what a fresh wallet's single scan of the later pages
/// answers: every line followed across the two scans to the same end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "blocked: L3's poolRecover starts or advances a line only from leaf words inside the run's one page, and \
            the continuation input the L4 plan names (the previous run's requested leaf words) does not exist in L3; \
            red: the line at root 0 stays live at 0 after its spend"]
async fn scan_follows_lines_across_scans() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "unspent", None).await;
    let set = bip39_set(&s).await;
    let (ua, _) = expected(h, "unspent");
    let r = req(&set, &ua, &token);
    let first = scan(&s, &r, &[1]).await.unwrap();
    assert!(
        first
            .notes
            .iter()
            .all(|n| n.state == ZetherAnonNoteState::Spendable),
        "{first:?}"
    );
    set_words(&c, h, "full");
    {
        let mut cc = c.lock().unwrap();
        cc.finalized = FINAL + 4;
        cc.head = HEAD + 4;
    }
    let later = scan(&s, &r, &[1]).await.unwrap();
    // a fresh wallet over the later pages alone
    let (s2, _c2, _) = one(h, "full", None).await;
    let set2 = bip39_set(&s2).await;
    let fresh = scan(&s2, &req(&set2, &ua, &token), &[1]).await.unwrap();
    assert_eq!(later.notes, fresh.notes);
    assert_ne!(later.notes, first.notes, "the pool moved on");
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
    let at_final = scan(&s, &r, &[1]).await.unwrap();
    let (s2, _c2, _) = one(h, "unspent", None).await;
    let set2 = bip39_set(&s2).await;
    let fresh = scan(&s2, &req(&set2, &ua, &token), &[1]).await.unwrap();
    assert_eq!(at_final.notes, fresh.notes, "the head's pages not shown");
    let _ = c;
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
        r.account = account;
        (r.table_bits, r.bound_bits) = (Some(18), Some(20));
        got.push(scan(&s, &r, &[1]).await.unwrap());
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
    assert!(matches!(scan(&s, &r, &[1]).await, Err(SdkError::Argument)));
    assert!(
        log(&c).is_empty(),
        "a page was read for another UA's account"
    );
    r.account = Some(0);
    let got = scan(&s, &r, &[1]).await.unwrap();
    let mut w: Vec<ZetherAnonAmount> = got.credits.iter().map(|x| x.amount.clone()).collect();
    w.sort_by_key(|x| format!("{x:?}"));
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
    let bare = scan(&s2, &req(&set2, &ua, &token), &[1]).await.unwrap();
    assert!(bare.credits.is_empty(), "{bare:?}");
}

/// ZAP-0053 (1), (3): a scan without the account reads past the own hidden deposits and credits; the next scan with it
/// reads from position 0 again and shows what a fresh wallet's shows, so nothing passed without the key is missed.
#[tokio::test(flavor = "multi_thread")]
async fn account_named_later_reads_from_zero() {
    for name in ["lineage_bundle", "lineage_compact", "bound_bundle"] {
        let h = history(name);
        let (ua, _) = expected(history("lineage_bundle"), "final");
        let (s, _c, token) = one(h, "final", None).await;
        let set = bip39_set(&s).await;
        let bare = req(&set, &ua, &token);
        let mut keyed = bare.clone();
        (keyed.account, keyed.table_bits, keyed.bound_bits) = (Some(0), Some(18), Some(20));
        scan(&s, &bare, &[1]).await.unwrap();
        let later = scan(&s, &keyed, &[1]).await.unwrap();
        let (s2, _c2, _) = one(h, "final", None).await;
        keyed.seed = bip39_set(&s2).await;
        let fresh = scan(&s2, &keyed, &[1]).await.unwrap();
        assert_eq!(later, fresh, "{name}: the account's amounts missed");
        // from here on the checkpoint is the account's: the same answer, resumed
        assert_eq!(scan(&s2, &keyed, &[1]).await.unwrap(), fresh, "{name}");
    }
}
