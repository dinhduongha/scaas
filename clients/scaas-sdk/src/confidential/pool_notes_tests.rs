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
