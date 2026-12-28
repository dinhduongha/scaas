// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seller's read of its credits at its edges (ZTX-0023): a table size there is none of, and the counter's last value. The credits
//! themselves are `zether_tax_tests.rs`'s. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]

use super::*;
use crate::confidential::pool::rows_tests::load;
use crate::confidential::pool_read::tests::{history, pool_fake, put, sdk_with, serve, FACTORY};
use crate::confidential::read::ns;
use crate::confidential::words::{add, be, map_slot, rec_slot};
use crate::op::addr20;
use crate::vault::{ImportWords, MemoryStore};
use scaas_ua::facade::zether::USE_CONF;
use scaas_ua::wallet::SecretBytes;
use std::sync::Arc;
use zeroize::Zeroizing;

/// An account with `last` shields, read after `handled` with a table of `table` bits.
async fn read(last: u64, handled: u64, table: u32) -> Result<ZetherTaxCredits, SdkError> {
    // a `vectors` build makes no key handle before the test marker is taken
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let h = history("link_lineage");
    let (c, token) = pool_fake(h, "final", None).await;
    // of a kind that takes a taxed payment
    let mut rec = [0; 32];
    (rec[29], rec[31]) = (10, 1);
    let at = rec_slot(&addr20(&token).unwrap());
    put(&c, FACTORY, &at, &rec);
    let url = serve(c.clone()).await;
    let (class, policy) = (scaas_rpc::Class::Named, scaas_rpc::Policy::Failover);
    let uid = h["chainUid"].as_str().unwrap();
    let s = sdk_with(MemoryStore::new(), &[&url], class, policy, uid).await;
    let words = load("ua/keys.json")["mnemonics"][0]["words"].clone();
    let sec = |s: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
    };
    let import = ImportWords {
        label: "seller".into(),
        words: sec(words.as_str().unwrap()),
        vault_passphrase: sec("river-otter-7"),
    };
    let seed = s.vault().import_words(import).await.unwrap().id;
    let open = crate::confidential::pool::open_set(&s, &seed).unwrap();
    let ua = open.wallet.zether_key(60, 0, USE_CONF).unwrap().ua();
    let account = map_slot(&ua, &ns("acct[U].accSeq").unwrap());
    let mut counters = [0; 32];
    counters[16..24].copy_from_slice(&last.to_be_bytes());
    put(&c, &token, &add(&account, 4), &counters);
    let of = map_slot(&ua, &ns("shieldRecords[U][5].payer").unwrap());
    for seq in (handled..last).take(65).map(|n| n + 1) {
        put(&c, &token, &map_slot(&be(seq), &of), &[7; 32]);
    }
    let r = ZetherTaxCreditsRequest {
        seed,
        account: 0,
        chain: "local".into(),
        token,
        handled,
        table_bits: Some(table),
        bound_bits: Some(18),
    };
    s.confidential().zether_tax_credits(r).await
}

/// The caller's own setting refuses the call: no credit is passed over or named as refused by it.
#[tokio::test(flavor = "multi_thread")]
async fn no_such_table_refuses_the_call() {
    let got = read(2, 0, 99).await;
    assert_eq!(got.map_err(|e| e.code()).err(), Some("Argument"));
    let got = read(2, 0, 18).await.unwrap();
    assert_eq!((got.handled, got.complete), (2, true), "control");
}

/// Nothing comes after the counter's last value, and that value is read once.
#[tokio::test(flavor = "multi_thread")]
async fn credits_at_the_counters_end() {
    for (handled, end) in [
        (u64::MAX, u64::MAX),
        (u64::MAX - 1, u64::MAX),
        (u64::MAX - 65, u64::MAX - 1),
    ] {
        let got = read(u64::MAX, handled, 18).await.unwrap();
        assert_eq!((got.handled, got.complete), (end, end == u64::MAX));
        assert!(got.credits.is_empty() && got.refused.is_empty());
    }
}
