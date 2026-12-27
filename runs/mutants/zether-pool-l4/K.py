# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Review S-3 (owner 2026-12-25): a plain store's item names say nothing, and the index is one sealed record of this wallet, this
# scope and this store, the last one written; a refused one is rebuilt from the chain.
_SHELF = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_KS = "clients/scaas-sdk/src/confidential/pool_store.rs"
_KN = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_KU = "clients/ua-rs/src/wallet/pool/kept.rs"
_KI = sdk_test("--lib confidential::pool_store::tests::index_not_the_last_of_this_wallet_and_store_is_refused", POOL)
_KP = sdk_test("--lib confidential::pool_withdraw::tests::names_on_a_plain_store_are_random", POOL)
_KC = sdk_test("--lib confidential::pool_notes::tests::refused_index_is_rebuilt_from_the_chain", POOL)
_KF = "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors --test zether_pool_delivery store_index_is_its_own_form"
_LAST = "                && (b.rev > h.rev || (b.rev == h.rev && h.v == hash(&sealed))) =>"
TASKS["K"] = [
    ("older-index-taken", [(_SHELF, _LAST, "                && (b.rev > 0 || h.v == hash(&sealed)) =>")], _KI, "an earlier one"),
    ("index-of-another-store-taken", [(_SHELF, "            if b.store == h.store\n", "            if !b.store.is_empty()\n")], _KI, "another store's"),
    ("index-of-another-scope-taken", [(_SHELF, "        match b.of == name && b.rev == i.rev {", "        match b.rev == i.rev {")], _KI, "another scope's"),
    ("item-named-by-what-it-holds", [(_SHELF, "        let item = random::<F>()?;\n        old.extend(", "        let item = digits(&scaas_ua::keccak256(format!(\"{t}{v}\").as_bytes())[..16]);\n        old.extend(")], _KP, "a name of both stores"),
    ("index-in-clear", [(_SHELF, "        let v = F::seal(&self.key, &plain)?;", "        let v = String::from_utf8(plain.to_vec()).map_err(|_| SdkError::Internal)?;"), (_SHELF, "        let plain = match F::open(&self.key, &i.v) {", "        let plain = match Ok::<_, scaas_ua::wallet::Error>(i.v.clone().into_bytes()) {")], _KP, "in clear in"),
    ("refused-index-stops-the-scan", [(_KN, "    let of = stored_for_scan(at).await?;", "    let of = stored(at).await?;")], _KC, "PoolIndexRefused"),
    ("index-sealed-as-a-record", [(_KU, "const INDEX_RECORD: u8 = 10;", "const INDEX_RECORD: u8 = 1;")], _KF, "type 1"),
]
