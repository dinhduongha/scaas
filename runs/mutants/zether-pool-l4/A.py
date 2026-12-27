# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group A of the Codex review of 2026-12-22 (the pool's store): names, the set's session, commit order, the sealed
# checkpoint. Lists 5 to 7, 12 and 15 hold the mutants whose lines moved with it.
_SHELF = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_AT = "--lib confidential::pool_store::tests"
_AC = "--lib confidential::pool_store::ckpt_tests"
_AN = "--lib confidential::pool_notes::tests"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_APART = sdk_test(f"{_AT}::pools_kept_apart", POOL)
_SEEDS = sdk_test(f"{_AT}::seeds_of_one_group_ua_kept_apart", POOL)
_LOCKED = sdk_test(f"{_AT}::hidden_pool_session", POOL)
_STANDS = sdk_test(f"{_AC}::replaced_item_stands_until_the_publication", POOL)
_EDIT = sdk_test(f"{_AN}::edited_checkpoint_is_discarded", POOL)
_LABEL = sdk_test(f"{_AN}::note_found_below_the_checkpoint_of_an_excluded_label_shown_excluded", POOL)
_KEY = "            let n = F::store_name(&key, &[what, &of].concat())?;"
_PLAIN = sdk_test("--lib confidential::pool_withdraw::tests::names_on_a_plain_store_are_random", POOL)
TASKS["A"] = [
    # names: the scope's fields whole in them; a shared incoming handle's as version 0's; no seed in them
    ("name-holds-the-scope-whole", [(_SHELF, _KEY, "            let n: Vec<u8> = [what, &of].concat();")], _PLAIN, "a name that reads"),
    ("shared-view-scope-is-version-0", [(_SHELF, "u8::from(version.is_some())", "0")], _APART, "holds its own"),
    ("scope-without-the-seed", [(_SHELF, _KEY, "            let n = scaas_ua::keccak256(&[what, &of].concat())[..16].to_vec();")], _SEEDS, "seeds_of_one_group_ua_kept_apart"),
    # a hidden set's call after its lock: its session made again; the persistent store written
    ("dropped-session-created-again", [(_SHELF, "        if !h.contains_key(id) {\n            return Err(locked());\n        }\n", "        let _ = &h;\n")], _LOCKED, "called `Result::unwrap_err()`"),
    ("locked-set-writes-to-the-store", [(_SHELF, "    if let Some(id) = &at.hidden {\n        return at.session(id, |s| {\n            let ix = s\n                .get(&at.session_index())\n                .map(|t| serde_json::from_str::<Index>(t));\n            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;\n            let mut ix = ", "    let there = |id: &&String| at.sdk.hidden.lock().unwrap_or_else(PoisonError::into_inner).contains_key(*id);\n    if let Some(id) = at.hidden.as_ref().filter(there) {\n        return at.session(id, |s| {\n            let ix = s\n                .get(&at.session_index())\n                .map(|t| serde_json::from_str::<Index>(t));\n            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;\n            let mut ix = ")], _LOCKED, "KeyRevoked"),
    ("shelf-of-another-session", [(_SHELF, "                _ => return Err(locked()),\n", "                _ => None,\n"), (_SHELF, "None if same(&sdk.open_seed(id)?) => None,", "None if sdk.open_seed(id).is_ok_and(|s| same(&s)) => None,")], _LOCKED, "called `Result::unwrap_err()`"),
    # the commit: a held name written in place; the base checked after the writes; the staged items of a failed one left
    ("item-replaced-in-place", [(_SHELF, "        let item = random::<F>()?;\n        old.extend(o.insert(t, item.clone()));\n", "        let item = o.among(&t).get(&t).cloned().map_or_else(random::<F>, Ok)?;\n        o.insert(t, item.clone());\n"), (_SHELF, "            write(at.sdk, item, None, i).await?;", "            let was = read::<Item>(at.sdk, item).await.ok().flatten().map(|(_, r)| r);\n            let i = Item { rev: was.map_or(1, |r| r + 1), v: i.v.clone() };\n            write(at.sdk, item, was, &i).await?;")], _STANDS, "the earlier bytes"),
    (
        "base-checked-after-the-writes",
        [
            (
                _SHELF,
                "    if o.ix.scans != c.base && !(c.base == LOST && o.prev.is_none()) {\n        return Err(SdkError::StoreConflict);\n    }\n    let (mut fresh",
                "    let late = o.ix.scans != c.base && !(c.base == LOST && o.prev.is_none());\n    let (mut fresh",
            ),
            (
                _SHELF,
                "    n.fresh.extend(fresh);\n",
                "    n.fresh.extend(fresh);\n    if late {\n        for (item, i) in &n.fresh {\n            write(at.sdk, item, None, i).await.map_err(io)?;\n        }\n"
                "        return Err(SdkError::StoreConflict);\n    }\n",
            ),
        ],
        _STANDS,
        "a loser wrote",
    ),
    ("replaced-item-left-in-the-store", [(_SHELF, "    discard(at.sdk, &old).await;\n    Ok(())", "    drop(old);\n    Ok(())")], _STANDS, "the old item"),
    # the checkpoint: kept in clear; taken in clear; the names it was kept with not compared
    ("checkpoint-in-clear", [(_N, "            next: &seal(*h, CKPT_RECORD, &next)?,", "            next: &serde_json::to_string(&next).map_err(|_| SdkError::Internal)?,"), (_N, "    let c: Checkpoint = match open(on.h, CKPT_RECORD, sealed) {", "    let c: Checkpoint = match serde_json::from_str(sealed).map_err(|_| SdkError::VaultFormat) {")], _EDIT, "edited_checkpoint_is_discarded"),
    ("clear-checkpoint-taken", [(_N, "        Err(e) if store_fault(&e) => return Ok(None),\n        Err(e) => return Err(e),\n    };\n    let names", "        Err(e) if store_fault(&e) => match serde_json::from_str(sealed) {\n            Ok(c) => c,\n            Err(_) => return Ok(None),\n        },\n        Err(e) => return Err(e),\n    };\n    let names")], _EDIT, "in clear"),
    ("checkpoint-names-not-compared", [(_N, "    Ok(Some(c).filter(|c| c.names_digest == names))", "    let _ = names;\n    Ok(Some(c))")], _EDIT, "a mark"),
    ("checkpoint-fault-fails-the-scan", [(_N, "        Err(e) if store_fault(&e) => return Ok(None),\n        Err(e) => return Err(e),\n    };\n    let names", "        Err(e) => return Err(e),\n    };\n    let names")], _EDIT, "edited_checkpoint_is_discarded"),
    ("excluded-labels-not-kept", [(_N, "        if !stored.contains(&n) {\n            st.write(n, text);\n        }\n", "        let _ = (n, text);\n")], _LABEL, "excluded true"),
]
