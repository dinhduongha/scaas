# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group A of the Codex review of 2026-12-22 (the pool's store): names, the set's session, commit order, the sealed
# checkpoint. Lists 5 to 7, 12 and 15 hold the mutants whose lines moved with it.
_AT = "--lib confidential::pool_store::tests"
_AC = "--lib confidential::pool_store::ckpt_tests"
_AN = "--lib confidential::pool_notes::tests"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_LONG = sdk_test(f"{_AT}::longest_names_kept_by_a_file_store", POOL)
_APART = sdk_test(f"{_AT}::pools_kept_apart", POOL)
_SEEDS = sdk_test(f"{_AT}::seeds_of_one_group_ua_kept_apart", POOL)
_LOCKED = sdk_test(f"{_AT}::hidden_pool_session", POOL)
_STANDS = sdk_test(f"{_AC}::replaced_item_stands_until_the_publication", POOL)
_EDIT = sdk_test(f"{_AN}::edited_checkpoint_is_discarded", POOL)
_LABEL = sdk_test(f"{_AN}::note_found_below_the_checkpoint_of_an_excluded_label_shown_excluded", POOL)
_KEY = "        let h = crate::text::hex(&scaas_ua::keccak256(&b));\n        h.chars().skip(2).take(40).collect()"
TASKS["A"] = [
    # names: the scope's fields whole in them; a shared incoming handle's as version 0's; no seed in them
    ("name-holds-the-scope-whole", [(_S, _KEY, "        crate::text::hex(&b)")], _LONG, "longest_names_kept_by_a_file_store"),
    ("shared-view-scope-is-version-0", [(_S, "u8::from(version.is_some())", "0")], _APART, "holds its own"),
    ("scope-without-the-seed", [(_S, "        b.extend_from_slice(mark);\n", "        let _ = mark;\n")], _SEEDS, "seeds_of_one_group_ua_kept_apart"),
    # a hidden set's call after its lock: its session made again; the persistent store written
    ("dropped-session-created-again", [(_S, "        if !h.contains_key(id) {\n            return Err(locked());\n        }\n", "        let _ = &h;\n")], _LOCKED, "called `Result::unwrap_err()`"),
    ("locked-set-writes-to-the-store", [(_S, "    if let Some(id) = &at.hidden {\n        return at.session(id, |s| {\n            let ix = s.get(&at.index()).map(|t| serde_json::from_str::<Index>(t));\n            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;\n            if ix", "    let there = |id: &&String| at.sdk.hidden.lock().unwrap_or_else(PoisonError::into_inner).contains_key(*id);\n    if let Some(id) = at.hidden.as_ref().filter(there) {\n        return at.session(id, |s| {\n            let ix = s.get(&at.index()).map(|t| serde_json::from_str::<Index>(t));\n            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;\n            if ix")], _LOCKED, "called `Result::unwrap_err()`"),
    ("shelf-of-another-session", [(_S, "            _ => return Err(locked()),\n        };\n        Ok(Shelf {", "            _ => None,\n        };\n        Ok(Shelf {"), (_S, "None if same(&sdk.open_seed(id)?) => None,", "None if sdk.open_seed(id).is_ok_and(|s| same(&s)) => None,")], _LOCKED, "called `Result::unwrap_err()`"),
    # the commit: a held name written in place; the base checked after the writes; the staged items of a failed one left
    ("item-replaced-in-place", [(_S, "        Ok(format!(\n            \"{}{text}.{}\",\n            self.prefix,\n            r.trim_start_matches(\"0x\")\n        ))", "        let _ = r;\n        Ok(format!(\"{}{text}.one\", self.prefix))"), (_S, "        if let Err(e) = write(at.sdk, &item, None, &it).await {", "        let was = read::<Item>(at.sdk, &item).await?.map(|(_, r)| r);\n        let it = Item { rev: was.map_or(1, |r| r + 1), ..it };\n        if let Err(e) = write(at.sdk, &item, was, &it).await {"), (_S, "        fresh.push(item.clone());\n", "")], _STANDS, "the earlier bytes"),
    ("base-checked-after-the-writes", [(_S, "    if prev != c.base {\n        return Err(SdkError::StoreConflict);\n    }\n    let (mut fresh", "    let (mut fresh"), (_S, "    old.extend(removed.iter().filter_map(|t| ix.names.remove(t)));", "    if prev != c.base {\n        return Err(SdkError::StoreConflict);\n    }\n    old.extend(removed.iter().filter_map(|t| ix.names.remove(t)));")], _STANDS, "a loser wrote"),
    ("replaced-item-left-in-the-store", [(_S, "    for i in old {\n        at.sdk.store.delete(i).await.map_err(io)?;\n    }\n", "    drop(old);\n")], _STANDS, "the old item"),
    # the checkpoint: kept in clear; taken in clear; the names it was kept with not compared
    ("checkpoint-in-clear", [(_N, "            next: &seal(*h, CKPT_RECORD, &next)?,", "            next: &serde_json::to_string(&next).map_err(|_| SdkError::Internal)?,"), (_N, "    let c: Checkpoint = match open(on.h, CKPT_RECORD, sealed) {", "    let c: Checkpoint = match serde_json::from_str(sealed).map_err(|_| SdkError::VaultFormat) {")], _EDIT, "edited_checkpoint_is_discarded"),
    ("clear-checkpoint-taken", [(_N, "        Err(e) if store_fault(&e) => return Ok(None),\n        Err(e) => return Err(e),\n    };\n    let names", "        Err(e) if store_fault(&e) => match serde_json::from_str(sealed) {\n            Ok(c) => c,\n            Err(_) => return Ok(None),\n        },\n        Err(e) => return Err(e),\n    };\n    let names")], _EDIT, "in clear"),
    ("checkpoint-names-not-compared", [(_N, "    Ok(Some(c).filter(|c| c.names_digest == names))", "    let _ = names;\n    Ok(Some(c))")], _EDIT, "a mark"),
    ("checkpoint-fault-fails-the-scan", [(_N, "        Err(e) if store_fault(&e) => return Ok(None),\n        Err(e) => return Err(e),\n    };\n    let names", "        Err(e) => return Err(e),\n    };\n    let names")], _EDIT, "edited_checkpoint_is_discarded"),
    ("excluded-labels-not-kept", [(_N, "        if !stored.contains(&n) {\n            st.write(n, text);\n        }\n", "        let _ = (n, text);\n")], _LABEL, "excluded true"),
]
