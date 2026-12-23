# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (the pool's sealed records over a plain store; ZAP-0078 "Kept", CLI-SDK-0004, L3 controller call 12): each
# mutant breaks one property of the store and is killed by the assertion that names it. The profile backend's mutants
# are 5p's.
_T5 = "--lib confidential::pool_store::tests"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_U = "clients/scaas-sdk/src/vault/unlock.rs"
_POOL_KEY = '            } => b.extend([&[1u8][..], chain_uid, ua, token].concat()),'
_INDEX_ADD = "        let old = ix.names.insert(text.clone(), item.clone());\n"
_PUT_HEAD = "        let item = at.fresh(&text)?;\n        write(at.sdk, &item, None, &Item { rev: 1, v })\n"
_STATE = (
    '    let cur = at.sdk.store.get("sdk.state".into(), String::new()).await.ok().flatten().map(|i| i.rev);\n'
    '    let _ = at.sdk.store.put_if("sdk.state".into(), cur, format!("{{\\"rev\\":7,\\"pool\\":\\"{v}\\"}}").into_bytes(), StorePolicy::default()).await;\n'
)
TASKS["5"] = [
    (
        "store-key-without-chain-uid",
        [(_S, _POOL_KEY, '            } => { let _ = chain_uid; b.extend([&[1u8][..], ua, token].concat()) }')],
        sdk_test(f"{_T5}::pools_kept_apart", POOL),
        "scope 0 holds its own",
    ),
    (
        "store-record-in-sdk-state",
        [(_S, _PUT_HEAD, _STATE + _PUT_HEAD)],
        sdk_test(f"{_T5}::pool_records_without_user_profile", POOL),
        "nothing of the pool in sdk.state",
    ),
    (
        "evict-oldest-entry",
        [(_S, _INDEX_ADD, _INDEX_ADD + "        if ix.names.len() > POOL_KEPT_MAX { if let Some(f) = ix.names.keys().next().cloned() { ix.names.remove(&f); } }\n")],
        sdk_test(f"{_T5}::sealed_entries_survive_reopen", POOL),
        "entry 0 found",
    ),
    (
        "pass-whole-store",
        [(_S, "            } if ps.contains(&position) || rs.contains(&root) =>", "            } if true || ps.contains(&position) || rs.contains(&root) =>")],
        sdk_test(f"{_T5}::only_requested_entries_per_call", POOL),
        "only the positions asked",
    ),
    (
        "store-needs-profile",
        [(_S, _PUT_HEAD, "    if at.hidden.is_none() { return Err(SdkError::ProfileLocked); }\n" + _PUT_HEAD)],
        sdk_test(f"{_T5}::pool_records_without_user_profile", POOL),
        "ProfileLocked",
    ),
    (
        "store-ua-record-under-a-pool-scope",
        [(_S, '            Scope::Ua { ua } => b.extend([&[3u8][..], ua].concat()),', '            Scope::Ua { ua } => b.extend([&[1u8][..], &[0u8; 32], ua, &[0u8; 20]].concat()),')],
        sdk_test(f"{_T5}::ua_scope_records_survive_reopen_without_a_token", POOL),
        "no pool scope holds the UA's records",
    ),
    (
        "hidden-records-persisted",
        [(_S, "            Some((_, s)) if same(s) => Some(id.to_owned()),", "            Some((_, s)) if same(s) => None,")],
        sdk_test(f"{_T5}::hidden_pool_session", POOL),
        "no write while the hidden set keeps records",
    ),
    (
        "hidden-kept-at-lock",
        [(_U, "                crate::confidential::pool_store::drop_session(self, k);", "                let _ = k;")],
        sdk_test(f"{_T5}::hidden_pool_session", POOL),
        "the session's items dropped at the lock",
    ),
    (
        "conflict-not-retried",
        [(_S, "            Err(StoreError::Conflict) => discard(at.sdk, &[item]).await,", "            Err(StoreError::Conflict) => return Err(SdkError::StoreConflict),")],
        sdk_test(f"{_T5}::conflicting_write_retried", POOL),
        "StoreConflict",
    ),
    (
        "remove-keeps-item",
        [(_S, "        return at.sdk.store.delete(item).await.map_err(io);", "        let _ = item;\n        return Ok(());")],
        sdk_test(f"{_T5}::stale_entry_removed", POOL),
        "no copy left in the store",
    ),
]
TASKS["5"].append(
    (
        "profile-pool-in-sdk-list",
        [("clients/scaas-sdk/src/user_profile/mod.rs", "name.starts_with(POOL_ZETHER)).then_some(PoolTree::Zether)", "name.starts_with(POOL_ZETHER) && false).then_some(PoolTree::Zether)")],
        sdk_test(f"{_T5}::pool_records_with_user_profile", POOL + ",user-profile,test-hooks"),
        "no pool record in part sdk's list",
    )
)
