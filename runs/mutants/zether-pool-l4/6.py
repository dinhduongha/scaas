# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6 (checkpoints; ZAP-0056 "Checkpoints", ARCH-POS-0031 "Storage failure"): each mutant breaks one property of the
# checkpoint's read, replay or commit and is killed by the assertion that names it.
_T6 = "--lib confidential::pool_store::ckpt_tests"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_C = "clients/scaas-sdk/src/confidential/pool_scan.rs"
_PROFILE = POOL + ",user-profile,test-hooks"
TASKS["6"] = [
    (
        "ckpt-epoch-ignored",
        [(_R, "        Some(aw) if field(aw, \"assocEpoch\").map_err(internal)? == u64::from(from.epoch) => {", "        Some(_) if true => {")],
        sdk_test(f"{_T6}::exclusion_behind_cursor_shown", POOL),
        "the reread at the new epoch",
    ),
    (
        "ckpt-hash-unchecked",
        [(_R, "pool.hash_at(at, m.number).await?.0 == m.hash", "(true || pool.hash_at(at, m.number).await?.0 == m.hash)")],
        sdk_test(f"{_T6}::reorganised_checkpoint_discarded", POOL),
        "the reorganised checkpoint passed over",
    ),
    (
        "ckpt-assoc-root-unchecked",
        [(_R, "if !r.more && head.root != newest(&a.roots, field(&a.word, \"assocWindow\")?)? {", "if false {")],
        sdk_test(f"{_T6}::reread_without_the_assoc_root_refused", POOL),
        "a reread that does not give the block's association root",
    ),
    (
        "reuse-opening-before-replay",
        [(_C, ".filter(|(n, _)| position(n).is_some_and(|p| stale.contains(&p)))\n                .map(", ".filter(|(n, _)| position(n).is_some_and(|p| stale.contains(&p) && false))\n                .map(")],
        sdk_test(f"{_T6}::replay_rechecks_kept_openings", POOL),
        "the entry found stale",
    ),
    (
        "publish-despite-failed-entry",
        [(_S, "        if let Err(e) = write(at.sdk, &item, None, &it).await {\n            discard", "        if let (Err(e), true) = (write(at.sdk, &item, None, &it).await, false) {\n            discard")],
        sdk_test(f"{_T6}::checkpoint_survives_store_failure", POOL),
        "Result::unwrap_err()",
    ),
    (
        "ckpt-base-unchecked",
        [(_S, "    if o.ix.scans != c.base && !(c.base == LOST && o.prev.is_none()) {\n        return Err(SdkError::StoreConflict);\n    }\n    let (mut fresh", "    if false {\n        return Err(SdkError::StoreConflict);\n    }\n    let (mut fresh")],
        sdk_test(f"{_T6}::reorganised_checkpoint_discarded", POOL),
        "a commit on a replaced revision",
    ),
    (
        "retry-skips-anchor-reconcile",
        [(_S, "    at.sdk.store.settle().await.map_err(io)?;\n", "")],
        sdk_test(f"{_T6}::checkpoint_survives_profile_failure", _PROFILE),
        "the anchor followed the surviving manifest",
    ),
]
