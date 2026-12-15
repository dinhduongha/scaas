# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22 (ZAP-0053's recovery, ZAP-0074's poolRecover): part 1, zether-prover's pool branch of the transfer recovery
# (tests/recover.rs, feature hazmat); the later parts' mutants follow on ua-rs's recovery.
_ZA = "clients/zether-prover/src/api.rs"
_ZREC = "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features hazmat --test recover pool_branch"
_MARK = (
    "                if ml[0].to_ua != [0u8; 32] {\n"
    "                    return Err(\n"
    "                        \"a transfer to the pool's sink whose memo names a toUA (not 0)\".into(),\n"
    "                    );\n"
    "                }\n"
)
TASKS["22"] = [
    ("rec-pool-branch-marker-unchecked", [(_ZA, _MARK, "")], _ZREC, "pool marker"),
    (
        # the pool branch answers from the memo before the rebuilt record is compared with the stored one
        "rec-pool-branch-record-unchecked",
        [
            (
                _ZA,
                _MARK,
                _MARK + '                return Ok(json!({"legs": [{"amount": ml[0].amount.to_string()}], "bundles": hx(r)}));\n',
            )
        ],
        _ZREC,
        "pool record",
    ),
    (
        "rec-pool-branch-for-any-receiver",
        [
            (
                _ZA,
                "                && encode_point::<C>(&ys[0]) == crate::pool::h_pool_bytes(&h.chain_uid, &h.token);",
                "                && ml[0].to_ua == [0u8; 32];",
            )
        ],
        _ZREC,
        "an ordinary receiver with toUA 0",
    ),
]

# part 2: ua-rs's poolRecover, the first run (tests/zether_pool_recover.rs over state.json)
_R = f"{UA}/src/wallet/pool/recover.rs"
_T22 = ua_test("--features vectors --test zether_pool_recover")
TASKS["22"] += [
    (
        "rec-change-index-from-deposit-record",
        [(_R, "            let Some(cl) = word_at(&input.pages, ci) else {", "            let Some(cl) = word_at(&input.pages, n.at) else {")],
        _T22,
        "lineage_lines_on_bundle_and_compact",
    ),
    (
        # an outgoing deposit traversed with this seed's nk (as if it were the payee's)
        "rec-lineage-follows-payee-note",
        [
            (
                _R,
                "            out.lines.push(line(v, false, outcome));\n",
                "            let mut l = line(v, false, outcome);\n"
                "            let start = At { note: mine, owner: a0, at: r.leaf_index, ours: true, known: true };\n"
                "            self.follow(input, &fvk, start, &mut l, &mut out)?;\n"
                "            out.lines.push(l);\n",
            )
        ],
        _T22,
        "lineage_lines_on_bundle_and_compact",
    ),
    (
        "rec-output-includes-rho",
        [(_R, "            line.spends.push(RecoveredSpend {\n                nf,\n                kind,\n                change_index: ci,", "            line.spends.push(RecoveredSpend {\n                nf: *n.note.rho,\n                kind,\n                change_index: ci,")],
        _T22,
        "recover_returns_no_secret",
    ),
    ("rec-group-unrebuilt-as-outgoing", [(_R, "            let outcome = if boxed || !input.group {", "            let outcome = if true {")], _T22, "group_ua_deposits_unattributed"),
    ("rec-single-seed-unrebuilt-as-unattributed", [(_R, "            let outcome = if boxed || !input.group {", "            let outcome = if boxed {")], _T22, "lineage_lines_on_bundle_and_compact"),
    (
        "rec-above-bound-as-unknown",
        [(_R, "        Err(e) if e == zether_prover::ZError::DecryptBound.to_string() => PoolAmount::AboveBound,", "        Err(e) if e == zether_prover::ZError::DecryptBound.to_string() => PoolAmount::Unknown,")],
        _T22,
        "amount_at_and_above_the_bound",
    ),
    (
        "rec-above-bound-unrebuilt-as-outgoing",
        [(_R, "                let mut l = line(v, false, LineRoot::Undetermined);", "                let mut l = line(v, false, LineRoot::Outgoing);")],
        _T22,
        "amount_at_and_above_the_bound",
    ),
    (
        "rec-head-not-written",
        [(_R, "                } else {\n                    let entry = if n.known {", "                } else if false {\n                    let entry = if n.known {")],
        _T22,
        "lineage_lines_on_bundle_and_compact",
    ),
    (
        # no continuation of a line of unknown value past its first spend
        "rec-unknown-value-line-ends",
        [(_R, "                (false, _) => 0,\n", "                (false, _) => {\n                    line.end = LineEnd::NotFollowed;\n                    return Ok(());\n                }\n")],
        _T22,
        "amount_at_and_above_the_bound",
    ),
    (
        # ARCH-POS-0013: the caller-bytes path back (a raw `entry` handed to the prover's raw `recoverTransfer`, the
        # answer taken from it): killed by the negative row (a forged record must be refused alike, before the key)
        "rec-caller-bytes-path",
        [
            (
                _R,
                "        let prepared = match (\n",
                "        if let (Some(k), Some(t)) = (hidden, input.transfers.first()) {\n"
                "            if t.get(\"entry\").is_some() {\n"
                "                let q = serde_json::json!({\"chainId\": t[\"chainId\"], \"chainUid\": t[\"chainUid\"], \"token\": t[\"token\"],\n"
                "                    \"sendCounter\": t[\"sendCounter\"], \"entry\": t[\"entry\"], \"tableBits\": 18, \"boundBits\": 20});\n"
                "                let r = k.with_key(|pk| Ok(zether_prover::api::call_with_key(\"recoverTransfer\", &q, pk, &mut OsRng)))?;\n"
                "                let v = match r {\n"
                "                    Ok(v) => v.pointer(\"/legs/0/amount\").and_then(|a| a.as_str()).and_then(|a| a.parse().ok()).map_or(PoolAmount::Unknown, PoolAmount::Value),\n"
                "                    Err(e) if e == zether_prover::ZError::DecryptBound.to_string() => PoolAmount::AboveBound,\n"
                "                    Err(_) => PoolAmount::Unknown,\n"
                "                };\n"
                "                return Ok(RecoverOut { lines: vec![RecoveredLine { root: 0, label: [0; 32], v, passed: false, k: 0, outcome: LineRoot::Own, spends: vec![], end: LineEnd::Untraversed, live_v: v }], ..Default::default() });\n"
                "            }\n"
                "        }\n"
                "        let prepared = match (\n",
            )
        ],
        _T22,
        "caller_ciphertext_not_from_the_slots_tells_nothing",
    ),
]

# part 4 (the runs: heads in the box, rechecked; roots from the box)
_T22R = ua_test("--features vectors --test zether_pool_recover across_one_record_runs discarded_checkpoint head_leaf_word")
TASKS["22"] += [
    (
        "rec-head-leaf-unchecked",
        [(_R, "                Some(w) if e.mark == POOL_MARK_HEAD && e.note.leaf(&e.owner)? == *w => true,", "                Some(_) if e.mark == POOL_MARK_HEAD => true,")],
        _T22R,
        "head_leaf_word_checked",
    ),
    (
        "rec-unknown-head-leaf-unchecked",
        [(_R, "                Some(w) if e.mark == POOL_MARK_HEAD_UNKNOWN && e.note.label == *w => true,", "                Some(_) if e.mark == POOL_MARK_HEAD_UNKNOWN => true,")],
        _T22R,
        "head_leaf_word_checked",
    ),
    ("rec-head-past-tree-end-kept", [(_R, "            if e.position >= input.pages.next_index {", "            if false {")], _T22R, "heads_over_a_discarded_checkpoint_are_stale"),
    (
        # a run that goes on from no head: the line's past needed again
        "rec-head-not-followed",
        [(_R, "            h.used = true;\n", "            h.used = true;\n            if h.live {\n                return Ok(());\n            }\n")],
        _T22R,
        "lines_across_one_record_runs",
    ),
    (
        "rec-unknown-head-not-own",
        [(_R, "                if headed || input.spends.iter().any(|s| Some(s.nf) == nf) {", "                if input.spends.iter().any(|s| Some(s.nf) == nf) {")],
        _T22R,
        "lines_across_one_record_runs",
    ),
    (
        "rec-head-as-was-dropped",
        [(_R, "        for h in heads.iter().filter(|h| !h.used) {", "        for h in heads.iter().filter(|_| false) {")],
        _T22R,
        "head_leaf_word_checked",
    ),
]
