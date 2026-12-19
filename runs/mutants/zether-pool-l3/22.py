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
                "            self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;\n"
                "            out.lines.push(l);\n",
            )
        ],
        _T22,
        "lineage_lines_on_bundle_and_compact",
    ),
    (
        "rec-output-includes-rho",
        [(_R, "            let spend = RecoveredSpend {\n                nf,\n                kind,\n                change_index: ci,", "            let spend = RecoveredSpend {\n                nf: *n.note.rho,\n                kind,\n                change_index: ci,")],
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
        [(_R, "        } else {\n            let entry = if n.known {", "        } else if false {\n            let entry = if n.known {")],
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
_T22R = _T22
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

# part 5a (CREATOR continuation and delivery settlement: R5-2, R6-1, R7-1..3, R8-1..3, R3-3's CREATOR root)
_W = "creator_lines_whole_run"
_CW = "            let Some(cl) = word_at(&input.pages, ci) else {\n                line.end = LineEnd::Waiting(ci);\n                return self.stop(line, out, handed, &n, input);\n"
TASKS["22"] += [
    (
        "rec-unknown-head-always-chained",
        [(_R, "            (true, false) if n.ours => note(rho_change_of(fvk, &c, &t, nf, Some(&n.owner))?, false),", "            (true, false) if n.ours => note(Zeroizing::new(h2(tag::RHO, &n.note.rho, &[0; 32])?), false),")],
        _T22,
        _W,
    ),
    (
        "rec-unknown-head-always-free",
        [(_R, "            (true, true) => note(Zeroizing::new(h2(tag::RHO, &n.note.rho, &[0; 32])?), true),", "            (true, true) => note(rho_change_of(fvk, &c, &t, nf, Some(&n.owner))?, true),")],
        _T22,
        _W,
    ),
    (
        "rec-transfer-keeps-old-owner",
        [(_R, "                Some((a, passed)) => {\n", "                Some(_) => {\n                    let (a, passed) = (n.owner, n.note.passed);\n")],
        _T22,
        _W,
    ),
    ("rec-delivery-unsettled-as-own", [(_R, "            Settled::Open => Next::Wait,", "            Settled::Open => go(own, n.owner, n.ours),")], _T22, "withheld_inputs_wait"),
    ("rec-delivery-open-run-as-absent", [(_R, "    let below = first == 0 || d.iter().any(|r| r.leaf_index < at);", "    let below = true;")], _T22, "control"),
    (
        "rec-delivery-absence-needs-record-below",
        [(_R, "    let below = first == 0 || d.iter().any(|r| r.leaf_index < at);", "    let below = d.iter().any(|r| r.leaf_index < at);")],
        _T22,
        "canonical_absence_settles",
    ),
    ("rec-unopened-memo-as-own", [(_R, "                None => Next::NotFollowed,", "                None => go(own, n.owner, n.ours),")], _T22, "memo_that_does_not_open"),
    (
        "rec-missing-change-word-as-not-followed",
        [(_R, _CW, "            let Some(cl) = word_at(&input.pages, ci) else {\n                line.end = LineEnd::NotFollowed;\n                return Ok(());\n")],
        _T22,
        "the change's word",
    ),
    ("rec-creator-foreign-successor-fault", [(_R, "            (true, false) => return Ok(Next::NotFollowed),", "            (true, false) => return Err(Error::Argument),")], _T22, _W),
    ("rec-creator-unknown-root-memo-unread", [(_R, "                    .filter(|(a, _)| *a != a0)", "                    .filter(|_| false)")], _T22, _W),
    ("rec-delivery-past-count-unchecked", [(_R, "f.checked_add(d.len() as u64).is_none_or(|e| e > n)", "false")], _T22, "past the count"),
    ("rec-delivery-order-unchecked", [(_R, ".any(|(x, y)| x.leaf_index >= y.leaf_index)", ".any(|_| false)")], _T22, "out of order"),
]

# part 5b (the full view handle: one computation over `Recover`, no Zether key; ZAP-0087)
TASKS["22"] += [
    (
        "rec-full-handle-hidden-as-own",
        [(_R, "                let mut l = line(v, false, LineRoot::Undetermined);", "                let mut l = line(v, false, LineRoot::Own);")],
        _T22,
        "full_handle_trace",
    ),
]

# part 5c (Task 17's call on the heads a run leaves: R3-2, R4-4; listed here by R5-6)
_WD = f"{UA}/src/wallet/pool/withdraw.rs"
TASKS["22"] += [
    (
        "wd-takes-unknown-value-head",
        [(_WD, "                if e.mark == POOL_MARK_HEAD_UNKNOWN\n                    || e.mark == POOL_MARK_OUTGOING", "                if e.mark == POOL_MARK_OUTGOING")],
        ua_test("--features vectors --test zether_pool_withdraw change_spent_from_its_head"),
        "a head of unknown value",
    ),
]

# part 8: the received hidden credits (ZAP-0053 (3)) through zether-prover `state`'s `poolCredit` (the words path)
_ZS = "clients/zether-prover/src/state.rs"
_ZSP = "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --test state_pool"
TASKS["22"] += [
    (
        # a caller's credit bytes taken in place of the slots' record
        "pc-caller-bytes-path",
        [
            (_ZS, '        "poolCredit" => has(LOC) || has(BSGS) || has(&["nf", "creditWords", "blob"]),', '        "poolCredit" => has(LOC) || has(BSGS) || has(&["nf", "creditWords", "blob", "record"]),'),
            (
                # (T23 moved the record's parse into `credit_record`; the bytes path enters `credit` as before)
                _ZS,
                '    let nf = wordf(v, "nf")?;\n    let (key_epoch, rw) = credit_record(v, &nf)?',
                '    let nf = wordf(v, "nf")?;\n'
                '    if let Some(r) = v.get("record") {\n'
                '        let rw = hexb(r)?;\n'
                '        return Ok(Credit { nf, key_epoch: 0, ct: Ciphertext { c: point(&rw[p..2 * p])?, d: point(&rw[2 * p..3 * p])? } });\n'
                '    }\n'
                '    let (key_epoch, rw) = credit_record(v, &nf)?',
            ),
        ],
        _T22,
        "raw credit bytes",
    ),
    (
        "pc-slot-unchecked",
        [(_ZS, "    if *s0 != base || w0[..8].iter().any(|b| *b != 0) {", "    if w0[..8].iter().any(|b| *b != 0) {")],
        _ZSP,
        "the pointer word of another nf's slot",
    ),
    (
        "pc-recipient-unchecked",
        [(_ZS, "    if point(&rw[..p])? != *y {", "    if point(&rw[..p]).is_err() {")],
        _ZSP,
        "another reader's credit",
    ),
    (
        "rec-credit-not-a-spend",
        [(_R, "                .any(|s| s.nf == nf && unpack(&s.record).0 == 3)", "                .any(|s| s.nf == nf || unpack(&s.record).0 == 3)")],
        _T22,
        "no kind-3 record names its nf",
    ),
    (
        # without the key, the own line's spend never gives the credit's amount
        "rec-credit-line-w-ignored",
        [(_R, "                    .map_or(PoolAmount::Unknown, |s| s.w),", "                    .map_or(PoolAmount::Unknown, |_| PoolAmount::Unknown),")],
        _T22,
        "received_credits_from_the_slots",
    ),
]

# part 9: the zero change, the group rows, the box beyond one command (state.json zero_line, group_uas,
# creator_groups, many_imports)
_T22V = ua_test("--features vectors --test zether_pool_recover")
TASKS["22"] += [
    (
        "rec-stops-at-zero-change",
        [
            (
                _R,
                # re-anchored (controller call 2026-12-16 1): the walk is bounded by the spend records since A-1
                "        for _ in 0..=input.spends.len() {\n"
                "            let nf = Reader::nullifier(self, &n.note, n.at, creator)?.ok_or(Error::Argument)?;\n",
                "        for _ in 0..=input.spends.len() {\n"
                "            if n.known && n.note.v == 0 && !line.spends.is_empty() {\n"
                "                line.end = LineEnd::Live(n.at);\n"
                "                return self.stop(line, out, handed, &n, input);\n"
                "            }\n"
                "            let nf = Reader::nullifier(self, &n.note, n.at, creator)?.ok_or(Error::Argument)?;\n",
            )
        ],
        _T22V,
        "line_goes_through_a_zero_change",
    ),
    (
        "rec-group-box-ignored",
        [(_R, "            let outcome = if boxed || !input.group {", "            let outcome = if !input.group {")],
        _T22V,
        "B with its box",
    ),
    (
        "rec-group-creator-memo-ignored",
        [
            (
                _R,
                "                .flatten()\n            {\n                let note = Note {",
                "                .flatten()\n                .filter(|_| false)\n            {\n                let note = Note {",
            )
        ],
        _T22V,
        "B from its seed alone",
    ),
    (
        # a count limit on the roots a run takes from the box (red of R4-3: no head, the change unspendable)
        "rec-box-roots-capped",
        [(_R, "        for e in &outgoing {\n            if (e.mark != POOL_MARK_REOPENABLE", "        for e in outgoing.iter().take(1000) {\n            if (e.mark != POOL_MARK_REOPENABLE")],
        _T22V,
        "two commands together equal the whole run",
    ),
]
