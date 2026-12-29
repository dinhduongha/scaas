# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The re-review of the L4 review fixes (2026-12-25): one mutant per verified P1 and P2 row but ZL4-fix-7 (a build).
_LF = "clients/scaas-sdk/src/op/follow.rs"
_LN = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_LR = "clients/scaas-sdk/src/confidential/pool_receive.rs"
_LU = "clients/scaas-sdk/src/vault/unlock.rs"
_LW = "--lib confidential::pool_withdraw::tests::"
_LL = "--lib confidential::pool_notes::tests::long::"
TASKS["L"] = [
    ("hidden-set-not-locked-by-its-id", [(_LU, "p == seed || k.as_str() == seed)", "p == seed)")], sdk_test(_LW + "hidden_set_withdraw_stays_in_the_session", POOL), "right: Some(1)"),
    ("look-ends-at-its-record", [(_LF, "        seen = seen.and(s);\n        if let Some(next) = next {", "        seen = seen.and(s);\n        if let Some(next) = next.filter(|_| !matches!(ended(&p, &seen, block), Ok(Ended::Landed))) {")], sdk_test(_LW + "a_look_asks_the_same_wherever_the_record_is", POOL), "spends[U]"),
    ("earlier-deliveries-forgotten", [(_LF, "        seen = seen.and(s);", "        let last = s.deliveries.clone();\n        seen = seen.and(s);\n        seen.deliveries = last;")], sdk_test(_LW + "a_delivery_read_before_its_spend_is_kept", POOL), "Consumed"),
    ("finalized-read-from-the-last-run", [(_LF, "(choice_now, from, seen) = (BlockChoice::Finalized, start, Default::default());", "(choice_now, seen) = (BlockChoice::Finalized, Default::default());")], sdk_test(_LW + "a_failed_withdraw_is_read_whole_at_the_finalized_block", POOL), "Expired"),
    ("evidence-kept-every-run", [(_LN, "    ev.retain(|n, _| *n == p.delivery_count ||", "    ev.insert(512, String::new());\n    ev.retain(|n, _| *n == 512 || *n == p.delivery_count ||")], sdk_test(_LL + "records_behind_the_checkpoint_come_in_runs", POOL), "one value a covered prefix"),
    ("records-with-no-evidence-taken-as-agreed", [(_LN, "            Some(_) => agreed = at,\n            None => {}", "            _ => agreed = at,")], sdk_test(_LL + "bytes_changed_in_an_earlier_run_are_tried_again", POOL), "not tried again"),
    ("owed-ended-by-any-accounts-row", [(_LR.replace("pool_receive", "receive"), "r.batch == *name && r.from == ua && r.chain == o.req.chain;", "r.batch == *name && (r.from == ua || r.chain == o.req.chain);")], sdk_test("--lib confidential::pool_receive::tests::another_accounts_row_ends_no_owed_call", POOL), "ended by another's row"),
]
