# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 24, 25 and 26 (the cooperative exit, the ends of an ASP post, the exclusion; ZAP-0022, ZAP-0075, ZAP-0077).
_Q = "clients/scaas-sdk/src/confidential/pool_ragequit.rs"
_A = "clients/scaas-sdk/src/admin/zether_anon.rs"
_W = "clients/scaas-sdk/src/op/follow.rs"
_X = sdk_test("--lib confidential::pool_ragequit::tests::cooperative_exit_across_two_wallets", POOL)
_AT = "--lib admin::zether_anon::tests::"
TASKS["26"] = [
    ("handoff-proof-unverified", [(_Q, "        .await\n        .map_err(other)?;\n    let record = record(&at, by.ua, label)", "        .await\n        .ok();\n    let record = record(&at, by.ua, label)")], _X, "another leaf"),
    ("handoff-value-unconfirmed", [(_Q, "        && f.amount == value\n", "")], _X, "a value not confirmed"),
    ("exclusion-of-a-stale-path", [(_A, '        Ok(path) if m.get("siblings") == Some(&json!(path.map(|s| hex(&s)))) => Ok(()),\n        Ok(_) | Err(', "        Ok(_) => Ok(()),\n        Err(")], sdk_test(f"{_AT}exclusion_by_the_router_and_its_stale_path", POOL), "exclusion_by_the_router_and_its_stale_path"),
    ("asp-root-under-another-mode", [(_A, "    if t.association != NAMED_ASP {", "    if false && t.association != NAMED_ASP {")], sdk_test(f"{_AT}asp_root_is_the_named_tokens", POOL), "a pool under another mode"),
    ("asp-post-landed-on-any-answer", [(_W, "        if seen.is_ok_and(|a| a.value) {", "        if seen.is_ok() {")], sdk_test(f"{_AT}asp_post_rotated_out", POOL), "asp_post_rotated_out"),
]
