# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The second reading of PR 2's fixes: N-1 (what a store keeps by name), N-2 (what a source left), N-3 (a kept decoy) and the record of a
# stranger that `poolScan` answered `Argument` for. The helpers are 36R's.


def _36z_ua(name, file, old, new, test):
    cmd = f"cd clients/ua-rs && ../../scripts/capped cargo test --locked --features zether,pqz,vectors --test pqz_pool_scan {test}"
    return (name, [(file, old, new)], cmd, test)


_LEFT = "a_false_node_that_stops_answering_leaves_nothing_behind"
_ALONE = "an_unreadable_payout_stops_its_own_line_alone"

TASKS["36Z"] = [
    _lib(
        "N-1-an-empty-key-is-kept",
        f"{_P}/pages.rs",
        'if k.key == "0x" || k.open_kem',
        "if k.key.is_empty() || k.open_kem",
        _ALONE,
        "key: healed",
    ),
    _lib(
        "N-1-a-version-without-a-key-is-kept-as-read",
        f"{_P}/scan.rs",
        "(st.pos.unread, st.pos.asked) = (true, vec![src.clone()]);",
        "(st.pos.unread, st.pos.asked) = (false, vec![src.clone()]);",
        _ALONE,
        "unkeyed: healed",
    ),
    _lib(
        "N-1-a-blob-without-code-is-kept",
        f"{_P}/pages.rs",
        "    match code.is_empty() {\n",
        "    match code.len() > CODE_MAX {\n",
        "a_blob_without_code_is_the_nodes_fault",
    ),
    _lib(
        "N-2-a-source-judged-on-what-another-left",
        f"{_P}/scan.rs",
        "let mut again = std::mem::take(&mut left);",
        "let mut again = std::mem::take(&mut left) && false;",
        _LEFT,
        "blob false, stopped after",
    ),
    _lib(
        "N-2-a-version-another-source-named",
        f"{_P}/scan.rs",
        "if again && matches!(stop, Stop::Whole(_)) && !st.pos.recorded.is_empty() {",
        "if again && matches!(stop, Stop::Spent(_)) && !st.pos.recorded.is_empty() {",
        _LEFT,
        "read whole after",
    ),
    _own(
        "N-3-a-kept-decoy-the-list-lacks-is-kept-unsaid",
        f"{_S}/pqz_debit.rs",
        "usable(u) && !cands.contains(u)",
        "usable(u) && cands.is_empty()",
        *_PQZ,
        "PreparedStale",
    ),
    _own(
        "N-3-a-kept-decoy-the-list-lacks-is-drawn-again",
        f"{_S}/pqz_debit.rs",
        "            return Err(SdkError::PreparedStale);\n        }\n",
        "        }\n        let usable = |u: &W| usable(u) && cands.contains(u);\n",
        *_PQZ,
        "PreparedStale",
    ),
    _lib(
        "a-credit-that-is-none-ends-the-audit",
        f"{_P}/audit.rs",
        "Err(Refused::Input(why)) if why != NOT_CHECKED => Ok(None),",
        "Err(Refused::Input(why)) if why == NOT_CHECKED => Ok(None),",
        "a_credit_that_does_not_read_is_refused_alone",
    ),
    _36z_ua(
        "a-strangers-rho-ends-the-page",
        "clients/ua-rs/src/facade/pqz_pool/delivery.rs",
        "        canonical(&rho)?;\n",
        "",
        "scan_takes_any_record_the_token_takes",
    ),
]
