# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The second reading of PR 2's fixes: N-1 (what a store keeps by name), N-2 (what a source left), N-3 (a kept decoy) and the record of a
# stranger that `poolScan` answered `Argument` for. The helpers are 36R's.
# M-1: no later request tells whether a ciphertext read (ARCH-POS-0013). M-3: a kept decoy whose key another UA of the list had first. M-4: a
# stranger's hidden deposit left out alone. F-1, F-2: an own deposit whose credit does not read, and a kept note whose words fail, wait.


def _36z_ua(name, file, old, new, test, target="pqz_pool_scan"):
    cmd = f"cd clients/ua-rs && ../../scripts/capped cargo test --locked --features zether,pqz,vectors --test {target} {test}"
    return (name, [(file, old, new)], cmd, test)


_LEFT = "a_false_node_that_stops_answering_leaves_nothing_behind"
_ALONE = "an_unreadable_payout_stops_its_own_line_alone"
_READS = "what_a_registry_key_reads_shows_in_no_request"
_OWNS = "whether_an_own_step_one_reads_shows_in_no_request"
_WALLET = "no_request_tells_whether_a_record_reads"
_BAD = "a_strangers_hidden_deposit_is_left_out_alone"
_KEPT = "a_kept_note_whose_check_fails_waits_and_is_kept"

TASKS["36Z"] = [
    _lib(
        "N-1-an-empty-key-is-kept",
        f"{_P}/pages.rs",
        'if k.key == "0x" || k.open_kem',
        "if k.key.is_empty() || k.open_kem",
        _ALONE,
        "unkeyed: healed",
    ),
    _lib(
        "N-1-a-version-without-a-key-is-kept-as-read",
        f"{_P}/scan.rs",
        "(st.pos.unread, st.pos.asked) = (true, vec![src]);",
        "(st.pos.unread, st.pos.asked) = (false, vec![src]);",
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
        "usable(u) && !listed(u)",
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
        "if ![NOT_CHECKED, NO_SINK_KEY].contains(&why) =>",
        "if [NOT_CHECKED, NO_SINK_KEY].contains(&why) =>",
        "a_credit_that_does_not_read_is_refused_alone",
    ),
    _36z_ua(
        "a-strangers-rho-ends-the-page",
        "clients/ua-rs/src/facade/pqz_pool/delivery.rs",
        "        canonical(&rho)?;\n",
        "",
        "scan_takes_any_record_the_token_takes",
    ),
    _lib(
        "M-1-a-refused-copy-is-asked-for-again",
        f"{_P}/audit.rs",
        "    // --- what is kept ---\n",
        "    let mut st = st;\n    st.pos.unread = out.deposits.iter().any(|d| d.amount == PqzAnonAuditAmount::Refused);\n",
        _READS,
        "a deposit's credit",
    ),
    _lib(
        "M-1-a-refused-payout-is-asked-for-again",
        f"{_P}/audit.rs",
        "    // --- what is kept ---\n",
        "    let mut st = st;\n    st.pos.unread = out.spends.iter().any(|s| s.amount == PqzAnonAuditAmount::Refused);\n",
        _READS,
        "a payout",
    ),
    _lib(
        "M-1-a-link-that-does-not-read-is-asked-for-again",
        f"{_P}/audit.rs",
        "    // --- what is kept ---\n",
        "    let mut st = st;\n    st.pos.unread = out.spends.iter().any(|s| s.link == PqzAnonAuditLink::Refused);\n",
        _READS,
        "a link",
    ),
    _lib(
        "M-1-an-own-credit-that-is-not-is-asked-for-again",
        f"{_P}/scan.rs",
        "    st.held.evidence = now;\n",
        "    st.pos.unread = lines.iter().any(|l| l.end == End::Waiting && l.received.is_none());\n    st.held.evidence = now;\n",
        _OWNS,
    ),
    _lib(
        "M-1-a-line-that-waits-starts-the-next-scan-at-0",
        f"{_P}/scan.rs",
        "    st.held.evidence = now;\n",
        "    st.pos.unread = lines.iter().any(|l| l.end == End::Waiting);\n    st.held.evidence = now;\n",
        _WALLET,
    ),
    _lib(
        "M-1-a-public-check-of-the-own-deposits-alone-starts-it",
        f"{_P}/scan.rs",
        "    st.held.evidence = now;\n",
        "    st.pos.unread = lines.iter().any(|l| l.end == End::Waiting && l.received.is_none() && l.notes.iter().all(|n| n.position.is_none()));\n    st.held.evidence = now;\n",
        _WALLET,
    ),
    _lib(
        "M-1-the-checkpoint-is-held-back-by-a-line-that-waits",
        f"{_P}/scan.rs",
        "    kept.commit(&on.at, &st, Some(seen), staged, removed)\n        .await?;\n",
        "    if lines.iter().all(|l| l.end != End::Waiting) {\n        kept.commit(&on.at, &st, Some(seen), staged, removed).await?;\n    }\n",
        _WALLET,
    ),
    _lib(
        "M-1-the-users-reread-goes-on-from-the-kept",
        f"{_P}/scan.rs",
        "once(&on, &req, None, From::User)",
        "once(&on, &req, None, From::Kept)",
        _ALONE,
        "payee: a reread",
    ),
    _lib(
        "M-1-a-line-that-waits-shows-a-balance",
        f"{_P}/scan.rs",
        "matches!(l.end, End::Ragequit | End::Waiting)",
        "matches!(l.end, End::Ragequit)",
        _ALONE,
        "payee",
    ),
    _own(
        "M-3-a-decoy-of-a-key-listed-twice-is-lost",
        f"{_S}/pqz_debit.rs",
        "lists.iter().flatten().any(|(ua, _)| ua == u)",
        "cands.contains(u)",
        *_PQZ,
        "PreparedStale",
    ),
    _36z_ua(
        "M-4-a-beta-no-note-has",
        "clients/ua-rs/src/facade/pqz_pool/delivery.rs",
        "        if beta > 1 || k == 0 {",
        "        if k == 0 {",
        _BAD,
        "pqz_pool_opening",
    ),
    _36z_ua(
        "M-4-a-note-not-held-to-its-credit",
        "clients/ua-rs/src/facade/pqz_pool/read.rs",
        "            _ => Match::Unmatched,\n        })",
        "            _ => m,\n        })",
        _BAD,
        "pqz_pool_opening",
    ),
    _lib(
        "F-1-an-own-deposit-whose-credit-does-not-read-is-dropped",
        f"{_P}/lines.rs",
        "                        return Ok(Line::waiting(no));\n",
        "",
        _OWNS,
    ),
    _lib(
        "F-2-a-kept-note-goes-by-any-scan",
        f"{_P}/scan.rs",
        "        From::User => o.unmatched.iter().copied().collect(),\n        _ => vec![],\n",
        "        _ => o.unmatched.iter().copied().collect(),\n",
        _KEPT,
        "another commitment",
    ),
    _lib(
        "F-2-a-kept-note-that-fails-is-not-shown",
        f"{_P}/scan.rs",
        "                out.push(Line::kept(id, at));\n",
        "",
        _KEPT,
        "another commitment",
    ),
    _lib(
        "F-2-the-users-reread-keeps-an-invented-note",
        f"{_P}/scan.rs",
        "        From::User => o.unmatched.iter().copied().collect(),\n",
        "        From::User => vec![],\n",
        _KEPT,
        "the reread",
    ),
]
