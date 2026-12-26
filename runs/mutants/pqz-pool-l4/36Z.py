# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The second reading of PR 2's fixes: N-1 (what a store keeps by name), N-2 (what a source left), N-3 (a kept decoy) and the record of a
# stranger that `poolScan` answered `Argument` for. The helpers are 36R's.
# M-1: a blob or a key that does not read is asked of another source. M-3: a kept decoy whose key another UA of the list had first. M-4: a
# stranger's hidden deposit left out alone.


def _36z_ua(name, file, old, new, test, target="pqz_pool_scan"):
    cmd = f"cd clients/ua-rs && ../../scripts/capped cargo test --locked --features zether,pqz,vectors --test {target} {test}"
    return (name, [(file, old, new)], cmd, test)


_LEFT = "a_false_node_that_stops_answering_leaves_nothing_behind"
_ALONE = "an_unreadable_payout_stops_its_own_line_alone"
_NEXT = "what_one_node_said_is_asked_of_the_next"
_LINK = "a_link_and_a_payout_one_node_said_are_asked_of_the_next"
_OWN = "an_own_step_one_one_node_said_is_asked_of_the_next"
_BAD = "a_strangers_hidden_deposit_is_left_out_alone"

TASKS["36Z"] = [
    _lib(
        "N-1-an-empty-key-is-kept",
        f"{_P}/pages.rs",
        'let lacks = k.key == "0x" || k.open_kem',
        "let lacks = k.key.is_empty() || k.open_kem",
        _ALONE,
        "unkeyed: healed",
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
        "M-1-a-refused-copy-is-final",
        f"{_P}/audit.rs",
        "        self.w.doubt(blob);\n        PqzAnonAuditAmount::Refused",
        "        let _ = blob;\n        PqzAnonAuditAmount::Refused",
        _NEXT,
        "no op: the next one's",
    ),
    _lib(
        "M-1-a-copy-not-there-is-final",
        f"{_P}/audit.rs",
        "        self.w.doubt(blob);\n        PqzAnonAuditAmount::Absent",
        "        let _ = blob;\n        PqzAnonAuditAmount::Absent",
        _NEXT,
        "no copy: the next one's",
    ),
    _lib(
        "M-1-another-key-is-final",
        f"{_P}/audit.rs",
        "            self.w.doubt(blob);\n            return Ok(None);",
        "            return Ok(None);",
        _NEXT,
        "another key: the next one's",
    ),
    _lib(
        "M-1-a-link-that-does-not-read-is-final",
        f"{_P}/audit.rs",
        "            self.w.doubt(l.blob);\n",
        "",
        _LINK,
        "the next one's",
    ),
    _lib(
        "M-1-an-own-step-one-is-final",
        f"{_P}/lines.rs",
        "                self.doubt(s.blob());\n",
        "                let _ = s;\n",
        _OWN,
        "no op, scan 0 after it",
    ),
    _lib(
        "M-1-an-own-step-one-of-another-credit-is-final",
        f"{_P}/lines.rs",
        "Some((r, _)) => r.end()? != End::Dropped,",
        "Some(_) => true,",
        _OWN,
        "another credit, scan 0 after it",
    ),
    _lib(
        "M-1-the-same-source-is-asked-first-again",
        f"{_P}/pages.rs",
        "            self.asked = vec![src.to_vec()];\n",
        "            let _ = src;\n",
        _NEXT,
        "the next one's",
    ),
    _lib(
        "M-1-one-source-twice-is-the-chains",
        f"{_P}/pages.rs",
        "!d.same && d.by.as_ref() != Some(by)",
        "!d.same && Some(by).is_some()",
        _NEXT,
        "audit 2",
    ),
    _lib(
        "M-1-the-chains-own-is-asked-for-ever",
        f"{_P}/pages.rs",
        "                d.same = d.by.is_some();\n",
        "",
        _NEXT,
        "audit 3",
    ),
    _lib(
        "M-1-the-first-word-again-is-the-chains",
        f"{_P}/pages.rs",
        "                d.same = d.by.is_some();\n",
        "                d.same = true;\n",
        _NEXT,
        "audit 2",
    ),
    _lib(
        "M-1-the-new-words-are-not-kept",
        f"{_P}/pages.rs",
        "            h.stored.0.remove(&a);\n",
        "",
        _NEXT,
        "no op: kept",
    ),
    _lib(
        "M-1-the-new-key-is-not-kept",
        f"{_P}/pages.rs",
        "                        h.stored.1.remove(&n);\n",
        "",
        _NEXT,
        "another key: kept",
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
]
