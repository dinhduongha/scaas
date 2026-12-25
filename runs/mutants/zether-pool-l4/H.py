# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pre-merge review's reads and store (S-2, R-1, R-2, R-3, R-6, R-7, ZL4-06; ZAP-0056, ZAP-0077, ZAP-0078, ZAP-0010).
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_W = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"
_F = "clients/scaas-sdk/src/op/follow.rs"


def _t(name):
    return sdk_test(f"--lib {name}", POOL)


_WINDOW = "NAMED_ASP => asp_window_at_head(sdk, &r.chain, &r.token).await?,"
_TRY = "    let mut runs = runs.into_iter();\n    let mut p = runs.next()"
TASKS["H"] = [
    ("window-asked-after-the-trials-begin", [(_N, _WINDOW, "NAMED_ASP => vec![],"), (_N, _TRY, "    let head_window = match mode {\n        " + _WINDOW + "\n        _ => head_window,\n    };\n" + _TRY)], _t("confidential::pool_notes::tests::long::requests_leave_before_anything_is_tried"), "a request after a trial"),
    ("withdraw-reads-the-head-after-the-scan", [(_W, "let mut head = now.head.take().ok_or(SdkError::Internal)?;", "let from = super::pool_read::Cursor::default();\n    let mut head = super::pool_read::head_read(sdk, at.chain, &c.scan.token, &from).await?;\n    now.head = None;")], _t("confidential::pool_withdraw::tests::head_read_leaves_before_anything_is_tried"), "all(|n| *n == was)"),
    ("run-asked-one-word-at-a-time", [(_R, "items.by_ref().take(AHEAD)", "items.by_ref().take(AHEAD / 32)")], _t("confidential::pool_notes::tests::long::a_runs_words_are_asked_for_together"), "right: 32"),
    ("look-that-is-not-the-last-ends-the-operation", [(_F, "    if s.next.is_some() {\n        return Ok(Ended::More);\n    }\n", "")], _t("op::follow::ended_tests::a_look_that_is_not_the_last_says_nothing_is_absent"), "right: More"),
    ("spend-records-of-another-line-taken", [(_N, "                if spends_mark(&all)? != mark {", "                if spends_mark(&all)?.is_null() {")], _t("confidential::pool_notes::tests::line_of_many_spends_is_kept_in_records"), "another's spends"),
    ("hidden-label-of-another-counter", [(_N, "ua, hidden, n) != d.label {", "ua, hidden, n) == [0; 32] {")], _t("confidential::pool_ragequit::tests::hidden_deposit_past_2_20_sends_is_found"), "another counter's label"),
    ("paid-k-forgotten-with-its-line", [(_N, "                *top = k.max(*top);", "                *top = k.min(*top);")], _t("confidential::pool_ragequit::tests::received_note_events"), "right: 3"),
    ("every-write-refuses-the-scan", [(_S, "        let Name::Record { kind, .. } = self else {\n            return true;\n        };\n        [", "        let Name::Record { kind, .. } = self else {\n            return true;\n        };\n        [*kind,")], _t("confidential::pool_store::ckpt_tests::request_issued_during_a_scan_keeps_both"), "issued-1"),
    ("deletion-after-publication-fails-the-scan", [(_S, "    discard(at.sdk, &old).await;\n    Ok(())", "    for i in old {\n        at.sdk.store.delete(i).await.map_err(io)?;\n    }\n    Ok(())")], _t("confidential::pool_store::ckpt_tests::failed_deletion_after_publication_is_no_failure"), "called `Result::unwrap()`"),
]
