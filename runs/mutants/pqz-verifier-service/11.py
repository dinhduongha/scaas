# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 11: the signer's mailbox (VS-0030 to VS-0034, VS-0036)."""

_M = f"{SVC}/src/mailbox.rs"
_C = f"{SVC}/src/checks.rs"


def _m(name, old, new, test, path=_M):
    return (name, [(path, old, new)], svc("lean_mailbox", test), test)


TASKS["11"] = [
    _m(
        "publish-before-commit",
        "        let created = watch::Sender::new(false);\n",
        "        let early = crate::lean::Outcome::refusal(\"BUSY\", \"\");\n"
        "        let early = crate::lean::result_json(r.id, self.ua, &early);\n"
        "        let early = result_row(Encoding::Json, r.id, self.ua, r.expires_at, early.as_bytes());\n"
        "        let _ = store.at.put_result(&early, Encoding::Json).await;\n"
        "        let created = watch::Sender::new(false);\n",
        "single_verifiers_row_processed_published_deleted",
    ),
    _m(
        "disclosure-row-processed",
        "        if r.op.entry == DISCLOSE {\n",
        "        if false && r.op.entry == DISCLOSE {\n",
        "disclosure_row_skipped_no_record_no_result_row",
    ),
    _m(
        "second-store-not-a-destination",
        "        if let Some(store) = self.from {\n",
        "        if let (Some(store), None) = (self.from, &there) {\n",
        "identical_rows_in_two_stores_one_proof_check_a_result_row_in_each",
        _C,
    ),
    _m(
        "signed-form-checked",
        "        // a disclosure's amount goes through no store",
        '        if String::from_utf8_lossy(&row).contains("signedForm") {\n            return Row::Done;\n        }\n'
        "        // a disclosure's amount goes through no store",
        "signed_form_changes_nothing",
    ),
    _m(
        "pass-lists-twice",
        "        let now = (self.clock)();\n        for row in rows {\n",
        "        let now = (self.clock)();\n        let _ = listed(&*store.at, &self.ua.0, self.list_max).await;\n        for row in rows {\n",
        "one_pass_lists_once",
    ),
    _m(
        "next-pass-timed-from-the-start",
        "        loop {\n            if let Err(e) = self.pass(store).await {\n",
        "        let mut beat = tokio::time::interval(pause);\n        loop {\n            beat.tick().await;\n"
        "            let pause = Duration::ZERO;\n            if let Err(e) = self.pass(store).await {\n",
        "next_pass_starts_poll_ms_after_the_last_ended",
    ),
    _m(
        "record-pass-only-with-a-mailbox",
        "            if let Err(e) = self.upkeep().await {\n",
        "            if self.stores.is_empty() {\n                tokio::time::sleep(pause).await;\n                continue;\n            }\n"
        "            if let Err(e) = self.upkeep().await {\n",
        "record_pass_runs_without_a_mailbox",
    ),
    _m(
        "refusal-row-published-without-a-record",
        "            _ => Row::Done,\n",
        "            Err(code) => {\n"
        '                let o = crate::lean::Outcome::refusal(code, "");\n'
        "                let o = crate::lean::result_json(r.id, self.ua, &o);\n"
        "                let o = result_row(Encoding::Json, r.id, self.ua, r.expires_at, o.as_bytes());\n"
        "                let _ = store.at.put_result(&o, Encoding::Json).await;\n"
        "                Row::Done\n"
        "            }\n"
        "            _ => Row::Done,\n",
        "step_4_refusal_of_a_row_publishes_nothing",
    ),
    _m(
        "stores-published-one-after-the-other",
        "        scaas_rpc::join_all(each).await;\n",
        "        for one in each {\n            one.await;\n        }\n",
        "dead_store_delays_only_its_own_loop",
    ),
    _m(
        "row-dropped-when-no-node-answers",
        'Err("RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" | "VERIFIER_FAULT") => Row::Later,',
        'Err("VERIFIER_FAULT") => Row::Later,',
        "row_left_for_the_next_pass_when_no_node_answers",
    ),
    _m(
        "delivery-not-marked",
        "                Ok(()) => self.records.delivered(&d.id, &s.name).await?,\n",
        "                Ok(()) => {}\n",
        "single_verifiers_row_processed_published_deleted",
    ),
]
