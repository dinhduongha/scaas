# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 5: the committed row (PQP-0143 point 5, OPL-0003's Change of 2026-12-29)."""

TASKS["5"] = [
    (
        "resume-asks-past-the-last-block",
        [
            (
                f"{SDK}/src/op/submit.rs",
                "Ok(time < row.valid_until && last.is_none_or(|b| number < b))",
                "let _ = (number, last);\n    Ok(time < row.valid_until)",
            )
        ],
        sdk("nothing_leaves_from_the_last_block_on"),
        "nothing_leaves_from_the_last_block_on",
    ),
    (
        "row-ended-at-the-head",
        [(f"{SDK}/src/op/state.rs", "last.is_some_and(|b| number > b)", "last.is_some_and(|b| number >= b)")],
        sdk("a_debit_ends_by_a_final_block_past_its_last_one"),
        "a_debit_ends_by_a_final_block_past_its_last_one",
    ),
    (
        "restart-asks-anew-over-a-kept-request",
        [
            (
                f"{POOL}/ask.rs",
                "if held.is_some() || waits || (open && !self.kept.renew) {",
                "if held.is_some() || waits || (open && false) {",
            )
        ],
        sdk("a_kill_between_two_writes_asks_and_lands_once"),
        "a_kill_between_two_writes_asks_and_lands_once",
    ),
    (
        "request-id-read-from-the-row",
        [(f"{POOL}/verifier.rs", "    #[serde(skip)]\n    pub(super) id: W,", "    pub(super) id: W,")],
        sdk("a_row_keeps_no_request_id"),
        "a_row_keeps_no_request_id",
    ),
    (
        "verdict-of-another-token",
        [
            (
                f"{POOL}/verifier.rs",
                "            token: v.token,\n            chain_id: v.chain_id,",
                "            token: self.token,\n            chain_id: v.chain_id,",
            )
        ],
        sdk("a_verdict_of_another_thing_sends_nothing"),
        "a_verdict_of_another_thing_sends_nothing",
    ),
    (
        "verdict-of-another-epoch",
        [
            (
                f"{POOL}/verifier.rs",
                "            epoch: v.epoch,\n            valid_until: v.valid_until,",
                "            epoch: self.epoch,\n            valid_until: v.valid_until,",
            )
        ],
        sdk("a_verdict_of_another_thing_sends_nothing"),
        "a_verdict_of_another_thing_sends_nothing",
    ),
    (
        "verdict-past-valid-until-sent",
        [
            (
                f"{POOL}/verifier.rs",
                "if !same || !holds(self.expected.valid_until, head, margin) {",
                "let _ = (holds, margin);\n        if !same {",
            )
        ],
        sdk("a_verdict_past_its_time_is_not_sent"),
        "a_verdict_past_its_time_is_not_sent",
    ),
    (
        "two-verdicts-two-landings",
        [
            (
                f"{SDK}/src/op/submit.rs",
                'if row.state == "signed"\n                        && row.detail != "SimRefused"',
                'if (row.state == "signed" || row.state == "sent")\n                        && row.detail != "SimRefused"',
            )
        ],
        sdk("a_late_answer_and_a_stores_land_once"),
        "a_late_answer_and_a_stores_land_once",
    ),
]
