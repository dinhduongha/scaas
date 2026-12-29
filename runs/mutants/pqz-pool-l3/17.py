# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17 (PQP-0112, PQP-0091, controller calls 11, 14, 15; R3-2, R3-3, X5-2): the checks of poolRecover that guard money, each
# killed by its named test of tests/pqz_pool_recover.rs, run alone (feature vectors), with that test's own failure text.
_R17 = f"{UA}/src/facade/pqz_pool/recover.rs"


def _t17(name):
    return ua_test(f"--features vectors --test pqz_pool_recover -- --exact lines::{name}")


# Codex AN-1, AN-2: an own merged hidden payout's amount, over a built withdraw
def _w17(name):
    return ua_test(f"--features vectors --test pqz_pool_withdraw -- --exact recovered::{name}")


TASKS["17"] = [
    (
        "recover-first-entry-of-a-line-kept",
        [(_R17, "n.at > b.at", "false && n.at > b.at")],
        _t17("two_entries_of_a_line_give_one_line"),
        "the later note alone",
    ),
    (
        "recover-unknown-value-shown-as-known",
        [(_R17, "v: self.known.then_some(self.e.v),", "v: Some(self.e.v),")],
        _t17("unknown_value_line_three_spends_in_three_runs"),
        "no value claimed",
    ),
    (
        "recover-settled-page-taken-twice",
        [(_R17, "            next: end,\n", "            next: first,\n")],
        _t17("absence_over_a_gap_longer_than_several_runs"),
        "the carry moved on",
    ),
    (
        "recover-carry-skips-a-gap",
        [(_R17, "c.delivery_count == count && c.next == first", "c.delivery_count == count && c.next <= first")],
        _t17("absence_over_a_gap_longer_than_several_runs"),
        "a fragment left out",
    ),
    (
        "recover-leaf-count-off-by-one",
        [(_R17, "u64::from(s.change_index) >= next_index", "u64::from(s.change_index) > next_index")],
        _t17("followed_spend_change_past_the_leaf_count_refused"),
        "count Some(1)",
    ),
    (
        "recover-payout-w-verified-on-an-unknown-value",
        [(_R17, "Paid::Is(w, n.known)", "Paid::Is(w, true)")],
        _w17("merged_hidden_w_unverified_on_a_line_of_unknown_value"),
        "spend, unknown true: the flag",
    ),
    (
        "recover-own-payout-stepped-over",
        [(_R17, "return Ok(Paid::Wait);", "return Ok(Paid::No);")],
        _w17("merged_hidden_payout_without_its_words_waited_for"),
        "unknown false: no words",
    ),
]
