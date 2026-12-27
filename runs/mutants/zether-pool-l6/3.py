# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (the limits decide the excluded pool calls): each mutant is one change of the test's own rule, whose controls hold it.
_T = f"{CLI}/tests/cli.rs"
TASKS["3"] = [
    (
        "limit-row-dropped",
        [(_T, '(true, true, _) => Err("a command, and a value of it cannot pass".into()),', "(true, true, _) => Ok(()),")],
        cli_test("the_limit_decides_the_excluded_pool_calls"),
        "a command for a value above the limit",
    ),
    (
        "limit-row-unneeded",
        [(_T, '(false, _, Some(w)) if w.contains("question 4") => {', '(false, _, Some(w)) if w.is_empty() => {')],
        cli_test("the_limit_decides_the_excluded_pool_calls"),
        "a row for a value that passes",
    ),
    (
        "limit-by-the-list",
        [(_T, "=> vec![entry],", "=> vec![entry * scaas_ua::wallet::POOL_DEDICATIONS_MAX],")],
        cli_test("the_limit_decides_the_excluded_pool_calls"),
        "a value of it cannot pass",
    ),
]
