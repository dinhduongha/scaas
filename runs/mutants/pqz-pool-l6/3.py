# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (the limits decide the excluded pool calls).
_T = f"{CLI}/tests/cli.rs"
_S = f"{CLI}/src/calls.rs"
_L = cli_test("the_limits_decide_the_excluded_pqz_pool_calls")
_AT = '''    (
        "Confidential::pqz_anon_request_review",
'''
_LIMIT = '''    (
        "Confidential::pqz_anon_availability",
        "its value is above one argument's limit (question 3 of §28.12)",
    ),
'''
TASKS["3"] = [
    (
        # the call whose value no argument carries is a command by its file form alone (PQP-0172)
        "file-form-dropped",
        [(_S, '    ("confidential pqz-anon-request-auth", &["handoff"]),\n', "")],
        _L,
        "request-auth",
    ),
    (
        # a call whose values pass, excluded by the limit
        "limit-row-unneeded",
        [(_S, _AT, _LIMIT + _AT)],
        _L,
        "Confidential::pqz_anon_availability: excluded by the limit, and every value passes",
    ),
    (
        "limit-by-the-list",
        [
            (
                _T,
                "=> vec![entry],\n        // a handoff and",
                "=> vec![entry * scaas_ua::wallet::POOL_DEDICATIONS_MAX],\n        // a handoff and",
            )
        ],
        _L,
        "Confidential::pqz_anon_dedications_confirm: a command, and a value of it cannot pass",
    ),
]
