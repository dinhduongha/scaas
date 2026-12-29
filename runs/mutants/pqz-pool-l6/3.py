# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (the limits decide the excluded pool calls).
_T = f"{CLI}/tests/cli.rs"
_S = f"{CLI}/src/calls.rs"
_L = cli_test("the_limits_decide_the_excluded_pqz_pool_calls")
_AT = '''    (
        "Confidential::pqz_anon_request_auth",
'''
_LIMIT = '''    (
        "Confidential::pqz_anon_availability",
        "its value is above one argument's limit (question 3 of §28.12)",
    ),
'''
TASKS["3"] = [
    (
        # a command for the call whose value no argument carries; its row stays, which `OWN_REASONS` asks for by name
        "limit-row-dropped",
        [(_S, '"Confidential::zether_anon_audit_scan"', '"Confidential::pqz_anon_request_auth"')],
        _L,
        "Confidential::pqz_anon_request_auth: a command, and a value of it cannot pass",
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
                '=> vec![entry],\n        "request_auth"',
                '=> vec![entry * scaas_ua::wallet::POOL_DEDICATIONS_MAX],\n        "request_auth"',
            )
        ],
        _L,
        "Confidential::pqz_anon_dedications_confirm: a command, and a value of it cannot pass",
    ),
]
