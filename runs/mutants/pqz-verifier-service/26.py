# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan 2026-12-27-second-auditor V1 (SAU-0073): `ua-rs`'s requests of the entries with a second auditor C."""

_POOL_RS = "clients/ua-rs/src/facade/pqz_pool"
_ASKED = cargo("clients/ua-rs", "--features vectors --test pqz_pool_second --no-fail-fast a_verifier_request")


def _u(name, path, old, new, test):
    return (name, [(f"{_POOL_RS}/{path}", old, new)], _ASKED, f"a_verifier_request_of_a_{test} ... FAILED")


TASKS["26"] = [
    _u(
        "kind-3-in-the-state-auditors-role",
        "verdict.rs",
        "(false, 1..=3) => role == kind + 1,",
        "(false, 1..=3) => role == kind + 1 || (kind, role) == (3, 3),",
        "disclosure_with_c_is_its_partys",
    ),
    _u(
        "role-4-is-the-receivers",
        "verdict.rs",
        "4 => Ok(e.words.ua),",
        "4 => Ok(receiver),",
        "disclosure_with_c_is_its_partys",
    ),
    _u(
        "step-b-takes-another-c-than-the-records",
        "verdict.rs",
        "if to.ua != recipient || second.ua != *named {",
        "if to.ua != recipient {",
        "payout_with_c_is_rebuilt_and_signed",
    ),
    _u(
        "c-s-key-at-another-version",
        "verdict.rs",
        'if c.record.version != number(a, "secondAuditorKeyVersion")? {',
        'if c.record.version == 0 && number(a, "secondAuditorKeyVersion")? == 0 {',
        "payout_with_c_is_rebuilt_and_signed",
    ),
    _u(
        "taxed-step-b-takes-another-c-than-the-records",
        "verdict.rs",
        "if second.key.ua != *named {",
        "if false {",
        "taxed_payout_with_c_is_rebuilt_and_signed",
    ),
    _u(
        "taxed-step-b-without-the-reference-of-step-a",
        "tax.rs",
        "Some(c) => c.pay_id,",
        "Some(_) => [0; 32],",
        "taxed_payout_with_c_is_rebuilt_and_signed",
    ),
]
