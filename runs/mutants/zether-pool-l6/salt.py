# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The signers' confirms over a taxed payment show no salt. Run by `runs/2026-12-09-zether-pool-l6-mutants.py`.
_SALT = cli_test("a_signers_confirm_shows_no_salt")
TASKS["salt"] = [
    (
        "member-sign-by-the-plain-review",
        [
            (
                f"{CLI}/src/calls.rs",
                '"review": crate::review_op(&prepared.0), "op": prepared.0.id(), "sign": "as an msig member"',
                '"review": review(&prepared.0.review()), "op": prepared.0.id(), "sign": "as an msig member"',
            )
        ],
        _SALT,
        '["op","member-sign"',
    ),
    (
        "review-op-keeps-the-salt",
        [(f"{CLI}/src/main.rs", "if kind == ZETHER_KIND => without_salt(r),", "if kind == ZETHER_KIND => r,")],
        _SALT,
        '["op","hand-off"',
    ),
]
