# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The verifier service's part of Task 3 (3P) of docs/superpowers/plans/2026-12-24-auditor-by-sender.md: the auditor a payment
# names on POST /v1/pqz-verdict (ABS-0001, ABS-0007, ABS-0010, ABS-0015). Run in the runner's namespace; `vs`, `_VS` are B2's.
# ruff: noqa: F821

_KEY = "k.push((n.ua, n.key_version, keys_at + k.len() * PK));"
_WORDS = "auditorUA: n.ua,\n                auditorKeyVersion: n.key_version,\n                auditorCheck: "
_MULTI = (
    f"Plan::Multi(t, n) => IPqzToken::transferStatementCall {{\n                t: t.clone(),\n                {_WORDS}"
)
_SINGLE = f"Plan::Single(t, n) => IPqzToken::transferSingleStatementCall {{\n                t: t.clone(),\n                {_WORDS}"

TASKS["ABV"] = [
    (
        "the-shared-auditor-s-key-checked",
        [
            (
                _VS,
                _KEY,
                "let e = IPqzToken::auditorUAOfCall { entryRef: B256::ZERO };\n"
                "                let a = self.read(at, t.at, e).await?;\n"
                "                k.push((a, n.key_version, keys_at + k.len() * PK));",
            )
        ],
        vs("named_list_auditor_signs"),
        "named_list_auditor_signs",
    ),
    (
        "the-named-auditor-s-key-not-checked",
        [(_VS, _KEY, "let _ = (n.ua, n.key_version, keys_at);")],
        vs("named_auditor_key_checked"),
        "named_auditor_key_checked",
    ),
    (
        "the-named-key-at-another-version",
        [(_VS, _KEY, "k.push((n.ua, 0, keys_at + k.len() * PK));")],
        vs("named_list_auditor_signs"),
        "named_list_auditor_signs",
    ),
    (
        "the-view-s-refusal-not-named",
        [(_VS, ".and_then(|_| auditor_refusal(&d))", ".and_then(|_| None)")],
        vs("named_auditor_refusals"),
        "STATEMENT_VIEW_REVERTED",
    ),
    (
        "a-moved-key-in-the-lists-class",
        [(_VS, 'E::AuditorKeyMoved(_) => "AUDITOR_KEY_MOVED"', 'E::AuditorKeyMoved(_) => "AUDITOR_REFUSED"')],
        vs("named_auditor_refusals"),
        'right: "AUDITOR_KEY_MOVED"',
    ),
    (
        "op-1-flag-not-passed",
        [(_VS, _SINGLE + "n.check", _SINGLE + "0")],
        vs("named_auditor_refusals"),
        'right: "AUDITOR_REFUSED"',
    ),
    (
        "op-7-flag-not-passed",
        [(_VS, _MULTI + "n.check", _MULTI + "0")],
        vs("named_auditor_refusals"),
        'right: "AUDITOR_REFUSED"',
    ),
    (
        "op-16-flag-not-passed",
        [
            (
                _VS,
                "abi::tax_statement_call(t, n.ua, n.key_version, n.check,",
                "abi::tax_statement_call(t, n.ua, n.key_version, 0,",
            )
        ],
        vs("named_auditor_refusals"),
        'right: "AUDITOR_REFUSED"',
    ),
    (
        "a-flag-above-2-read-on-chain",
        [(_VS, "if n.check > 2 {", "if n.check > 200 {")],
        vs("named_auditor_shape"),
        'right: "BAD_REQUEST"',
    ),
]
