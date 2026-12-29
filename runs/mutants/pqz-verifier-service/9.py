# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9: never a decryption oracle (ARCH-POS-0013, VS-0060)."""

_P = f"{SVC}/src/checks.rs"
_AT = "        let (op, st) = (r.op.plan.op(), &r.statement[..]);\n"


def _m(name, old, new, test):
    return (name, [(_P, old, new)], svc("no_oracle", test), test)


TASKS["9"] = [
    _m(
        "detail-echoes-op-args",
        '"the proof is not accepted"',
        'format!("the proof is not accepted: {:?}", r.op)',
        "refusal_carries_nothing_of_the_statement",
    ),
    _m(
        "early-exit-on-a-statement-byte",
        _AT,
        _AT + "        if st.last() == Some(&0) {\n"
        '            return Err(refuse("VERDICT_ZERO", "the proof is not accepted"));\n'
        "        }\n",
        "timing_by_construction",
    ),
    _m(
        "log-prints-the-amount",
        _AT,
        _AT + '        tracing::info!(op = ?r.op, "asked");\n',
        "log_line_of_a_refusal_is_the_same",
    ),
]
