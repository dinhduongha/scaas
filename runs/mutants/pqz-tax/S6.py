# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-ffi check_auditor_sink, the auditor's read of a pool sink credit (pqz-pool L3, the auditor's read P-6). Run at A14."""

_OPEN = f"{PC}/ffi/src/opening.rs"
_T = ffi("opening", "auditor_reads_a_sink_credit")
_SLOT = (
    "    if c.to.opening.len() != OPENING || c.to.opening.iter().any(|&b| b != 0) {\n        return Ok(None);\n    }\n"
)

TASKS["S6"] = [
    ("sink-slot-not-checked", [(_OPEN, _SLOT, "")], _T, "a non-zero slot"),
    ("sink-digits-not-compared", [(_OPEN, " if d_t == d_a => Some(d_a),", " => Some(d_a),")], _T, "another d_a"),
    (
        "sink-fault-is-unreadable",
        [
            (
                _OPEN,
                "    Ok(match r? {\n        Some((Some(d_t)",
                "    Ok(match r.ok().flatten() {\n        Some((Some(d_t)",
            )
        ],
        ffi("fault", "node_faults_are_status_4"),
        "sink: a worker fault",
    ),
]
