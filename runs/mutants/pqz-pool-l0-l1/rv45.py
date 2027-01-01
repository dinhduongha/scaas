# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv45 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import RF, T16
from final import COLD

T = T16 + " length_refusal_builds_no_circuit"

# L0 review groups 4 and 5: the length refused before any build, one build per verify (Codex C-8, R-5, E-3; Fable R-4,
# X-3)
MUTANTS = [
    (
        "rv45-bound-after-build",
        [
            (
                RF,
                "    if rows_known(slot, p.ell).is_some_and(|r| proof.len() > p.max_len_rows(r)) {\n"
                "        return Ok(false);\n    }\n",
                "",
            )
        ],
        T,
        "a length refusal builds no circuit",
    ),
    (
        "rv45-empty-built",
        [(RF, "    if proof.is_empty() {\n        return Ok(false);\n    }\n", "")],
        T,
        "a length refusal builds no circuit",
    ),
    (
        "rv45-count-not-recorded",
        [(RF, "    rows_record(slot, p.ell, b.m());\n    let c = b.circuit();", "    let c = b.circuit();")],
        T,
        "a length refusal builds no circuit",
    ),
    # the same record on the cached path; under preload the provider has made it already, so on-demand shows it
    (
        "rv45-cached-count-not-recorded",
        [(RF, "    rows_record(slot, p.ell, k.m);\n    if proof.len()", "    if proof.len()")],
        COLD,
        "a verify over a kept shape records the row count",
    ),
]
