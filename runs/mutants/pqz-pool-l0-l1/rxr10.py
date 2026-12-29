# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutant of cx R-10 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import LIG

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"

MUTANTS = [
    (
        # cx R-10: rows takes the flags unnormalised again (a token's flags: bound 0)
        "rx-r10-no-norm",
        [(REL, "    let f = n.norm(f);\n    let slot = rows_slot(n, f, m)?;", "    let slot = rows_slot(n, f, m)?;")],
        LIG + " --test pool_bounds max_proof_len_normalises_flags",
        "max_proof_len_normalises_flags",
    ),
]
