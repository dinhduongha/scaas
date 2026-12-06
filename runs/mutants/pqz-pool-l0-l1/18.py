# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 18 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18, VBIN

MUTANTS = [
    (
        "v-notes-skip-input-hash",
        [(VBIN, "            Ok(b) if sha256(&b) == want => {}", "            Ok(_) => {}")],
        T18,
        "notes_refuse_stale_derive",
    ),
]
