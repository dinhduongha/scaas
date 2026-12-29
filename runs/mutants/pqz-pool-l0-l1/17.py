# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 17 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CKP, CKV, T17

MUTANTS = [
    (
        "ck-dom-mask",
        [(CKP, "  const mask = (1n << BigInt((q - 1n).toString(2).length)) - 1n;", "  const mask = (1n << BigInt((q - 1n).toString(2).length + 1)) - 1n;")],
        T17,
        "derive rows reproduce",
    ),
    (
        "ck-no-input-check",
        [(CKV, "      if (!existsSync(`${DIR}/${set}/${f}`) || sha(`${DIR}/${set}/${f}`) !== h) bad.push(`STALE_INPUT ${f} (${set})`);", "      void h;")],
        T17,
        "check refuses stale input",
    ),
]
