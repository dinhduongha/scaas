# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv11 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CKP, TJS

# group 11: the JS hash's input shapes and values (Codex C-9 / X-3 / V-7, E-11; Fable C-2)
MUTANTS = [
    (
        "ck-sponge-any-length",
        [(CKP, '    if (m.length < 1 || m.length > 19) throw new RangeError("pqz-pool: sponge message: 1 to 19 words");\n', "")],
        TJS,
        "an empty message",
    ),
    (
        "ck-word-reduced",
        [(CKP, "      if (w < 0n || w >= q) throw", "      if (false) throw")],
        TJS,
        "sponge ",
    ),
    (
        "ck-q-unbounded",
        [(CKP, '  if (q < 2n || q >= 1n << 64n) throw new RangeError("pqz-pool: q outside [2, 2^64)");\n', "")],
        TJS,
        "q = 0",
    ),
    (
        "ck-depth-any",
        [(CKP, "  if (kat.tree?.depth !== DEPTH) throw", "  if (false) throw")],
        TJS,
        "depth 33",
    ),
]
