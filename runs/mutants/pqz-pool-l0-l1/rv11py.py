# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv11py (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GEN

TPY = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py GenPoolHash.test_hash_inputs_refused"
CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
TJS = "cd clients/clientkeys && node --test --test-name-pattern='q is not the set' test/pqz-pool.test.js"

# L0 review group 11, second half: the Python reference's refusals (Fable C-2) and the JS derive's modulus (Codex E-11)
MUTANTS = [
    (
        "py-word-reduced",
        [(GEN, '    if not all(isinstance(x, int) and 0 <= x < h["Q"] for x in v):', "    if False:")],
        TPY,
        "a message word q",
    ),
    ("py-sponge-any-length", [(GEN, "    if not 1 <= len(m) <= 19:", "    if False:")], TPY, "an empty message"),
    (
        "py-expand-count-unbounded",
        [(GEN, "    if not (isinstance(n, int) and 0 <= n <= 1 << 16):", "    if False:")],
        TPY,
        "expand count -1",
    ),
    ("js-derive-any-q", [(CKV, "    if (BigInt(kat[m].q) !== setQ(set))", "    if (false)")], TJS, "derived"),
]
