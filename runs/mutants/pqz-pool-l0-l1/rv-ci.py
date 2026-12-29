# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv-ci (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS, TGS, TGS_RUN

# L0 review fixes (scratchpad STATUS.md): rv-ci the test_gen_set CI control (CI run 47623108083, Codex V-2)
MUTANTS = [
    (
        "tgs-no-pool-selftest-copy",
        [(TGS, "    paths |= {g.pool_selftest_file(s) for s in g.sets()}\n", "")],
        # the single-set control (CI's red at eb0356815): the untouched --all --check exceeds the 60 s bound under
        # local load (gen_pool_hash.py --check's derive), the single-set one does not
        TGS_RUN + " 'pool: a single-set --check'",
        "no pool self-test digest",
    ),
    (
        "gs-ids-mismatch-silent",
        [(GS, '        return stale("a pool self-test of other pool ids (PQP-51)")', "        return d")],
        "python3 -I pqz-core/params/sets/gen_set.py n2304-kmax4096 --check",
        "a preimage with another pool id not stale",
    ),
]
