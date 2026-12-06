# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rvv (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS

# L0 review V rows on gen_set.py: V-8 (a TOML boolean only), V-9 (the self-test pin of results 1, 0, 1, 0)
MUTANTS = [
    (
        "rvv-merged-any-type",
        [(GS, "    assert isinstance(mw, bool), ", "    assert True or isinstance(mw, bool), ")],
        "python3 -I pqz-core/params/sets/test_gen_set.py V-8",
        "pool V-8",
    ),
    (
        "rvv-selftest-preimage-unchecked",
        [(GS, "    assert pre == want, ", "    assert True or pre == want, ")],
        "python3 -I pqz-core/params/sets/gen_set.py --all --check",
        "results are not 1,0,1,0 accepted",
    ),
]
