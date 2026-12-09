# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 11 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-11): op
13's price selection in Calibrate/Pool.cs (PQP-0054), each killed by MerkleHash_price_selection_over_fixed_samples,
rebuilt under the mutation (the plugin's suite builds Calibrate). Run after the task's commit, with the design set's
artifacts exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS, PQZ_HOOKS_DIR). runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads
this directory."""

from _common import run_tests

POOL = "pqz-core/nethermind/Calibrate/Pool.cs"
T = "MerkleHash_price_selection_over_fixed_samples"

MUTANTS = [
    # the APPEND price takes the smaller of its two shapes' p99
    (
        "cal-merkle-append-smaller-shape",
        [
            (
                POOL,
                "                var top = valid.MaxBy(v => v.p99);",
                "                var top = valid.MinBy(v => v.p99);",
            )
        ],
        run_tests(T),
        T,
    ),
    # a control's samples enter the valid p99
    (
        "cal-merkle-control-in-p99",
        [
            (
                POOL,
                "p99: Cal.Pct(g.SelectMany(s => s.Ms).ToList(), 0.99)",
                "p99: Cal.Pct(g.SelectMany(s => s.Ms).Concat(mine.Where(c => c.Control).SelectMany(c => c.Ms)).ToList(), 0.99)",
            )
        ],
        run_tests(T),
        T,
    ),
]
