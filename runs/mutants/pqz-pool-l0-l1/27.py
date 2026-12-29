# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 27 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import run_tests

SPEC = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
PRE = "pqz-core/nethermind/Nethermind.Pqz/PqzPrecompile.cs"


# L1 Task 27 (PQP-51): the plugin's pool rows, the pool self-test's gating and price (op 15 since the owner's numbering
# of 2026-12-08; the run records of earlier commits keep the names pl-op13-*)
MUTANTS = [
    (
        "pl-later-not-checked",
        [
            (
                SPEC,
                "                if (held && !complete)\n",
                "                if (false && held && !complete)\n",
            )
        ],
        run_tests("Later_schedule_dropping_pool_rows_refused"),
        "Later_schedule_dropping_pool_rows_refused",
    ),
    (
        "pl-op15-always",
        [
            (
                PRE,
                "(input[0] == 6 || (input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete));",
                "(input[0] == 6 || input[0] == PqzSchedule.OpPoolSelftest);",
            )
        ],
        run_tests("Op15_zero_with_incomplete_schedule"),
        "Op15_zero_with_incomplete_schedule",
    ),
    (
        "pl-op15-miss-price",
        [
            (
                PRE,
                "input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete) return (ulong)s.PoolSelftestGas!.Value;",
                "input[0] == PqzSchedule.OpPoolSelftest) return (ulong)(s.PoolSelftestGas ?? 0);",
            )
        ],
        run_tests("Op15_zero_with_incomplete_schedule"),
        "Op15_zero_with_incomplete_schedule",
    ),
]
