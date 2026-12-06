# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 27 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

SPEC = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
PRE = "pqz-core/nethermind/Nethermind.Pqz/PqzPrecompile.cs"


def run_tests(name):
    """the plugin's suite (run-tests.sh, the pinned SDK image) filtered to one test; exit 0 only on the suite's rc=0;
    the failed tests' lines are printed, so the kill names the test"""
    return (
        f"out=$(CAPPED_MEM=3G PQZ_TEST_FILTER='Name~{name}' ${{CAPPED:-scripts/capped}} pqz-core/nethermind/run-tests.sh);"
        ' echo "$out"; L=$(ls -t pqz-core/nethermind/runs/*-test-filtered.txt | head -n 1);'
        ' grep -h "^  Failed \\\\|^Failed " "$L" | head -n 5; rm -f "$L"; echo "$out" | grep -qx "rc=0"'
    )


# L1 Task 27 (PQP-51): the plugin's pool rows, op 13's gating and price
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
        "pl-op13-always",
        [
            (
                PRE,
                "(input[0] == 6 || (input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete));",
                "(input[0] == 6 || input[0] == PqzSchedule.OpPoolSelftest);",
            )
        ],
        run_tests("Op13_zero_with_incomplete_schedule"),
        "Op13_zero_with_incomplete_schedule",
    ),
    (
        "pl-op13-miss-price",
        [
            (
                PRE,
                "input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete) return (ulong)s.PoolSelftestGas!.Value;",
                "input[0] == PqzSchedule.OpPoolSelftest) return (ulong)(s.PoolSelftestGas ?? 0);",
            )
        ],
        run_tests("Op13_zero_with_incomplete_schedule"),
        "Op13_zero_with_incomplete_schedule",
    ),
]
