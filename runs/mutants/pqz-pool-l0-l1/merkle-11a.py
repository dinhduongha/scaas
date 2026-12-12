# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 11a mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-11a):
FP-10's price checker pq_price.py, the PQ verify rows' word check and all-zero refusal in Calibrate (rebuilt under the
mutation: the plugin's suite builds Calibrate), and calibrate.sh's pass rule. Run after the task's commit, with the design
set's artifacts exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS, PQZ_HOOKS_DIR). runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory."""

from _common import run_tests

PP = "pqz-core/nethermind/pq_price.py"
PV = "pqz-core/nethermind/Calibrate/PqVerify.cs"
PG = "pqz-core/nethermind/Calibrate/Program.cs"
CS = "pqz-core/nethermind/calibrate.sh"
T = "python3 -I pqz-core/nethermind/test_pq_price.py"
WORD = "PqVerify_wrong_word_is_wrong"
ZERO = "PqVerify_all_zero_backend_writes_no_schedule"

MUTANTS = [
    # the call checks only that it succeeded, not its word
    (
        "pc-success-not-word",
        [
            (
                PV,
                "Backend(r.Kind, r.Input) is { IsSuccess: true } x && x.Data!.AsSpan().SequenceEqual([.. new byte[31], (byte)r.Expect]);",
                "Backend(r.Kind, r.Input) is { IsSuccess: true };",
            )
        ],
        run_tests(WORD),
        WORD,
    ),
    # a wrong word reported and the run continues
    (
        "pc-allzero-continues",
        [
            (
                PG,
                "if (pqRows is not null && PqVerify.Check(pqRows, W) > 0)",
                "if (pqRows is not null && PqVerify.Check(pqRows, W) > 0 && false)",
            )
        ],
        run_tests(ZERO),
        ZERO,
    ),
    # the copy of a pass's one-schedule output over chain/engine-pqz.json restored
    (
        "pc-copy-over-engine",
        [
            (
                CS,
                'tail -1 "runs/$D.txt"\n',
                'tail -1 "runs/$D.txt"\n[ $# -gt 0 ] || cp "runs/$D-engine-pqz.json" chain/engine-pqz.json\n',
            )
        ],
        T,
        "FAIL: test_calibrate_pass_leaves_engine_pqz",
    ),
]
# superseded, kept and not run (Codex E-6, 2026-12-10): revision 10 replaced the slope fit and the two-pass base, so their
# texts no longer occur; the successors are merkle-fndsa-rev10's pc-base-two-passes and pc-long-left-out
SUPERSEDED = [
    # the base taken over the first pass only
    (
        "pc-base-one-pass",
        [
            (
                PP,
                'for p in passes for r in p["rows"] if r["kind"] == k)',
                'for p in passes[:1] for r in p["rows"] if r["kind"] == k)',
            )
        ],
        T,
        "FAIL: test_base_covers_every_row_of_both_passes",
    ),
    # the slope never compared with 6 per word
    (
        "pc-slope-skipped",
        [(PP, "                if s > WORD:", "                if False:")],
        T,
        "FAIL: test_slope_over_6_refused",
    ),
    # a fit over one repeated length admitted (rows counted, not distinct word counts)
    (
        "pc-single-length-fit",
        [(PP, "if len({x for x, _ in fit}) < 2:", "if len(fit) < 2:")],
        T,
        "FAIL: test_repeated_lengths_refused",
    ),
]
