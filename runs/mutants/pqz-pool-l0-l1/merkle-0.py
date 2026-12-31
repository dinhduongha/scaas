# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 0 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-0):
the pool self-test moves from op 13 to op 15 (owner 2026-12-08). runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this
directory."""

from _common import T18, run_tests

FFI = "pqz-core/ffi/src/lib.rs"
SPEC = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
CAL = "pqz-core/nethermind/Calibrate/Program.cs"
FZT = "pqz-core/fuzz/targets/pool_op15.c"
T0 = T18.replace("--test pool_vectors", "--test pool_precompile") + " selftest_moved_to_op15"
HASH13 = "            return Ok(merkle::hash(input).unwrap_or_else(|| INVALID.to_vec()));\n"
SELF = "        } else if input == [15, 0, 0, 0, 0] {"
# the fuzz runner's replay at the design set: build.sh, then run.sh (it runs the binary built last)
FUZZ = (
    "export PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=n2304-kmax4096 CAPPED_MEM=3G; ${CAPPED:-scripts/capped}"
    " pqz-core/fuzz/build.sh && ${CAPPED:-scripts/capped} pqz-core/fuzz/run.sh pool_op15 10 merkle-t0"
)

MUTANTS = [
    # the library still answers the self-test at op 13 and not at 15
    ("sel-still-13", [(FFI, SELF, "        } else if input == [13, 0, 0, 0, 0] {")], T0, "selftest_moved_to_op15"),
    # it answers at 13 and 15 (op 13, the Merkle hash since, is dispatched first, so the edit is there)
    (
        "sel-both",
        [
            (
                FFI,
                HASH13,
                "            if input == [13, 0, 0, 0, 0] {\n                return selftest::pool_digest().map(|w| w.to_vec());\n"
                "            }\n" + HASH13,
            )
        ],
        T0,
        "selftest_moved_to_op15",
    ),
    # the plugin's OpPoolSelftest left at 13
    (
        "sel-plugin-13",
        [(SPEC, "    public const int OpPoolSelftest = 15;", "    public const int OpPoolSelftest = 13;")],
        run_tests("Op15_digest_with_complete_schedule"),
        "Op15_digest_with_complete_schedule",
    ),
    # the start-up check refuses op 13 rows, not op 15
    (
        "sel-row-15-accepted",
        [(SPEC, "r.Op == 6 || r.Op == OpPoolSelftest)", "r.Op == 6 || r.Op == 13)")],
        run_tests("Ordinary_row_naming_selftest_op_refused"),
        "Ordinary_row_naming_selftest_op_refused",
    ),
    # IsPoolOp as 8 to 14 minus the self-test (13 then counts as a pool row)
    (
        "sel-pool-op-13",
        [
            (
                SPEC,
                "op switch { >= 8 and <= 12 or 14 => 0,",
                "op switch { >= 8 and <= 14 => 0,",
            )
        ],
        run_tests("Pool_proof_rows_are_exactly_8_to_12_14_17_and_20_to_22"),
        "Pool_proof_rows_are_exactly_8_to_12_14_17_and_20_to_22",
    ),
    # pool_op15.c sends byte 13
    ("sel-fuzz-byte-13", [(FZT, "#define POOL_OP 15", "#define POOL_OP 13")], FUZZ, "pool_op15_seed_digest: FAILED"),
    # Calibrate's pool selection left at 14
    (
        "sel-cal-14",
        [(CAL, "ops.Any(o => PqzSchedule.IsPoolOp(o) || o == 15)", "ops.Any(o => PqzSchedule.IsPoolOp(o) || o == 13)")],
        run_tests("MerkleHash_selector_incomplete_writes_nothing"),
        "MerkleHash_selector_incomplete_writes_nothing",
    ),
]
