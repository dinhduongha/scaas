# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7c control (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7c):
the fuzz target fndsa against the Falcon export with Task 7b's fn-skip-length applied (a frame shorter than PK + SIG
reaches the split). The command builds the fuzz targets in their own build directory (PQZ_BUILD_TAG, so
pqz-core/build/fuzz/ and corpus/ are never touched), writes the seeds as run.sh does (seeds.py, its check included),
then runs the fndsa binary once over every seed file, run.sh's environment, no fuzzing and no merge (run.sh's merge
over a crashing work corpus restarts per crash and outlived the deadline: a kill by timeout checks no expect text).
The oracle's panic hook must report the finding on a short seed. The unmutated baseline of the same command is the
positive control: build, every seed run, rc 0. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

FN = "pqz-core/ffi/src/fndsa.rs"
ENV = "PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=merkle-t7c-mutant CAPPED_MEM=3G"
FZ = (
    f"{ENV} ${{CAPPED:-scripts/capped}} pqz-core/fuzz/build.sh"
    f" && {ENV} ${{CAPPED:-scripts/capped}} sh -c 'cd pqz-core/fuzz && B=$(cd .. && pwd)/build/fuzz-merkle-t7c-mutant"
    ' && python3 -I seeds.py "$B" && PQZ_FUZZ_HONEST=$B/honest.bin PQZ_FUZZ_SPLIT=$B/honest_split.bin'
    ' PQZ_FUZZ_POOL=$B/pool_honest.bin PQZ_FUZZ_TAX=$B/tax_honest.bin'
    ' PQZ_FUZZ_FNDSA_MULTI=$B/fndsa_multi_honest.bin ASAN_OPTIONS=detect_leaks=0 "$B/fndsa" -rss_limit_mb=3072'
    ' -artifact_prefix="$B/crash-fndsa-" "$B"/seeds/fndsa/*\''
)

MUTANTS = [
    # Task 7b's fn-skip-length: the length check dropped, a short frame panics at the split (the panic hook aborts)
    (
        "fz-fndsa-skip-length",
        [(FN, "    if input.len() < pkl + sigl {", "    if false && input.len() < pkl + sigl {")],
        FZ,
        "pqz-fuzz FINDING (fndsa): panic",
    ),
]
