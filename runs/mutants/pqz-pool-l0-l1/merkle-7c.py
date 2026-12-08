# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7c control (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7c):
the fuzz target fndsa against the Falcon export with Task 7b's fn-skip-length applied (a frame shorter than PK + SIG
reaches the split). The command builds the fuzz targets in their own build directory (PQZ_BUILD_TAG, so
pqz-core/build/fuzz/ and corpus/ are never touched), then runs fndsa for 10 s under its own label; the oracle's panic
hook must report the finding on a short seed. The unmutated baseline of the same command is the positive control:
build, run, rc 0. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

FN = "pqz-core/ffi/src/fndsa.rs"
ENV = "PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=merkle-t7c-mutant CAPPED_MEM=3G"
FZ = (
    f"{ENV} ${{CAPPED:-scripts/capped}} pqz-core/fuzz/build.sh"
    f" && {ENV} ${{CAPPED:-scripts/capped}} pqz-core/fuzz/run.sh fndsa 10 merkle-t7c-mutant"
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
