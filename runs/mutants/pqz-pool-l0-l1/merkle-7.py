# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7 control (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7):
the fuzz target pool_merkle against op 13 with Task 2's m-merkle-path-swap-one-level applied. The command builds the
fuzz targets in their own build directory (PQZ_BUILD_TAG, so pqz-core/build/fuzz/ and corpus/ are never touched), then
runs pool_merkle for 10 s under its own label; the oracle (reference compression) must report the mismatch on a seed.
The unmutated baseline of the same command is the positive control: build, run, rc 0. runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory."""

MK = "pqz-core/ffi/src/merkle.rs"
PATH_BIT = "            cur = if (idx >> i) & 1 == 1 {"
ENV = "PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=merkle-t7-mutant CAPPED_MEM=3G"
FZ = (
    f"{ENV} ${{CAPPED:-scripts/capped}} pqz-core/fuzz/build.sh"
    f" && {ENV} ${{CAPPED:-scripts/capped}} pqz-core/fuzz/run.sh pool_merkle 10 merkle-t7-mutant"
)

MUTANTS = [
    # PATH's left and right swapped at one level (level 8): the fuzz oracle's answer differs on a seed
    (
        "fz-merkle-path-swap-one-level",
        [(MK, PATH_BIT, "            cur = if ((idx >> i) & 1 == 1) != (i == 7) {")],
        FZ,
        "pqz-fuzz FINDING (pool_merkle): op 13: status 0",
    ),
]
