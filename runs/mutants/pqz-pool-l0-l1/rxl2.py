# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx L-2 = E-6 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18

T = "pqz-core/ffi/tests/pool_precompile.rs"
# at a set that stores no shared-length pair (n2048-kmax1024 stores 14 proofs)
T2048 = (
    T18.replace("set-n2304-kmax4096", "set-n2048-kmax1024").replace("--test pool_vectors", "--test pool_precompile")
    + " shared_length_pairs_positive"
)

MUTANTS = [
    (
        # the pair is never proved: the set's stored rows share no length
        "rx-l2-pair-not-proved",
        [(T, '    if !ps.iter().any(|p| p.0 == "RAGEQUIT-PUB A0C1L0U0 mds") {', "    if false {")],
        T2048,
        "shared_length_pairs_positive",
    ),
]
