# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0/L1 plan's Task 30 re-measure, part B (owner 2026-12-09; POOL_TASK=calib-nopool): the calib image of a set
without a pool. fresh-proofs at n2816-kmax65536 skips PQZH (no PQZH prover in that build); without the skip the run
panics proving a PQZH case. build-image.sh's choice of calib-nopool is checked by the red run (the refusal "corpus
--pool: no pool vectors for n2816-kmax65536" before it) and the green image build, not here (each a docker build)."""

FP = "pqz-core/nethermind/fresh-proofs/src/main.rs"

RUN = (
    "cd pqz-core/nethermind/fresh-proofs && CARGO_TARGET_DIR=../bin/fresh-target CAPPED_MEM=3G"
    " ${CAPPED:-../../../scripts/capped} cargo run --release --locked -j 2 --no-default-features"
    " --features set-n2816-kmax65536 -- 1 > /dev/null"
)

MUTANTS = [
    # the PQZH skip gone: the set's build has no PQZH prover
    (
        "fresh-proofs-pqzh-at-n2816",
        [(FP, "        if id == PQZH_ID && !PQZH {", "        if id == PQZH_ID && PQZH && !PQZH {")],
        RUN,
        "panicked",
    ),
]
