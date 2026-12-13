# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 23 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

OC = "pqz-core/ffi/offchain/src/lib.rs"
T23 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/offchain/Cargo.toml"
    " --release --offline -j2 --test pool same_answers_as_precompile"
)

# L1 Task 23 (PQP-50, PQP-52): pqz-offchain's pool route over the one dispatch (Fable FP-4: oc-no-op14 replaces
# oc-own-dispatch)
MUTANTS = [
    (
        "oc-no-op14",
        [
            (
                OC,
                "        if matches!(inp.stmt, Stmt::Pool(_)) {",
                "        if matches!(inp.stmt, Stmt::Pool(_)) && inp.op != 14 {",
            )
        ],
        T23,
        "same_answers_as_precompile",
    ),
]
