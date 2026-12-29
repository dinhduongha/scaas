# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 24 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18

FFI = "pqz-core/ffi/src/lib.rs"
T24 = T18.replace("--test pool_vectors", "--test ffi") + " pool_rows_c_abi"

# L1 Task 24 (PQP-51): the pool length table's C ABI
MUTANTS = [
    (
        "abi-len-le",
        [
            (
                FFI,
                "            b.extend_from_slice(&(r.stmt_len as u32).to_be_bytes());",
                "            b.extend_from_slice(&(r.stmt_len as u32).to_le_bytes());",
            )
        ],
        T24,
        "pool_rows_c_abi",
    ),
]
