# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 3 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-3):
the native boundary, the C ABI's counted entry `pqz_precompile_bytes` (the count of the bytes written, the capacity
status, the count on every exit). runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import T18

LIB = "pqz-core/ffi/src/lib.rs"
TM = T18.replace("--test pool_vectors", "--test pool_merkle")
TF = T18.replace("--test pool_vectors", "--test pool_fault")
CHECK = "    if w.len() > cap {\n"
COPY = "    std::slice::from_raw_parts_mut(out, w.len()).copy_from_slice(&w);\n    *written = w.len();\n"

MUTANTS = [
    # the reported length is the buffer's
    (
        "b-merkle-len-is-capacity",
        [(LIB, COPY, COPY.replace("*written = w.len();", "*written = cap;"))],
        TM + " refused_path_is_32_bytes",
        "refused_path_is_32_bytes",
    ),
    # a short buffer filled with the result's first bytes
    (
        "b-merkle-partial-on-small",
        [
            (
                LIB,
                CHECK + "        return PQZ_FFI_CAPACITY;\n    }\n" + COPY,
                "    let w = &w[..w.len().min(cap)];\n"
                "    std::slice::from_raw_parts_mut(out, w.len()).copy_from_slice(w);\n    *written = w.len();\n",
            )
        ],
        TM + " capacity_too_small_writes_nothing",
        "capacity_too_small_writes_nothing",
    ),
    # every PATH header asks for 2,048 bytes, a refused one too
    (
        "b-merkle-path-needs-2048",
        [
            (
                LIB,
                CHECK,
                "    if (if inp.first() == Some(&13) && inp.get(2) == Some(&1) { 2048 } else { w.len() }) > cap {\n",
            )
        ],
        TM + " result_lengths",
        "result_lengths",
    ),
    # the count not set on a fault: the caller's prefilled value stays
    (
        "b-merkle-stale-count",
        [(LIB, "    *written = 0;\n    if len > MAX_INPUT {\n", "    if len > MAX_INPUT {\n")],
        TF + " count_on_fault_exits",
        "count_on_fault_exits",
    ),
]
