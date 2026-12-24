# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA6: op 17 in the one pool dispatch: the ids that serve it, the host's randomness, the two length checks."""

ST = f"{PC}/stmt/src/pool.rs"
_FP = f"{PC}/ffi/src/pool.rs"
_SERVES = "    if op == OP_POOL_NOTE_OUT_TAX {\n        is_pool_tax_id(id)"
_LEN = "    if b.len() != stmt_len(n, f) {"
_ROWS = ffi("pool_precompile", "pool_tax_rows")

TASKS["PA6"] = [
    ("op-17-under-a-pool-id", [(ST, _SERVES, _SERVES + " || is_pool_id(id)")], _ROWS, "a pool id, mds"),
    (
        "other-ops-under-a-tax-pool-id",
        [(ST, "    } else {\n        is_pool_id(id)", "    } else {\n        is_pool_id(id) || is_pool_tax_id(id)")],
        _ROWS,
        "under the tax pool id, mds",
    ),
    (
        "zero-host-buffer-accepted",
        [(_FP, "    if rnd.iter().fold(0, |a, b| a | b) == 0 {", "    if false && rnd == [0; 32] {")],
        ffi("lib", "pool_tax_host_randomness").replace("--test lib", "--lib"),
        "pool.rs",
    ),
    ("statement-length-not-checked", [(ST, _LEN, _LEN.replace("!=", "<"))], _ROWS, "statement bytes"),
    (
        "bound-under-a-foreign-id",
        [
            (
                _FP,
                "    if !pqz_stmt::pool::id_serves(op, psid) {",
                "    if false && !pqz_stmt::pool::id_serves(op, psid) {",
            )
        ],
        ffi("pool", "pool_tax_dispatch"),
        "pool.rs",
    ),
]
