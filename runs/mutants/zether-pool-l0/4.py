# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 4: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["4"] = [
    (
        "zp-label-source-swapped",
        [
            (
                f"{ZP}/src/pool.rs",
                "    src[31] = source as u8;\n",
                "    src[31] = if source == DepositSource::Hidden { 2 } else { source as u8 };\n",
            )
        ],
        f"{R_ZP} label_rows_pinned",
        "label_rows_pinned",
    ),
    (
        "zp-shift-32",
        [(f"{ZP}/src/pool.rs", "    shr(&h, 34)\n", "    shr(&h, 32)\n")],
        f"{R_ZP} pool_id_222_bits",
        "pool_id_222_bits",
    ),
    (
        "zp-binding-zero",
        [
            (
                f"{ZP}/src/zether.rs",
                # re-anchored after review Z-5 (prove_pool_deposit sets the binding on the prepared statement)
                "    st.header.binding = Binding::Unwrap(statement_digest);\n",
                "    st.header.binding = Binding::Direct;\n",
            )
        ],
        f"{R_ZP} pool_tags_roundtrip",
        "pool_tags_roundtrip",
    ),
]
