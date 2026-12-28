# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task C2 (PFS-0021): "none given" outside the contract."""

RECORDS = "clients/scaas-sdk/src/admin/records.rs"
PREPARED = "clients/scaas-sdk/src/op/prepared.rs"
INDEXER = "scaas-node/src/indexer.rs"
SDK_ADMIN = "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin"

TASKS["C2"] = [
    (
        "none-given-as-a-hash-of-zeros",
        [(RECORDS, "    (!w.is_zero()).then(|| hex(&w.0))\n", "    Some(hex(&w.0))\n")],
        cargo("scaas-sdk", SDK_ADMIN, "--test governance_delay", "a_recorded_order_is_read_from_state"),
        "a_recorded_order_is_read_from_state",
    ),
    (
        "none-given-shown-as-a-hash-in-the-review",
        [(PREPARED, '            let shown = if none { "none given" } else { s };\n', "            let shown = s;\n")],
        sdk(SDK_ADMIN, "a_left_out_document_hash_is_signed_as_zero"),
        "none given",
    ),
    (
        "a-missing-hash-signed-as-another-default",
        [("clients/scaas-sdk/src/admin.rs", "unwrap_or_else(|| hex(&[0; 32]))", "unwrap_or_else(|| hex(&[1; 32]))")],
        sdk(SDK_ADMIN, "a_left_out_document_hash_is_signed_as_zero"),
        "a_left_out_document_hash_is_signed_as_zero",
    ),
    (
        "none-given-as-a-hash-in-the-node",
        [
            (
                INDEXER,
                "            json!((!e.documentHash.is_zero()).then(|| h(e.documentHash))),\n",
                "            h(e.documentHash),\n",
            )
        ],
        f"cd scaas-node && CARGO_INCREMENTAL=0 {CAPPED}cargo test --locked --lib -- alert_on_relax_proposed",
        "alert_on_relax_proposed",
    ),
]
