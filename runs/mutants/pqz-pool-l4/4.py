# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 2, 3 and 4 (S3's rules on the core classes), one list for the group (owner 2026-12-23: tasks merged).
_S = "clients/scaas-sdk/src/op/submit.rs"
_T = "clients/scaas-sdk/src/op/state.rs"
_R = "clients/scaas-sdk/src/op/prepared.rs"
_X = "clients/scaas-profile/src/export.rs"
_PQZ = "--test confidential_pqz "
TASKS["4"] = [
    (
        "verdict-holds-by-device-clock",
        [(_S, "verdict_holds(until, head, sdk.limits", "verdict_holds(until, sdk.now().min(head), sdk.limits")],
        sdk_test(_PQZ + "verdict_judged_by_the_head_time_device_behind"),
        "asked again",
    ),
    (
        "attach-keeps-previous-payer-tx",
        [(_S, "(row.raw, row.tx_id, row.tx_nonce, row.gas_limit) = (None, None, None, None);", "")],
        sdk_test(_PQZ + "stored_payer_tx_calldata_equals_the_rows_after_each_attach"),
        "stored_payer_tx_calldata_equals_the_rows_after_each_attach",
    ),
    (
        "a-debits-own-transaction-reads-as-its-job",
        [(_S, "    carry(row, (&raw, id), &q, from);", "    let was = row.state.clone();\n    carry(row, (&raw, id), &q, from);\n    row.state = was;")],
        sdk_test(_PQZ + "stored_payer_tx_calldata_equals_the_rows_after_each_attach"),
        "never signed/SimRefused",
    ),
    (
        "a-debits-cut-send-keeps-the-refusal",
        [
            (
                _S,
                "                        row.detail = format!(\"{:?}\", InFlight::Signed);\n                    }\n                    if !keep(",
                "                    }\n                    if !keep(",
            )
        ],
        sdk_test(_PQZ + "stored_payer_tx_calldata_equals_the_rows_after_each_attach"),
        "never signed/Signed",
    ),
    (
        "submit-leaves-earlier-pending",
        [(_S, "state::put_new(&sdk, &row, beside, paying).await {", "state::put(&sdk, &row).await {")],
        sdk_test(_PQZ + "submit_removes_the_pending_row_of_its_lane_and_nonce"),
        "A removed",
    ),
    (
        "removal-ignores-chain",
        [(_T, "            && self.chain == o.chain\n", "")],
        sdk_test("--lib pending_row_of_another_chain_or_contract_is_kept"),
        "hand_off false",
    ),
    (
        "resume-writes-a-removed-row",
        [(_S, "let kept = state::put_held(sdk, row, read).await;", "let kept = state::put(sdk, row).await.map(|_| state::Held::Written);")],
        sdk_test(_PQZ + "resume_holding_a_removed_row_neither_writes_nor_sends"),
        "nothing sent",
    ),
    (
        "prepare-on-committed-nonce-allowed",
        [(_R, "if !self.committed.is_empty() {", "if false {"), (_R, "if !r.committed.is_empty()", "if false")],
        sdk_test(_PQZ + "prepare_on_a_committed_lane_and_nonce_refused"),
        "LaneCommitted",
    ),
    (
        "export-keeps-pending",
        [(_X, "!(signed && asked)", "!(signed && asked) || ops_kept()"), (_X, "fn exported(", "fn ops_kept() -> bool {\n    true\n}\nfn exported(")],
        sdk_test("--test user_profile export_carries_no_pending_row", SDK_FEATURES + ",user-profile,test-hooks"),
        "export_carries_no_pending_row",
    ),
]
