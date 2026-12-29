# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the review of 2026-12-28: the link's recipient, the pool's reverts, rows and results that hold a place, the shared fee
leg, the kept route's entries, a body's values, a store's part files."""

_S = f"{SVC}/src"
_R = "clients/scaas-rpc"


def _m(name, path, old, new, at, test):
    return (name, [(f"{_S}/{path}", old, new)], svc(at, test), test)


TASKS["review"] = [
    _m(
        "link-of-a-step-a-from-the-nullifiers-record",
        "checks.rs",
        "let recipient = if record.kind == 3 {",
        "let recipient = if record.kind == u8::MAX {",
        "lean_pool_checks",
        "link_of_a_step_a_by_the_step_a_recipient_accepted",
    ),
    _m(
        "link-of-any-withdraw-from-step-a",
        "checks.rs",
        "let recipient = if record.kind == 3 {",
        "let recipient = if record.kind != 0 {",
        "lean_pool_checks",
        "link_of_a_step_a_by_the_step_a_recipient_accepted",
    ),
    _m(
        "pool-not-canonical-is-the-nodes-fault",
        "abi.rs",
        " PoolNotCanonical()",
        "",
        "lean_subject",
        "errors_are_the_contracts",
    ),
    _m(
        "nullifier-second-word-not-checked",
        "checks.rs",
        "[n.w0, n.w1].map(U256::into_limbs)",
        "[n.w0, n.w0].map(U256::into_limbs)",
        "lean_pool_checks",
        "nullifier_over_q_refused_before_any_read",
    ),
    _m(
        "nullifier-lane-q-accepted",
        "checks.rs",
        ".any(|l| *l >= stmt::Q)",
        ".any(|l| *l > stmt::Q)",
        "lean_pool_checks",
        "nullifier_over_q_refused_before_any_read",
    ),
    _m(
        "rows-put-off-hold-their-place",
        "mailbox.rs",
        "            .filter(|r| !known.contains(&r.id))\n",
        "",
        "lean_mailbox",
        "list_max_rows_put_off_then_a_valid_one_behind_them_answered",
    ),
    _m(
        "listing-not-read-past-the-rows-passed",
        "mailbox.rs",
        "self.list_max + held",
        "self.list_max.max(held)",
        "lean_mailbox",
        "list_max_rows_put_off_then_a_valid_one_behind_them_answered",
    ),
    _m(
        "rows-put-off-have-no-other-turn",
        "mailbox.rs",
        "let takes = p.again && places > 0;",
        "let takes = false && p.again && places > 0;",
        "lean_mailbox",
        "list_max_rows_put_off_then_a_valid_one_behind_them_answered",
    ),
    _m(
        "answered-rows-of-the-msig-hold-their-place",
        "mailbox.rs",
        "                row.again = false;\n                past.push(row);\n",
        "                row.again = false;\n",
        "lean_msig",
        "list_max_answered_rows_of_the_msig_then_a_valid_one_answered",
    ),
    _m(
        "shared-fee-leg-from-the-fee-blob",
        "lib.rs",
        "if j == 2 && !r.feeShared {",
        "if j == 2 {",
        "lean_subject",
        "shared_fee_leg_by_its_owner",
    ),
    (
        "part-file-named-by-the-process",
        [
            (
                f"{_R}/src/verify_store.rs",
                'let part = dir.join(format!("{PART}{}", hex(&n)));\n            let written = File::create_new(&part)',
                'let part = dir.join(format!("{PART}{}.0", std::process::id()));\n            let written = File::create(&part)',
            )
        ],
        cargo(_R, "--features verify-dir --test verify_store a_write_touches_no_file_that_stands"),
        "a_write_touches_no_file_that_stands",
    ),
    _m(
        "kept-route-serves-every-entry",
        "lib.rs",
        "if !self.entries.contains(&req.op.entry) {",
        "if false {",
        "service",
        "entry_the_configuration_leaves_out_is_not_served",
    ),
    _m(
        "results-owed-read-without-a-limit",
        "mailbox.rs",
        "outstanding(&s.name, PUBLISHED)",
        "outstanding(&s.name, u32::MAX)",
        "lean_mailbox",
        "results_owed_leave_in_their_order_a_bounded_number_a_pass",
    ),
    _m(
        "results-owed-in-no-order",
        "records.rs",
        "ORDER BY r.until, d.id LIMIT ?",
        "ORDER BY r.until DESC, d.id LIMIT ?",
        "lean_mailbox",
        "results_owed_leave_in_their_order_a_bounded_number_a_pass",
    ),
    _m(
        "result-refused-for-good-put-again",
        "mailbox.rs",
        '"a result refused for good: {e:?}")\n',
        '"a result refused for good: {e:?}");\n                    continue;\n',
        "lean_mailbox",
        "result_refused_for_good_ends_its_destination",
    ),
    _m(
        "no-credential-ends-the-destination",
        "mailbox.rs",
        "                    e @ (FailureKind::RowExpiry\n",
        "                    e @ (FailureKind::RowExpiry\n                    | FailureKind::NoCredential\n",
        "lean_mailbox",
        "result_refused_for_good_ends_its_destination",
    ),
    _m(
        "values-of-a-body-not-counted",
        "http.rs",
        "                values += 1;\n",
        "                values += 0;\n",
        "lean_bounds",
        "too_many_values_refused_before_materialising",
    ),
    _m(
        "a-code-without-a-row",
        "checks.rs",
        'refuse("BAD_REQUEST", "nullifier: a lane not below q")',
        'refuse("NULLIFIER_RANGE", "nullifier: a lane not below q")',
        "--lib",
        "every_code_of_the_sources_has_a_row",
    ),
    _m(
        "crate-renamed",
        "checks.rs",
        "use pqz_ffi::stmt::{self, Form};\n",
        "use pqz_ffi as core;\nuse pqz_ffi::stmt::{self, Form};\n",
        "no_oracle",
        "only_verify_functions_are_called",
    ),
    _m(
        "result-row-tells-of-the-ciphertext",
        "checks.rs",
        '"the proof is not accepted"',
        'if r.statement.iter().fold(0, |a, b| a ^ b) & 1 == 0 { "no" } else { "the proof is not accepted" }',
        "no_oracle",
        "result_row_of_a_refusal_is_the_same",
    ),
]
