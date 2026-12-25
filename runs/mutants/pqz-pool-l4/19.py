# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 18, 19 and 20 (the rows by variant, the pricing, the counted signers), one list for the group (owner 2026-12-23).
_G = "clients/scaas-sdk/src/op/gas.rs"
_C = "clients/scaas-sdk/src/confidential/pqz_pool/price.rs"
TASKS["19"] = [
    (
        "variant-ignored",
        [(_G, ".find(|b| b.variant.as_deref() == Some(variant))", ".find(|b| b.variant.is_some())")],
        sdk_test("--lib withdraw_row_picked_by_variant"),
        "withdraw_row_picked_by_variant",
    ),
    (
        "list-goes-on-past-the-threshold",
        [(_C, "w if w >= threshold => take(l),", "w if w > threshold => take(l),")],
        sdk_test("--lib slot_order_changes_the_worst_list"),
        "slot_order_changes_the_worst_list",
    ),
    (
        "new-slots-not-counted",
        [(_C, "self.slots.saturating_mul(c.slot)", "self.slots.min(0)")],
        sdk_test("--lib one_slot_over_the_block_refuses_before_the_first_step"),
        "one_slot_over_the_block_refuses_before_the_first_step",
    ),
    (
        "signer-without-path-counted",
        [(_C, "r.ua == s.ua && r.path", "r.ua == s.ua")],
        sdk_test("--lib signer_without_a_path_not_counted"),
        "signer_without_a_path_not_counted",
    ),
    (
        "sig-max-not-applied",
        [(_C, "a.auth.iter().any(|n| *n > r.sig_max)", "a.auth.iter().any(|n| *n > r.sig_max && false)")],
        sdk_test("--lib depositor_assertion_1024_counted"),
        "depositor_assertion_1024_counted",
    ),
]
