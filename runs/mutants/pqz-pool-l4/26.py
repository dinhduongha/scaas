# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 13 to 17 and 26 (the receiving calls' rules, the operation classes), one list for the group (owner 2026-12-23).
_Q = "clients/scaas-sdk/src/confidential/pqz_pool/request.rs"
_D = "clients/scaas-sdk/src/confidential/pqz_pool/door.rs"
_C = "clients/scaas-sdk/src/confidential/pqz_pool/custody.rs"
_O = "clients/scaas-sdk/src/confidential/pqz_pool/ops.rs"
TASKS["26"] = [
    (
        "restored-wallet-issues-before-the-confirm",
        [(_Q, "self.confirmed && known(&version),", "known(&version),")],
        sdk_test("--lib pqz_pool::request::tests::the_issue_gate_of_each_tier"),
        "KemDedicationsUnconfirmed",
    ),
    (
        "view-handle-issues-past-an-unknown-version",
        [(_Q, "known(&version) && listed.iter().all(known)", "known(&version)")],
        sdk_test("--lib pqz_pool::request::tests::the_issue_gate_of_each_tier"),
        "KemDedicationsUnconfirmed",
    ),
    (
        "full-handle-exports-full",
        [(_D, "Tier::Full => matches!(form, Tier::Incoming | Tier::Version(_)),", "Tier::Full => form != Tier::Spend,")],
        sdk_test("--lib pqz_pool::viewkey::tests::an_export_is_always_strictly_below_its_handle"),
        "Full Full",
    ),
    (
        "kept-attestation-not-asked",
        [(_C, "for k in kept.iter() {", "for k in kept.iter().take(0) {")],
        sdk_test("--lib pqz_pool::custody::tests::a_request_is_held_to_the_kept_attestation_of_its_version"),
        "a_request_is_held_to_the_kept_attestation_of_its_version",
    ),
    (
        "landed-on-nullifier-alone",
        [(_O, "                        && s.change == *change;", "                        && !change.is_empty();")],
        sdk_test("--lib pqz_pool::ops::tests::landed_only_with_the_records_own_values"),
        "Consumed(AnotherSpend)",
    ),
    (
        "same-bytes-to-the-next-gateway",
        [(_O, "(Some(_), Path::Gateway) if door != r.door.as_deref() => Err(SdkError::Argument),", "")],
        sdk_test("--lib pqz_pool::ops::tests::a_relayer_bound_row_goes_to_its_relayer_alone"),
        "Argument",
    ),
]
