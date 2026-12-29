# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 11, 13, 14 and 16 (receiving and the view keys; ZAP-0053, ZAP-0075, ZAP-0087): each mutant drops one refusal.
_R = "clients/scaas-sdk/src/confidential/pool_receive.rs"
_E = "clients/scaas-sdk/src/confidential/receive.rs"
_V = "clients/scaas-sdk/src/confidential/pool_view.rs"
_C = "--lib confidential::"


def _killed(test):
    return sdk_test(f"{_C}{test}", POOL), test.rsplit("::", 1)[1]


TASKS["13"] = [
    ("owed-step-signed-without-confirmation", [(_E, "    if !confirmed(sdk).contains(group) {", "    if false && !confirmed(sdk).contains(group) {")], *_killed("pool_receive::tests::owed_step_not_signed_after_restart_without_confirmation")),
    ("request-gap-not-held", [(_R, "        if k == 0 || k > used.saturating_add(GAP) {", "        if k == 0 || k > used.saturating_add(GAP + 1) {")], *_killed("pool_receive::tests::request_index_rules")),
    ("view-request-without-the-check", [(_V, ") -> Result<Value, SdkError> {\n    if !v.confirmed.load(Ordering::Acquire) {", ") -> Result<Value, SdkError> {\n    if false && !v.confirmed.load(Ordering::Acquire) {")], *_killed("pool_view::tests::unconfirmed_check_issues_nothing")),
    ("view-export-above-its-tier", [(_V, "    if !below || (s.tier, s.version)", "    if (s.tier, s.version)")], *_killed("pool_view::tests::view_handle_call_table")),
    ("view-request-past-an-unknown-version", [(_V, "            held.knows(&f.order)?;\n            // the first receive", "            let _ = held.knows(&f.order);\n            // the first receive")], *_killed("pool_view::tests::unknown_version_refuses_a_view_handle")),
]
