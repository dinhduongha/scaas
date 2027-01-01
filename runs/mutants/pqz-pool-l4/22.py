# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 21 to 24 (the lean routes, the verifier's client), one list for the group (owner 2026-12-23).
_K = "clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs"
_Y = "clients/scaas-rpc/src/verify.rs"
TASKS["22"] = [
    (
        "expected-verdict-skips-psid",
        [(_K, "psid: v.proof_system_id,", "psid: self.psid,")],
        sdk_test("--lib swapped_psid_pair_refused_by_the_expected_verdict"),
        "proofSystemId",
    ),
    (
        "uncounted-member-contribution-used",
        [(_K, ".filter(|(i, _)| counted(*i))", ".filter(|(i, _)| counted(*i) || true)")],
        sdk_test("--lib a_part_of_a_member_left_out_is_not_used"),
        "a_part_of_a_member_left_out_is_not_used",
    ),
    (
        "final-refusal-read-as-a-passing-one",
        [(_K, "Err(code) => action(&code, true),", "Err(code) => action(&code, false),")],
        sdk_test("--lib final_rpc_unavailable_never_resent"),
        "RPC_UNAVAILABLE",
    ),
    (
        "carried-version-tag-unbounded",
        [("clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs", "        pqz_request_abi(&request)?;\n", "")],
        sdk_test("--lib carrier_recomputes_the_id"),
        "a version tag over 8 bytes",
    ),
    (
        "auditor-refusal-read-as-a-wrong-request",
        [(_K, '        | "AUDITOR_REFUSED"\n        | "AUDITOR_KEY_MOVED" => Action::ReadChain,', "        => Action::ReadChain,")],
        sdk_test("--lib a_refusal_over_the_auditor_reads_the_chain"),
        "AUDITOR_REFUSED",
    ),
    (
        "request-sent-after-its-expiry",
        [(_K, "if a.state != State::Due || head >= self.expires_at {", "if a.state != State::Due {")],
        sdk_test("--lib no_dispatch_after_12_02_replacement_at_12_03"),
        "no dispatch at or after its expiry",
    ),
    (
        "handed-proof-verified-before-its-bound",
        [(_K, "max.is_none_or(|m| proof.len() > m)", "max.is_none()")],
        sdk_test("--lib handed_proof_bounded_then_verified_once"),
        "own_bound_plus_one_refused_before_verification",
    ),
    (
        "result-bound-after-the-parse",
        [(_Y, "    if b.len() > RESULT_MAX {\n        return Err(FailureKind::AnswerTooLarge);", "    if b.is_empty() {\n        return Err(FailureKind::AnswerTooLarge);")],
        rpc_test("--test pqz_verify result_of_64kib_accepted"),
        "AnswerTooLarge",
    ),
]
