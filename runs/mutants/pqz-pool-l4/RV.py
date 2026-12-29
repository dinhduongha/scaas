# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The fixes of the pre-merge review of PR 1: the verifier's client and its wire (S-, V- rows), the pricing and the keys (L4P1-05, O-6, V-6).
_K = "clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs"
_G = "clients/scaas-sdk/src/confidential/pqz_pool/gas.rs"
_E = "clients/scaas-sdk/src/confidential/pqz_pool/keys.rs"
_Y = "clients/scaas-rpc/src/verify.rs"


def _rv(name, file, old, new, test):
    return (name, [(file, old, new)], sdk_test(f"--lib {test}"), test)


def _rv_rpc(name, old, new, test):
    return (name, [(_Y, old, new)], rpc_test(f"--test pqz_verify {test}"), test)


TASKS["RV"] = [
    _rv(
        "S-1-part-held-unverified",
        _K,
        "if !on.part_ok(&self.expected, index, &sig) {",
        "if !on.part_ok(&self.expected, index, &sig) && sig.is_empty() {",
        "a_junk_part_on_the_store_hides_nothing",
    ),
    _rv(
        "S-1-verdict-held-unverified",
        _K,
        "if !matches!(ok, Ok(true)) {",
        "if ok.is_err() {",
        "a_junk_verdict_of_a_single_key_hides_nothing",
    ),
    _rv(
        "V-3-ended-signers-stores-unread",
        _K,
        "            if a.state == State::Held {\n                return;",
        "            if matches!(a.state, State::Held | State::Ended) {\n                return;",
        "a_part_on_the_store_after_the_endpoints_refusal_wins",
    ),
    _rv(
        "V-4-busy-endpoint-counted-as-refusing",
        _K,
        "if refused == Action::NextEndpoint {",
        "if refused != Action::NewRequest {",
        "a_busy_endpoint_is_no_endpoint_that_refused",
    ),
    _rv(
        "S-2c-lost-answer-never-fetched",
        _K,
        "direct.filter(|_| self.waits(i, name))",
        "direct.filter(|_| self.waits(i, name) && head < self.expires_at)",
        "a_lost_answer_is_fetched_after_the_expiry",
    ),
    _rv(
        "S-2c-lost-post-not-kept",
        _K,
        "a.sent.insert(name.clone(), None);",
        "a.sent.remove(&name);",
        "a_lost_answer_is_fetched_after_the_expiry",
    ),
    _rv_rpc(
        "S-2a-proxys-body-read-as-a-refusal",
        "(self.error == self.code).then_some(self.code)",
        "Some(self.code)",
        "an_error_body_not_the_services_is_a_transport_fault",
    ),
    _rv_rpc(
        "S-6-unmatched-close-read-on",
        "b']' | b'}' => return false,",
        "b']' => return false,",
        "an_unmatched_close_ends_the_reading_and_a_scalar_is_passed_over",
    ),
    _rv(
        "V-6-search-of-the-first-list-alone",
        _K,
        "for (_, l) in all {",
        "for (_, l) in all.into_iter().take(1) {",
        "thirteen_members_searched_to_the_list_that_fits",
    ),
    _rv(
        "L4P1-05-verify-under-the-rows-source",
        _G,
        "let sources = GasSources { base, verify };",
        "let _ = verify;\n                let sources = GasSources::both(base);",
        "a_quote_names_the_source_of_each_part",
    ),
    _rv(
        "O-6-part-of-another-fork",
        _E,
        "if at.hash != hash {",
        "if at.hash != hash && at.hash.is_zero() {",
        "a_missing_part_holds_only_what_uses_it",
    ),
]
