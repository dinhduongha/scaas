# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 4: step 2 of VS-0018, one mutant per refusal, and the configuration (VS-0004, VS-0019)."""

_C = f"{SVC}/src/checks.rs"
_L = f"{SVC}/src/lib.rs"
_ADMIT = "        self.admit(r)?;\n        let run = Run {"
_MAX = "let max = stmt::MAX_PROOF_PQZL.max(stmt::MAX_PROOF_PQZH);\n        "
_LATE = """    async fn admit_after(&self, r: &Request) -> Result<(), Refusal> {
        on_nodes(&*self.chain, true, |at| async move { self.token(at, r.token).await.map(|_| ()) }).await?;
        self.admit(r)
    }

    /// Step 2: what"""


def _m(name, old, new, test, path=_C):
    return (name, [(path, old, new)], svc("lean_admission", test), test)


TASKS["4"] = [
    _m("version-not-checked", "if r.v != 1 {", "if false {", "another_version_is_bad_request"),
    _m("chain-not-checked", "if r.chain_id != U256::from(self.chain_id) {", "if false {", "chain_mismatch"),
    _m("verifier-not-checked", "if r.verifier != self.ua && self.member_of(r).is_none() {", "if false {", "not_this_verifier_single"),
    _m("entry-not-checked", "if !self.entries.contains(r.op.entry) {", "if false {", "known_entry_not_served"),
    _m("statement-length-not-checked", "if !plan.lengths().contains(&st.len()) {", "if false {", "statement_length"),
    _m(
        "tax-id-not-required-of-op-16",
        "id) != plan.tax() {",
        "id) && !plan.tax() {",
        "taxed_length_with_pqzl_id_in_word_1_is_statement_proof_system",
    ),
    _m(
        "tax-id-accepted-elsewhere",
        "id) != plan.tax() {",
        "id) < plan.tax() {",
        "transfer_with_a_tax_id_in_word_1_is_statement_proof_system",
    ),
    _m("proof-size-not-checked", f"{_MAX}if r.proof.len() > max {{", f"{_MAX}if false {{", "proof_too_large"),
    _m(
        "expiry-any-second",
        "!r.expires_at.is_multiple_of(EXPIRY_STEP) || ",
        "",
        "expires_at_not_a_multiple_of_60",
    ),
    _m(
        "expiry-cap-dropped",
        "!ahead(r.expires_at, self.request_max_secs)",
        "r.expires_at <= now",
        "expires_at_one_second_past_the_cap",
    ),
    _m("expiry-at-now-accepted", "now < t && ", "now <= t && ", "expires_at_now"),
    _m(
        "valid-until-cap-dropped",
        "!ahead(r.verdict_valid_until, self.valid_max_secs)",
        "r.verdict_valid_until <= now",
        "valid_until_one_past_the_cap",
    ),
    _m(
        "valid-until-not-checked",
        "if !ahead(r.verdict_valid_until, self.valid_max_secs) {",
        "if false {",
        "valid_until_at_now",
    ),
    (
        "expiry-check-after-the-first-read",
        [(_C, _ADMIT, "        self.admit_after(r).await?;\n        let run = Run {"), (_C, "    /// Step 2: what", _LATE)],
        svc("lean_admission", "expires_at_now"),
        "after a chain read",
    ),
    _m(
        "valid-max-secs-has-a-default",
        "    pub valid_max_secs: u64,\n    /// the longest leaf",
        '    #[serde(default = "default_request_max_secs")]\n    pub valid_max_secs: u64,\n    /// the longest leaf',
        "config_without_valid_max_secs_does_not_start",
        _L,
    ),
]
