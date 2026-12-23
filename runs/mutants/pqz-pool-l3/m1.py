# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Pre-merge review of f7b191869 (scratchpad review MA..ME), its verified P2 rows MB-1/MD-1 and MB-2/MD-2: each mutant killed by
# its named test of tests/pqz_pool_deposit.rs, run alone, with that test's own failure text. MD-3's is b2's `cosign-k-zero`.
# Round 2 (X-1, B-03, B-04, B-05): one mutant per fix, killed the same way.
_DM1 = f"{UA}/src/facade/pqz_pool/deposit.rs"
_IM1 = f"{UA}/src/wallet/pool/issue.rs"
_KM1 = f"{UA}/src/wallet/kem.rs"


def _tm1(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


TASKS["m1"] = [
    (
        "public-deposit-zero-denomination",
        [(_DM1, "        if a.denomination == 0 {\n", "        if a.denomination == 0 && a.nonce == \"never\" {\n")],
        _tm1("public_deposit_refused_on_changed_term"),
        "a denomination of 0",
    ),
    (
        "step1-fee-without-beneficiary",
        [(_DM1, "            || (self.beneficiary == [0; 32] && self.fee != vf)\n", "")],
        _tm1("step1_refusal_before_key"),
        "a fee with no beneficiary",
    ),
    (
        "cosign-public-deposit-zero-string",
        [(_DM1, "    if *denomination == 0 {\n", "    if *denomination == 0 && deposit[\"denomination\"] == 0 {\n")],
        _tm1("cosign_public_deposit_over_the_attestation"),
        "a denomination of \"0\"",
    ),
    (
        "step1-native-space-beneficiary",
        [(_DM1, "            || (self.beneficiary != [0; 32] && crate::in_native_space(&self.beneficiary))\n", "")],
        _tm1("step1_refusal_before_key"),
        "a native-space beneficiary",
    ),
    (
        "cosign-request-zero-registered",
        [(_IM1, "        if *registered == [0; 32] || (r.kem_pk_hash", "        if (r.kem_pk_hash")],
        ua_test("--test zether_pool_issue -- --exact cosigner_kem_pk_hash_word"),
        "a zero registered hash",
    ),
    (
        "registration-family-twice",
        [(_KM1, "records.iter().take(i)", "records.iter().take(0)")],
        ua_test("--features vectors --test registration_entries -- --exact sign_refuses_altered_fields"),
        "one family twice",
    ),
]
