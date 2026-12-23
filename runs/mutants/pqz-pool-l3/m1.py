# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Pre-merge review of f7b191869 (scratchpad review MA..ME), its verified P2 rows MB-1/MD-1 and MB-2/MD-2: each mutant killed by
# its named test of tests/pqz_pool_deposit.rs, run alone, with that test's own failure text. MD-3's is b2's `cosign-k-zero`.
_DM1 = f"{UA}/src/facade/pqz_pool/deposit.rs"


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
]
