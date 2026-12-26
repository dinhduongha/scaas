# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 28: step 2 by itself, from the seed and the chain's words (PQP-0091), and the id of its job (PQP-0129).
_C2 = "clients/scaas-sdk/src/confidential/pqz_pool/complete.rs"
_P2 = "clients/scaas-sdk/src/op/prepared.rs"


def _m(name, file, old, new, test):
    t = f"pqz_pool::complete::tests::{test}"
    return (name, [(file, old, new)], sdk_test(f"--lib {t}", SDK_FEATURES + ",zether-anon,vectors"), test)


TASKS["28"] = [
    _m(
        "a-step-two-that-is-out-is-built-again",
        _C2,
        "if let Some(op) = out(sdk, &on, no, last.await?.value).await? {",
        "if let Some(op) = out(sdk, &on, no, last.await?.value).await?.filter(|_| false) {",
        "a_step_two_waits_or_is_built_again_until_it_landed",
    ),
    _m(
        "an-expired-one-waits-for-ever",
        _C2,
        "p.until.is_none_or(|u| block <= u)",
        "p.until.is_none_or(|u| block <= u.max(block))",
        "a_step_two_waits_or_is_built_again_until_it_landed",
    ),
    _m(
        "another-deposits-row-holds-it",
        _C2,
        "if deposit_no == no)",
        "if deposit_no == no || deposit_no != no)",
        "a_step_two_waits_or_is_built_again_until_it_landed",
    ),
    _m(
        "landed-on-the-scan-alone",
        _C2,
        "if landed(sdk, &on, no).await? {",
        "if landed(sdk, &on, no).await?.then_some(false).unwrap_or(false) {",
        "a_step_two_waits_or_is_built_again_until_it_landed",
    ),
    _m(
        "id-of-an-unsigned-entry-is-its-struct",
        _P2,
        'if d.kind == "pqz"\n                && unsigned_entry_of(d.name).is_some()',
        'if d.kind == "none"\n                && unsigned_entry_of(d.name).is_some()',
        "a_new_install_completes_an_own_step_one",
    ),
]
