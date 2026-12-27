# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 27, the hidden deposit's step 1 by the public call: its step 2 has a price and a path first; nothing is asked behind the proof.
_HD = "clients/scaas-sdk/src/confidential/pqz_pool/hidden.rs"
_FIRST = "step_two_has_a_price_and_a_path_before_step_one"


def _m27h(name, old, new, test=_FIRST):
    f = SDK_FEATURES + ",zether-anon,user-profile,test-hooks"
    return (name, [(_HD, old, new)], sdk_test(f"--offline --test confidential_pqz_pool {test}", f), test)


TASKS["27H"] = [
    _m27h("step-one-without-a-path-for-step-two", "    paths(Class::StepTwo, STEP_TWO, &ways)?;\n", "    let _ = paths(Class::StepTwo, STEP_TWO, &ways);\n"),
    _m27h("unfit-step-two-goes-on", "    if matches!(later, Availability::Unavailable { .. }) {\n", "    if false && matches!(later, Availability::Unavailable { .. }) {\n"),
    _m27h("payer-over-the-cap-is-a-path", "    let gas = above_caps(&sdk.limits, c, regular, whole, asked, block)?;\n", "    let gas = above_caps(&sdk.limits, c, regular, whole, asked, block).unwrap_or(asked);\n"),
    _m27h(
        "one-request-after-the-proof",
        "    let s = |k: &str| out.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);\n",
        "    crate::op::head(&evm(sdk, &r.chain)?.2).await?;\n    let s = |k: &str| out.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);\n",
        "requests_equal_whether_the_balance_covers_it",
    ),
]
