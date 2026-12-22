# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 1 (feature `zether-anon`, the refusal codes): the feature without `zether`, killed by the feature tree test; a shared
# pool code answered as `Ua(..)` (a second form), killed by the code table test.
TASKS["1"] = [
    (
        "feat-anon-without-zether",
        [(f"{SDK}/Cargo.toml", 'zether-anon = ["zether"]', "zether-anon = []")],
        sdk_test("--test feature_tree zether_anon_feature"),
        "zether-anon takes zether alone",
    ),
    (
        "code-two-spellings",
        [
            (
                f"{SDK}/src/error.rs",
                "            scaas_ua::wallet::Error::KemHashMismatch => SdkError::KemHashMismatch,\n",
                "",
            )
        ],
        sdk_test("--test config every_pool_refusal_has_one_code"),
        "KemHashMismatch answered as Ua(..)",
    ),
]
