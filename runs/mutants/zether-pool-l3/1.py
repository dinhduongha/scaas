# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 1 (the pool crate under feature `zether`): the dependency with its test feature on, killed by the manifest guard.
TASKS["1"] = [
    (
        "dep-pool-test-hooks-on",
        [
            (
                f"{UA}/Cargo.toml",
                'zether-pool = { path = "../zether-prover/pool", default-features = false, optional = true }',
                'zether-pool = { path = "../zether-prover/pool", default-features = false, optional = true, features = ["test-hooks"] }',
            )
        ],
        "CARGO_NET_OFFLINE=true python3 scripts/check_test_features.py",
        "enables zether-pool/test-hooks",
    ),
]
