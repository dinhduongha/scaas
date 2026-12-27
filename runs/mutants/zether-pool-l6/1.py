# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 1 (`zether-anon` in the CLI). The CLI always links the feature (open point 1, reading A), so
# `cli-pool-command-without-bit` is run at the SDK, the build that has a cell without it: a pool module left outside the
# feature's guard. The CLI's own half is `cli-bit-not-reported`.
TASKS["1"] = [
    (
        "cli-pool-command-without-bit",
        [
            (
                f"{SDK}/src/confidential/mod.rs",
                '#[cfg(feature = "zether-anon")]\npub mod pool_srs;',
                "pub mod pool_srs;",
            )
        ],
        sdk_test("--test feature_tree zether_anon_feature -- --exact", POOL),
        "pool calls without zether-anon",
    ),
    (
        "cli-bit-not-reported",
        [(f"{SDK}/src/lib.rs", '(cfg!(feature = "zether-anon"), ZETHER_ANON)', "(false, ZETHER_ANON)")],
        cli_test("pool_commands_follow_the_feature_bit"),
        "the CLI's build has no pool",
    ),
]
