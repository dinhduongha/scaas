# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 2: the service on a chain without the precompile."""

TASKS["2"] = [
    (
        "uncached-verifier-registered",
        [(f"{SVC}/src/lib.rs", "    if needs_cache {\n", "    if needs_cache && false {\n")],
        svc("usable", "usable_before_it_serves"),
        "usable_before_it_serves",
    ),
    (
        "store-credential-in-config",
        [
            (
                f"{SVC}/src/lib.rs",
                '#[serde(tag = "adapter", rename_all = "snake_case", deny_unknown_fields)]',
                '#[serde(tag = "adapter", rename_all = "snake_case")]',
            )
        ],
        svc("lean_mailbox", "config_opens_the_stores_it_names"),
        "config_opens_the_stores_it_names",
    ),
]
