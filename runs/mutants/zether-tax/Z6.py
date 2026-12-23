# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z6: the generator's --check, against a one-digit edit of a row's salt."""

TASKS["Z6"] = [
    (
        "another-salt-accepted",
        [(f"{ZP}/src/bin/zether-cli.rs", ".is_ok_and(|t| t == text)", ".is_ok_and(|t| t.len() == text.len())")],
        zp("--test vectors", "tax_check_refuses_another_row"),
        "tax_check_refuses_another_row",
    ),
]
