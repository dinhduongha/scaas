# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 14: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["14"] = [
    ("setup-skip-rlc", [(f"{POOL}/src/setup.rs", "    chains_ok(next)\n}\n", "    let _ = chains_ok;\n    Ok(())\n}\n")],
     f"{R_POOL} --test setup update_checks", "a skipped G1 power"),
    ("keys-preimage-no-role", [(f"{POOL}/src/keys.rs", "        b.push(c.role);\n", "")],
     f"{R_POOL} --test setup digest_moves_with_role", "role w"),
]
