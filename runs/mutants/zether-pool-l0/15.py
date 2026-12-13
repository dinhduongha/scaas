# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 15: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["15"] = [
    # the input hashes not checked: a changed poseidon.json is only found by the regeneration (MISMATCH), not named
    ("vec-no-input-hash",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "            if h.as_str() != Some(&sha(&cur)) {\n", "            if false {\n")],
     f"{R_POOL} --test vectors check_refuses_stale_input", "not refused as a stale input"),
]
