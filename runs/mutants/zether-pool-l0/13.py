# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 13: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

FX = f"{POOL}/src/forged.rs"
ST = f"{POOL}/src/strict.rs"
PM = f"{POOL}/src/plonk/mod.rs"


def m13(name, edits, test, expect):
    """A Task 13 mutant, killed by `test` in tests/forged.rs at its own named check (Codex V-5, Fable FZ-8, F13-6)."""
    return (name, edits, f"{R_POOL} --test forged {test}", expect)


TASKS["13"] = [
    m13("fx-alias-not-shifted",
        [(FX, "copy_from_slice(&plus_r(&public[k])),", "copy_from_slice(&fr_bytes(&public[k])),")],
        "alias_fixtures_live", "aliasNullifier: not live"),
    m13("st-skip-subgroup", [(PM, "    if !p.is_in_correct_subgroup_assuming_on_curve() {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Subgroup)"),
    m13("st-skip-scalar", [(ST, "    if canonical\n        && public\n", "    if false\n        && public\n")],
        "strict_refuses_fixtures", "Public(4)"),
    m13("st-skip-curve", [(PM, "    if !p.is_on_curve() {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Curve)"),
    m13("st-skip-identity", [(PM, "    if b.iter().all(|x| *x == 0) {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Identity)"),
    m13("st-skip-encoding",
        [(PM, "        (f.into_bigint().to_bytes_be() == w[16..])\n            .then_some(f)\n            .ok_or(PointCheck::Encoding)\n",
          "        Ok(f)\n")],
        "strict_refuses_fixtures", "Some(Encoding)"),
    m13("st-skip-length",
        [(ST, "    if proof.len() != proof_len(n) || stmt.len() != 32 * vk.num_inputs || ccp.len() != n {\n",
          "    if stmt.len() != 32 * vk.num_inputs || ccp.len() != n {\n")],
        "strict_refuses_fixtures", "---- strict_refuses_fixtures stdout ----"),
]
