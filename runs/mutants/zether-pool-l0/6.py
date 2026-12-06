# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 6: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["6"] = [
    (
        # cp::commit and CpOpening public again in a build without test-hooks (ZAP-38 condition 5, P1, P3)
        "cp-commit-public",
        [
            (
                f"{PLONK}/cp.rs",
                "#[cfg(not(feature = \"test-hooks\"))]\npub(crate) use opening::{commit, CpOpening};\n",
                "#[cfg(not(feature = \"test-hooks\"))]\npub use opening::{commit, CpOpening};\n",
            )
        ],
        f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release"
        " -j2 --doc",
        "marked `compile_fail`",
    ),
    (
        # P4: the plain prover's own refusal of a key with a CP column dropped (the inner row check still refuses,
        # under another reason: the test asserts the named one)
        "plonk-plain-accepts-cp",
        [(f"{PLONK}/mod.rs", "    if !pk.vk.cp_rows.is_empty() {\n", "    if false && !pk.vk.cp_rows.is_empty() {\n")],
        f"{R_POOL} --test deposit committed_circuit_refused",
        "committed_circuit_refused",
    ),
    (
        # π_k(ζ) still in PI(ζ), its v^10 / v^11 batch term dropped
        "cp-no-batch-term",
        # (prover and verifier both: honest proofs still verify, the forged fixture must be what fails)
        [
            (f"{PLONK}/verifier.rs", "    if batch_cp {\n", "    if batch_cp && false {\n"),
            (f"{PLONK}/prover.rs", "        if batch_cp {\n", "        if batch_cp && false {\n"),
        ],
        f"{R_POOL} --test cp cp_eval_must_open_commitment",
        "forgedCpNotOpened accepted",
    ),
    (
        "cp-absorb-after-beta",
        [
            (
                f"{PLONK}/verifier.rs",
                "    ccp.iter().for_each(|c| t.g1(c));\n    let beta = t.challenge();\n",
                "    let beta = t.challenge();\n    ccp.iter().for_each(|c| t.g1(c));\n",
            )
        ],
        f"{R_POOL} --test cp cp_absorbed_before_beta",
        "cp_absorbed_before_beta",
    ),
    (
        "cp-one-blinder",
        [(f"{PLONK}/prover.rs", "            None => (Fr::rand(rng), Fr::rand(rng)),\n", "            None => (Fr::rand(rng), Fr::zero()),\n")],
        f"{R_POOL} --test cp b3_coefficient_fresh_nonzero",
        "b3_coefficient_fresh_nonzero",
    ),
]
