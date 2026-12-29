# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 5: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["5"] = [
    (
        "plonk-drop-masking",
        [
            (
                f"{PLONK}/prover.rs",
                "        let now_randomizer = Fr::rand(rng);\n",
                "        let now_randomizer = Fr::zero();\n",
            )
        ],
        f"{R_POOL} --test plonk masking_check",
        "masking_check",
    ),
    (
        # upstream's usize widths: equal on a 64-bit host, 4 bytes each on wasm32
        "plonk-usize-header",
        [
            (
                f"{PLONK}/transcript.rs",
                "        &domain.to_be_bytes(),\n        &inputs.to_be_bytes(),\n",
                "        &(domain as usize).to_be_bytes(),\n        &(inputs as usize).to_be_bytes(),\n",
            )
        ],
        R_WASM,
        "ERR_ASSERTION",
    ),
]
