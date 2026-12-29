# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (poolVerifyRagequit, ZAP-0073's strict entry): each mutant killed by its row of tests/zether_pool_ragequit.rs.
_V = f"{UA}/src/facade/zether_pool/ragequit.rs"
TASKS["3"] = [
    (
        # the facade calls the reference verifier that reduces mod r (the test-hooks byte entry, canonical off)
        "vrq-reference-verifier-direct",
        [
            (
                _V,
                "    verify_strict(key.vk(), circuit_id, public, proof).map_err(|e| match e {",
                "    zether_pool::strict::verify_bytes(key.vk(), public, &[], proof, false)\n"
                "        .map_err(VerifyError::BadProof)\n"
                "        .map_err(|e| match e {",
            )
        ],
        ua_test("--features vectors --test zether_pool_ragequit aliases_refused"),
        "aliasNullifier",
    ),
    (
        # any circuit verified: the facade's gate and the crate's both gone (the facade's alone is shadowed by the crate's)
        "vrq-any-circuit",
        [
            (_V, "    if !matches!(circuit_id, 16 | 17) {\n        return Err(Error::PoolCircuit);\n    }\n", ""),
            (
                "clients/zether-prover/pool/src/strict.rs",
                "    if !matches!(circuit_id, 16 | 17) {\n        return Err(VerifyError::UnsupportedCircuit);\n    }\n",
                "",
            ),
        ],
        ua_test("--test zether_pool_ragequit withdraw_proof_refused"),
        "withdraw_proof_refused stdout",
    ),
]
