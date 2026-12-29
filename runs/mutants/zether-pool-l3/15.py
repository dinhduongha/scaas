# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 15 (the proving keys from the pinned transcript): each mutant killed by its row of tests/zether_pool_keys.rs
# (feature vectors), the product one by the default cell's compile_fail doc test on PoolKeys.
_K = f"{UA}/src/facade/zether_pool/keys.rs"
TASKS["15"] = [
    (
        "pk-transcript-length-unchecked",
        [
            (
                _K,
                "        if t.len() != POOL_TRANSCRIPT_LEN {\n            return Err(Error::PoolTranscript);\n        }\n",
                "",
            )
        ],
        ua_test("--features vectors --test zether_pool_keys transcript_length_refused_before_the_hash"),
        "a hash was computed",
    ),
    (
        "pk-transcript-digest-unchecked",
        [(_K, "!= POOL_TRANSCRIPT_SHA256 {", "== [0u8; 32] {")],
        ua_test("--features vectors --test zether_pool_keys transcript_one_byte_off_refused"),
        "transcript_one_byte_off_refused stdout",
    ),
    (
        "pk-circuit-19-proved",
        # re-anchored (controller call 2026-12-16 1): the check sits in `built` since A-9
        [(_K, "            CIRCUIT_LEGO => Err(Error::PoolCircuit),\n", "")],
        ua_test("--features vectors --test zether_pool_keys circuit_19_refused"),
        "circuit_19_refused stdout",
    ),
    (
        "pk-test-srs-in-product",
        [
            (
                _K,
                '    #[cfg(feature = "vectors")]\n    pub fn vectors_test_string()',
                "    pub fn vectors_test_string()",
            ),
            (
                f"{UA}/Cargo.toml",
                'zether = ["wallet", "dep:zether-prover", "dep:zether-pool"]',
                'zether = ["wallet", "dep:zether-prover", "dep:zether-pool", "zether-pool/test-hooks"]',
            ),
        ],
        ua_test("--doc PoolKeys"),
        "but it's marked `compile_fail`",
    ),
]
