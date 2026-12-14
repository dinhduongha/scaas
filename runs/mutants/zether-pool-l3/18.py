# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 18: the ragequit and the cooperative exit's owner proof; (1/2) the pool crate's byte entry, each mutant killed by
# clients/zether-prover/pool tests/ragequit.rs byte_entry (test-hooks); (2/2) the spend handle's proof and the
# depositor's signature.
_RS = "clients/zether-prover/pool/src/sigma.rs"
_RQB = (
    "cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test --locked --offline "
    "--release -j2 --features test-hooks --test ragequit byte_entry"
)

TASKS["18"] = [
    # (1/2) the byte entry: a key not pinned to the circuitId asked, or another circuitId, let through (a witness the
    # relation refuses is the prover's own quotient check, no gate of the entry: controller call 18a)
    (
        "rqb-key-unbound",
        [(_RS, "    if !matches!(id, 16 | 17) || pk.vk().circuit_id() != Some(id) {", "    if false {")],
        _RQB,
        "a key of this circuit pinned to no circuitId",
    ),
    # the product entry on a fixed seed (ZAP-0068: its blinding drawn inside, from the operating system)
    (
        "rqb-product-seeded",
        [
            (
                _RS,
                '    let proof = plonk::prove(pk, &c).map_err(|_| SigmaError::Input("the ragequit proof"));',
                '    let proof = plonk::prove_seeded(pk, &c, &[], [7; 32])\n        .map(|p| p.0)\n        .map_err(|_| SigmaError::Input("the ragequit proof"));',
            )
        ],
        _RQB,
        "the product proof draws its own seed",
    ),
]
