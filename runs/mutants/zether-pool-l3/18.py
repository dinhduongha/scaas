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
    # (1/2) the byte entry: a witness that does not open the public words proved anyway
    (
        "rqb-witness-unchecked",
        [(_RS, "    if c.check_circuit_satisfiability(&p.inputs()).is_err() {", "    if false {")],
        _RQB,
        "a value the witness does not open",
    ),
    # the key not bound to the circuitId asked
    (
        "rqb-key-unbound",
        [(_RS, "    if pk.vk().circuit_id() != Some(id) {", "    if false {")],
        _RQB,
        "the key of circuit",
    ),
    # circuits other than 16 and 17 let through
    (
        "rqb-any-circuit",
        [(_RS, '    if !matches!(id, 16 | 17) {\n        return Err(SigmaError::Input("circuitId: not a ragequit"));', '    if false {\n        return Err(SigmaError::Input("circuitId: not a ragequit"));')],
        _RQB,
        "circuit 0 under its own key",
    ),
]
