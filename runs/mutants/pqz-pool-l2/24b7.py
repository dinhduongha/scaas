# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""T24b-7's mutants (owner 2026-12-16, PWR-0016's Change): the kind 4 / 5 release's `validateEnv` reads the env
verifier's `PRECOMPILE()` in place of op 6, then asks op 15. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its
helpers in scope. UNAUDITED tooling.

`bound-unchecked` drops the read; `bound-ok-unchecked` accepts a failed read's revert data; `bound-length-unchecked`
accepts a longer answer whose first word is the address; `bound-wrong-address` compares with the verifier's own
address; `op6-asked-again` puts op 6 back before the read."""

LIB = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
T = "test/pqz/pool/PqzPoolPublishOrder.t.sol"
CHECK = "        if (!bound) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n"
WORD = "            bound := and(bound, and(eq(returndatasize(), 0x20), eq(mload(0), pqz)))\n"
HEAD = "        address pqz = PqzSafety.PQZ;\n        bool bound;\n"


def m(name, edits, test):
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m("bound-unchecked", (LIB, CHECK, ""), "test_publishOnChain_noPrecompile_reverts"),
    m(
        "bound-ok-unchecked",
        (LIB, WORD, WORD.replace("and(bound, and(", "and(1, and(")),
        "test_publishOnChain_noPrecompile_reverts",
    ),
    m(
        "bound-length-unchecked",
        (LIB, WORD, WORD.replace("and(eq(returndatasize(), 0x20), eq(mload(0), pqz))", "eq(mload(0), pqz)")),
        "test_publishOnChain_noPrecompile_reverts",
    ),
    m(
        "bound-wrong-address",
        (LIB, WORD, WORD.replace("eq(mload(0), pqz)", "eq(mload(0), verifier)")),
        "test_publishOnChain_noPrecompile_reverts",
    ),
    m(
        "op6-asked-again",
        (
            LIB,
            HEAD,
            "        (bool ok6, bytes32 w6) = _ask(6);\n"
            "        if (!ok6) revert IPqzToken.PublishPrecompileUnread();\n"
            "        if (w6 != PqzSafety.SELFTEST) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n" + HEAD,
        ),
        "test_publishOnChain_precompileUnread_reverts",
    ),
]
