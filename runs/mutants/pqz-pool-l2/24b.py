# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 24b's mutants (PWR-0016, the publish order on-chain): the kind 4 / 5 release's `validateEnv` asks op 6, then
op 15. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`publish-op15-unchecked` drops op 15; `publish-op6-unchecked` drops op 6's word; `publish-failed-read-as-absent` names a
failed op 6 as no precompile; `publish-selftest-boolean` makes op 6's check through `PqzSafety.selfTest` (one boolean for
two rows); `publish-failed-op15-accepted` takes a failed (starved) op 15 for the schedule; `publish-entered-without-verifier`,
`publish-entered-for-regulated` and `publish-entered-without-pool` drop one condition of the entry each (the last also
sets the lane's `PqzSet.HAS_POOL` to false, the set without a pool, where its test runs: the lane's copy only, never the
work tree's generated file); `publish-check-in-factory` moves a check into `OpenFactory` (a precompile-address check that adds no local:
the deploy entry is at the stack limit)."""

LIB = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
FAC = "smartcontracts/evm/src/factory/OpenFactory.sol"
T = "test/pqz/pool/PqzPoolPublishOrder.t.sol"
OP6 = (
    "        (bool ok, bytes32 w) = _ask(6);\n"
    "        if (!ok) revert IPqzToken.PublishPrecompileUnread();\n"
    "        if (w != PqzSafety.SELFTEST) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n"
)
OP15 = (
    "        (ok, w) = _ask(15);\n"
    "        if (!ok) revert IPqzToken.PublishPrecompileUnread();\n"
    "        if (w != PqzSet.POOL_SELFTEST) revert IPqzToken.PublishPoolScheduleNotInForce();\n"
)
APPROVAL = "        _useApproval(_tokenKey(kind, version, envVersion, keccak256(initcode), keccak256(implArgs)));\n"


def m(name, edits, test):
    """A forge mutant: its edits, the one test of PqzPoolPublishOrder.t.sol that kills it, in the pool directory."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m("publish-op15-unchecked", (LIB, OP15, ""), "test_publishOnChain_beforeSchedule_reverts"),
    m(
        "publish-op6-unchecked",
        (
            LIB,
            OP6,
            "        (bool ok, bytes32 w) = _ask(6);\n        if (!ok) revert IPqzToken.PublishPrecompileUnread();\n",
        ),
        "test_publishOnChain_noPrecompile_reverts",
    ),
    m(
        "publish-failed-read-as-absent",
        (
            LIB,
            OP6,
            (
                "        (bool ok, bytes32 w) = _ask(6);\n"
                "        if (!ok) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n"
                "        if (w != PqzSafety.SELFTEST) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n"
            ),
        ),
        "test_publishOnChain_precompileUnread_reverts",
    ),
    m(
        "publish-selftest-boolean",
        (
            LIB,
            OP6,
            (
                "        if (!PqzSafety.selfTest(PqzSafety.PQZ)) revert IPqzToken.PublishEnvVerifierNoPrecompile();\n"
                "        (bool ok, bytes32 w) = (true, bytes32(0));\n"
            ),
        ),
        "test_publishOnChain_precompileUnread_reverts",
    ),
    m(
        "publish-failed-op15-accepted",
        (
            LIB,
            OP15,
            (
                "        (ok, w) = _ask(15);\n"
                "        if (!ok) return;\n"
                "        if (w != PqzSet.POOL_SELFTEST) revert IPqzToken.PublishPoolScheduleNotInForce();\n"
            ),
        ),
        "test_publishOnChain_gasSweep_neverPublishes",
    ),
    m(
        "publish-entered-without-verifier",
        (LIB, "            PqzSet.HAS_POOL && d[ENV_PQZ_VERIFIER] != address(0)\n", "            PqzSet.HAS_POOL\n"),
        "test_publishOnChain_envNoVerifier_noCall",
    ),
    m(
        "publish-entered-for-regulated",
        (
            LIB,
            "                && (kind == TokenStore.KIND_NORMAL_PQZ || kind == TokenStore.KIND_WRAPPED_PQZ)\n",
            "                && kind != 0\n",
        ),
        "test_publishOnChain_kinds12_13_notEntered",
    ),
    m(
        "publish-entered-without-pool",
        [
            (SET, "    bool internal constant HAS_POOL = true;\n", "    bool internal constant HAS_POOL = false;\n"),
            (
                LIB,
                "            PqzSet.HAS_POOL && d[ENV_PQZ_VERIFIER] != address(0)\n",
                "            d[ENV_PQZ_VERIFIER] != address(0)\n",
            ),
        ],
        "test_publishOnChain_noPoolSet_noCall",
    ),
    m(
        "publish-check-in-factory",
        [
            (
                FAC,
                APPROVAL,
                APPROVAL
                + "        if (kind == TokenKind.NORMAL_PQZ && address(uint160(0x5caa0f01)).code.length == 0) {\n"
                "            revert KindRetired(kind);\n        }\n",
            ),
            (LIB, OP15, ""),
        ],
        "test_publishOnChain_factoryBytecodeUnchanged",
    ),
]
