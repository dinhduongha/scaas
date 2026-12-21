# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the re-review R2's row R2-1 (the msig slots bounded in the contract, controller 2026-12-19): the slot
term dropped or counted over the signing slots only, the shape's one buffer a word short or long, the slot and signature
constants under their measured figures, and the signature's copies left out of line 1. Each is killed by the test that
holds the term against its measurement or its exact edge. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its
helpers in scope. UNAUDITED tooling."""

CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
KINDS = "test/pqz/pool/PqzVerifierKinds.t.sol"
REST = "test/pqz/pool/PqzPoolRest.t.sol"
SLOTS = "    uint256 internal constant MSIG_SLOT_GAS = 6_000;"
SIG = "    uint256 internal constant SIG_EXEC_GAS = 5;"
W = "w = c * MSIG_MEMBER_GAS + MSIG_ACCEPTED_GAS + n * MSIG_SLOT_GAS;"
BUF = "bytes memory h = new bytes(96 + 160 * n);"


def m(name, old, new, path, test):
    return (name, [(CORE, old, new)], forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("slot-term-dropped", W, "w = c * MSIG_MEMBER_GAS + MSIG_ACCEPTED_GAS;", KINDS, "test_verifierBound_everySlotCounts"),
    m("slot-term-signing-only", W, "w = c * MSIG_MEMBER_GAS + MSIG_ACCEPTED_GAS + j * MSIG_SLOT_GAS;", KINDS, "test_verifierBound_everySlotCounts"),
    m("shape-buffer-a-word-short", BUF, "bytes memory h = new bytes(64 + 160 * n);", KINDS, "test_verifierShape_oneBuffer_sameHash"),
    m("shape-buffer-a-word-long", BUF, "bytes memory h = new bytes(128 + 160 * n);", KINDS, "test_verifierShape_oneBuffer_sameHash"),
    m("slot-gas-under-its-measure", SLOTS, "    uint256 internal constant MSIG_SLOT_GAS = 5_000;", REST, "test_offchainRest_msigSlots_256"),
    m("sig-gas-under-its-measure", SIG, "    uint256 internal constant SIG_EXEC_GAS = 4;", REST, "test_offchainRest_sigBytes"),
    m(
        "sig-copies-left-out",
        "PqzSet.PQZ_VERIFIER_REST_GAS + (16 + SIG_EXEC_GAS) * a > cap",
        "PqzSet.PQZ_VERIFIER_REST_GAS + 16 * a > cap",
        KINDS,
        "test_verifierBound_sigCopiesCount",
    ),
]
