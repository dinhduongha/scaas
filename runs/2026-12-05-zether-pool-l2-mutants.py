# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Zether pool L2 plan's mutants (docs/superpowers/plans/2026-12-05-zether-anonymity-l2.md, Global Constraints):
one list per task, chosen by ZPL2_TASK=<n>; record runs/2026-12-05-zether-pool-l2-<n>-mutants.txt.
Usage: ZPL2_TASK=2 python3 runs/2026-12-05-zether-pool-l2-mutants.py check | run [name...]
(`forge` on PATH; each command runs through scripts/capped from smartcontracts/evm). UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main  # noqa: E402

LIB = "smartcontracts/evm/src/zether/ZetherLib.sol"
VER = "smartcontracts/evm/src/zether/ZetherVerifier.sol"


def forge(path, test):
    return f"cd smartcontracts/evm && ../../scripts/capped forge test --match-path '{path}' --match-test '{test}'"


T2 = "test/zether/pool/ZetherPoolStatement.t.sol"
POS = "smartcontracts/evm/src/zether/pool/PoseidonBls.sol"
T3 = "test/zether/pool/PoseidonBls.t.sol"
# the first round's constants of state words 1 and 2 (generated; regenerate both if the generator changes)
RC1 = "0x54dd837eccf180c92c2f53a3476e45a156ab69a403b6b9fdfd8dd970fddcdd9a"
RC2 = "0x64f56d735286c35f0e7d0a29680d49d54fb924adccf8962eeee225bf9423a85e"

TASKS = {
    "2": [
        (
            "z2-tag-any-entry",
            [(LIB, ": (hashed ? OP_MULTI_HASH : OP_MULTI_BUNDLE)", ": (hashed ? ZetherTypes.OP_POOL_DEPOSIT_HASH : ZetherTypes.OP_POOL_DEPOSIT_BUNDLE)")],
            forge(T2, "test_plainEntriesRefusePoolStatement"),
            "test_plainEntriesRefusePoolStatement",
        ),
        (
            "z2-binding-zero",
            [(LIB, "(c.tag, c.binding) = (TAG_DIRECT, leg.statementDigest);", "(c.tag, c.binding) = (TAG_DIRECT, bytes32(0));")],
            forge(T2, "test_poolStatementEqualsVector"),
            "test_poolStatementEqualsVector",
        ),
        (
            "z2-floor-skip-always",
            [(LIB, "if ((!leg.on && pp.decoyFee < c.minDecoyFee)", "if ((false && pp.decoyFee < c.minDecoyFee)")],
            forge(T2, "test_decoyFloorStillAppliesToTransfers"),
            "test_decoyFloorStillAppliesToTransfers",
        ),
        (
            "z2-verifier-no-pool-tag",
            [(VER, "op != OP_MULTI_HASH && op != OP_MULTI_BUNDLE && op != ZetherTypes.OP_POOL_DEPOSIT_HASH", "op != OP_MULTI_HASH && op != OP_MULTI_BUNDLE")],
            forge(T2, "test_verifierAcceptsPoolTags"),
            "test_verifierAcceptsPoolTags",
        ),
        (
            "z2-sink-key-unchecked",
            [(LIB, "if (keccak256(abi.encode(legs[0].yTo)) != keccak256(sinkKey)) revert IZetherToken.PoolSinkKey();", "")],
            forge(T2, "test_poolLegRefusesOtherKey"),
            "test_poolLegRefusesOtherKey",
        ),
    ],
    "3": [
        (
            "pos-round-const-swap",
            [(POS, f"addmod(a, {RC1}, R)", f"addmod(a, {RC2}, R)"), (POS, f"addmod(b, {RC2}, R)", f"addmod(b, {RC1}, R)")],
            forge(T3, "test_permutationKat"),
            "test_permutationKat",
        ),
        (
            "pos-tag-dropped",
            [(POS, "let s0 := addmod(tag, ", "let s0 := addmod(0, ")],
            forge(T3, "test_hash2EqualsVectors"),
            "test_hash2EqualsVectors",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("ZPL2_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPL2_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-05-zether-pool-l2")
