# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B7's mutant of the deploy script's fix (plan 2026-12-04-public-wraps; found on anvil), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`). PW-B7-1: the chain uid read after the prank
(the class of e51a80197's bug, where the read was the deploy's argument: the read takes the prank, the deploy runs from
the script), killed by test/v2/PublicWrapsDeploy.t.sol
`test_requireWrapHooks_deploysAsTheBroadcastSender` (the argument form itself, beside the unused local, is stack too
deep: not loaded). UNAUDITED tooling."""

DB = "smartcontracts/evm/script/DeployBase.sol"
T = "test/v2/PublicWrapsDeploy.t.sol"
READ = "        bytes32 uid = f.chainUid();\n"
PRANK = "        uint256 snap = vm.snapshotState();\n        vm.prank(sender);\n"

MUTANTS = [
    (
        "PW-B7-1-read-after-prank",
        [(DB, READ + PRANK, PRANK + READ)],
        forge(T, "test_requireWrapHooks_deploysAsTheBroadcastSender", "v2"),
        "test_requireWrapHooks_deploysAsTheBroadcastSender",
    ),
]
