# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B7's mutant of the deploy script's fix (plan 2026-12-04-public-wraps; found on anvil), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`forge`). PW-B7-1: the chain uid read again as an
argument of the snapshot's deploy, after the prank (the bug of e51a80197: the argument's call takes the prank, the
deploy runs from the script), killed by test/v2/PublicWrapsDeploy.t.sol
`test_requireWrapHooks_deploysAsTheBroadcastSender`. UNAUDITED tooling."""

DB = "smartcontracts/evm/script/DeployBase.sol"
T = "test/v2/PublicWrapsDeploy.t.sol"
DEPLOY = "        address impl = f.deployTokenImplementation(kind, 1, 1, code, implArgs, uid);\n"

MUTANTS = [
    (
        "PW-B7-1-prank-on-argument",
        [(DB, DEPLOY, DEPLOY.replace(", uid);", ", f.chainUid());"))],
        forge(T, "test_requireWrapHooks_deploysAsTheBroadcastSender", "v2"),
        "test_requireWrapHooks_deploysAsTheBroadcastSender",
    ),
]
