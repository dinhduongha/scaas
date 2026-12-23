# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The stale-version signed rollover row (MOK-0016; docs/superpowers/plans/2026-12-23-pqz-msig-opening.md M10): the rule's
mutant in its two forms, killed by one forge test at the default set (runs/mutants_lib.py on scripts/mutant_guard.py).
UNAUDITED tooling.
python3 runs/2026-12-23-pqz-msig-rows-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"
LIB = f"{EVM}/src/pqz/PqzStateLib.sol"
ROW = (
    f"{EVM}/script/pqz/at-set.sh mutants ../../../../../scripts/capped forge test"
    " --match-path 'test/pqz/PqzThreeKeys.t.sol' --match-test 'test_roll_staleVersionOne_currentTwo'"
)
SIG = "        PqzCore.requireHolder(e.registry, ua, _rollDigest(e, a, ua, v, n, skip, validUntilBlock), sig);\n"
CURRENT = (
    "        {\n            (uint64 cur,,) = PqzCore._keyOf(e.registry, ua);\n"
    "            if (v != cur) revert IPqzToken.StaleKeyVersion(ua, v, cur);\n        }\n"
)
MUTANTS = [
    (
        "signed-rollover-requires-the-current-version",
        [(LIB, SIG, CURRENT + SIG)],
        ROW,
        "test_roll_staleVersionOne_currentTwo",
    ),
    (
        "digest-names-version-zero",
        [
            (
                LIB,
                "abi.encode(PqzCore.ROLL_OVER_TYPEHASH, ua, v, a.rollSeq",
                "abi.encode(PqzCore.ROLL_OVER_TYPEHASH, ua, uint64(0), a.rollSeq",
            )
        ],
        ROW,
        "test_roll_staleVersionOne_currentTwo",
    ),
]

if __name__ == "__main__":
    main("rows", MUTANTS, prefix="2026-12-23-pqz-msig")
