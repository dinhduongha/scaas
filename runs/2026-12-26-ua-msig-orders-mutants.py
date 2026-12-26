# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""An msig's trade order, liquidity order and token-side cancels (CLI-SDK-0041, test (i)): the checks of `UARegistry._msig` that
test/ua/UAMsigOrders.t.sol shows refusing, python3 -I runs/2026-12-26-ua-msig-orders-mutants.py check | run [<mutant name> ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main  # noqa: E402

S = "smartcontracts/evm/src/ua/UARegistry.sol"
TS = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/ua/UAMsigOrders.t.sol"
WHY = "[FAIL: next call did not revert as expected] test_tradeOrder_mtxTrade"
LINE = "acc >= threshold || s.index < next || s.index >= count || accepted >> s.index & 1 == 0"
MSG = "UAKinds.uaMessage(UAKinds.MSIG, purposeTag, digest));\n        (uint256 threshold"
TASKS = {
    "ua-msig-orders": [
        ("short", [(S, "        return acc >= threshold;\n", "        return acc != 0;\n")], TS, WHY),
        ("twice", [(S, LINE, LINE.replace(" || s.index < next", ""))], TS, WHY),
        ("unaccepted", [(S, LINE, LINE.replace(" || accepted >> s.index & 1 == 0", ""))], TS, WHY),
        (
            "purpose",
            [
                (
                    S,
                    MSG,
                    MSG.replace(
                        "purposeTag", "purposeTag == UAKinds.PURPOSE_METATX ? UAKinds.PURPOSE_TRADE : purposeTag"
                    ),
                )
            ],
            TS,
            WHY,
        ),
    ]
}

if __name__ == "__main__":
    main("ua-msig-orders", TASKS["ua-msig-orders"], prefix="2026-12-26")
