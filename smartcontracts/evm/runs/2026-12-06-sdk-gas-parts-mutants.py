# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the counted rows' part lines (ARCH-POS-41's fix, `_sgPartLines` in test/gas/SdkGasOps.sol): the regular
part's fit skipped (its keys then pinned by no test: `sdk_gas.py check --seen` over the whole gas run), and the parts'
slope dropped (the intercept then the largest point: the pin differs). python3
smartcontracts/evm/runs/2026-12-06-sdk-gas-parts-mutants.py check | run (`CAPPED`: another capped script, e.g. the main
checkout's pinned one)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "clients" / "scaas-sdk" / "runs"))
import mutants_lib as L

L.RUNS = "smartcontracts/evm/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-12-06-sdk-gas-"
L.NOT_CODE = [f":!{L.RUNS}/2026-12-06-sdk-gas-*-mutants.txt"]

OPS = "smartcontracts/evm/test/gas/SdkGasOps.sol"
SEEN = (
    "cd smartcontracts/evm && rm -f cache/test-fixtures/sdk-gas-seen.log && SDK_GAS_SEEN=true ${CAPPED:-../../scripts/capped} forge test"
    " --match-path '{test/gas/*.t.sol,test/pqchat/PqChatSdkGas.t.sol}' && { python3 -I script/sdk_gas.py check --seen"
    " cache/test-fixtures/sdk-gas-seen.log || { echo 'FAIL: sdk_gas check --seen'; exit 1; }; }"
)
DEX = "cd smartcontracts/evm && ${CAPPED:-../../scripts/capped} forge test --match-path test/gas/SdkGasOrder.t.sol --match-test test_sdkGas_order_dex"
MUTANTS = [
    (
        "regular-fit-skipped",
        [(OPS, "for (uint256 p; p < 2; ++p) {", "for (uint256 p = 1; p < 2; ++p) {")],
        SEEN,
        "sdk_gas",
    ),
    (
        "part-slope-dropped",
        [(OPS, "if (counts[i] > counts[i - 1] && g[w][i] > g[w][i - 1]) {", "if (false) {")],
        DEX,
        "test_sdkGas_order_dex",
    ),
]

if __name__ == "__main__":
    L.main("parts", MUTANTS)
