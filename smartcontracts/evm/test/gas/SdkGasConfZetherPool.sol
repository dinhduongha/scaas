// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {sgPinKey, SG_VM} from "./SdkGasOps.sol";

/// zether-pool L2 Task 32 (ZAP-0048, ZAP-0080's table): the pool entry the test called last, its own transaction under
/// `isolate = true`, pinned as an SDK gas row `key` (`test/vectors/sdk_gas/ZetherToken.json`, the `zether_` prefix) the
/// way `SdkGasRows._measure` pins one: regular = `gasTotalUsed` - 15,000 (Amsterdam's intrinsic cost) - the standard
/// calldata gas of `cd` (4 a zero byte, 16 a non-zero one), state = `gasStateUsed` (EIP-8037); `<key>_regular`,
/// `<key>_state`, `<key>` (their sum) and `<key>_calldata` (the bytes of `cd`: the deploy's fit check adds the intrinsic
/// cost and the calldata at its floor to regular, review S-4). The pool tests' rows are proved under Task 6's test keys (`PoolVerifierTwin`):
/// the verify's gas is the release set's (the same MSM and pairing sizes), its key reads the test library's. UNAUDITED.
function poolGasRow(string memory key, bytes memory cd) returns (uint256 regular, uint256 state) {
    (regular, state) = poolGasSplit(key, cd);
    sgPinKey(string.concat(key, "_calldata"), cd.length);
}

/// `poolGasRow` without `<key>_calldata`: a row of another contract's table than the token's (the router's
/// `GovernanceRouter.json`, whose rows the SDK's table generator reads; the deploy's fit check reads the token's only).
function poolGasSplit(string memory key, bytes memory cd) returns (uint256 regular, uint256 state) {
    Vm.Gas memory g = SG_VM.lastCallGas();
    require(g.gasStateUsed >= 0, "net state gas of a top-level call");
    require(g.gasTotalUsed > 15_000 + 64 * cd.length, "the calldata floor bound the total");
    uint256 c;
    for (uint256 i; i < cd.length; ++i) {
        c += cd[i] == 0 ? 4 : 16;
    }
    regular = g.gasTotalUsed - 15_000 - c;
    state = uint256(int256(g.gasStateUsed));
    sgPinKey(string.concat(key, "_regular"), regular);
    sgPinKey(string.concat(key, "_state"), state);
    sgPinKey(key, regular + state);
}
