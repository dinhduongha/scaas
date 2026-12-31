// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {console2} from "forge-std/Test.sol";

/// What a gas row's call wrote, to find a row measured too low (`SDK_GAS_SURVEY=true` with `-vv`: `SdkGasRows._measure` and the
/// metered rows call it). A new slot costs 97,920 of state gas (EIP-8037), so a state that spares one makes the row too low. One
/// line a write of the measured call that needs a look, `NEW` the slots it made:
/// - `ZERO`: zero before and after, no state gas here, and a new slot in use where the word may be non-zero (a packed slot whose
///   first write in the call is zero and a later one not is named too);
/// - `SAME`: a set to the value the slot already held;
/// - `FULL`: a write of a slot already non-zero, a new slot where a caller finds it zero.
/// A call that returns early writes nothing: a row without a line is to be read by hand. Judge each line by hand.
function rowWrites(Vm vm, string memory key, VmSafe.AccountAccess[] memory r) pure {
    uint256 min = type(uint256).max;
    uint256 from; // the last top-level call of the record: the measured one
    for (uint256 i; i < r.length; ++i) {
        if (r[i].kind != VmSafe.AccountAccessKind.Call && r[i].kind != VmSafe.AccountAccessKind.Create) continue;
        if (r[i].depth <= min) (min, from) = (r[i].depth, i);
    }
    for (uint256 i = from; i < r.length; ++i) {
        for (uint256 j; j < r[i].storageAccesses.length; ++j) {
            _rowWrite(vm, key, r[i].storageAccesses[j]);
        }
    }
}

function _rowWrite(Vm vm, string memory key, VmSafe.StorageAccess memory s) pure {
    if (!s.isWrite || s.reverted) return;
    (bytes32 a, bytes32 b) = (s.previousValue, s.newValue);
    string memory what = a == b ? (a == 0 ? "ZERO " : "SAME ") : (a == 0 ? "NEW " : "FULL ");
    string memory at = string.concat(what, key, " ", vm.toString(s.account), " ", vm.toString(s.slot));
    console2.log(string.concat(at, " ", vm.toString(a), " ", vm.toString(b)));
}
