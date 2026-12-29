// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {console2} from "forge-std/Test.sol";

/// Finds what a gas row measured too low: a slot that is zero before a write and zero after it costs no new-slot state (EIP-8037:
/// 97,920) in the measurement, and does in use where the word may be non-zero. No row uses it; to look at one, call
/// `vm.startStateDiffRecording()` before the measured call and `zeroWrites(vm, key, vm.stopAndReturnStateDiff())` after it, and run
/// the test with `-vv`. It also names a packed slot whose first write in the call is zero and a later one not: judge each by hand.
function zeroWrites(Vm vm, string memory key, VmSafe.AccountAccess[] memory r) pure {
    uint256 min = type(uint256).max;
    uint256 from; // the last top-level call of the record: the measured one
    for (uint256 i; i < r.length; ++i) {
        if (r[i].kind != VmSafe.AccountAccessKind.Call && r[i].kind != VmSafe.AccountAccessKind.Create) continue;
        if (r[i].depth <= min) (min, from) = (r[i].depth, i);
    }
    for (uint256 i = from; i < r.length; ++i) {
        VmSafe.StorageAccess[] memory s = r[i].storageAccesses;
        for (uint256 j; j < s.length; ++j) {
            if (!s[j].isWrite || s[j].reverted || s[j].previousValue != 0 || s[j].newValue != 0) continue;
            console2.log(string.concat("ZERO ", key, " ", vm.toString(s[j].account), " ", vm.toString(s[j].slot)));
        }
    }
}
