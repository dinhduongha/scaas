// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolStore} from "./PqzPoolStore.sol";

/// SIZE SKETCH ONLY (Task 1, never merged). UNAUDITED.
library PqzPoolExitLib {
    function f9() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 9);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f10() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 10);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f11() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 11);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }
}
