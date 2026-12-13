// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolStore} from "./PqzPoolStore.sol";

/// SIZE SKETCH ONLY (Task 1, never merged). UNAUDITED.
library PqzPoolDepositLib {
    function f0() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 0);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f1() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 1);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f2() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 2);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f3() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 3);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }
}
