// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolStore} from "./PqzPoolStore.sol";

/// SIZE SKETCH ONLY (Task 1, never merged). UNAUDITED.
library PqzPoolWithdrawLib {
    function f4() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 4);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f5() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 5);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f6() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 6);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f7() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 7);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }

    function f8() external {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 8);
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
    }
}
