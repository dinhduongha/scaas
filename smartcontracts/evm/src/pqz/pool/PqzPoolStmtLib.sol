// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolStore} from "./PqzPoolStore.sol";

/// SIZE SKETCH ONLY (Task 1, never merged). UNAUDITED.
library PqzPoolStmtLib {
    function f36() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 36);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f37() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 37);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f38() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 38);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f39() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 39);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f40() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 40);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f41() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 41);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f42() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 42);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }

    function f43() external view returns (uint256 v) {
        bytes32 s = bytes32(uint256(PqzPoolStore.SLOT) + 43);
        assembly ("memory-safe") {
            v := sload(s)
        }
    }
}
