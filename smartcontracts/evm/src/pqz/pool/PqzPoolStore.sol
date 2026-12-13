// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// SIZE SKETCH ONLY. UNAUDITED.
library PqzPoolStore {
    /// ERC-7201 `scaas.pqz.pool`
    bytes32 internal constant SLOT =
        keccak256(abi.encode(uint256(keccak256("scaas.pqz.pool")) - 1)) & ~bytes32(uint256(0xff));
}
