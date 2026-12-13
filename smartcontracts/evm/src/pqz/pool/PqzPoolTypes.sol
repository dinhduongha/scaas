// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @notice A digest of the PQZ pool's hash (PQP-0006): two field elements, each below the field's modulus. The router signs and
///         forwards it as an array member of `poolExclude`'s `path` (CTR-GOV-0034): EIP-712 `PqzPoolDigest(uint256 w0,uint256 w1)`.
///         The pool's other structs join this file with the pool's contract layer. **UNAUDITED.**
struct PqzPoolDigest {
    uint256 w0;
    uint256 w1;
}
