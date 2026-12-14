// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";

/// @notice A digest of the PQZ pool's hash (PQP-0006): two field elements, each below the field's modulus. The router signs and
///         forwards it as an array member of `poolExclude`'s `path` (CTR-GOV-0034): EIP-712 `PqzPoolDigest(uint256 w0,uint256 w1)`.
///         The pool's other structs join this file with the pool's contract layer. **UNAUDITED.**
struct PqzPoolDigest {
    uint256 w0;
    uint256 w1;
}

/// a digest lane or hash input word `>= q` (PQP-0008: one value, one encoding)
error PoolNotCanonical();
/// a set without the pool hash (`PqzSet.HAS_POOL` false; review X-9)
error PoolUnsupportedSet();

// PQP-0005: the sink, a reserved id no UA equals (no known preimage), the `toUA` of a step-1 transfer
bytes32 constant POOL_SINK = keccak256("scaas.pqz.pool.sink.v1");

/// @notice PQP-0008's packing of a digest's 8 field words: `w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`, `w1` the same
///         for `e4 … e7`; every lane `< PqzSet.Q`, else `PoolNotCanonical()`. **UNAUDITED.**
library PqzPoolDigestLib {
    function pack(uint256[8] memory e) internal pure returns (PqzPoolDigest memory d) {
        for (uint256 i; i < 8; ++i) {
            if (e[i] >= PqzSet.Q) revert PoolNotCanonical();
        }
        d.w0 = e[0] << 192 | e[1] << 128 | e[2] << 64 | e[3];
        d.w1 = e[4] << 192 | e[5] << 128 | e[6] << 64 | e[7];
    }

    function unpack(PqzPoolDigest memory d) internal pure returns (uint256[8] memory e) {
        for (uint256 i; i < 4; ++i) {
            uint256 s = 192 - 64 * i;
            e[i] = uint64(d.w0 >> s);
            e[i + 4] = uint64(d.w1 >> s);
        }
        for (uint256 i; i < 8; ++i) {
            if (e[i] >= PqzSet.Q) revert PoolNotCanonical();
        }
    }

    /// the nullifier set's key: `keccak256(abi.encode(nf))`
    function nfKey(PqzPoolDigest memory nf) internal pure returns (bytes32) {
        return keccak256(abi.encode(nf));
    }
}
