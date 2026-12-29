// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolPermP2} from "./PqzPoolPermP2.sol";
import {PqzPoolHashCore} from "./PqzPoolHashCore.sol";

/// @notice The pool hash (PQP-0010, PQP-0011) of `hashMatrix` 1 (Poseidon2), a linked external library (PQP-0004);
///         `PqzPoolHashMds` has the same ABI. **UNAUDITED.**
library PqzPoolHashP2 {
    /// the tree node `C(l, r)`
    function compress(uint256[8] memory l, uint256[8] memory r) external pure returns (uint256[8] memory) {
        return PqzPoolHashCore.compress(l, r, PqzPoolPermP2.Q, PqzPoolPermP2.permute);
    }

    /// `H_tag(dom; m)`, `1 ≤ len(m) ≤ 19`
    function sponge(uint8 tag, uint256[6] memory dom, uint256[] memory m) external pure returns (uint256[8] memory) {
        return PqzPoolHashCore.sponge(tag, dom, m, PqzPoolPermP2.Q, _iv(), PqzPoolPermP2.permute);
    }

    /// `C_tag(x, y; dom)`
    function tcompress(uint8 tag, uint256[8] memory x, uint256[8] memory y, uint256[6] memory dom)
        external
        pure
        returns (uint256[8] memory)
    {
        return PqzPoolHashCore.tcompress(tag, x, y, dom, PqzPoolPermP2.Q, _iv(), PqzPoolPermP2.permute);
    }

    function _iv() private pure returns (uint256[6] memory) {
        return [
            PqzPoolPermP2.IV0,
            PqzPoolPermP2.IV1,
            PqzPoolPermP2.IV2,
            PqzPoolPermP2.IV3,
            PqzPoolPermP2.IV4,
            PqzPoolPermP2.IV5
        ];
    }
}
