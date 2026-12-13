// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolPermMds} from "./PqzPoolPermMds.sol";
import {PqzPoolHashCore} from "./PqzPoolHashCore.sol";

/// @notice The pool hash (PQP-0010, PQP-0011) of `hashMatrix` 0 (Cauchy MDS), a linked external library (PQP-0004);
///         `PqzPoolHashP2` has the same ABI. **UNAUDITED.**
library PqzPoolHashMds {
    /// the tree node `C(l, r)`
    function compress(uint256[8] memory l, uint256[8] memory r) external pure returns (uint256[8] memory) {
        return PqzPoolHashCore.compress(l, r, PqzPoolPermMds.Q, PqzPoolPermMds.permute);
    }

    /// `H_tag(dom; m)`, `1 ≤ len(m) ≤ 19`
    function sponge(uint8 tag, uint256[6] memory dom, uint256[] memory m) external pure returns (uint256[8] memory) {
        return PqzPoolHashCore.sponge(tag, dom, m, PqzPoolPermMds.Q, _iv(), PqzPoolPermMds.permute);
    }

    /// `C_tag(x, y; dom)`
    function tcompress(uint8 tag, uint256[8] memory x, uint256[8] memory y, uint256[6] memory dom)
        external
        pure
        returns (uint256[8] memory)
    {
        return PqzPoolHashCore.tcompress(tag, x, y, dom, PqzPoolPermMds.Q, _iv(), PqzPoolPermMds.permute);
    }

    function _iv() private pure returns (uint256[6] memory) {
        return [
            PqzPoolPermMds.IV0,
            PqzPoolPermMds.IV1,
            PqzPoolPermMds.IV2,
            PqzPoolPermMds.IV3,
            PqzPoolPermMds.IV4,
            PqzPoolPermMds.IV5
        ];
    }
}
