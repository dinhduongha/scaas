// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolPermMds as Mds2048} from "sets/n2048-kmax1024/PqzPoolPermMds.sol";
import {PqzPoolPermP2 as P22048} from "sets/n2048-kmax1024/PqzPoolPermP2.sol";
import {PqzPoolPermMds as Mds2304} from "sets/n2304-kmax4096/PqzPoolPermMds.sol";
import {PqzPoolPermP2 as P22304} from "sets/n2304-kmax4096/PqzPoolPermP2.sol";

/// @notice One pool hash the token computes in Solidity (final L0 + L1 review C-2; PQP-0053): a one-permutation sponge,
/// the label H_6(pi; n) or the association leaf H_5(label), over the set's generated permutation. UNAUDITED,
/// measurement only. The capacity (tag, length, IV + pi) is an argument: pi's read is the entry's work, done for the
/// statement whether or not a hash follows.
abstract contract HashCost {
    function _permute(uint256[16] memory s) internal pure virtual;

    /// the meter's own cost (re-review Y-4: deducted from each hash figure, as BoundsTree's from its intervals)
    function meter() external view returns (uint256 g) {
        g = gasleft();
        g -= gasleft();
    }

    /// the digest as PQP-0008's two words, and the gas from before the state's allocation to after the packing; a word
    /// >= q is refused by the permutation. `m` holds the message, its missing words 0 (the length is in the capacity)
    function hash(uint256[8] calldata cap, uint256[8] calldata m)
        external
        view
        returns (uint256 g, uint256 w0, uint256 w1)
    {
        g = gasleft();
        uint256[16] memory s;
        for (uint256 i; i < 8; ++i) {
            s[i] = m[i];
            s[8 + i] = cap[i];
        }
        _permute(s);
        for (uint256 i; i < 4; ++i) {
            w0 = (w0 << 64) | s[i];
            w1 = (w1 << 64) | s[4 + i];
        }
        g -= gasleft();
    }
}

contract HashMds2048 is HashCost {
    function _permute(uint256[16] memory s) internal pure override {
        Mds2048.permute(s);
    }
}

contract HashP22048 is HashCost {
    function _permute(uint256[16] memory s) internal pure override {
        P22048.permute(s);
    }
}

contract HashMds2304 is HashCost {
    function _permute(uint256[16] memory s) internal pure override {
        Mds2304.permute(s);
    }
}

contract HashP22304 is HashCost {
    function _permute(uint256[16] memory s) internal pure override {
        P22304.permute(s);
    }
}
