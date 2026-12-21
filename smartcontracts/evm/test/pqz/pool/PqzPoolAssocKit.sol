// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {IPqzPoolHash, PqzPoolDigest, PqzPoolDigestLib} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice pqz-pool L2 Task 18: a depth-32 tree rebuilt from its leaves (PQP-0007, PQP-0037's tests compare every root with
///         it): the populated leaves at their indices, every other leaf `0^8`, each node `C(left, right)` by the matrix's
///         hash library, an unpopulated subtree `z_h`. It shares no update code with `PqzPoolTree` (only the constants
///         `z_h`). UNAUDITED.
abstract contract PqzPoolAssocKit {
    uint256[] internal kIdx;
    PqzPoolDigest[] internal kVal;
    uint8 internal kM;

    function _kitReset(uint8 m) internal {
        delete kIdx;
        delete kVal;
        kM = m;
    }

    /// leaf `i` set to `v` (`0^8` empties it)
    function _kitSet(uint256 i, PqzPoolDigest memory v) internal {
        for (uint256 k; k < kIdx.length; ++k) {
            if (kIdx[k] == i) {
                kVal[k] = v;
                return;
            }
        }
        kIdx.push(i);
        kVal.push(v);
    }

    function _hashOf(uint8 m) internal pure returns (address) {
        return m == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
    }

    /// the node at level `l`, index `i`
    function _sub(uint256 l, uint256 i) internal view returns (uint256[8] memory) {
        uint256 lo = i << l;
        uint256 hi = lo + (uint256(1) << l);
        uint256 at = type(uint256).max;
        for (uint256 k; k < kIdx.length; ++k) {
            if (kIdx[k] >= lo && kIdx[k] < hi && (kVal[k].w0 | kVal[k].w1) != 0) {
                at = k;
                break;
            }
        }
        if (at == type(uint256).max) return PqzPoolDigestLib.unpack(PqzPoolTree.zero(kM, l));
        if (l == 0) return PqzPoolDigestLib.unpack(kVal[at]);
        return IPqzPoolHash(_hashOf(kM)).compress(_sub(l - 1, 2 * i), _sub(l - 1, 2 * i + 1));
    }

    function _kitNode(uint256 l, uint256 i) internal view returns (PqzPoolDigest memory) {
        return PqzPoolDigestLib.pack(_sub(l, i));
    }

    /// the 33 nodes on leaf `j`'s path, level 0 (the leaf) to 32 (the root)
    function _kitPath(uint256 j) internal view returns (PqzPoolDigest[33] memory n) {
        uint256[8] memory cur = _sub(0, j);
        n[0] = PqzPoolDigestLib.pack(cur);
        for (uint256 l; l < 32; ++l) {
            uint256[8] memory s = _sub(l, (j >> l) ^ 1);
            cur = (j >> l) & 1 == 1
                ? IPqzPoolHash(_hashOf(kM)).compress(s, cur)
                : IPqzPoolHash(_hashOf(kM)).compress(cur, s);
            n[l + 1] = PqzPoolDigestLib.pack(cur);
        }
    }

    function _kitRoot() internal view returns (PqzPoolDigest memory) {
        return _kitNode(32, 0);
    }
}
