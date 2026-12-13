// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";
import {PqzSafety} from "../PqzSafety.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolDigest, PqzPoolDigestLib, PoolUnsupportedSet} from "./PqzPoolTypes.sol";
import {PqzPoolPermMds} from "./PqzPoolPermMds.sol";
import {PqzPoolPermP2} from "./PqzPoolPermP2.sol";
import {PqzPoolHashMds} from "./PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "./PqzPoolHashP2.sol";

/// @notice PQP-0007's frontier tree over `PqzPoolStore.Tree`: the lazy insert (one frontier entry per insert, the
///         entries at the set bits of the index read and no other), on two paths with one storage: op 13's `APPEND`
///         (PQP-0054) on a `PRECOMPILE` token, the Solidity hash library otherwise, chosen by the caller for the tree's
///         life and never changed inside a call. Capacity (`TreeFull()`), the ring of the last 30 roots, the empty
///         subtrees `z_h` (generated code constants per set and matrix). Internal functions only. **UNAUDITED.**
library PqzPoolTree {
    /// no free slot: `nextIndex + reservedLeaves = 2^32`
    error TreeFull();
    /// op 13's call failed, or its answer is not the call position's length (a refusal's zero word among them)
    error PoolMerkleHashFailed();

    uint256 internal constant DEPTH = 32;
    uint256 internal constant CAPACITY = 1 << 32;
    uint256 internal constant RING = 30;
    uint8 internal constant OP_MERKLE_HASH = 13;

    /// the empty root `z_32` into the ring (at creation)
    function init(PqzPoolStore.Tree storage t, uint8 matrix) internal {
        if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
        _push(t, zero(matrix, DEPTH));
    }

    /// a free slot: `nextIndex + reservedLeaves < 2^32`, else `TreeFull()`
    function requireFree(PqzPoolStore.Tree storage t) internal view {
        if (uint256(t.nextIndex) + t.reservedLeaves >= CAPACITY) revert TreeFull();
    }

    /// step 1's reservation of a slot (consumed by its step 2)
    function reserve(PqzPoolStore.Tree storage t) internal {
        requireFree(t);
        t.reservedLeaves += 1;
    }

    /// the insert into a slot step 1 reserved (step 2)
    function insertReserved(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint8 matrix, bool op)
        internal
        returns (uint256)
    {
        t.reservedLeaves -= 1;
        return insert(t, leaf, matrix, op);
    }

    /// the insert at `n = nextIndex` into a free slot: `TreeFull()` first, the leaf canonical, then the 32 hashes (op 13
    /// or the library), `frontier[t]` at the lowest zero bit `t` of `n` (none at `2^32 − 1`), the root into the ring,
    /// the leaf, the counter; returns `n`
    function insert(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint8 matrix, bool op)
        internal
        returns (uint256 n)
    {
        requireFree(t);
        n = t.nextIndex;
        uint256[8] memory e = PqzPoolDigestLib.unpack(leaf); // PoolNotCanonical() before any call
        (PqzPoolDigest memory r, PqzPoolDigest memory node) =
            op ? _appendOp(t, leaf, n, matrix) : _appendSol(t, e, n, matrix);
        if (n != CAPACITY - 1) t.frontier[lowestZero(n)] = node;
        _push(t, r);
        t.leaves[n] = leaf;
        t.nextIndex = uint64(n + 1);
    }

    /// one of the last `min(rootCount, 30)` roots
    function isKnownRoot(PqzPoolStore.Tree storage t, PqzPoolDigest memory r) internal view returns (bool) {
        uint256 c = t.rootCount < RING ? t.rootCount : RING;
        for (uint256 i; i < c; ++i) {
            PqzPoolDigest storage x = t.roots[i];
            if (x.w0 == r.w0 && x.w1 == r.w1) return true;
        }
        return false;
    }

    /// the current root (the last pushed)
    function root(PqzPoolStore.Tree storage t) internal view returns (PqzPoolDigest memory) {
        return t.roots[(t.rootCount - 1) % RING];
    }

    /// the empty subtree `z_h` of `matrix` (0 Cauchy MDS, 1 Poseidon2)
    function zero(uint8 matrix, uint256 h) internal pure returns (PqzPoolDigest memory d) {
        bytes memory z = matrix == 0 ? PqzPoolPermMds.Z : PqzPoolPermP2.Z;
        require(h <= DEPTH && z.length == (DEPTH + 1) * 64);
        assembly ("memory-safe") {
            let p := add(add(z, 32), mul(h, 64))
            mstore(d, mload(p))
            mstore(add(d, 32), mload(add(p, 32)))
        }
    }

    /// the lowest zero bit of `n < 2^32 − 1`
    function lowestZero(uint256 n) internal pure returns (uint256 b) {
        while ((n >> b) & 1 == 1) {
            ++b;
        }
    }

    function _push(PqzPoolStore.Tree storage t, PqzPoolDigest memory r) private {
        t.roots[t.rootCount % RING] = r;
        t.rootCount += 1;
    }

    /// op 13 `APPEND`: `u8(13) ‖ u8(matrix) ‖ u8(0) ‖ 25 zero bytes ‖ be4(n)`, the leaf, the stored frontier node at
    /// each set bit of `n` in ascending order; the answer exactly 128 bytes (64 at `n = 2^32 − 1`): the root, the node
    function _appendOp(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint256 n, uint8 matrix)
        private
        view
        returns (PqzPoolDigest memory r, PqzPoolDigest memory node)
    {
        uint256 k;
        for (uint256 x = n; x != 0; x >>= 1) {
            k += x & 1;
        }
        bytes memory input = new bytes(96 + 64 * k);
        uint256 head = (uint256(OP_MERKLE_HASH) << 248) | (uint256(matrix) << 240) | n;
        (uint256 l0, uint256 l1) = (leaf.w0, leaf.w1);
        assembly ("memory-safe") {
            mstore(add(input, 32), head)
            mstore(add(input, 64), l0)
            mstore(add(input, 96), l1)
        }
        uint256 o = 128;
        for (uint256 i; i < DEPTH; ++i) {
            if ((n >> i) & 1 == 1) {
                (uint256 a, uint256 b) = (t.frontier[i].w0, t.frontier[i].w1);
                assembly ("memory-safe") {
                    mstore(add(input, o), a)
                    mstore(add(input, add(o, 32)), b)
                }
                o += 64;
            }
        }
        (bool ok, bytes memory ans) = PqzSafety.PQZ.staticcall(input);
        uint256 want = n == CAPACITY - 1 ? 64 : 128;
        if (!ok || ans.length != want) revert PoolMerkleHashFailed();
        assembly ("memory-safe") {
            mstore(r, mload(add(ans, 32)))
            mstore(add(r, 32), mload(add(ans, 64)))
        }
        if (want == 128) {
            assembly ("memory-safe") {
                mstore(node, mload(add(ans, 96)))
                mstore(add(node, 32), mload(add(ans, 128)))
            }
        }
    }

    /// the same 32 compressions by the library: `cur = C(frontier[i], cur)` at a set bit, `C(cur, z_i)` at a zero bit;
    /// the node is `cur` before the step at the lowest zero bit
    function _appendSol(PqzPoolStore.Tree storage t, uint256[8] memory cur, uint256 n, uint8 matrix)
        private
        view
        returns (PqzPoolDigest memory, PqzPoolDigest memory node)
    {
        uint256 low = n == CAPACITY - 1 ? DEPTH : lowestZero(n);
        for (uint256 i; i < DEPTH; ++i) {
            if ((n >> i) & 1 == 1) {
                cur = _compress(matrix, PqzPoolDigestLib.unpack(t.frontier[i]), cur);
            } else {
                if (i == low) node = PqzPoolDigestLib.pack(cur);
                cur = _compress(matrix, cur, PqzPoolDigestLib.unpack(zero(matrix, i)));
            }
        }
        return (PqzPoolDigestLib.pack(cur), node);
    }

    function _compress(uint8 matrix, uint256[8] memory l, uint256[8] memory r)
        private
        pure
        returns (uint256[8] memory)
    {
        return matrix == 0 ? PqzPoolHashMds.compress(l, r) : PqzPoolHashP2.compress(l, r);
    }
}
