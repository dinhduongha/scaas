// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";
import {PqzSafety} from "../PqzSafety.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolDigest, PqzPoolDigestLib, PoolUnsupportedSet, IPqzPoolHash} from "./PqzPoolTypes.sol";

/// @notice PQP-0007's frontier tree over `PqzPoolStore.Tree`: the lazy insert (one frontier entry per insert, the
///         entries at the set bits of the index read and no other), on two paths with one storage: op 13's `APPEND`
///         (PQP-0054) on a `PRECOMPILE` token, the Solidity hash library otherwise (at the address `hash` the caller passes:
///         `IPqzPoolHash`, controller call T11-1), chosen by the caller for the tree's life and never changed inside a call. Capacity (`TreeFull()`), the ring of the last 30 roots, the empty
///         subtrees `z_h` (generated code constants per set and matrix). The association tree's updates (PQP-0037, PQP-0009)
///         use op 13's `PATH` mode or the same 32 compressions by the library: the stored-node write (`pathWrite`) and the
///         frontier exclusion with its repair (`excludeFrontier`). Internal functions only. **UNAUDITED.**
library PqzPoolTree {
    /// no free slot: `nextIndex + reservedLeaves = 2^32`
    error TreeFull();
    /// op 13's call failed, or its answer is not the call position's length (a refusal's zero word among them)
    error PoolMerkleHashFailed();
    /// the frontier exclusion's `path` is not 32 siblings, or does not reproduce the stored root (PQP-0037)
    error PoolPathMismatch();

    uint256 internal constant DEPTH = 32;
    uint256 internal constant CAPACITY = 1 << 32;
    uint256 internal constant RING = 30;
    uint8 internal constant OP_MERKLE_HASH = 13;

    /// the empty root `z_32` into the ring (at creation)
    function init(PqzPoolStore.Tree storage t, uint8 matrix) internal {
        if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
        _push(t, zero(matrix, DEPTH), false);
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
    function insertReserved(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint8 matrix, bool op, address hash)
        internal
        returns (uint256)
    {
        t.reservedLeaves -= 1;
        return insert(t, leaf, matrix, op, hash);
    }

    /// the insert at `n = nextIndex` into a free slot: `TreeFull()` first, the leaf canonical, then the 32 hashes (op 13
    /// or the library), `frontier[t]` at the lowest zero bit `t` of `n` (none at `2^32 − 1`), the root into the ring,
    /// the leaf, the counter; returns `n`
    function insert(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint8 matrix, bool op, address hash)
        internal
        returns (uint256 n)
    {
        n = append(t, leaf, matrix, op, hash);
        t.leaves[n] = leaf;
    }

    /// `insert` without the leaf's slot: the association frontier keeps no leaves (PQP-0009: they derive from the deposit
    /// records)
    function append(PqzPoolStore.Tree storage t, PqzPoolDigest memory leaf, uint8 matrix, bool op, address hash)
        internal
        returns (uint256 n)
    {
        requireFree(t);
        n = t.nextIndex;
        uint256[8] memory e = PqzPoolDigestLib.unpack(leaf); // PoolNotCanonical() before any call
        (PqzPoolDigest memory r, PqzPoolDigest memory node) =
            op ? _appendOp(t, leaf, n, matrix) : _appendSol(t, e, n, matrix, hash);
        if (n != CAPACITY - 1) t.frontier[lowestZero(n)] = node;
        _push(t, r, false);
        t.nextIndex = uint64(n + 1);
    }

    /// PQP-0009's one read rule of the stored-node tree: the node at level `h`, index `i`, or `z_h` where unwritten
    function nodeAt(
        mapping(uint256 => mapping(uint256 => PqzPoolDigest)) storage nodes,
        uint8 matrix,
        uint256 h,
        uint256 i
    ) internal view returns (PqzPoolDigest memory d) {
        d = nodes[h][i];
        if (d.w0 == 0 && d.w1 == 0) d = zero(matrix, h);
    }

    /// The stored-node write (PQP-0007's `PATH` table, rows 1 and 2): `leaf` at index `j`, its 32 siblings read by
    /// `nodeAt` (no argument carries one), one `PATH` (op 13 where `op`, else the library at `hash`), then the leaf at
    /// level 0 and the 32 returned nodes at levels 1 to 32, the root into the ring (`restart`: the ring restarted from it,
    /// the exclusion's new window, PQP-0037)
    function pathWrite(
        PqzPoolStore.Tree storage t,
        mapping(uint256 => mapping(uint256 => PqzPoolDigest)) storage nodes,
        uint256 j,
        PqzPoolDigest memory leaf,
        uint8 matrix,
        bool op,
        address hash,
        bool restart
    ) internal {
        PqzPoolDigest[] memory sib = new PqzPoolDigest[](DEPTH);
        for (uint256 i; i < DEPTH; ++i) {
            sib[i] = nodeAt(nodes, matrix, i, (j >> i) ^ 1);
        }
        bytes memory out = _path(j, leaf, sib, matrix, op, hash);
        nodes[0][j] = leaf;
        for (uint256 i; i < DEPTH; ++i) {
            nodes[i + 1][j >> (i + 1)] = _node(out, i);
        }
        _push(t, _node(out, DEPTH - 1), restart);
    }

    /// The frontier exclusion (PQP-0037, PQP-0007's `PATH` table, row 3) of the leaf `leaf` at `j`: `path` canonical and
    /// 32 siblings (`PoolPathMismatch()`); the first `PATH` from `leaf`, its last node the stored root, else
    /// `PoolPathMismatch()` before any write; the second from `0^8` with the same siblings; the repair at
    /// `h = ⌊log2(N XOR j)⌋` (`N = nextIndex`, 33 bits): `frontier[0] = 0^8` at 0, `frontier[h] = PATH[h − 1]` from 1 to 31,
    /// none at 32; the ring restarted from `PATH[31]`
    function excludeFrontier(
        PqzPoolStore.Tree storage t,
        uint256 j,
        PqzPoolDigest memory leaf,
        PqzPoolDigest[] calldata path,
        uint8 matrix,
        bool op,
        address hash
    ) internal {
        PqzPoolDigest[] memory sib = new PqzPoolDigest[](path.length);
        for (uint256 i; i < path.length; ++i) {
            sib[i] = path[i];
            PqzPoolDigestLib.unpack(sib[i]); // PoolNotCanonical()
        }
        if (path.length != DEPTH) revert PoolPathMismatch();
        bytes memory out = _path(j, leaf, sib, matrix, op, hash);
        PqzPoolDigest memory r = root(t);
        PqzPoolDigest memory got = _node(out, DEPTH - 1);
        if (got.w0 != r.w0 || got.w1 != r.w1) revert PoolPathMismatch();
        PqzPoolDigest memory z;
        out = _path(j, z, sib, matrix, op, hash);
        uint256 h;
        for (uint256 x = uint256(t.nextIndex) ^ j; x > 1; x >>= 1) {
            ++h;
        }
        if (h == 0) t.frontier[0] = z;
        else if (h < DEPTH) t.frontier[h] = _node(out, h - 1);
        _push(t, _node(out, DEPTH - 1), true);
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

    /// the empty subtree `z_h` of `matrix` (0 Cauchy MDS, 1 Poseidon2): `PqzPoolStore.zero`
    function zero(uint8 matrix, uint256 h) internal pure returns (PqzPoolDigest memory) {
        return PqzPoolStore.zero(matrix, h);
    }

    /// the lowest zero bit of `n < 2^32 − 1`
    function lowestZero(uint256 n) internal pure returns (uint256 b) {
        while ((n >> b) & 1 == 1) {
            ++b;
        }
    }

    /// the root into the ring; `restart`: the ring holds it alone (every earlier root void, PQP-0037's window)
    function _push(PqzPoolStore.Tree storage t, PqzPoolDigest memory r, bool restart) private {
        if (restart) t.rootCount = 0;
        t.roots[t.rootCount % RING] = r;
        t.rootCount += 1;
    }

    /// `PATH`'s 2,048 bytes (the nodes at levels 1 to 32) of `leaf` at `j` over `sib`, every digest canonical first
    /// (`PoolNotCanonical()`): op 13 (`u8(13) ‖ u8(matrix) ‖ u8(1) ‖ 25 zero bytes ‖ be4(j)`, the leaf, the siblings;
    /// exactly 2,048 bytes back, else `PoolMerkleHashFailed()`), or the library's 32 compressions in the same layout
    function _path(
        uint256 j,
        PqzPoolDigest memory leaf,
        PqzPoolDigest[] memory sib,
        uint8 matrix,
        bool op,
        address hash
    ) private view returns (bytes memory out) {
        uint256[8] memory cur = PqzPoolDigestLib.unpack(leaf);
        if (op) {
            for (uint256 i; i < DEPTH; ++i) {
                PqzPoolDigestLib.unpack(sib[i]); // the library's path checks each as it reads it
            }
            bytes memory input = new bytes(96 + 64 * DEPTH);
            uint256 head = (uint256(OP_MERKLE_HASH) << 248) | (uint256(matrix) << 240) | (uint256(1) << 232) | j;
            (uint256 l0, uint256 l1) = (leaf.w0, leaf.w1);
            assembly ("memory-safe") {
                mstore(add(input, 32), head)
                mstore(add(input, 64), l0)
                mstore(add(input, 96), l1)
            }
            for (uint256 i; i < DEPTH; ++i) {
                (uint256 a, uint256 b) = (sib[i].w0, sib[i].w1);
                assembly ("memory-safe") {
                    let p := add(input, add(128, mul(64, i)))
                    mstore(p, a)
                    mstore(add(p, 32), b)
                }
            }
            bool ok;
            (ok, out) = PqzSafety.PQZ.staticcall(input);
            if (!ok || out.length != 64 * DEPTH) revert PoolMerkleHashFailed();
            return out;
        }
        out = new bytes(64 * DEPTH);
        for (uint256 i; i < DEPTH; ++i) {
            uint256[8] memory s = PqzPoolDigestLib.unpack(sib[i]);
            cur = (j >> i) & 1 == 1 ? IPqzPoolHash(hash).compress(s, cur) : IPqzPoolHash(hash).compress(cur, s);
            PqzPoolDigest memory d = PqzPoolDigestLib.pack(cur);
            (uint256 a, uint256 b) = (d.w0, d.w1);
            assembly ("memory-safe") {
                let p := add(out, add(32, mul(64, i)))
                mstore(p, a)
                mstore(add(p, 32), b)
            }
        }
    }

    /// `PATH[i]`, the node at level `i + 1` (bytes `64·i` to `64·i + 63`)
    function _node(bytes memory out, uint256 i) private pure returns (PqzPoolDigest memory d) {
        assembly ("memory-safe") {
            let p := add(out, add(32, mul(64, i)))
            mstore(d, mload(p))
            mstore(add(d, 32), mload(add(p, 32)))
        }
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
    function _appendSol(PqzPoolStore.Tree storage t, uint256[8] memory cur, uint256 n, uint8 matrix, address hash)
        private
        view
        returns (PqzPoolDigest memory, PqzPoolDigest memory node)
    {
        uint256 low = n == CAPACITY - 1 ? DEPTH : lowestZero(n);
        for (uint256 i; i < DEPTH; ++i) {
            if ((n >> i) & 1 == 1) {
                cur = IPqzPoolHash(hash).compress(PqzPoolDigestLib.unpack(t.frontier[i]), cur);
            } else {
                if (i == low) node = PqzPoolDigestLib.pack(cur);
                cur = IPqzPoolHash(hash).compress(cur, PqzPoolDigestLib.unpack(zero(matrix, i)));
            }
        }
        return (PqzPoolDigestLib.pack(cur), node);
    }
}
