// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @notice The subject of the EVM-side bounds before L2 (PQP-0053, "The codec before L2 exists"; the Merkle hash plan's
/// Task 12). UNAUDITED, measurement only: not imported by smartcontracts/evm/src, and L2 does not build on it. The
/// contract layer's own storage and order of checks for the op path of a pool tree (PQP-0007, PQP-0008, PQP-0009,
/// PQP-0037) and the packed wire codec (PQP-0027): an `APPEND`, the three `PATH` uses of the contract spec's table of
/// tree writes, the codec and the be8 handling it replaces. Each entry returns the gas between its first and its last
/// `gasleft()` read (the interval: from before the first check, storage read or allocation to after the last write), so
/// neither the transaction's intrinsic gas nor its calldata enters a figure; op 13 itself is the stand-in at its address.
contract BoundsTree {
    struct D {
        uint256 w0;
        uint256 w1;
    }

    /// one depth-32 tree: next index, the root ring's count, the frontier (current at the set bits of `next` only,
    /// PQP-0007) and the ring of the last 30 roots
    struct Tree {
        uint256 next;
        uint256 count;
        D[32] frontier;
        D[30] roots;
    }

    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;
    uint256 internal constant OP = 13;
    uint256 internal constant APPEND = 0;
    uint256 internal constant PATH = 1;
    uint256 internal constant RING = 30;
    uint256 internal constant V = 16;

    error TreeFull();
    error PoolNotCanonical();
    error PoolMerkleHashFailed();
    error PoolPathMismatch();
    error BadPayload();

    uint256 internal immutable matrix;
    uint256 internal immutable q;
    uint256 internal immutable bits;
    uint256 internal immutable n;
    /// the empty subtrees z_0 .. z_32, 64 bytes each, as a data contract's code (L2 holds code constants)
    address internal immutable zeros;

    Tree internal note;
    mapping(uint256 => D) internal leaves;
    Tree internal assoc;
    /// the stored-node association tree (poolAssocStep() = 2): key h << 32 | i, level 0 the leaf
    mapping(uint256 => D) internal nodes;
    /// a deposit record's association leaf H_5(label) (poolAssocStep() = 1 keeps no leaves)
    mapping(uint256 => D) internal assocLeaf;
    mapping(uint256 => bool) internal excluded;
    uint256 internal assocEpoch;
    uint256 internal windowStart;

    constructor(uint256 matrix_, uint256 q_, uint256 n_, address zeros_) {
        matrix = matrix_;
        q = q_;
        bits = _bitLength(q_ - 1);
        n = n_;
        zeros = zeros_;
        // no bit of a packed field belongs to no coefficient at these sets (PQP-0027), so none is checked
        require((n_ * bits) % 8 == 0 && (V * bits) % 8 == 0, "unused bits");
    }

    // ---- the measured entries ----

    /// an empty interval: the meter's own cost
    function meter() external view returns (uint256 g) {
        g = gasleft();
        g -= gasleft();
    }

    /// the note tree's insert by op 13 `APPEND`: the leaf stored, its lanes, the one frontier entry, the root
    function append(D calldata leaf) external returns (uint256 g) {
        g = gasleft();
        uint256 idx = _append(note, leaf.w0, leaf.w1);
        leaves[idx] = D(leaf.w0, leaf.w1);
        g -= gasleft();
    }

    /// an association frontier insert (poolAssocStep() = 1): the same op path, no leaf stored
    function appendAssoc(D calldata leaf) external returns (uint256 g) {
        g = gasleft();
        _append(assoc, leaf.w0, leaf.w1);
        g -= gasleft();
    }

    /// the stored-node association write (poolAssocStep() = 2): every sibling read from storage, the leaf and the 32
    /// returned nodes stored, the root pushed
    function pathStored(uint256 j, D calldata leaf) external returns (uint256 g) {
        g = gasleft();
        _pathStored(j, leaf.w0, leaf.w1);
        g -= gasleft();
    }

    /// the exclusion where poolAssocStep() = 2: `0^8` at the record's index, one call, then the epoch and the record
    function exclusion1(uint256 j) external returns (uint256 g) {
        g = gasleft();
        _pathStored(j, 0, 0);
        assocEpoch += 1;
        windowStart = assoc.count - 1;
        excluded[j] = true;
        g -= gasleft();
    }

    /// the exclusion where poolAssocStep() = 1 (PQP-0037): the record's leaf, then `0^8`, over the same 32 siblings of
    /// `path`; the first call's root must be the stored root before anything is written; the frontier repair
    function exclusion2(uint256 j, D[32] calldata path) external returns (uint256 g) {
        g = gasleft();
        (bytes memory inp, uint256 c) = _oldPath(j, path);
        assembly ("memory-safe") {
            mstore(add(inp, 64), 0)
            mstore(add(inp, 96), 0)
        }
        _repair(_call(inp, 2048), j, c);
        g -= gasleft();
    }

    /// the packed wire codec (PQP-0027): each field's length, every coefficient < q, the expansion to be8 words (the
    /// statement's bytes); `legs` v fields (1, or 2 with the auditor copy)
    function codec(bytes calldata u, bytes calldata v0, bytes calldata v1, uint256 legs)
        external
        view
        returns (uint256 g, bytes memory be8)
    {
        g = gasleft();
        be8 = new bytes((n + V * legs) * 8 + 32);
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(be8, 32)
        }
        dst = _expand(u, n, dst);
        dst = _expand(v0, V, dst);
        if (legs == 2) _expand(v1, V, dst);
        assembly ("memory-safe") {
            mstore(be8, sub(mload(be8), 32))
        }
        g -= gasleft();
    }

    /// the be8 handling the codec replaces, over the same coefficients: each field's length, every 64-bit lane < q, the
    /// copy into the statement's bytes
    function be8Handling(bytes calldata u, bytes calldata v0, bytes calldata v1, uint256 legs)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        bytes memory be8 = new bytes((n + V * legs) * 8);
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(be8, 32)
        }
        dst = _lanes8(u, n, dst);
        dst = _lanes8(v0, V, dst);
        if (legs == 2) _lanes8(v1, V, dst);
        g -= gasleft();
    }

    // ---- the operations ----

    /// the first call of the two-call exclusion: the record's leaf over the argument's siblings (each checked
    /// canonical), its root against the stored root before anything is written; the input, kept for the second call
    function _oldPath(uint256 j, D[32] calldata path) internal view returns (bytes memory inp, uint256 c) {
        if (j >> 32 != 0) revert TreeFull();
        D storage lf = assocLeaf[j];
        uint256 a = lf.w0;
        uint256 b = lf.w1;
        inp = new bytes(2144);
        uint256 hdr = (OP << 248) | (matrix << 240) | (PATH << 232) | j;
        assembly ("memory-safe") {
            mstore(add(inp, 32), hdr)
            mstore(add(inp, 64), a)
            mstore(add(inp, 96), b)
        }
        for (uint256 h; h < 32; ++h) {
            uint256 sa = path[h].w0;
            uint256 sb = path[h].w1;
            _lanes(sa);
            _lanes(sb);
            assembly ("memory-safe") {
                let p := add(inp, add(128, shl(6, h)))
                mstore(p, sa)
                mstore(add(p, 32), sb)
            }
        }
        bytes memory o1 = _call(inp, 2048);
        c = assoc.count;
        D storage r = assoc.roots[(c - 1) % RING];
        (uint256 ra, uint256 rb) = _at(o1, 31);
        if (ra != r.w0 || rb != r.w1) revert PoolPathMismatch();
    }

    /// PQP-0037's frontier repair from the second call's path (h = the highest bit where N and j differ; N up to 2^32,
    /// 33 bits), the new root, the epoch, the window and the record
    function _repair(bytes memory o2, uint256 j, uint256 c) internal {
        uint256 top = _bitLength(assoc.next ^ j) - 1;
        if (top == 0) {
            assoc.frontier[0] = D(0, 0);
        } else if (top < 32) {
            (uint256 na, uint256 nb) = _at(o2, top - 1);
            assoc.frontier[top] = D(na, nb);
        }
        (uint256 ra, uint256 rb) = _at(o2, 31);
        _push(assoc, ra, rb);
        assocEpoch += 1;
        windowStart = c;
        excluded[j] = true;
    }

    function _append(Tree storage t, uint256 a, uint256 b) internal returns (uint256 idx) {
        idx = t.next;
        if (idx >> 32 != 0) revert TreeFull();
        _lanes(a);
        _lanes(b);
        uint256 len = 96;
        for (uint256 x = idx; x != 0; x &= x - 1) {
            len += 64;
        }
        bytes memory inp = new bytes(len);
        uint256 hdr = (OP << 248) | (matrix << 240) | (APPEND << 232) | idx;
        assembly ("memory-safe") {
            mstore(add(inp, 32), hdr)
            mstore(add(inp, 64), a)
            mstore(add(inp, 96), b)
        }
        uint256 p = 128;
        for (uint256 i; i < 32; ++i) {
            if ((idx >> i) & 1 == 1) {
                D storage f = t.frontier[i];
                uint256 fa = f.w0;
                uint256 fb = f.w1;
                assembly ("memory-safe") {
                    mstore(add(inp, p), fa)
                    mstore(add(inp, add(p, 32)), fb)
                }
                p += 64;
            }
        }
        bool last = idx == 0xffffffff;
        bytes memory out = _call(inp, last ? 64 : 128);
        if (!last) {
            uint256 tz;
            while ((idx >> tz) & 1 == 1) {
                ++tz;
            }
            (uint256 na, uint256 nb) = _at(out, 1);
            t.frontier[tz] = D(na, nb);
        }
        (uint256 ra, uint256 rb) = _at(out, 0);
        _push(t, ra, rb);
        t.next = idx + 1;
    }

    function _pathStored(uint256 j, uint256 a, uint256 b) internal {
        if (j >> 32 != 0) revert TreeFull();
        _lanes(a);
        _lanes(b);
        bytes memory inp = new bytes(2144);
        uint256 hdr = (OP << 248) | (matrix << 240) | (PATH << 232) | j;
        assembly ("memory-safe") {
            mstore(add(inp, 32), hdr)
            mstore(add(inp, 64), a)
            mstore(add(inp, 96), b)
        }
        for (uint256 h; h < 32; ++h) {
            (uint256 sa, uint256 sb) = _nodeAt(h, (j >> h) ^ 1);
            _lanes(sa);
            _lanes(sb);
            assembly ("memory-safe") {
                let p := add(inp, add(128, shl(6, h)))
                mstore(p, sa)
                mstore(add(p, 32), sb)
            }
        }
        bytes memory out = _call(inp, 2048);
        nodes[j] = D(a, b);
        for (uint256 h = 1; h <= 32; ++h) {
            (uint256 na, uint256 nb) = _at(out, h - 1);
            nodes[(h << 32) | (j >> h)] = D(na, nb);
        }
        (uint256 ra, uint256 rb) = _at(out, 31);
        _push(assoc, ra, rb);
    }

    /// PQP-0009's nodeAt(h, i): the stored node, or the empty subtree z_h where unwritten
    function _nodeAt(uint256 h, uint256 i) internal view returns (uint256 a, uint256 b) {
        D storage s = nodes[(h << 32) | i];
        a = s.w0;
        b = s.w1;
        if (a | b == 0) {
            address z = zeros;
            assembly ("memory-safe") {
                let m := mload(0x40)
                extcodecopy(z, m, shl(6, h), 64)
                a := mload(m)
                b := mload(add(m, 32))
            }
        }
    }

    /// the call: success and exactly `want` bytes, else PoolMerkleHashFailed (a refusal's 32-byte word included)
    function _call(bytes memory inp, uint256 want) internal view returns (bytes memory out) {
        bool ok;
        (ok, out) = PQZ.staticcall(inp);
        if (!ok || out.length != want) revert PoolMerkleHashFailed();
    }

    function _push(Tree storage t, uint256 a, uint256 b) internal {
        uint256 c = t.count;
        t.roots[c % RING] = D(a, b);
        t.count = c + 1;
    }

    /// the k-th 64-byte digest of an answer
    function _at(bytes memory out, uint256 k) internal pure returns (uint256 a, uint256 b) {
        assembly ("memory-safe") {
            let p := add(add(out, 32), shl(6, k))
            a := mload(p)
            b := mload(add(p, 32))
        }
    }

    /// PQP-0008: each of a packed word's four 64-bit lanes < q
    function _lanes(uint256 w) internal view {
        uint256 qq = q;
        if (
            (w >> 192) >= qq || ((w >> 128) & 0xffffffffffffffff) >= qq || ((w >> 64) & 0xffffffffffffffff) >= qq
                || (w & 0xffffffffffffffff) >= qq
        ) revert PoolNotCanonical();
    }

    function _expand(bytes calldata f, uint256 count, uint256 dst) internal view returns (uint256) {
        uint256 bb = bits;
        if (f.length != (count * bb) >> 3) revert BadPayload();
        uint256 qq = q;
        uint256 mask = (1 << bb) - 1;
        uint256 off;
        assembly ("memory-safe") {
            off := f.offset
        }
        uint256 bad;
        assembly ("memory-safe") {
            let end := mul(count, bb)
            for { let bit := 0 } lt(bit, end) { bit := add(bit, bb) } {
                let c := and(shr(sub(sub(256, and(bit, 7)), bb), calldataload(add(off, shr(3, bit)))), mask)
                bad := or(bad, iszero(lt(c, qq)))
                mstore(dst, shl(192, c))
                dst := add(dst, 8)
            }
        }
        if (bad != 0) revert PoolNotCanonical();
        return dst;
    }

    function _lanes8(bytes calldata f, uint256 count, uint256 dst) internal view returns (uint256) {
        if (f.length != count * 8) revert BadPayload();
        uint256 qq = q;
        uint256 off;
        assembly ("memory-safe") {
            off := f.offset
        }
        uint256 bad;
        assembly ("memory-safe") {
            let end := add(off, shl(3, count))
            for { let p := off } lt(p, end) { p := add(p, 8) } {
                bad := or(bad, iszero(lt(shr(192, calldataload(p)), qq)))
            }
        }
        if (bad != 0) revert PoolNotCanonical();
        assembly ("memory-safe") {
            calldatacopy(dst, off, shl(3, count))
        }
        return dst + count * 8;
    }

    function _bitLength(uint256 x) internal pure returns (uint256 r) {
        while (x != 0) {
            x >>= 1;
            ++r;
        }
    }
}

/// The harness's setters and views (setup and checks, outside every interval).
contract BoundsTreeHarness is BoundsTree {
    constructor(uint256 matrix_, uint256 q_, uint256 n_, address zeros_) BoundsTree(matrix_, q_, n_, zeros_) {}

    function _t(bool a) internal view returns (Tree storage) {
        return a ? assoc : note;
    }

    function setTree(bool a, uint256 next_, uint256 count_) external {
        Tree storage t = a ? assoc : note;
        t.next = next_;
        t.count = count_;
    }

    function setFrontier(bool a, uint256 h, D calldata d) external {
        (a ? assoc : note).frontier[h] = d;
    }

    function setRoot(bool a, uint256 k, D calldata d) external {
        (a ? assoc : note).roots[k] = d;
    }

    function setNode(uint256 key, D calldata d) external {
        nodes[key] = d;
    }

    function setAssocLeaf(uint256 j, D calldata d) external {
        assocLeaf[j] = d;
    }

    function tree(bool a) external view returns (uint256 next_, uint256 count_) {
        Tree storage t = _t(a);
        return (t.next, t.count);
    }

    function frontierAt(bool a, uint256 h) external view returns (D memory) {
        return _t(a).frontier[h];
    }

    function rootAt(bool a, uint256 k) external view returns (D memory) {
        return _t(a).roots[k];
    }

    function leafAt(uint256 i) external view returns (D memory) {
        return leaves[i];
    }

    function nodeAt(uint256 key) external view returns (D memory) {
        return nodes[key];
    }

    function record(uint256 j) external view returns (bool excluded_, uint256 epoch, uint256 window) {
        return (excluded[j], assocEpoch, windowStart);
    }
}
