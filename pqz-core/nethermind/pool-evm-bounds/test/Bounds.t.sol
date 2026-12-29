// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {BoundsTree, BoundsTreeHarness} from "../src/BoundsTree.sol";
import {HashCost, HashMds2048, HashP22048, HashMds2304, HashP22304} from "../src/HashCost.sol";

/// The Merkle hash plan's Task 12 (PQP-0053, "The codec before L2 exists"; UNAUDITED): the storage the op path leaves
/// against merkle-op.json's recorded scenarios, then the EVM-side figures (target/bounds-<set>.json). The op's answers
/// are replayed by whole-input match (`vm.mockCall` at the op's address, which otherwise holds a STOP: an input found in
/// no row gets no bytes back and fails its length check), never recomputed. Inputs: target/rows-<BOUNDS_SET>.json
/// (bounds.py rows; default n2304-kmax4096).
contract BoundsTest is Test {
    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;
    address[2] internal Z = [address(0x2a00), address(0x2a01)];
    string[2] internal M = ["mds", "p2"];

    string internal set;
    string internal js;
    uint256 internal q;
    uint256 internal n;
    uint256 internal bits;

    function setUp() public {
        set = vm.envOr("BOUNDS_SET", string("n2304-kmax4096"));
        js = vm.readFile(string.concat("target/rows-", set, ".json"));
        q = vm.parseJsonUint(js, ".q");
        n = vm.parseJsonUint(js, ".n");
        bits = vm.parseJsonUint(js, ".bits");
        vm.etch(PQZ, hex"00");
        for (uint256 m; m < 2; ++m) {
            vm.etch(Z[m], vm.parseJsonBytes(js, _k(m, "z")));
        }
        _probeState();
    }

    // ---- helpers ----

    function _k(uint256 m, string memory path) internal view returns (string memory) {
        return string.concat(".", M[m], ".", path);
    }

    function _b(uint256 m, string memory path) internal view returns (bytes memory) {
        return vm.parseJsonBytes(js, _k(m, path));
    }

    function _new(uint256 m) internal returns (BoundsTreeHarness t) {
        t = new BoundsTreeHarness(m, q, n, Z[m]);
    }

    function _d(bytes memory b, uint256 off) internal pure returns (BoundsTree.D memory d) {
        uint256 a;
        uint256 c;
        assembly ("memory-safe") {
            a := mload(add(add(b, 32), off))
            c := mload(add(add(b, 64), off))
        }
        d = BoundsTree.D(a, c);
    }

    function _eq(BoundsTree.D memory x, BoundsTree.D memory y, string memory what) internal pure {
        assertEq(x.w0, y.w0, what);
        assertEq(x.w1, y.w1, what);
    }

    function _idx(bytes memory inp) internal pure returns (uint256) {
        return uint256(bytes32(inp)) & 0xffffffff;
    }

    /// the op's answer for `inp` (the recorded row), observed exactly once
    function _op(bytes memory inp, bytes memory out) internal {
        vm.mockCall(PQZ, inp, out);
        vm.expectCall(PQZ, inp, uint64(1));
    }

    function _z(uint256 m, uint256 h) internal view returns (BoundsTree.D memory) {
        return _d(_b(m, "z"), 64 * h);
    }

    /// a tree at `next` whose frontier holds the entries an APPEND input at `next` carries, its ring at `count`
    function _startAppend(BoundsTreeHarness t, bool assoc, bytes memory inp, uint256 count) internal {
        uint256 idx = _idx(inp);
        t.setTree(assoc, idx, count);
        uint256 p = 96;
        for (uint256 i; i < 32; ++i) {
            if ((idx >> i) & 1 == 1) {
                t.setFrontier(assoc, i, _d(inp, p));
                p += 64;
            }
        }
    }

    function _checkAppend(BoundsTreeHarness t, bytes memory inp, bytes memory out, uint256 count) internal view {
        uint256 idx = _idx(inp);
        (uint256 next_, uint256 count_) = t.tree(false);
        assertEq(next_, idx + 1, "nextIndex");
        assertEq(count_, count + 1, "the ring's count");
        _eq(t.rootAt(false, count % 30), _d(out, 0), "the ring's slot holds the root");
        _eq(t.leafAt(idx), _d(inp, 32), "the leaf stored");
        if (idx != 0xffffffff) {
            uint256 tz;
            while ((idx >> tz) & 1 == 1) {
                ++tz;
            }
            _eq(t.frontierAt(false, tz), _d(out, 64), "the frontier entry at the lowest zero bit");
        }
    }

    function _append(BoundsTreeHarness t, bytes memory inp, bytes memory out) internal returns (uint256 g) {
        (, uint256 c) = t.tree(false);
        _op(inp, out);
        g = t.append(_d(inp, 32));
        _checkAppend(t, inp, out, c);
    }

    // ---- storage against the reference ----

    /// PQP-0007's APPEND: after each replayed insert the leaf, the frontier entry at the lowest zero bit, the ring's slot
    /// and count and nextIndex hold their recorded values; each recorded input consumed once, in order (each input
    /// carries the frontier entries the contract read from its own storage, so a wrong read finds no row)
    function test_append_storage_equals_reference() public {
        for (uint256 m; m < 2; ++m) {
            // the first inserts of an empty tree: the ring holds z_32 from creation
            BoundsTreeHarness t = _new(m);
            t.setTree(false, 0, 1);
            t.setRoot(false, 0, _z(m, 32));
            bytes[] memory ins = vm.parseJsonBytesArray(js, _k(m, "seq.inputs"));
            bytes[] memory outs = vm.parseJsonBytesArray(js, _k(m, "seq.outputs"));
            for (uint256 i; i < ins.length; ++i) {
                assertEq(_idx(ins[i]), i, "the sequence's index");
                _append(t, ins[i], outs[i]);
            }
            // the carry across 2^20 and the last three indices, each from its recorded start
            string[2] memory runs = ["append_carry_10485", "append_terminal_429496729"];
            uint256[2] memory first = [uint256(71), 3];
            for (uint256 r; r < 2; ++r) {
                t = _new(m);
                uint256 len = r == 0 ? 6 : 3;
                for (uint256 i; i < len; ++i) {
                    string memory key = string.concat(runs[r], vm.toString(first[r] + i));
                    bytes memory inp = _b(m, string.concat(key, ".input"));
                    if (i == 0) _startAppend(t, false, inp, 1);
                    _append(t, inp, _b(m, string.concat(key, ".output")));
                }
            }
            // the full tree refuses before any call
            vm.expectRevert(BoundsTree.TreeFull.selector);
            t.append(BoundsTree.D(0, 0));
            // 2^31 - 1: 31 entries read, frontier[31] written for the first time
            t = _new(m);
            bytes memory a31 = _b(m, "append_31.input");
            _startAppend(t, false, a31, 1);
            _append(t, a31, _b(m, "append_31.output"));
        }
    }

    function _pathNodes(BoundsTreeHarness t, uint256 j, bytes memory leaf, bytes memory out) internal view {
        _eq(t.nodeAt(j), _d(leaf, 0), "the level-0 node");
        for (uint256 h = 1; h <= 32; ++h) {
            _eq(t.nodeAt((h << 32) | (j >> h)), _d(out, 64 * (h - 1)), "a stored path node");
        }
    }

    function _paths(bytes memory p) internal pure returns (BoundsTree.D[32] memory path) {
        for (uint256 h; h < 32; ++h) {
            path[h] = _d(p, 64 * h);
        }
    }

    function _startStored(BoundsTreeHarness t, uint256 m, string memory sc) internal {
        t.setTree(true, 0, 1);
        uint256[] memory keys = vm.parseJsonUintArray(js, _k(m, string.concat(sc, ".preKeys")));
        bytes[] memory vals = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".preNodes")));
        for (uint256 i; i < keys.length; ++i) {
            t.setNode(keys[i], _d(vals[i], 0));
        }
    }

    /// a frontier association tree at the scenario's start: next, the frontier entries current at its set bits (the
    /// repaired levels as they were before), the stored root the first exclusion checks, the records' leaves
    function _startFrontier(BoundsTreeHarness t, uint256 m, string memory sc) internal returns (uint256[] memory ex) {
        t.setTree(true, vm.parseJsonUint(js, _k(m, string.concat(sc, ".next"))), 1);
        t.setRoot(true, 0, _d(_b(m, string.concat(sc, ".startRoot")), 0));
        uint256[] memory fk = vm.parseJsonUintArray(js, _k(m, string.concat(sc, ".frontKeys")));
        bytes[] memory fv = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".frontNodes")));
        for (uint256 i; i < fk.length; ++i) {
            t.setFrontier(true, fk[i], _d(fv[i], 0));
        }
        ex = vm.parseJsonUintArray(js, _k(m, string.concat(sc, ".exclude")));
        bytes[] memory lv = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".leaves")));
        for (uint256 i; i < ex.length; ++i) {
            t.setAssocLeaf(ex[i], _d(lv[i], 0));
        }
    }

    function _call(uint256 m, string memory sc, string memory kind, uint256 i)
        internal
        view
        returns (bytes memory inp, bytes memory out)
    {
        string memory p = string.concat(sc, ".", kind, "[", vm.toString(i), "]");
        inp = _b(m, string.concat(p, ".input"));
        out = _b(m, string.concat(p, ".output"));
    }

    /// PQP-0007's PATH uses and PQP-0037's exclusions: the stored-node writes in both orders and the one-call exclusion
    /// (each sibling read from storage: nodeAt), the two-call exclusion over the same siblings (old leaf first, its root
    /// checked against the stored root before the second call) and its frontier repair; every affected slot, the ring,
    /// the epoch and the record against the recorded values, each recorded call consumed once, in order; with one
    /// sibling changed: PoolPathMismatch before the second call and before any write
    function test_path_storage_equals_reference() public {
        string[2] memory deps = ["stored_deposits_ascending", "stored_deposits_descending"];
        string[5] memory fronts = [
            "frontier_exclusion_h0",
            "frontier_exclusion_h16",
            "frontier_exclusion_h31",
            "frontier_exclusion_capacity",
            "frontier_exclusions_consecutive"
        ];
        for (uint256 m; m < 2; ++m) {
            for (uint256 s; s < 2; ++s) {
                BoundsTreeHarness t = _new(m);
                _startStored(t, m, deps[s]);
                for (uint256 i; i < 2; ++i) {
                    (bytes memory inp, bytes memory out) = _call(m, deps[s], "calls", i);
                    uint256 j = _idx(inp);
                    _op(inp, out);
                    t.pathStored(j, _d(inp, 32));
                    _pathNodes(t, j, _slice(inp, 32, 64), out);
                    (, uint256 c) = t.tree(true);
                    assertEq(c, 2 + i, "the ring's count");
                    _eq(t.rootAt(true, 1 + i), _d(out, 64 * 31), "the root pushed");
                }
                _eq(t.rootAt(true, 2), _d(_b(m, string.concat(deps[s], ".root")), 0), "the scenario's root");
            }
            {
                BoundsTreeHarness t = _new(m);
                _startStored(t, m, "stored_exclusion");
                (bytes memory inp, bytes memory out) = _call(m, "stored_exclusion", "calls", 0);
                uint256 j = _idx(inp);
                _eq(_d(inp, 32), BoundsTree.D(0, 0), "the exclusion hashes 0^8");
                _op(inp, out);
                t.exclusion1(j);
                _pathNodes(t, j, new bytes(64), out);
                _eq(t.rootAt(true, 1), _d(_b(m, "stored_exclusion.root"), 0), "the scenario's root");
                (bool ex, uint256 ep, uint256 w) = t.record(j);
                assertTrue(ex, "the record excluded");
                assertEq(ep, 1, "the epoch moved");
                assertEq(w, 1, "the window restarts at the new root");
            }
            for (uint256 s; s < fronts.length; ++s) {
                _frontier(m, fronts[s]);
            }
            _mismatch(m);
        }
    }

    function _frontier(uint256 m, string memory sc) internal {
        BoundsTreeHarness t = _new(m);
        uint256[] memory ex = _startFrontier(t, m, sc);
        uint256[] memory rh = vm.parseJsonUintArray(js, _k(m, string.concat(sc, ".repairH")));
        bytes[] memory rn = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".repairNode")));
        bytes[] memory paths = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".paths")));
        for (uint256 k; k < ex.length; ++k) {
            (bytes memory i1, bytes memory o1) = _call(m, sc, "old", k);
            (bytes memory i2, bytes memory o2) = _call(m, sc, "new", k);
            _op(i1, o1);
            _op(i2, o2);
            t.exclusion2(ex[k], _paths(paths[k]));
            if (rh[k] < 32) _eq(t.frontierAt(true, rh[k]), _d(rn[k], 0), "the frontier repair");
            (, uint256 c) = t.tree(true);
            assertEq(c, 2 + k, "the ring's count");
            _eq(t.rootAt(true, (1 + k) % 30), _d(o2, 64 * 31), "the new root");
            (bool x, uint256 ep, uint256 w) = t.record(ex[k]);
            assertTrue(x, "the record excluded");
            assertEq(ep, k + 1, "the epoch");
            assertEq(w, 1 + k, "the window");
        }
        bytes memory root = _b(m, string.concat(sc, ".root"));
        try vm.parseJsonBytes(js, _k(m, string.concat(sc, ".append[0].input"))) returns (bytes memory ai) {
            (, uint256 c) = t.tree(true);
            _op(ai, _b(m, string.concat(sc, ".append[0].output")));
            t.appendAssoc(_d(ai, 32));
            _eq(t.rootAt(true, c % 30), _d(root, 0), "the scenario's root after its append");
        } catch {
            (, uint256 c) = t.tree(true);
            _eq(t.rootAt(true, (c - 1) % 30), _d(root, 0), "the scenario's root");
        }
    }

    /// one sibling changed (still canonical): the first call answers a root other than the stored one
    function _mismatch(uint256 m) internal {
        string memory sc = "frontier_exclusion_h16";
        BoundsTreeHarness t = _new(m);
        uint256[] memory ex = _startFrontier(t, m, sc);
        bytes[] memory paths = vm.parseJsonBytesArray(js, _k(m, string.concat(sc, ".paths")));
        (bytes memory i1,) = _call(m, sc, "old", 0);
        (, bytes memory o2) = _call(m, sc, "new", 0);
        BoundsTree.D[32] memory path = _paths(paths[0]);
        path[3].w1 ^= 1;
        bytes memory bad =
            bytes.concat(_slice(i1, 0, 96 + 64 * 3 + 32), bytes32(path[3].w1), _slice(i1, 96 + 64 * 4, 64 * 28));
        bytes memory bad2 = bytes.concat(_slice(bad, 0, 32), new bytes(64), _slice(bad, 96, 2048));
        vm.mockCall(PQZ, bad, o2);
        vm.mockCall(PQZ, bad2, o2);
        vm.expectCall(PQZ, bad, uint64(1));
        vm.expectCall(PQZ, bad2, uint64(0));
        BoundsTree.D memory before = t.frontierAt(true, 16);
        vm.expectRevert(BoundsTree.PoolPathMismatch.selector);
        t.exclusion2(ex[0], path);
        _eq(t.frontierAt(true, 16), before, "nothing written");
        (, uint256 c) = t.tree(true);
        assertEq(c, 1, "no root pushed");
        (bool x, uint256 ep,) = t.record(ex[0]);
        assertTrue(!x && ep == 0, "no record or epoch change");
    }

    function _slice(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory s) {
        s = new bytes(len);
        for (uint256 i; i < len; ++i) {
            s[i] = b[off + i];
        }
    }

    // ---- the interval ----

    /// the same APPEND behind two calldata sizes: one figure (the interval holds neither the intrinsic gas nor the
    /// calldata), while the transaction's own regular gas grows with its calldata
    function test_interval_excludes_transaction_overhead() public {
        BoundsTreeHarness t = _new(0);
        bytes memory inp = _b(0, "append_31.input");
        _startAppend(t, false, inp, 1);
        vm.mockCall(PQZ, inp, _b(0, "append_31.output"));
        bytes memory cd = abi.encodeCall(BoundsTree.append, (_d(inp, 32)));
        uint256 s = vm.snapshotState();
        (bool ok, bytes memory r1) = address(t).call(cd);
        assertTrue(ok);
        Vm.Gas memory x1 = vm.lastFrameGas();
        vm.revertToState(s);
        (ok, r1) = address(t).call(bytes.concat(cd, new bytes(8192)));
        assertTrue(ok);
        Vm.Gas memory x2 = vm.lastFrameGas();
        vm.revertToState(s);
        (ok, cd) = address(t).call(cd);
        assertEq(abi.decode(cd, (uint256)), abi.decode(r1, (uint256)), "one figure");
        assertGt(x2.gasTotalUsed, x1.gasTotalUsed + 8192 * 4, "the transaction pays its calldata");
        assertEq(x1.gasStateUsed, x2.gasStateUsed, "the same state gas");
        assertLt(_regular(abi.decode(r1, (uint256)), t, x2), x1.gasTotalUsed, "the interval inside the transaction");
    }

    // ---- the codec ----

    /// coefficients packed by an independent accumulator, big-endian, coefficient 0 first
    function _pack(uint256[] memory c) internal view returns (bytes memory p) {
        p = new bytes((c.length * bits) / 8);
        uint256 acc;
        uint256 nb;
        uint256 o;
        for (uint256 k; k < c.length; ++k) {
            acc = (acc << bits) | c[k];
            nb += bits;
            while (nb >= 8) {
                nb -= 8;
                p[o++] = bytes1(uint8(acc >> nb));
            }
            acc &= (1 << nb) - 1;
        }
    }

    function _coeffs(uint256 count, uint256 seed, bool top) internal view returns (uint256[] memory c) {
        c = new uint256[](count);
        for (uint256 k; k < count; ++k) {
            c[k] = top ? q - 1 : uint256(keccak256(abi.encode(seed, k))) % q;
        }
    }

    function _be8(uint256[] memory c) internal pure returns (bytes memory b) {
        for (uint256 k; k < c.length; ++k) {
            b = bytes.concat(b, bytes8(uint64(c[k])));
        }
    }

    /// PQP-0027: the expansion equals an independent be8 encoding, one and two v legs; a field one byte short or long,
    /// and a coefficient equal to q or above it, each refused
    function test_codec_roundtrip() public {
        BoundsTreeHarness t = _new(0);
        uint256[] memory u = _coeffs(n, 1, false);
        uint256[] memory v0 = _coeffs(16, 2, false);
        uint256[] memory v1 = _coeffs(16, 3, false);
        (bytes memory pu, bytes memory pv0, bytes memory pv1) = (_pack(u), _pack(v0), _pack(v1));
        (, bytes memory e1) = t.codec(pu, pv0, "", 1);
        assertEq(e1, bytes.concat(_be8(u), _be8(v0)), "one v leg");
        (, bytes memory e2) = t.codec(pu, pv0, pv1, 2);
        assertEq(e2, bytes.concat(_be8(u), _be8(v0), _be8(v1)), "two v legs");
        vm.expectRevert(BoundsTree.BadPayload.selector);
        t.codec(_slice(pu, 0, pu.length - 1), pv0, "", 1);
        vm.expectRevert(BoundsTree.BadPayload.selector);
        t.codec(bytes.concat(pu, hex"00"), pv0, "", 1);
        vm.expectRevert(BoundsTree.BadPayload.selector);
        t.codec(pu, pv0, _slice(pv1, 0, pv1.length - 1), 2);
        uint256[2] memory bad = [q, q + 1];
        for (uint256 i; i < 2; ++i) {
            uint256[] memory w = _coeffs(n, 1, false);
            w[n / 2] = bad[i];
            vm.expectRevert(BoundsTree.PoolNotCanonical.selector);
            t.codec(_pack(w), pv0, "", 1);
            uint256[] memory x = _coeffs(16, 3, false);
            x[15] = bad[i];
            vm.expectRevert(BoundsTree.PoolNotCanonical.selector);
            t.codec(pu, pv0, _pack(x), 2);
        }
    }

    /// the set's hash over matrix `m` (final review C-2)
    function _hash(uint256 m) internal returns (HashCost) {
        if (n == 2048) return m == 0 ? HashCost(new HashMds2048()) : HashCost(new HashP22048());
        require(n == 2304, "a set with figures");
        return m == 0 ? HashCost(new HashMds2304()) : HashCost(new HashP22304());
    }

    function _words8(uint256 m, string memory path) internal view returns (uint256[8] memory a) {
        uint256[] memory v = vm.parseJsonUintArray(js, _k(m, path));
        require(v.length == 8, "8 words");
        for (uint256 i; i < 8; ++i) {
            a[i] = v[i];
        }
    }

    string[2] internal HASHES = ["h5", "h6"];

    /// the measured hash is the token's: the generator's H_5 and H_6 rows; a capacity word q is refused (the control)
    function test_hash_equals_vectors() public {
        for (uint256 m; m < 2; ++m) {
            HashCost h = _hash(m);
            for (uint256 k; k < 2; ++k) {
                uint256[8] memory cap = _words8(m, string.concat(HASHES[k], ".capacity"));
                uint256[8] memory inp = _words8(m, string.concat(HASHES[k], ".input"));
                (, uint256 w0, uint256 w1) = h.hash(cap, inp);
                BoundsTree.D memory want = _d(_b(m, string.concat(HASHES[k], ".output")), 0);
                _eq(BoundsTree.D(w0, w1), want, string.concat(M[m], " ", HASHES[k]));
                cap[7] = q;
                vm.expectRevert(abi.encodeWithSignature("NonCanonical()"));
                h.hash(cap, inp);
            }
        }
    }

    /// the larger hash of the two generator rows, less the meter's own cost (re-review Y-4)
    function _hashFig(uint256 m) internal returns (Fig memory f) {
        HashCost h = _hash(m);
        uint256 mc = h.meter();
        for (uint256 k; k < 2; ++k) {
            (uint256 g,,) = h.hash(
                _words8(m, string.concat(HASHES[k], ".capacity")), _words8(m, string.concat(HASHES[k], ".input"))
            );
            if (g - mc > f.measured) f = Fig(g - mc, 0, 0, string.concat(M[m], " ", HASHES[k], "'s generator row"));
        }
    }

    /// a hash figure is its interval less the meter's own cost, as every other figure (re-review Y-4)
    function test_hash_figure_less_meter() public {
        for (uint256 m; m < 2; ++m) {
            HashCost h = _hash(m);
            uint256 raw;
            for (uint256 k; k < 2; ++k) {
                (uint256 g,,) = h.hash(
                    _words8(m, string.concat(HASHES[k], ".capacity")), _words8(m, string.concat(HASHES[k], ".input"))
                );
                raw = _max(raw, g);
            }
            uint256 mc = h.meter();
            assertGt(mc, 0, "the meter costs gas");
            assertEq(_hashFig(m).measured, raw - mc, string.concat(M[m], ": the hash figure less the meter"));
        }
    }

    /// the codec's bound is its whole cost: nothing deducted for the be8 handling it replaces (final review C-3)
    function test_codec_bound_is_gross() public {
        BoundsTreeHarness t = _new(0);
        (Fig memory c1, Fig memory c2) = _codecFigs();
        bytes memory pu = _pack(_coeffs(n, 0, true));
        bytes memory pv = _pack(_coeffs(16, 0, true));
        (uint256 g1,) = t.codec(pu, pv, "", 1);
        assertEq(c1.measured, _regular(g1, t, vm.lastFrameGas()), "one v leg: the whole codec");
        (uint256 g2,) = t.codec(pu, pv, pv, 2);
        assertEq(c2.measured, _regular(g2, t, vm.lastFrameGas()), "two v legs: the whole codec");
    }

    // ---- the figures ----

    uint256 internal meterCost;

    /// regular gas of an interval: less the meter's own cost and the call's state gas where gasleft() carried it
    function _regular(uint256 g, BoundsTreeHarness t, Vm.Gas memory x) internal returns (uint256) {
        if (meterCost == 0) meterCost = t.meter();
        uint256 st = uint256(int256(x.gasStateUsed));
        return g - meterCost - (stateInInterval ? st : 0);
    }

    bool internal stateInInterval;

    struct Fig {
        uint256 measured;
        uint256 allowance;
        uint256 state;
        string worst;
    }

    function _keep(Fig memory f, uint256 g, BoundsTreeHarness t, string memory worst) internal {
        Vm.Gas memory x = vm.lastFrameGas();
        uint256 r = _regular(g, t, x);
        if (r > f.measured) {
            f.measured = r;
            f.state = uint256(int256(x.gasStateUsed));
            f.worst = worst;
        }
    }

    function test_write_bounds() public {
        Fig memory fa;
        Fig memory fs;
        Fig memory fe1;
        Fig memory fe2;
        uint256 zc = 0;
        string[3] memory ap = ["append_seq_0", "append_31", "append_terminal_4294967295"];
        for (uint256 m; m < 2; ++m) {
            for (uint256 a; a < 3; ++a) {
                for (uint256 stale; stale < 2; ++stale) {
                    BoundsTreeHarness t = _new(m);
                    bytes memory inp = _b(m, string.concat(ap[a], ".input"));
                    _startAppend(t, false, inp, 1);
                    if (stale == 1) t.setRoot(false, 1, BoundsTree.D(1, 1));
                    vm.mockCall(PQZ, inp, _b(m, string.concat(ap[a], ".output")));
                    uint256 g = t.append(_d(inp, 32));
                    _keep(
                        fa,
                        g,
                        t,
                        string.concat(M[m], " ", ap[a], stale == 1 ? ", ring slot overwritten" : ", ring slot fresh")
                    );
                }
            }
            zc = _max(zc, _zCost(m));
            for (uint256 stale; stale < 2; ++stale) {
                BoundsTreeHarness t = _new(m);
                _startStored(t, m, "stored_deposits_ascending");
                (bytes memory inp, bytes memory out) = _call(m, "stored_deposits_ascending", "calls", 0);
                uint256 j = _idx(inp);
                if (stale == 1) _fillPath(t, j);
                vm.mockCall(PQZ, inp, out);
                uint256 g = t.pathStored(j, _d(inp, 32));
                _keep(
                    fs,
                    g,
                    t,
                    string.concat(
                        M[m],
                        " stored-deposits-ascending.0",
                        stale == 1 ? ", path slots overwritten" : ", path slots fresh"
                    )
                );
            }
            for (uint256 stale; stale < 2; ++stale) {
                BoundsTreeHarness t = _new(m);
                _startStored(t, m, "stored_exclusion");
                (bytes memory inp, bytes memory out) = _call(m, "stored_exclusion", "calls", 0);
                uint256 j = _idx(inp);
                if (stale == 1) _fillPath(t, j);
                vm.mockCall(PQZ, inp, out);
                uint256 g = t.exclusion1(j);
                _keep(
                    fe1,
                    g,
                    t,
                    string.concat(
                        M[m], " stored-exclusion.0", stale == 1 ? ", path slots overwritten" : ", path slots fresh"
                    )
                );
            }
            string[5] memory fronts = [
                "frontier_exclusion_h0",
                "frontier_exclusion_h16",
                "frontier_exclusion_h31",
                "frontier_exclusion_capacity",
                "frontier_exclusions_consecutive"
            ];
            for (uint256 s; s < 5; ++s) {
                BoundsTreeHarness t = _new(m);
                uint256[] memory ex = _startFrontier(t, m, fronts[s]);
                bytes[] memory paths = vm.parseJsonBytesArray(js, _k(m, string.concat(fronts[s], ".paths")));
                (bytes memory i1, bytes memory o1) = _call(m, fronts[s], "old", 0);
                (bytes memory i2, bytes memory o2) = _call(m, fronts[s], "new", 0);
                vm.mockCall(PQZ, i1, o1);
                vm.mockCall(PQZ, i2, o2);
                uint256 g = t.exclusion2(ex[0], _paths(paths[0]));
                _keep(fe2, g, t, string.concat(M[m], " ", fronts[s], ".0"));
            }
        }
        // the allowance: a sibling the scenario holds stored, read as an empty subtree instead (one in the stored-node
        // write's scenario, three in the exclusion's)
        fs.allowance = zc * vm.parseJsonUintArray(js, _k(0, "stored_deposits_ascending.preKeys")).length;
        fe1.allowance = zc * vm.parseJsonUintArray(js, _k(0, "stored_exclusion.preKeys")).length;
        (Fig memory c1, Fig memory c2) = _codecFigs();
        string memory o = "b";
        o = _fig(o, "append", fa);
        o = _fig(o, "pathStored", fs);
        o = _fig(o, "exclusion1", fe1);
        o = _fig(o, "exclusion2", fe2);
        o = _fig(o, "codec1", c1);
        o = _fig(o, "codec2", c2);
        o = _fig(o, "hashMds", _hashFig(0));
        o = _fig(o, "hashP2", _hashFig(1));
        vm.serializeUint("b", "meterCost", meterCost);
        o = vm.serializeBool("b", "stateInInterval", stateInInterval);
        vm.writeJson(o, string.concat("target/bounds-", set, ".json"));
    }

    function _fig(string memory, string memory key, Fig memory f) internal returns (string memory) {
        string memory k = string.concat("f-", key);
        vm.serializeUint(k, "bound", f.measured + f.allowance);
        vm.serializeUint(k, "measured", f.measured);
        vm.serializeUint(k, "allowance", f.allowance);
        vm.serializeUint(k, "state", f.state);
        string memory x = vm.serializeString(k, "worst", f.worst);
        console2.log(key, f.measured + f.allowance, f.worst);
        return vm.serializeString("b", key, x);
    }

    function _max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    /// the path's 33 slots made non-zero before the write (an overwrite instead of a fresh write)
    function _fillPath(BoundsTreeHarness t, uint256 j) internal {
        for (uint256 h; h <= 32; ++h) {
            t.setNode((h << 32) | (j >> h), BoundsTree.D(1, 1));
        }
    }

    /// what reading z_h from the data contract adds over a stored node, both slots cold, the data account warm
    function _zCost(uint256 m) internal returns (uint256) {
        ZProbe p = new ZProbe(m, q, n, Z[m]);
        return p.delta();
    }

    /// whether gasleft() carries the state gas a fresh SSTORE draws (EIP-8037; fixes `stateInInterval` for _regular)
    function _probeState() internal {
        StateProbe p = new StateProbe();
        uint256 g = p.fresh();
        Vm.Gas memory x = vm.lastFrameGas();
        uint256 st = uint256(int256(x.gasStateUsed));
        assertGt(st, 0, "a fresh SSTORE draws state gas");
        // a fresh SSTORE's regular part is below its state part under EIP-8037: the interval holds the state gas
        // exactly when it exceeds the state gas
        stateInInterval = g > st;
        console2.log("state probe: interval", g, "state", st);
    }

    function _codecFigs() internal returns (Fig memory c1, Fig memory c2) {
        BoundsTreeHarness t = _new(0);
        uint256[] memory u = _coeffs(n, 0, true);
        uint256[] memory v = _coeffs(16, 0, true);
        (bytes memory pu, bytes memory pv) = (_pack(u), _pack(v));
        (bytes memory bu, bytes memory bv) = (_be8(u), _be8(v));
        for (uint256 legs = 1; legs <= 2; ++legs) {
            (uint256 g,) = t.codec(pu, pv, legs == 2 ? pv : bytes(""), legs);
            uint256 gp = _regular(g, t, vm.lastFrameGas());
            uint256 g8 = t.be8Handling(bu, bv, legs == 2 ? bv : bytes(""), legs);
            uint256 gb = _regular(g8, t, vm.lastFrameGas());
            // gross (final review C-3): no item of E holds the be8 handling the codec replaces, so nothing is deducted
            Fig memory f = Fig(
                gp,
                0,
                0,
                string.concat(
                    "every coefficient q - 1, ",
                    vm.toString(legs),
                    " v leg(s); the be8 handling of the same coefficients, not deducted: ",
                    vm.toString(gb)
                )
            );
            if (legs == 1) c1 = f;
            else c2 = f;
        }
    }
}

contract StateProbe {
    uint256 internal a;

    function fresh() external returns (uint256 g) {
        g = gasleft();
        a = 7;
        g -= gasleft();
    }
}

/// z_h from the data contract against a stored node: both read through nodeAt, each on cold slots, the account warm
contract ZProbe is BoundsTree {
    constructor(uint256 m, uint256 q_, uint256 n_, address z) BoundsTree(m, q_, n_, z) {
        nodes[(5 << 32) | 1] = D(1, 1);
    }

    function delta() external view returns (uint256) {
        _nodeAt(4, 7); // warms the data account
        uint256 g = gasleft();
        _nodeAt(3, 9);
        uint256 gz = g - gasleft();
        g = gasleft();
        _nodeAt(5, 1);
        uint256 gs = g - gasleft();
        return gz > gs ? gz - gs : 0;
    }
}
