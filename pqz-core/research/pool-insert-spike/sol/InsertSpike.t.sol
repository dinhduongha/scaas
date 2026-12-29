// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {PoolTreeBase} from "pool/PoolHashBase.sol";
import {PoolTreeN2304} from "pool/PoolHashN2304.t.sol";
import {PoolTreeN2304P2} from "pool/PoolHashN2304P2.t.sol";
import {Poseidon2QN2304} from "pool/Poseidon2QN2304.sol";

/// Research spike (2026-12-07, measurement only, UNAUDITED): the pool harness's depth-32 append (`insert`, today) beside
///   `insertLazy`      the same Solidity hash, writing only the frontier node a later insert reads (the lowest zero bit)
///   `insertPre`       the batched precompile op (src/main.rs): the contract sends index, leaf and the stored nodes at
///                     the index's set bits, writes the returned root and the node at the lowest zero bit
///   `insertPreEager`  the same op, writing every zero-bit node (today's writes)
/// Storage layout = PoolTreeBase's (no state added): nextIndex 0, rootIndex 1, filled[i][j] 2 + 2i + j, roots[r][j]
/// 66 + 2r + j.
abstract contract InsertSpike is PoolTreeBase {
    /// the PQZ precompile's address (a mock in the test: `vm.mockCall`)
    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;
    /// a placeholder op byte (src/main.rs OP_INSERT)
    uint256 internal constant OP_INSERT = 0x20;

    error OpFailed();
    error NonCanonical();

    function _matrix() internal pure virtual returns (uint256);
    function _q() internal pure virtual returns (uint256);

    function insertLazy(uint256[8] calldata leaf) external returns (uint256 idx) {
        idx = nextIndex;
        if (idx >> DEPTH != 0) revert TreeFull();
        uint256[8] memory cur = leaf;
        bool written;
        for (uint256 i; i < DEPTH; ++i) {
            if ((idx >> i) & 1 == 0) {
                if (!written) {
                    filled[i] = _pack(cur);
                    written = true;
                }
                cur = _compress(cur, _zero(i));
            } else {
                cur = _compress(_unpack(filled[i]), cur);
            }
        }
        _root(idx, _pack(cur));
    }

    function insertPre(uint256[8] calldata leaf) external returns (uint256 idx, uint256[5] memory g) {
        return _pre(leaf, 1);
    }

    function insertPreEager(uint256[8] calldata leaf) external returns (uint256 idx, uint256[5] memory g) {
        return _pre(leaf, 0);
    }

    /// g: gas of [leaf check + pack, input encoding (the frontier reads), the STATICCALL, output decoding + frontier
    /// writes, the root writes] (gasleft deltas: they include any state gas drawn in the segment)
    function _pre(uint256[8] calldata leaf, uint256 lazy) internal returns (uint256 idx, uint256[5] memory g) {
        uint256 g0 = gasleft();
        idx = nextIndex;
        if (idx >> DEPTH != 0) revert TreeFull();
        // the contract's canonical check: `_pack` of a word >= 2^bits would spill into its neighbour, a packed leaf
        // the op cannot tell from an honest one
        uint256 q = _q();
        for (uint256 i; i < 8; ++i) {
            if (leaf[i] >= q) revert NonCanonical();
        }
        uint256[2] memory lp = _pack(leaf);
        g[0] = g0 - gasleft();
        g0 = gasleft();
        uint256 n = 96;
        for (uint256 x = idx; x != 0; x &= x - 1) {
            n += 64;
        }
        bytes memory inp = new bytes(n);
        uint256 hdr = (OP_INSERT << 248) | (_matrix() << 240) | (lazy << 232) | idx;
        assembly ("memory-safe") {
            mstore(add(inp, 32), hdr)
            mstore(add(inp, 64), mload(lp))
            mstore(add(inp, 96), mload(add(lp, 32)))
        }
        uint256 p = 128;
        for (uint256 i; i < DEPTH; ++i) {
            if ((idx >> i) & 1 == 1) {
                uint256 a = filled[i][0];
                uint256 b = filled[i][1];
                assembly ("memory-safe") {
                    mstore(add(inp, p), a)
                    mstore(add(inp, add(p, 32)), b)
                }
                p += 64;
            }
        }
        g[1] = g0 - gasleft();
        g0 = gasleft();
        (bool ok, bytes memory out) = PQZ.staticcall(inp);
        g[2] = g0 - gasleft();
        g0 = gasleft();
        // lazy: root + the lowest-zero-bit node (none at index 2^32 - 1); eager: root + every zero-bit node
        uint256 zeros = DEPTH - (n - 96) / 64;
        uint256 want = lazy == 1 ? (zeros == 0 ? 64 : 128) : 64 + 64 * zeros;
        if (!ok || out.length != want) revert OpFailed();
        p = 96;
        for (uint256 i; i < DEPTH && p < want + 32; ++i) {
            if ((idx >> i) & 1 == 0) {
                uint256 a;
                uint256 b;
                assembly ("memory-safe") {
                    a := mload(add(out, p))
                    b := mload(add(out, add(p, 32)))
                }
                filled[i][0] = a;
                filled[i][1] = b;
                p += 64;
            }
        }
        uint256[2] memory r;
        assembly ("memory-safe") {
            mstore(r, mload(add(out, 32)))
            mstore(add(r, 32), mload(add(out, 64)))
        }
        g[3] = g0 - gasleft();
        g0 = gasleft();
        _root(idx, r);
        g[4] = g0 - gasleft();
    }

    function _root(uint256 idx, uint256[2] memory p) internal {
        nextIndex = idx + 1;
        uint256 r = (rootIndex + 1) % ROOTS;
        rootIndex = r;
        roots[r] = p;
    }
}

contract SpikeN2304 is InsertSpike, PoolTreeN2304 {
    function _matrix() internal pure override returns (uint256) {
        return 0;
    }

    function _q() internal pure override returns (uint256) {
        return Poseidon2QN2304.Q;
    }
}

contract SpikeN2304P2 is InsertSpike, PoolTreeN2304P2 {
    function _matrix() internal pure override returns (uint256) {
        return 1;
    }

    function _q() internal pure override returns (uint256) {
        return Poseidon2QN2304.Q;
    }
}

/// a STATICCALL's own cost, the callee aside (the mock costs nothing inside; identity charges 15 + 3 per word)
contract Probe {
    function call(address a, bytes calldata inp) external view returns (uint256 g, uint256 n) {
        bytes memory m = inp;
        g = gasleft();
        (, bytes memory out) = a.staticcall(m);
        g -= gasleft();
        n = out.length;
    }

    /// the same call twice: the second's gas (the account warm)
    function call2(address a, bytes calldata inp) external view returns (uint256 g) {
        bytes memory m = inp;
        a.staticcall(m);
        g = gasleft();
        a.staticcall(m);
        g -= gasleft();
    }
}

abstract contract InsertSpikeTest is Test {
    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;
    string internal constant NAMES = "today, lazy, pre lazy, pre eager";
    InsertSpike[4] internal t;
    /// per path: the largest regular gas, its index, the largest state gas
    uint256[3][4] internal worst;

    function _new() internal virtual returns (InsertSpike);
    function _vec() internal pure virtual returns (string memory);

    function setUp() public {
        for (uint256 k; k < 4; ++k) {
            t[k] = _new();
        }
    }

    function _w(bytes memory b, uint256 off) internal pure returns (uint256 x) {
        assembly ("memory-safe") {
            x := mload(add(add(b, 32), off))
        }
    }

    /// the length-prefixed field at `off`, and the offset after it
    function _take(bytes memory b, uint256 off) internal pure returns (bytes memory s, uint256 next) {
        uint256 n = _w(b, off) >> 240;
        s = new bytes(n);
        assembly ("memory-safe") {
            mcopy(add(s, 32), add(add(b, 34), off), n)
        }
        next = off + 2 + n;
    }

    function _slot(InsertSpike a, uint256 s) internal view returns (uint256) {
        return uint256(vm.load(address(a), bytes32(s)));
    }

    function _gas(uint256 k, uint256 idx) internal returns (uint256 reg, uint256 st) {
        Vm.Gas memory g = vm.lastCallGas();
        (reg, st) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        if (reg > worst[k][0]) (worst[k][0], worst[k][1]) = (reg, idx);
        if (st > worst[k][2]) worst[k][2] = st;
    }

    function _insert(bytes memory r, bool show) internal {
        uint256[8] memory leaf;
        for (uint256 i; i < 8; ++i) {
            leaf[i] = _w(r, 1 + 8 * i) >> 192;
        }
        (uint256 root0, uint256 root1) = (_w(r, 65), _w(r, 97));
        (bytes memory il, uint256 off) = _take(r, 129);
        bytes memory ol;
        bytes memory ie;
        bytes memory oe;
        (ol, off) = _take(r, off);
        (ie, off) = _take(r, off);
        (oe,) = _take(r, off);
        uint256 idx = t[0].nextIndex();
        uint256[2][4] memory gs;
        uint256[5][2] memory seg;
        t[0].insert(leaf);
        gs[0] = _pair(0, idx);
        t[1].insertLazy(leaf);
        gs[1] = _pair(1, idx);
        vm.mockCall(PQZ, il, ol);
        (, seg[0]) = t[2].insertPre(leaf);
        gs[2] = _pair(2, idx);
        vm.clearMockedCalls();
        vm.mockCall(PQZ, ie, oe);
        (, seg[1]) = t[3].insertPreEager(leaf);
        gs[3] = _pair(3, idx);
        vm.clearMockedCalls();
        for (uint256 k; k < 4; ++k) {
            assertEq(_slot(t[k], 0), idx + 1, "nextIndex");
            uint256 ri = _slot(t[k], 1);
            assertEq(_slot(t[k], 66 + 2 * ri), root0, "root word 0");
            assertEq(_slot(t[k], 67 + 2 * ri), root1, "root word 1");
        }
        uint256 next = idx + 1;
        for (uint256 s = 2; s < 66; ++s) {
            uint256 today = _slot(t[0], s);
            assertEq(_slot(t[3], s), today, "eager frontier = today's");
            assertEq(_slot(t[2], s), _slot(t[1], s), "pre lazy frontier = lazy software");
            if ((next >> ((s - 2) / 2)) & 1 == 1) assertEq(_slot(t[1], s), today, "live frontier = today's");
        }
        if (show) {
            console2.log(
                string.concat(
                    "gas idx ",
                    vm.toString(idx),
                    ": today ",
                    _pr(gs[0]),
                    "; lazy ",
                    _pr(gs[1]),
                    "; pre lazy ",
                    _pr(gs[2]),
                    "; pre eager ",
                    _pr(gs[3])
                )
            );
            console2.log(string.concat("  segments pre lazy ", _seg(seg[0]), "; pre eager ", _seg(seg[1])));
        }
    }

    function _pair(uint256 k, uint256 idx) internal returns (uint256[2] memory p) {
        (p[0], p[1]) = _gas(k, idx);
    }

    function _pr(uint256[2] memory p) internal pure returns (string memory) {
        return string.concat(vm.toString(p[0]), " + state ", vm.toString(p[1]));
    }

    function _seg(uint256[5] memory s) internal pure returns (string memory o) {
        o = vm.toString(s[0]);
        for (uint256 i = 1; i < 5; ++i) {
            o = string.concat(o, "/", vm.toString(s[i]));
        }
    }

    /// every record of the Rust vectors: the four paths give the same root (byte-identical packed slots) and the same
    /// frontier (eager = today's in every slot; the lazy paths equal each other in every slot and today's in every slot
    /// a later insert reads); the empty tree first, the tree full last
    function test_differential() public {
        string memory path = _vec();
        uint256 inserts;
        for (;;) {
            uint256 fmp;
            assembly ("memory-safe") {
                fmp := mload(0x40)
            }
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            bytes memory r = vm.parseBytes(line);
            if (r[0] == "I") {
                uint256 idx = t[0].nextIndex();
                _insert(r, idx < 8 || idx == 999 || idx >= 1000);
                ++inserts;
            } else if (r[0] == "S") {
                uint256 idx = _w(r, 1) >> 192;
                for (uint256 k; k < 4; ++k) {
                    vm.store(address(t[k]), 0, bytes32(idx));
                    for (uint256 s; s < 64; ++s) {
                        vm.store(address(t[k]), bytes32(2 + s), bytes32(_w(r, 9 + 32 * s)));
                    }
                }
                console2.log("state set: next index", idx);
            } else {
                assertEq(uint8(r[0]), uint8(bytes1("F")), "record tag");
                assertEq(t[0].nextIndex(), 2 ** 32);
                uint256[8] memory leaf;
                vm.expectRevert(PoolTreeBase.TreeFull.selector);
                t[0].insert(leaf);
                vm.expectRevert(PoolTreeBase.TreeFull.selector);
                t[1].insertLazy(leaf);
                vm.expectRevert(PoolTreeBase.TreeFull.selector);
                t[2].insertPre(leaf);
                vm.expectRevert(PoolTreeBase.TreeFull.selector);
                t[3].insertPreEager(leaf);
            }
            assembly ("memory-safe") {
                mstore(0x40, fmp)
            }
        }
        assertEq(inserts, 1013, "inserts");
        console2.log(string.concat("worst regular / index / worst state, per path (", NAMES, "):"));
        for (uint256 k; k < 4; ++k) {
            console2.log(worst[k][0], worst[k][1], worst[k][2]);
        }
    }

    /// the mock's STATICCALL against identity's (a warm precompile, 15 + 3 per word inside) on the largest op input
    /// (2,144 B: 32 set bits): mock - (identity - 15 - 3 words) = the cold-account surcharge, nothing inside
    function test_callCost() public {
        Probe pr = new Probe();
        bytes memory inp = new bytes(2144);
        vm.mockCall(PQZ, inp, new bytes(64));
        (uint256 gm, uint256 nm) = pr.call(PQZ, inp);
        (uint256 gi, uint256 ni) = pr.call(address(4), inp);
        assertEq(nm, 64);
        assertEq(ni, 2144);
        console2.log("staticcall of 2,144 B: mock (64 B back)", gm);
        console2.log("staticcall of 2,144 B: identity (2,144 B back), its 15 + 3 x 67 words inside", gi);
        // a cold account whose code is STOP: the cold access alone (no mock), and the same account warmed
        address cold = address(0x5caa0f02);
        vm.etch(cold, hex"00");
        (uint256 gs,) = pr.call(cold, inp);
        console2.log("staticcall of 2,144 B: a cold STOP account (0 B back)", gs);
        console2.log("staticcall of 2,144 B: the same account warm (0 B back)", pr.call2(cold, inp));
        console2.log("staticcall of 2,144 B: the mock warm (64 B back)", pr.call2(PQZ, inp));
    }

    /// a word >= q in the leaf is refused before the call (its packed form would spill into the next word)
    function test_preRefusesNonCanonicalLeaf() public {
        uint256[8] memory leaf;
        leaf[3] = Poseidon2QN2304.Q;
        vm.expectRevert(InsertSpike.NonCanonical.selector);
        t[2].insertPre(leaf);
        leaf[3] = Poseidon2QN2304.Q - 1;
        vm.expectRevert(InsertSpike.OpFailed.selector); // control: past the check (no mock: the call returns nothing)
        t[2].insertPre(leaf);
    }
}

contract InsertSpikeN2304 is InsertSpikeTest {
    function _new() internal override returns (InsertSpike) {
        return new SpikeN2304();
    }

    function _vec() internal pure override returns (string memory) {
        return "target/vectors/n2304-kmax4096-mds.hex";
    }
}

contract InsertSpikeN2304P2 is InsertSpikeTest {
    function _new() internal override returns (InsertSpike) {
        return new SpikeN2304P2();
    }

    function _vec() internal pure override returns (string memory) {
        return "target/vectors/n2304-kmax4096-p2.hex";
    }
}
