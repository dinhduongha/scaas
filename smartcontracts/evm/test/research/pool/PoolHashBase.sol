// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";

/// Research spike (PQZ anonymity, measurement only, not a pin, no product code): a depth-32 append-only tree of
/// 8-word digests in storage (frontier + the last 30 roots, as the Privacy Pools tree of the note §4.2), each digest in
/// two slots (256 / bits words in the first, the rest in the second). One hash per PQZ parameter set: each set's
/// generated `PoolHash<TAG>.t.sol` (pool-spike `gen_params.py`) binds these bases to its library and vectors.
abstract contract PoolTreeBase {
    uint256 internal constant DEPTH = 32;
    uint256 internal constant ROOTS = 30;
    uint256 public nextIndex;
    uint256 public rootIndex;
    uint256[2][DEPTH] internal filled;
    uint256[2][ROOTS] internal roots;

    /// PQP-0007: an insert at index 2^32
    error TreeFull();

    /// the empty tree's root z_32 is the ring's first root, so `root()` before any insert is the empty root (F-2)
    constructor() {
        roots[0] = _pack(_zero(DEPTH));
    }

    function _bits() internal pure virtual returns (uint256);
    function _compress(uint256[8] memory l, uint256[8] memory r) internal pure virtual returns (uint256[8] memory);
    function _zero(uint256 height) internal pure virtual returns (uint256[8] memory);
    function _permute(uint256[16] memory s) internal pure virtual;

    function _pack(uint256[8] memory d) internal pure returns (uint256[2] memory p) {
        uint256 b = _bits();
        uint256 w = 256 / b;
        for (uint256 i; i < 8; ++i) {
            p[i / w] |= d[i] << (b * (i % w));
        }
    }

    function _unpack(uint256[2] memory p) internal pure returns (uint256[8] memory d) {
        uint256 b = _bits();
        uint256 w = 256 / b;
        uint256 m = (1 << b) - 1;
        for (uint256 i; i < 8; ++i) {
            d[i] = (p[i / w] >> (b * (i % w))) & m;
        }
    }

    /// a leaf word >= q reverts (NonCanonical) in the first compression, which undoes the packed frontier write of
    /// that call: `_pack` only ever keeps words < q < 2^bits (A-3)
    function insert(uint256[8] calldata leaf) external returns (uint256 idx) {
        idx = nextIndex;
        if (idx >> DEPTH != 0) revert TreeFull();
        uint256[8] memory cur = leaf;
        for (uint256 i; i < DEPTH; ++i) {
            if ((idx >> i) & 1 == 0) {
                filled[i] = _pack(cur);
                cur = _compress(cur, _zero(i));
            } else {
                cur = _compress(_unpack(filled[i]), cur);
            }
        }
        nextIndex = idx + 1;
        uint256 r = (rootIndex + 1) % ROOTS;
        rootIndex = r;
        roots[r] = _pack(cur);
    }

    function root() external view returns (uint256[8] memory) {
        return _unpack(roots[rootIndex]);
    }

    /// execution gas of `n` permutations inside one call (the call's own overhead excluded)
    function gasPermute(uint256[16] memory s, uint256 n) external view returns (uint256 g, uint256[16] memory out) {
        g = gasleft();
        for (uint256 i; i < n; ++i) {
            _permute(s);
        }
        g -= gasleft();
        out = s;
    }

    function gasCompress(uint256[8] memory l, uint256[8] memory r) external view returns (uint256 g) {
        g = gasleft();
        _compress(l, r);
        g -= gasleft();
    }
}

abstract contract PoolHashGasBase is Test {
    PoolTreeBase internal h;
    string internal j;

    error NonCanonical();

    function _kat() internal pure virtual returns (string memory);
    function _q() internal pure virtual returns (uint256);
    function _newTree() internal virtual returns (PoolTreeBase);
    function _compress(uint256[8] memory l, uint256[8] memory r) internal pure virtual returns (uint256[8] memory);
    function _zero(uint256 height) internal pure virtual returns (uint256[8] memory);
    function _permute(uint256[16] memory s) internal pure virtual;

    function setUp() public {
        h = _newTree();
        j = vm.readFile(_kat());
    }

    function _arr16(string memory key) internal view returns (uint256[16] memory a) {
        uint256[] memory v = vm.parseJsonUintArray(j, key);
        require(v.length == 16, "length");
        for (uint256 i; i < 16; ++i) {
            a[i] = v[i];
        }
    }

    function _arr8(string memory key) internal view returns (uint256[8] memory a) {
        uint256[] memory v = vm.parseJsonUintArray(j, key);
        require(v.length == 8, "length");
        for (uint256 i; i < 8; ++i) {
            a[i] = v[i];
        }
    }

    /// the sponge on a fixed-length input (rate 8, absorb by addition) from the given capacity (tag, length, IV + domain)
    function spongeOf(uint256[] memory m, uint256[8] memory cap) public pure returns (uint256[16] memory s) {
        uint256 q = _q();
        for (uint256 i; i < 8; ++i) {
            s[8 + i] = cap[i];
        }
        for (uint256 c; c < m.length; c += 8) {
            for (uint256 i; i < 8 && c + i < m.length; ++i) {
                if (m[c + i] >= q) revert NonCanonical();
                s[i] = addmod(s[i], m[c + i], q);
            }
            _permute(s);
        }
    }

    function _rows(string memory key) internal view returns (uint256 n) {
        while (vm.keyExistsJson(j, string.concat(key, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    /// every permutation, compression and tree row of the Rust vectors (pool-spike `pool_kat`), the sponge through
    /// the permutation (rate 8, capacity words 8..16 = the row's capacity: tag, length, IV + domain)
    function test_kat() public view {
        assertEq(vm.parseJsonUint(j, ".q"), _q());
        for (uint256 k; k < 12; ++k) {
            string memory p = string.concat(".permute[", vm.toString(k), "]");
            uint256[16] memory s = _arr16(string.concat(p, ".input"));
            uint256[16] memory want = _arr16(string.concat(p, ".output"));
            _permute(s);
            for (uint256 i; i < 16; ++i) {
                assertEq(s[i], want[i], string.concat("permute ", vm.toString(k)));
            }
        }
        for (uint256 k; k < 4; ++k) {
            string memory p = string.concat(".compress[", vm.toString(k), "]");
            uint256[8] memory o = _compress(_arr8(string.concat(p, ".left")), _arr8(string.concat(p, ".right")));
            uint256[8] memory want = _arr8(string.concat(p, ".output"));
            for (uint256 i; i < 8; ++i) {
                assertEq(o[i], want[i], string.concat("compress ", vm.toString(k)));
            }
        }
        uint256 ns = _rows(".sponge");
        assertGe(ns, 9, "sponge rows");
        for (uint256 k; k < ns; ++k) {
            string memory p = string.concat(".sponge[", vm.toString(k), "]");
            uint256[] memory m = vm.parseJsonUintArray(j, string.concat(p, ".input"));
            uint256[8] memory cap = _arr8(string.concat(p, ".capacity"));
            assertEq(cap[0], vm.parseJsonUint(j, string.concat(p, ".tag")));
            assertEq(cap[1], m.length);
            uint256[16] memory s = spongeOf(m, cap);
            uint256[8] memory want = _arr8(string.concat(p, ".output"));
            for (uint256 i; i < 8; ++i) {
                assertEq(s[i], want[i], string.concat("sponge ", vm.toString(k)));
            }
        }
        // hash review F-1, F-7: the tagged compressions C_tag(x, y; dom) = C(x, y + capacity(tag, 16, dom))
        // Codex ALL-25: exactly the spec's tags 7, 9, 10, 11, 12 (PQP-0011), in that order: a dropped row fails
        uint256 nt = _rows(".tcompress");
        assertEq(nt, 5, "tagged compression rows");
        uint8[5] memory tags = [7, 9, 10, 11, 12];
        for (uint256 k; k < nt; ++k) {
            string memory p = string.concat(".tcompress[", vm.toString(k), "]");
            uint256[8] memory x = _arr8(string.concat(p, ".x"));
            uint256[8] memory y = _arr8(string.concat(p, ".y"));
            uint256[8] memory cap = _arr8(string.concat(p, ".capacity"));
            assertEq(vm.parseJsonUint(j, string.concat(p, ".tag")), tags[k], "tagged compression tag");
            assertEq(cap[0], tags[k]);
            assertEq(cap[1], 16);
            for (uint256 i; i < 8; ++i) {
                assertLt(y[i], _q(), "tcompress y canonical");
                y[i] = addmod(y[i], cap[i], _q());
            }
            uint256[8] memory o = _compress(x, y);
            uint256[8] memory want = _arr8(string.concat(p, ".output"));
            for (uint256 i; i < 8; ++i) {
                assertEq(o[i], want[i], string.concat("tcompress ", vm.toString(k)));
            }
        }
    }

    function _shifted(uint256[8] memory x, uint256[8] memory y, uint256[8] memory cap)
        internal
        pure
        returns (uint256[8] memory)
    {
        uint256[8] memory z;
        for (uint256 i; i < 8; ++i) {
            z[i] = addmod(y[i], cap[i], _q());
        }
        return _compress(x, z);
    }

    function _minus(uint256[8] memory x, uint256[8] memory y) internal pure returns (uint256[8] memory d) {
        for (uint256 i; i < 8; ++i) {
            d[i] = addmod(x[i], _q() - y[i], _q());
        }
    }

    function _eq(uint256[8] memory x, uint256[8] memory y) internal pure returns (bool) {
        return keccak256(abi.encode(x)) == keccak256(abi.encode(y));
    }

    /// Fable re-review R-1, R-2: the LINEAGE nullifier C_10(rho, nk; pi + idx) = C(rho, nk + capacity) recomputed; the
    /// payer's crafted rho = capacityA - capacity does not give nf = a + nk, and rho2 (rho shifted by the index
    /// difference, leaf 6) another nullifier. Positive controls: with the shift on rho's block both attacks work
    function test_lineageNullifier() public view {
        uint256[8] memory nk = _arr8(".lineage.nk");
        uint256[8] memory rho = _arr8(".lineage.rho");
        uint256[8] memory rho2 = _arr8(".lineage.rho2");
        uint256[8] memory cap = _arr8(".lineage.capacity");
        uint256[8] memory cap2 = _arr8(".lineage.capacity2");
        uint256[8] memory capA = _arr8(".lineage.capacityA");
        uint256[] memory m = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            m[i] = nk[i];
        }
        uint256[16] memory s = spongeOf(m, capA);
        uint256[8] memory a = _arr8(".lineage.a");
        for (uint256 i; i < 8; ++i) {
            assertEq(s[i], a[i], "a = H_3(nk)");
        }
        assertTrue(_eq(rho, _minus(capA, cap)), "the crafted rho");
        uint256[8] memory nf = _shifted(rho, nk, cap);
        uint256[8] memory nf2 = _shifted(rho2, nk, cap2);
        assertTrue(_eq(nf, _arr8(".lineage.nf")), "nf");
        assertTrue(_eq(nf2, _arr8(".lineage.nf2")), "nf2");
        assertTrue(_eq(_minus(_shifted(nk, rho, cap), a), nk), "control: nk from nf - a");
        assertTrue(_eq(_shifted(nk, rho, cap), _shifted(nk, rho2, cap2)), "control: one nullifier");
        assertFalse(_eq(_minus(nf, a), nk), "nk recovered from nf - a");
        assertFalse(_eq(nf, nf2), "two notes share one nullifier");
    }

    /// hash review F-7: the harness's sponge refuses an input word >= q instead of reducing it (q - 1 accepted)
    function test_spongeRefusesNonCanonical() public {
        uint256[8] memory cap;
        uint256[] memory m = new uint256[](3);
        m[2] = _q() - 1;
        this.spongeOf(m, cap);
        m[2] = _q();
        vm.expectRevert(NonCanonical.selector);
        this.spongeOf(m, cap);
        m[2] = _q() + 1;
        vm.expectRevert(NonCanonical.selector);
        this.spongeOf(m, cap);
    }

    /// hash review F-9: the insert at index 2^32 - 1 (the last leaf) lands, the next reverts TreeFull (PQP-0007)
    function test_treeFullAtDepth32() public {
        vm.store(address(h), bytes32(uint256(0)), bytes32(uint256(2 ** 32 - 1)));
        uint256[8] memory leaf = _arr8(".tree.leaves[0]");
        assertEq(h.insert(leaf), 2 ** 32 - 1);
        assertEq(h.nextIndex(), 2 ** 32);
        vm.expectRevert(bytes4(keccak256("TreeFull()")));
        h.insert(leaf);
    }

    /// A-3: a word >= q (q, q + 1, 2^256 - 1) is refused by the permutation and by an insert, so one value never has
    /// two encodings (a nullifier or leaf word x + q); q - 1 in every word is accepted (positive control)
    function test_refusesNonCanonical() public {
        uint256 q = _q();
        uint256[3] memory bad = [q, q + 1, type(uint256).max];
        uint256[16] memory ok;
        for (uint256 i; i < 16; ++i) {
            ok[i] = q - 1;
        }
        h.gasPermute(ok, 1);
        for (uint256 k; k < 3; ++k) {
            uint256[16] memory s;
            s[k * 7] = bad[k];
            vm.expectRevert(bytes4(keccak256("NonCanonical()")));
            h.gasPermute(s, 1);
            uint256[8] memory leaf;
            leaf[k * 3] = bad[k];
            vm.expectRevert(bytes4(keccak256("NonCanonical()")));
            h.insert(leaf);
        }
        // the packed frontier write of a refused leaf is undone with the call: the tree is unchanged
        assertEq(h.nextIndex(), 0);
        assertEq(h.rootIndex(), 0);
    }

    /// the storage tree's roots after each insert equal the Rust tree's (the empty root first, read through `root()`
    /// before any insert: hash review F-2)
    function test_treeRoots() public {
        uint256[8] memory z = _arr8(".tree.roots[0]");
        uint256[8] memory e = _zero(32);
        uint256[8] memory r0 = h.root();
        for (uint256 i; i < 8; ++i) {
            assertEq(e[i], z[i], "empty root");
            assertEq(r0[i], z[i], "root() before the first insert");
        }
        for (uint256 k; k < 5; ++k) {
            h.insert(_arr8(string.concat(".tree.leaves[", vm.toString(k), "]")));
            uint256[8] memory r = h.root();
            uint256[8] memory want = _arr8(string.concat(".tree.roots[", vm.toString(k + 1), "]"));
            for (uint256 i; i < 8; ++i) {
                assertEq(r[i], want[i], string.concat("root after insert ", vm.toString(k + 1)));
            }
        }
    }

    /// [measured] execution gas per permutation (mean of 10 in one call) and per compression
    function test_gasPermutation() public view {
        (uint256 g1,) = h.gasPermute(_arr16(".permute[4].input"), 1);
        (uint256 g10,) = h.gasPermute(_arr16(".permute[4].input"), 10);
        uint256 gc = h.gasCompress(_arr8(".compress[0].left"), _arr8(".compress[0].right"));
        console2.log("gas: one permutation", g1);
        console2.log("gas: ten permutations", g10);
        console2.log("gas: one compression", gc);
    }

    /// [measured] each insert's whole transaction (isolate = true: intrinsic, calldata, execution; EIP-8037 state gas
    /// is the harness's slots), inserts 1 to 8
    function test_gasInsert() public {
        for (uint256 k; k < 8; ++k) {
            uint256[8] memory leaf = _arr8(string.concat(".tree.leaves[", vm.toString(k % 5), "]"));
            h.insert(leaf);
            console2.log("gas: insert", k + 1, vm.lastCallGas().gasTotalUsed);
        }
    }
}
