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
        for (uint256 k; k < 4; ++k) {
            string memory p = string.concat(".sponge[", vm.toString(k), "]");
            uint256[] memory m = vm.parseJsonUintArray(j, string.concat(p, ".input"));
            uint256[16] memory s;
            uint256[8] memory cap = _arr8(string.concat(p, ".capacity"));
            assertEq(cap[0], vm.parseJsonUint(j, string.concat(p, ".tag")));
            assertEq(cap[1], m.length);
            for (uint256 i; i < 8; ++i) {
                s[8 + i] = cap[i];
            }
            for (uint256 c; c < m.length; c += 8) {
                for (uint256 i; i < 8 && c + i < m.length; ++i) {
                    s[i] = addmod(s[i], m[c + i], _q());
                }
                _permute(s);
            }
            uint256[8] memory want = _arr8(string.concat(p, ".output"));
            for (uint256 i; i < 8; ++i) {
                assertEq(s[i], want[i], string.concat("sponge ", vm.toString(k)));
            }
        }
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

    /// the storage tree's roots after each insert equal the Rust tree's (the empty root first)
    function test_treeRoots() public {
        uint256[8] memory z = _arr8(".tree.roots[0]");
        uint256[8] memory e = _zero(32);
        for (uint256 i; i < 8; ++i) {
            assertEq(e[i], z[i], "empty root");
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
