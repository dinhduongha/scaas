// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";

/// `payable`, not `pure`: a static call is not its own transaction under `isolate = true`, so its gas would miss the
/// intrinsic and calldata parts (the spike's harness, A-3).
contract PoseidonGasHarness {
    function hash2(uint256 tag, uint256 a, uint256 b) external payable returns (uint256) {
        return PoseidonBls.hash2(tag, a, b);
    }
}

/// @notice zether-pool L2 Task 3 (ZAP-0027, ZAP-0007's constants): `PoseidonBls` against L0's vectors. UNAUDITED.
contract PoseidonBlsTest is Test {
    /// Measured 88,643 (old: the spike's 84,978, test/research/zether-anonymity; this library adds the `NotAField`
    /// checks on `a` and `b`).
    uint256 constant GAS_HASH2 = 88_643;
    string dir;

    function setUp() public {
        dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
    }

    function _json(string memory f) internal view returns (string memory) {
        return vm.readFile(string.concat(dir, f));
    }

    function test_hash2EqualsVectors() public view {
        string memory j = _json("hash2.json");
        for (uint256 i; i < 11; ++i) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            uint256 tag = vm.parseJsonUint(j, string.concat(k, ".tagValue"));
            assertEq(tag, i + 1, "the tags in L0's order");
            assertEq(
                PoseidonBls.hash2(
                    tag, vm.parseJsonUint(j, string.concat(k, ".x")), vm.parseJsonUint(j, string.concat(k, ".y"))
                ),
                vm.parseJsonUint(j, string.concat(k, ".out")),
                vm.parseJsonString(j, string.concat(k, ".tag"))
            );
        }
        assertEq(PoseidonBls.NODE, 5);
        assertEq(PoseidonBls.ASSOC, 8);
    }

    /// `poseidon.json`'s permutation KAT: `hash2(in0, in1, in2)` is `perm(in)[1]`.
    function test_permutationKat() public view {
        string memory j = _json("poseidon.json");
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat(".perm[", vm.toString(i), "]");
            uint256[] memory x = vm.parseJsonUintArray(j, string.concat(k, ".in"));
            uint256[] memory y = vm.parseJsonUintArray(j, string.concat(k, ".out"));
            assertEq(PoseidonBls.hash2(x[0], x[1], x[2]), y[1]);
        }
    }

    function test_zerosEqualVector() public view {
        string memory j = _json("trees.json");
        uint256 z;
        for (uint256 i; i < 32; ++i) {
            assertEq(PoseidonBls.zero(i), z, "z_i");
            z = PoseidonBls.hash2(PoseidonBls.NODE, z, z);
        }
        assertEq(PoseidonBls.zero(32), z, "z_32");
        assertEq(z, vm.parseJsonUint(j, ".inserts[0].root"), "the empty root");
    }

    /// The insert sequence of `trees.json` (with its frontier crossings) and its path row.
    function test_insertsEqualVector() public view {
        string memory j = _json("trees.json");
        uint256[32] memory f;
        uint256 root;
        for (uint256 i = 1; i < 6; ++i) {
            string memory k = string.concat(".inserts[", vm.toString(i), "]");
            assertEq(vm.parseJsonUint(j, string.concat(k, ".leaves")), i);
            (root, f) = PoseidonBls.insert(vm.parseJsonUint(j, string.concat(k, ".leaf")), i - 1, f);
            assertEq(root, vm.parseJsonUint(j, string.concat(k, ".root")), "root after the insert");
            uint256[] memory fr = vm.parseJsonUintArray(j, string.concat(k, ".frontier"));
            for (uint256 h; h < fr.length; ++h) {
                assertEq(f[h], fr[h], "frontier");
            }
        }
        uint256[] memory s = vm.parseJsonUintArray(j, ".path.siblings");
        uint256[32] memory sib;
        for (uint256 h; h < 32; ++h) {
            sib[h] = s[h];
        }
        uint256 idx = vm.parseJsonUint(j, ".path.index");
        uint256 leaf = vm.parseJsonUint(j, string.concat(".inserts[", vm.toString(idx + 1), "].leaf"));
        (uint256 r, uint256[32] memory nodes) = PoseidonBls.rootOf(leaf, idx, sib);
        assertEq(r, vm.parseJsonUint(j, ".inserts[5].root"), "the path rebuilds the last root");
        assertEq(nodes[0], leaf, "nodes[0] is the leaf");
        // each level's node and its sibling hash to the next level's node
        for (uint256 h; h < 31; ++h) {
            (uint256 l, uint256 rt) = (idx >> h) & 1 == 0 ? (nodes[h], sib[h]) : (sib[h], nodes[h]);
            assertEq(PoseidonBls.hash2(PoseidonBls.NODE, l, rt), nodes[h + 1], "the path's nodes");
        }
    }

    function test_inputAboveRRefused() public {
        uint256 r = PoseidonBls.R;
        assertEq(PoseidonBls.hash2(1, r - 1, 0), PoseidonBls.hash2(1, r - 1, 0), "r - 1 is a field element");
        vm.expectRevert(PoseidonBls.NotAField.selector);
        PoseidonBls.hash2(1, r, 0);
        vm.expectRevert(PoseidonBls.NotAField.selector);
        PoseidonBls.hash2(1, 0, r);
        uint256[32] memory f;
        vm.expectRevert(PoseidonBls.NotAField.selector);
        PoseidonBls.insert(r, 0, f);
        vm.expectRevert(PoseidonBls.TreeFull.selector);
        PoseidonBls.insert(0, 1 << 32, f);
        uint256[32] memory sib;
        sib[7] = r;
        vm.expectRevert(PoseidonBls.NotAField.selector);
        PoseidonBls.rootOf(0, 0, sib);
    }

    function test_gas_hash2() public {
        PoseidonGasHarness h = new PoseidonGasHarness();
        h.hash2(5, 7, 11);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("hash2 transaction gas", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_HASH2, "hash2 gas pin");
    }
}
