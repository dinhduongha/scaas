// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {PoolTreeHarness} from "./harness/PoolTreeHarness.sol";

/// @notice zether-pool L2 Task 4 (ZAP-0004, ZAP-0007, ZAP-0012, ZAP-0025's rewrite rule, ZAP-0069): the note tree and the
///         association tree against L0's `trees.json`. UNAUDITED.
contract ZetherPoolTreeTest is Test {
    PoolTreeHarness h;
    string trees;

    function setUp() public {
        h = new PoolTreeHarness();
        h.initTrees(true);
        trees = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/trees.json"));
    }

    function _u(string memory k) internal view returns (bytes32) {
        return bytes32(vm.parseJsonUint(trees, k));
    }

    function _siblings(string memory k) internal view returns (bytes32[32] memory s) {
        uint256[] memory v = vm.parseJsonUintArray(trees, k);
        assertEq(v.length, 32);
        for (uint256 i; i < 32; ++i) {
            s[i] = bytes32(v[i]);
        }
    }

    function test_namespaceRootIsPinned() public pure {
        bytes32 root = keccak256(abi.encode(uint256(keccak256("scaas.zether.pool")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(ZetherPoolStore.SLOT, root);
    }

    function test_emptyRootKnownFromCreation() public view {
        bytes32 empty = _u(".inserts[0].root");
        assertTrue(h.rootKnown(empty), "the empty note root");
        assertTrue(h.assocRootKnown(empty), "the empty association root");
        assertFalse(h.rootKnown(bytes32(0)), "a slot never written");
        assertFalse(h.assocRootKnown(bytes32(0)), "a slot never written");
        (uint64 next, uint64 count,,,) = h.view_();
        assertEq(next, 0);
        assertEq(count, 1);
    }

    function test_insertRootsEqualVector() public {
        for (uint256 i = 1; i < 6; ++i) {
            string memory k = string.concat(".inserts[", vm.toString(i), "]");
            bytes32 leaf = _u(string.concat(k, ".leaf"));
            assertEq(h.insert(leaf), i - 1, "the index");
            assertEq(h.leafAt(i - 1), leaf, "the leaf kept in state");
            assertEq(h.lastRoot(), _u(string.concat(k, ".root")), "the root");
            assertTrue(h.rootKnown(_u(string.concat(k, ".root"))));
            uint256[] memory fr = vm.parseJsonUintArray(trees, string.concat(k, ".frontier"));
            for (uint256 j; j < fr.length; ++j) {
                assertEq(h.frontier(j), bytes32(fr[j]), "the frontier");
            }
        }
        (uint64 next, uint64 count,,,) = h.view_();
        assertEq(next, 5);
        assertEq(count, 6);
    }

    /// The window holds the last 30 roots: the 31st push (30 inserts after the empty root) drops the first.
    function test_windowKeepsThirty() public {
        bytes32 empty = _u(".inserts[0].root");
        bytes32 second;
        for (uint256 i; i < 29; ++i) {
            h.insert(bytes32(i + 1));
            if (i == 0) second = h.lastRoot();
        }
        assertTrue(h.rootKnown(empty), "30 roots pushed: the first still known");
        h.insert(bytes32(uint256(30)));
        assertFalse(h.rootKnown(empty), "the 31st push drops the first");
        assertTrue(h.rootKnown(second), "the second stays");
        assertTrue(h.rootKnown(h.lastRoot()));
    }

    function test_treeFullAtTwoPow32() public {
        // nextIndex is the low 8 bytes of the counters word, slot 5 of the namespace
        bytes32 slot = bytes32(uint256(ZetherPoolStore.SLOT) + 5);
        vm.store(address(h), slot, bytes32((uint256(1) << 64) | (uint256(1) << 32)));
        (uint64 next, uint64 count,,,) = h.view_();
        assertEq(next, 1 << 32);
        assertEq(count, 1);
        vm.expectRevert(PoseidonBls.TreeFull.selector);
        h.insert(bytes32(uint256(1)));
        vm.store(address(h), slot, bytes32((uint256(1) << 64) | ((uint256(1) << 32) - 1)));
        assertEq(h.insert(bytes32(uint256(1))), type(uint32).max, "the last index");
    }

    function test_leafAboveRRefused() public {
        vm.expectRevert(PoseidonBls.NotAField.selector);
        h.insert(bytes32(PoseidonBls.R));
        h.insert(bytes32(PoseidonBls.R - 1));
    }

    /// ZAP-0025 against `trees.json`: three labels, the one at 1 set to 0 (index 1 sits under frontier entry 1), then
    /// two more deposits: every root equals the tree rebuilt from scratch with the leaf at 0.
    function test_assocZeroEqualsRebuiltTree() public {
        for (uint256 i; i < 3; ++i) {
            h.pushLabel(_u(string.concat(".association.leaves[", vm.toString(i), "].label")));
        }
        (,,,, bytes32 cur) = h.view_();
        assertEq(cur, _u(".association.root"), "three labels");
        uint32 x = uint32(vm.parseJsonUint(trees, ".association.exclusion.index"));
        assertEq(x, 1);
        bytes32 r = h.assocZero(x, _u(".association.leaves[1].label"), _siblings(".association.exclusion.siblings"));
        assertEq(r, _u(".association.exclusion.rootAfter"), "the root after the exclusion");
        for (uint256 i; i < 2; ++i) {
            string memory k = string.concat(".association.insertsAfter[", vm.toString(i), "]");
            h.pushLabel(_u(string.concat(k, ".label")));
            (,,,, cur) = h.view_();
            assertEq(cur, _u(string.concat(k, ".root")), "a deposit after the exclusion");
        }
    }

    /// The other side of a frontier entry: the last label (index 2, held by frontier entry 0) set to 0, then two more
    /// deposits, against the note tree rebuilt with a 0 at 2 (the same NODE hashing and depth).
    function test_assocZeroLastLeafEqualsRebuiltTree() public {
        bytes32[5] memory labels = [bytes32(uint256(0xa1)), bytes32(uint256(0xa2)), bytes32(uint256(0xa3)), 0, 0];
        (labels[3], labels[4]) = (bytes32(uint256(0xa4)), bytes32(uint256(0xa5)));
        bytes32[5] memory leaves;
        for (uint256 i; i < 5; ++i) {
            leaves[i] = bytes32(PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(labels[i]), 0));
        }
        for (uint256 i; i < 3; ++i) {
            h.pushLabel(labels[i]);
        }
        bytes32[32] memory s;
        s[1] = bytes32(PoseidonBls.hash2(PoseidonBls.NODE, uint256(leaves[0]), uint256(leaves[1])));
        for (uint256 l = 2; l < 32; ++l) {
            s[l] = bytes32(PoseidonBls.zero(l));
        }
        h.assocZero(2, labels[2], s);
        leaves[2] = 0;
        PoolTreeHarness ref = new PoolTreeHarness();
        ref.initTrees(false);
        for (uint256 i; i < 3; ++i) {
            ref.insert(leaves[i]);
        }
        (,,,, bytes32 cur) = h.view_();
        assertEq(cur, ref.lastRoot(), "after the exclusion");
        for (uint256 i = 3; i < 5; ++i) {
            h.pushLabel(labels[i]);
            ref.insert(leaves[i]);
            (,,,, cur) = h.view_();
            assertEq(cur, ref.lastRoot(), "a deposit after the exclusion");
        }
    }

    function test_assocZeroStalePath() public {
        for (uint256 i; i < 3; ++i) {
            h.pushLabel(_u(string.concat(".association.leaves[", vm.toString(i), "].label")));
        }
        h.pushLabel(bytes32(uint256(0xbeef))); // a deposit moved the root: the vector's path is stale
        (,, uint32 epoch, uint32 window, bytes32 cur) = h.view_();
        bytes32[32] memory s = _siblings(".association.exclusion.siblings");
        bytes32 label = _u(".association.leaves[1].label");
        vm.expectRevert(IZetherPool.AssociationPathStale.selector);
        h.assocZero(1, label, s);
        (,, uint32 epoch2, uint32 window2, bytes32 cur2) = h.view_();
        assertEq(epoch2, epoch);
        assertEq(window2, window);
        assertEq(cur2, cur, "nothing written");
    }

    function test_assocWindowRestarts() public {
        bytes32 empty = _u(".inserts[0].root");
        bytes32[3] memory roots;
        for (uint256 i; i < 3; ++i) {
            h.pushLabel(_u(string.concat(".association.leaves[", vm.toString(i), "].label")));
            (,,,, roots[i]) = h.view_();
        }
        (,, uint32 epoch,,) = h.view_();
        bytes32 r = h.assocZero(1, _u(".association.leaves[1].label"), _siblings(".association.exclusion.siblings"));
        (,, uint32 epoch2, uint32 window,) = h.view_();
        assertEq(epoch2, epoch + 1, "assocEpoch + 1");
        assertEq(window, 1, "the new root alone");
        assertTrue(h.assocRootKnown(r));
        assertFalse(h.assocRootKnown(empty), "the empty root void");
        for (uint256 i; i < 3; ++i) {
            assertFalse(h.assocRootKnown(roots[i]), "every earlier association root void");
        }
    }

    /// Insert gas against §10's measured rows (the spike: first 2,738,273, filling 2,713,983, ring full 2,689,693
    /// regular): logged, not pinned here (the pool entries pin theirs).
    function test_gas_insertPhases() public {
        h.insert(bytes32(uint256(1)));
        emit log_named_uint("insert, the tree's first", vm.lastCallGas().gasTotalUsed);
        h.insert(bytes32(uint256(2)));
        emit log_named_uint("insert, ring filling (index 1)", vm.lastCallGas().gasTotalUsed);
        for (uint256 i = 3; i < 31; ++i) {
            h.insert(bytes32(i));
        }
        h.insert(bytes32(uint256(31)));
        emit log_named_uint("insert, ring full (index 30)", vm.lastCallGas().gasTotalUsed);
    }
}
