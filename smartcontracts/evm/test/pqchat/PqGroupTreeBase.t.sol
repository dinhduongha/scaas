// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqGroupTree} from "../../src/pqgroup/PqGroupTree.sol";
import {IPqGroupTree} from "../../src/pqgroup/IPqGroupTree.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// The registry's two views the base reads: every UA's key version 0 is an admitted scheme-1 key (`ek` all zero, `pk_X`
/// 9, or for a UA above 0xffff a canonical `pk_X` of its own), every UA registered.
contract KemStub {
    function kemKeyAt(bytes32 ua, uint64) external pure returns (IUARegistry.KemKey memory k, bytes memory sig) {
        (k.scheme, k.mlkemEk, k.x25519) = (1, new bytes(1568), bytes32(uint256(9) << 248));
        if (uint256(ua) > 0xffff) k.x25519 = bytes32(uint256(keccak256(abi.encode(ua))) & ~uint256(0xff) | 1);
        sig = "";
    }

    function isRegistered(bytes32) external pure returns (bool) {
        return true;
    }
}

/// `PqGroupTree` alone, under any inheritor bound: a group `GID` of `used` positions in a group of `size` with leaf 0 set,
/// and the base's commit check.
contract TreeHarness is PqGroupTree {
    bytes32 internal GID; // a new group at each `open`

    error Fail(uint8 code, uint256 a, uint256 b);

    function _treeSlot() internal pure override returns (bytes32) {
        return keccak256("harness.tree");
    }

    function _treeTypehashes() internal pure override returns (bytes32, bytes32) {
        return (keccak256("HarnessLeaf"), keccak256("HarnessParent"));
    }

    function _treeBounds(uint256) internal pure override returns (uint256, uint256, uint256) {
        return (32, 32, 8);
    }

    function _treeListedNew(bytes32, bytes32) internal override {}

    function _treeFail(uint8 code, uint256 a, uint256 b) internal pure override {
        revert Fail(code, a, b);
    }

    function open(IUARegistry reg, uint256 used, uint32 size, bytes32 ua, bytes32[] calldata admins) external {
        GID = keccak256(abi.encode("harness group", GID));
        _treeOpen(GID, keccak256("tree"), used, admins, TreeOpts(size, 0, false));
        _treeSetLeaf(reg, GID, 0, ua, 0, 0, 0);
    }

    function setLeaf(IUARegistry reg, uint256 i, bytes32 ua) external {
        _treeSetLeaf(reg, GID, i, ua, 0, 0, uint32(i));
    }

    function hashOf(IUARegistry reg) external view returns (bytes32) {
        return _treeHash(reg, _tree(GID));
    }

    function check(IUARegistry reg, Delta memory d) external view returns (bytes32) {
        return _treeCheck(reg, GID, d, false).root;
    }
}

/// The base layer's own rules (review A-6, F-5), apart from PqChat: a group's size at most `TREE_LEAVES_LIMIT` = 1,024
/// leaf positions (owner R8 2026-11-25, was 256; ARCH-POS-0033, owner 2026-11-30: 512 -> 1,024 with the size per group), its
/// `used` at most its size, an Add at position `size` refused; and a one-leaf tree's commit root is its leaf's `th`, as
/// `_treeHash` gives it (was 0). Each with its positive control. **UNAUDITED.**
contract PqGroupTreeBaseTest is Test {
    bytes32 constant U = bytes32(uint256(0xA11CE));
    TreeHarness h;
    IUARegistry reg;
    bytes32[] admins;

    function setUp() public {
        h = new TreeHarness();
        reg = IUARegistry(address(new KemStub()));
        admins.push(U);
    }

    /// A commit of `U` from leaf 0 that changes nothing but the signed `treeHash`, on a tree of `leaves`.
    function _plain(uint32 leaves, bytes32 treeHash) internal view returns (PqGroupTree.Delta memory d) {
        (d.author, d.leaf, d.keyId, d.leaves, d.epoch, d.admins, d.treeHash) = (U, 0, 0, leaves, 1, admins, treeHash);
    }

    function _fail(uint8 code, uint256 a, uint256 b) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(TreeHarness.Fail.selector, code, a, b);
    }

    /// F-5: one leaf, no growth: the honest root (the leaf's `th`) is accepted and a signed 0 is `T_HASH`.
    function test_f5_oneLeafRootIsTheLeafHash() public {
        h.open(reg, 1, 512, U, admins);
        bytes32 root = h.hashOf(reg);
        assertTrue(root != bytes32(0), "a live leaf's th");
        assertEq(h.check(reg, _plain(1, root)), root, "the walk's root");
        vm.expectRevert(_fail(10, uint256(root), 0)); // T_HASH(computed): the walk's root is the leaf's th, not the signed 0
        h.check(reg, _plain(1, bytes32(0)));
    }

    /// A-6, ARCH-POS-0033: `_treeOpen` refuses a size of 2,048 (above the base's 1,024) and `used` above the size (513 in 512,
    /// 1,025 in 1,024); `used` = the size opens (the controls).
    function test_a6_openAboveTheSizeRefused() public {
        vm.expectRevert(_fail(0, 0, 0)); // T_SHAPE
        h.open(reg, 1, 2048, U, admins);
        vm.expectRevert(_fail(0, 0, 0));
        h.open(reg, 513, 512, U, admins);
        vm.expectRevert(_fail(0, 0, 0));
        h.open(reg, 1025, 1024, U, admins);
        h.open(reg, 512, 512, U, admins);
        h.open(reg, 1024, 1024, U, admins);
    }

    /// A-6, ARCH-POS-0033: an Add at position `size` of a full tree is `T_LEAF(size)`, at 512 and at 1,024; the same commit
    /// without it is accepted (the control).
    function test_a6_addAtTheSizeRefused() public {
        uint32[2] memory sizes = [uint32(512), 1024];
        for (uint256 i; i < 2; ++i) {
            uint32 z = sizes[i];
            h.open(reg, z, z, U, admins);
            PqGroupTree.Delta memory d = _plain(z, h.hashOf(reg));
            assertEq(h.check(reg, d), d.treeHash, "control: no Add");
            d.adds = new IPqGroupTree.TreeAdd[](1);
            d.adds[0] = IPqGroupTree.TreeAdd(z, bytes32(uint256(0xB0B)), 0, bytes32(0), bytes32(0));
            vm.expectRevert(_fail(3, z, 0)); // T_LEAF
            h.check(reg, d);
        }
    }

    /// ARCH-POS-0033: a group of 1,024 walks a path of 10 parents (depth 10, `TREE_DEPTH_LIMIT`): leaf 0's copath children
    /// at every level hold a live leaf (positions 1, 2, 4, ..., 512), so the walk finds 10 path nodes and 10 targets; 9
    /// node keys are `T_TARGETS(10)`, 10 pass the walk to the root's check (`T_HASH` of the signed 0).
    function test_aDepth10Path() public {
        h.open(reg, 1024, 1024, U, admins);
        for (uint256 i = 1; i < 1024; i <<= 1) {
            h.setLeaf(reg, i, keccak256(abi.encode("member", i)));
        }
        PqGroupTree.Delta memory d = _plain(1024, bytes32(0));
        (d.nodeKeyHashes, d.ctCount) = (new bytes32[](9), 10);
        for (uint256 k; k < 9; ++k) {
            d.nodeKeyHashes[k] = keccak256(abi.encode(k));
        }
        vm.expectRevert(_fail(9, 10, 0)); // T_TARGETS(the walk's path length)
        h.check(reg, d);
        d.nodeKeyHashes = new bytes32[](10);
        for (uint256 k; k < 10; ++k) {
            d.nodeKeyHashes[k] = keccak256(abi.encode(k));
        }
        vm.expectPartialRevert(TreeHarness.Fail.selector); // T_HASH(computed): the walk ran to the root
        h.check(reg, d);
    }

    /// ARCH-POS-0033: in a group of 1,024 an Add at position 600 of a tree of 600 positions passes the leaf check (the size,
    /// not the base's old 512) and stops at its key (the stub's key hash is not the Add's 0: `T_KEM_KEY`); the same Add at
    /// 512 in a group of 512 is `T_LEAF` (the control).
    function test_addAbove512InAGroupOf1024() public {
        h.open(reg, 600, 1024, U, admins);
        PqGroupTree.Delta memory d = _plain(1024, bytes32(0));
        d.adds = new IPqGroupTree.TreeAdd[](1);
        d.adds[0] = IPqGroupTree.TreeAdd(600, bytes32(uint256(0xB0B)), 0, bytes32(0), bytes32(0));
        vm.expectRevert(_fail(1, 0xB0B, 0)); // T_KEM_KEY(ua, keyId)
        h.check(reg, d);
        h.open(reg, 512, 512, U, admins);
        d.adds[0].leaf = 512;
        vm.expectRevert(_fail(3, 512, 0)); // the control: the same Add in a group of 512 is T_LEAF
        h.check(reg, d);
    }
}
