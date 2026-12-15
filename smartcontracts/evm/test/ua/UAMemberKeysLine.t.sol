// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UAMemberKeysLib} from "../../src/ua/UAMemberKeysLib.sol";
import {MemberKeysBase, MemberKeysHarness} from "./UAMemberKeysBase.sol";

/// The record is read where it is held (CTR-UA-0077 item 2, CTR-UA-0070): the list in a later generation than the members'
/// records, on a line of two generations and on the deepest (the list in generation 16, the records in generation 1), every
/// generation `UARegistry`'s own code. A join and a replacement take the holder's `keyPtr`; a UA no generation holds and a UA
/// whose holder's record is of another kind are refused by name. UNAUDITED.
contract UAMemberKeysLineTest is MemberKeysBase {
    function _run(uint256 depth) internal {
        (MemberKeysHarness h, UARegistry g1) = _line(depth);
        bytes32[] memory u = _members(g1, 1, 4);
        h.listJoin(G, _idx(0, 3), _slice(u, 0, 3));
        for (uint256 i; i < 3; ++i) {
            assertEq(_entry(h, i), _keyPtr(g1, u[i]), "the holder's keyPtr");
            assertTrue(_entry(h, i) != address(0));
        }
        h.listReplace(G, _one(1), _u1(u[3]));
        assertEq(_entry(h, 1), _keyPtr(g1, u[3]), "a replacement reads the holder too");
        // held nowhere
        bytes32 ghost = UAKinds.uaOf(FN512, _fk(777));
        bytes32 before = _state(h);
        vm.expectRevert(abi.encodeWithSelector(UAMemberKeysLib.MemberNotRegistered.selector, ghost));
        h.listJoin(G, _one(3), _u1(ghost));
        assertEq(_state(h), before);
        // held, of another kind
        bytes32 ml = _register(g1, UAKinds.MLDSA65, new bytes(1952));
        vm.expectRevert(abi.encodeWithSelector(UAMemberKeysLib.MemberKind.selector, ml, UAKinds.MLDSA65));
        h.listJoin(G, _one(3), _u1(ml));
        bytes32 ms = _msig(g1);
        vm.expectRevert(abi.encodeWithSelector(UAMemberKeysLib.MemberKind.selector, ms, UAKinds.MSIG));
        h.listJoin(G, _one(3), _u1(ms));
        assertEq(_state(h), before);
        // the controls: the ghost registered at generation 1, then a key already in the list refused across generations
        h.listJoin(G, _one(3), _u1(_member(g1, 777)));
        vm.expectRevert(abi.encodeWithSelector(UAMemberKeysLib.MemberKeyTwice.selector, _keyPtr(g1, u[0])));
        h.listJoin(G, _one(4), _u1(u[0]));
    }

    function test_twoGenerations() public {
        _run(2);
    }

    function test_deepestLine() public {
        _run(16);
    }

    /// A line's newer generation cannot register `fndsa512` (one generation registers a kind): every member is read at the holder.
    function test_laterGenerationRegistersNoFndsa512() public {
        (MemberKeysHarness h,) = _line(2);
        assertFalse(h.kindEnabled(FN512));
    }
}
