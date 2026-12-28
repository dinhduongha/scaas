// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {RegFixture} from "./helpers/RegFixture.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// PFS-0023 (spec 2026-12-27-payment-from-state.md) on kinds 8 and 9: the latest reference of a freeze, a pause and an operator
/// transfer is read from state, with the act it belongs to. The relayed acts are `GovRouter.t.sol`'s rows, the exclusions the two
/// pools' `PoolExclude` suites, `disableWrap`'s reason `v2/Wrapped.t.sol`.
contract AdminRefsTest is RegFixture {
    bytes32 internal a;
    bytes32 internal b;

    function setUp() public override {
        super.setUp();
        (a, b) = (nid(alice), nid(bob));
    }

    function _frozenBy(address t, bytes32 ref, uint8 act, string memory when) internal view {
        IRegulatedToken.FreezeState memory s = _r(t).freezeOf(a);
        assertEq(s.ref, ref, string.concat(when, ": the freeze record's reference"));
        assertEq(s.refAct, act, string.concat(when, ": the freeze record's act"));
        s = _r(t).freezeOf(b);
        assertTrue(s.ref == 0 && s.refAct == 0, string.concat(when, ": another account's record"));
    }

    function _pausedBy(address t, bytes32 ref, uint8 act, string memory when) internal view {
        IRegulatedToken.RegulatedConfig memory c = _r(t).regulatedConfig();
        assertEq(c.pauseRef, ref, string.concat(when, ": the pause's reference"));
        assertEq(c.pauseAct, act, string.concat(when, ": the pause's act"));
    }

    function test_freezeRecord_latestReference() public {
        for (uint256 i; i < 2; ++i) {
            address t = _ks()[i];
            bytes32 uid = EnvKit.codeUidOf(t);
            _frozenBy(t, 0, 0, "never frozen");
            vm.startPrank(issuer);
            _r(t).freeze(a, "first", 0, uid);
            _frozenBy(t, "first", 1, "a freeze");
            vm.warp(block.timestamp + 1 days);
            _r(t).freeze(a, "longer", 0, uid);
            _frozenBy(t, "longer", 1, "an extension");
            _r(t).unfreeze(a, "ended", uid);
            _frozenBy(t, "ended", 2, "an unfreeze");
            vm.warp(block.timestamp + 30 days);
            _r(t).freeze(a, "again", 0, uid);
            vm.warp(block.timestamp + 31 days);
            vm.stopPrank();
            assertFalse(_r(t).isFrozen(a), "control: it ran out");
            _frozenBy(t, "again", 1, "a freeze that ran out");
            vm.warp(1_800_000_000);
        }
    }

    /// The revocation's own reference with byte 3 where it ends a freeze, as in the order's record; one that ends none leaves the
    /// freeze record.
    function test_freezeRecord_endedByRevocation() public {
        for (uint256 i; i < 2; ++i) {
            address t = _ks()[i];
            bytes32 uid = EnvKit.codeUidOf(t);
            bytes32 other = _order(t, "o1", a, b, 100, _now() + 90 days);
            bytes32 backing = _order(t, "o2", a, b, 100, _now() + 90 days);
            vm.prank(issuer);
            _r(t).freeze(a, "by order", backing, uid);
            _frozenBy(t, "by order", 1, "a record-backed freeze");
            vm.prank(compliance);
            _r(t).revokeOrder(other, "no freeze", uid);
            _frozenBy(t, "by order", 1, "the revocation of an order that backs no freeze");
            vm.prank(compliance);
            _r(t).revokeOrder(backing, "why", uid);
            _frozenBy(t, "why", 3, "a revocation that ends the freeze");
            assertEq(_r(t).order(backing).reasonRef, _r(t).freezeOf(a).ref, "the order's record holds the same");
        }
    }

    function test_pause_latestReference() public {
        for (uint256 i; i < 2; ++i) {
            address t = _ks()[i];
            bytes32 uid = EnvKit.codeUidOf(t);
            _pausedBy(t, 0, 0, "never paused");
            uint64 until = _now() + 1 days;
            vm.startPrank(issuer);
            _r(t).pause("stop", until, uid);
            _pausedBy(t, "stop", 1, "a pause");
            assertEq(_r(t).regulatedConfig().pausedUntil, until, "the pause's time beside its byte");
            _r(t).unpause("go", uid);
            _pausedBy(t, "go", 2, "an unpause");
            vm.warp(_now() + 7 days);
            _r(t).pause("stop again", _now() + 1 days, uid);
            vm.stopPrank();
            vm.warp(_now() + 2 days);
            _pausedBy(t, "stop again", 1, "a pause that ran out");
            vm.warp(1_800_000_000);
        }
    }

    function test_operatorRefOf_underTheAccountDebited() public {
        for (uint256 i; i < 2; ++i) {
            address t = _operatorToken(i);
            bytes32 uid = EnvKit.codeUidOf(t);
            assertEq(_r(t).operatorRefOf(a), 0);
            vm.startPrank(issuer);
            _r(t).operatorTransfer(a, b, 10, "one", uid);
            assertEq(_r(t).operatorRefOf(a), "one", "under the account debited");
            assertEq(_r(t).operatorRefOf(b), 0, "not under the receiver");
            _r(t).operatorTransfer(a, b, 10, "two", uid);
            assertEq(_r(t).operatorRefOf(a), "two", "the latest");
            _r(t).operatorTransfer(b, a, 5, "back", uid);
            vm.stopPrank();
            assertEq(_r(t).operatorRefOf(b), "back");
            assertEq(_r(t).operatorRefOf(a), "two");
        }
    }

    /// A zero reference is refused where it was, and leaves each record's word and byte.
    function test_zeroReferenceRefused_nothingWritten() public {
        for (uint256 i; i < 2; ++i) {
            address t = _operatorToken(i);
            bytes32 uid = EnvKit.codeUidOf(t);
            bytes32 id = _order(t, "o1", a, b, 100, _now() + 90 days);
            vm.startPrank(issuer);
            _r(t).operatorTransfer(a, b, 10, "moved", uid);
            _r(t).freeze(a, "frozen", id, uid);
            _r(t).pause("stop", _now() + 1 days, uid);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).freeze(a, 0, id, uid);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).unfreeze(a, 0, uid);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).unpause(0, uid);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).operatorTransfer(a, b, 10, 0, uid);
            vm.stopPrank();
            vm.prank(compliance);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).revokeOrder(id, 0, uid);
            _frozenBy(t, "frozen", 1, "after the refusals");
            _pausedBy(t, "stop", 1, "after the refusals");
            assertEq(_r(t).operatorRefOf(a), "moved");
            vm.prank(issuer);
            _r(t).unpause("go", uid);
            vm.warp(_now() + 7 days);
            vm.prank(issuer);
            vm.expectRevert(IRegulatedToken.RefRequired.selector);
            _r(t).pause(0, _now() + 1 days, uid);
            _pausedBy(t, "go", 2, "after the refused pause");
            vm.warp(1_800_000_000);
        }
    }

    /// Kind 8 (`i == 0`) or 9 with bit 22 held by the issuer.
    function _operatorToken(uint256 i) internal returns (address t) {
        IFactoryToken.TokenConfig memory c = i == 0 ? _cfg8() : _cfg9();
        c.features |= uint256(1) << GovernanceBits.OPERATOR_TRANSFER;
        t = f.createToken(
            i == 0 ? IOpenFactory.TokenKind.NORMAL_REGULATED : IOpenFactory.TokenKind.WRAPPED_REGULATED,
            1,
            abi.encode(c),
            "refs"
        );
        if (i == 1) _wrapFor(t, alice, SUPPLY);
        bytes32 uid = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        NormalToken(t).grantRole(GovernanceBits.OPERATOR_TRANSFER, nid(issuer), uid);
        vm.warp(block.timestamp + GD);
        vm.prank(ownerA);
        NormalToken(t).grantRole(GovernanceBits.OPERATOR_TRANSFER, nid(issuer), uid);
    }
}
