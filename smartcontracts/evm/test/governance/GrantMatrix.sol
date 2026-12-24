// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {Holder} from "../as/helpers/RegFixture.sol";
import {MockGovRouter} from "./GovIdentity.t.sol";

/// CTR-GOV-0038: every path that writes a holder x level 0, 1, 2 x the four forms of grantee, on a contract whose admin is the
/// native `OWNER`. Run on kinds 1 and 8 and the DEX (`GovHolderLevel.t.sol`) and on kind 12 (`PqzHolderLevel.t.sol`).
abstract contract GrantMatrix is Test {
    uint128 internal constant NONE = type(uint128).max;
    uint64 internal constant D = 1 days;
    address internal constant OWNER = address(0x0A11); // the fixtures' `ownerA`
    address internal constant EOA = address(0xE0A);
    bytes32 internal constant SINGLE = keccak256("a single-key UA");
    bytes32 internal constant MSIG = keccak256("an msig UA");
    address internal holder; // a contract

    /// The four grantees: an EOA, a single-key UA, an `msig` UA, a contract.
    function _ids() internal view virtual returns (bytes32[4] memory) {
        return [nid(EOA), SINGLE, MSIG, nid(holder)];
    }

    /// `t.call(data)` by the subject `who`: a native id itself, a derived one through the router.
    function _as(bytes32 who, address t, bytes memory data) internal {
        if (uint256(who) >> 160 == 0) {
            vm.prank(address(uint160(uint256(who))));
            (bool ok, bytes memory r) = t.call(data);
            if (!ok) {
                assembly ("memory-safe") { revert(add(r, 32), mload(r)) }
            }
        } else {
            _router().run(who, t, data);
        }
    }

    /// The router a derived id acts through.
    function _router() internal view virtual returns (MockGovRouter);

    /// `_as`, external: a refusal is the next call's revert.
    function asExt(bytes32 who, address t, bytes memory data) external {
        _as(who, t, data);
    }

    function _refused(bytes32 who, IGovernance t, bytes memory data, bytes memory err) internal {
        vm.expectRevert(err);
        this.asExt(who, address(t), data);
    }

    function _u(IGovernance t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(address(t));
    }

    function _level(IGovernance t, uint8 l) internal {
        _as(nid(OWNER), address(t), abi.encodeCall(t.setRoleHolderLevel, (l, _u(t))));
    }

    function _terms(uint32 uses, bool delegable) internal pure returns (IGovernance.GrantTerms memory g) {
        (g.max, g.maxUses, g.delegable) = (NONE, uses, delegable);
    }

    function _grantCall(IGovernance t, uint8 bit, bytes32 a) internal view returns (bytes memory) {
        return abi.encodeCall(t.grantRole, (bit, a, _u(t)));
    }

    function _setCall(IGovernance t, uint8 bit, bytes32 a, IGovernance.GrantTerms memory g)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodeCall(t.setGrant, (bit, a, g, _u(t)));
    }

    /// One call, and its confirm after `grantDelay` where it only proposed.
    function _full(bytes32 who, IGovernance t, uint8 bit, bytes32 a, bytes memory data) internal {
        _as(who, address(t), data);
        (uint64 eta,,, bool live) = t.pendingGrant(bit, a);
        if (!live) return;
        vm.warp(eta);
        _as(who, address(t), data);
    }

    function _notContract(uint8 bit, bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IGovernance.RoleNotContract.selector, bit, a);
    }

    // the paths: what holds before the raise, and the call after it
    uint8 internal constant GRANT = 0; // `grantRole` of a new holder
    uint8 internal constant SET = 1; // `setGrant` of a new holder
    uint8 internal constant EDIT = 2; // `setGrant` narrowing a limited holder
    uint8 internal constant NARROW = 3; // `setGrant` on a whole holder
    uint8 internal constant LEAF = 4; // a leaf by a delegable holder
    uint8 internal constant LEAF_EDIT = 5; // its root's edit of an old leaf
    uint8 internal constant NOOP = 6; // `grantRole` on a whole holder
    uint8 internal constant CONFIRM = 7; // the confirm of a grant proposed before the raise
    uint8 internal constant CONFIRM_EDIT = 8; // the confirm of a widening proposed before the raise
    uint8 internal constant RENEW = 9; // the same terms set again
    uint8 internal constant PATHS = 10;

    bytes32 internal root; // a contract with a delegable grant

    /// What holds before the raise, at level 0; returns the call after it.
    function _before(IGovernance t, uint8 bit, uint8 path, bytes32 a) internal returns (bytes memory call_) {
        bytes32 admin = nid(OWNER);
        bytes memory grant = _grantCall(t, bit, a);
        bytes memory ten = _setCall(t, bit, a, _terms(10, false));
        if (path == NARROW || path == NOOP) _full(admin, t, bit, a, grant);
        if (path == EDIT || path == RENEW || path == CONFIRM_EDIT) _full(admin, t, bit, a, ten);
        if (path == LEAF || path == LEAF_EDIT) _full(admin, t, bit, root, _setCall(t, bit, root, _terms(100, true)));
        if (path == LEAF_EDIT) _full(root, t, bit, a, ten);
        if (path == GRANT || path == NOOP || path == CONFIRM) call_ = grant;
        else if (path == EDIT || path == LEAF_EDIT) call_ = _setCall(t, bit, a, _terms(5, false));
        else if (path == CONFIRM_EDIT) call_ = _setCall(t, bit, a, _terms(20, false));
        else call_ = ten;
        if (path == CONFIRM || path == CONFIRM_EDIT) {
            _as(admin, address(t), call_);
            vm.warp(block.timestamp + D);
        }
    }

    function _one(IGovernance t, uint8 bit, uint8 path, uint8 level, bytes32 a, bool accepted) internal {
        bytes32 by = path == LEAF || path == LEAF_EDIT ? root : nid(OWNER);
        bytes memory call_ = _before(t, bit, path, a);
        bytes32 was = _state(t, bit, a);
        bool held = t.hasRole(bit, a);
        uint256 n = t.holderCount(bit);
        if (level != 0) _level(t, level);
        if (!accepted) {
            _refused(by, t, call_, _notContract(bit, a));
            assertEq(_state(t, bit, a), was, "nothing moved");
            return;
        }
        _full(by, t, bit, a, call_);
        assertTrue(t.hasRole(bit, a), "granted");
        assertEq(t.holderCount(bit), held ? n : n + 1);
        if (path != GRANT && path != NOOP && path != CONFIRM) {
            uint32 want = path == EDIT || path == LEAF_EDIT ? 5 : path == CONFIRM_EDIT ? 20 : 10;
            assertEq(t.grantOf(bit, a).maxUses, want, "the terms");
        }
    }

    function _state(IGovernance t, uint8 bit, bytes32 a) internal view returns (bytes32) {
        return keccak256(abi.encode(t.hasRole(bit, a), t.holderCount(bit), t.grantOf(bit, a)));
    }

    /// Level 0 takes all four, level 1 an `msig` (where the contract has a registry) and a contract, level 2 a contract.
    function _matrix(IGovernance t, uint8 bit, bool registry) internal {
        root = nid(address(new Holder()));
        bytes32[4] memory ids = _ids();
        uint256 s = vm.snapshotState();
        for (uint8 level; level < 3; ++level) {
            for (uint8 path; path < PATHS; ++path) {
                for (uint256 i; i < 4; ++i) {
                    bool ok = level == 0 || i == 3 || (level == 1 && i == 2 && registry);
                    _one(t, bit, path, level, ids[i], ok);
                    vm.revertToState(s);
                }
            }
        }
    }
}
