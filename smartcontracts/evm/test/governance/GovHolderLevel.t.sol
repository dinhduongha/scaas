// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs, dexArgs} from "../../script/KindModules.sol";

import {Vm} from "forge-std/Vm.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {NormalRegulatedToken} from "../../src/regulated/NormalRegulatedToken.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {GovernanceBits as B} from "../../src/governance/GovernanceBits.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {regArgs} from "../helpers/Catalogue.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {MockGovRouter} from "./GovIdentity.t.sol";
import {KindTable, Holder} from "./GovRelax.t.sol";
import {GrantMatrix} from "./GrantMatrix.sol";

/// The test plays the factory of its tokens and DEX (`noticePeriod()` settable), a table the UA registry, `MockGovRouter` the
/// router that names a derived id. Every contract's admin is the native `OWNER`, `grantDelay` `D`.
abstract contract HolderLevelBase is GrantMatrix {
    bytes32 internal constant UID = 0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464;
    uint8 internal constant FREEZE = B.FREEZE;
    uint8 internal constant RATE = B.RATE_ADJUSTABLE;

    MockGovRouter internal router;
    KindTable internal reg;
    MockERC20 internal usd;
    uint64 internal notice;
    mapping(uint8 kind => address) internal impls;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        router = new MockGovRouter();
        reg = new KindTable();
        reg.set(MSIG, UAKinds.MSIG);
        reg.set(SINGLE, 0x0101);
        usd = new MockERC20("USD", "USD", 6);
        holder = address(new Holder());
        impls[0] = address(new NormalToken(address(this), kindArgs(0, address(this), "")));
        impls[1] = address(new WrappedToken(address(this), kindArgs(1, address(this), "")));
        impls[8] = address(new NormalRegulatedToken(address(this), kindArgs(8, address(this), regArgs())));
    }

    function _router() internal view override returns (MockGovRouter) {
        return router;
    }

    /// The factory's part.
    function noticePeriod() external view returns (uint64) {
        return notice;
    }

    function isRegisteredToken(address) external pure returns (bool) {
        return false;
    }

    function _cenv(address registry) internal view returns (IFactoryToken.ChainEnv memory) {
        return EnvKit.env(UID, registry, address(0), false, address(router));
    }

    function _cfg(uint8 kind) internal view returns (IFactoryToken.TokenConfig memory c) {
        (c.name, c.symbol, c.decimals, c.admin, c.grantDelay) = ("L", "L", 6, nid(OWNER), D);
        c.features = 1 << B.PAYABLE;
        if (kind == 0) c.features |= (1 << B.MINTABLE) | (1 << B.BURNER);
        if (kind == 1) {
            c.features |= (1 << RATE) | (1 << B.WRAP_DISABLEABLE);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
            c.rate = IFactoryToken.RateConfig(2 days, 1000);
        }
        if (kind == 8) {
            c.features |= (1 << B.MINTABLE) | (1 << FREEZE) | (1 << B.FORCE) | (1 << B.PAUSE) | (1 << B.RECORD)
                | (1 << B.MODERATE) | (1 << B.OPERATOR_TRANSFER);
            c.reg.termsHash = keccak256("terms");
        }
    }

    function _token(uint8 kind, IFactoryToken.TokenConfig memory c) internal returns (IGovernance t) {
        t = IGovernance(EnvKit.clone(impls[kind], _cenv(address(reg))));
        NormalToken(address(t)).initialize(nid(address(this)), 1, abi.encode(c));
    }

    function _token(uint8 kind) internal returns (IGovernance) {
        return _token(kind, _cfg(kind));
    }

    function _dex(bytes32 admin) internal returns (IGovernance d) {
        d = IGovernance(EnvKit.clone(address(new SCaaSDex(address(this), dexArgs(address(this)))), _cenv(address(0))));
        SCaaSDex(address(d))
            .initialize(
                nid(address(this)),
                1,
                abi.encode(ISCaaSDex.DexConfig(admin, 0, address(0xAA), false, D, address(0), 0, 0))
            );
    }

    function _is(IGovernance t, uint8 level, uint8 pending, uint64 eta) internal view {
        (uint8 l, uint8 p, uint64 e) = t.roleHolderLevel();
        assertEq(l, level, "level");
        assertEq(p, pending, "pending");
        assertEq(e, eta, "eta");
    }
}

/// CTR-GOV-0038: every path that writes a holder, at each level, for each form of grantee. UNAUDITED.
contract GovHolderLevelGrantTest is HolderLevelBase {
    function test_everyGrantPath_kind8_bit5() public {
        _matrix(_token(8), FREEZE, true);
    }

    /// A bit that took any holder before is under the level like the rest.
    function test_everyGrantPath_kind8_bit22() public {
        IGovernance t = _token(8);
        bytes32[4] memory ids = _ids();
        for (uint8 l = 1; l < 3; ++l) {
            _level(t, l);
            for (uint256 i; i <= l; ++i) {
                _refused(
                    nid(OWNER), t, _grantCall(t, B.OPERATOR_TRANSFER, ids[i]), _notContract(B.OPERATOR_TRANSFER, ids[i])
                );
            }
        }
        _full(nid(OWNER), t, B.OPERATOR_TRANSFER, ids[3], _grantCall(t, B.OPERATOR_TRANSFER, ids[3]));
    }

    function test_everyGrantPath_kind1_bit3() public {
        _matrix(_token(1), RATE, true);
    }

    function test_everyGrantPath_kind1_bit4() public {
        _matrix(_token(1), B.WRAP_DISABLEABLE, true);
    }

    /// The DEX has no UA registry: level 1 takes a contract only, as level 2 does.
    function test_everyGrantPath_dex() public {
        IGovernance d = _dex(nid(OWNER));
        _matrix(d, B.LISTING, false);
        _matrix(d, B.FEE_ROUTING, false);
    }

    /// An EIP-7702 designator is an EOA (CTR-GOV-0038).
    function test_designatorIsAnEoa() public {
        IGovernance t = _token(8);
        vm.etch(EOA, abi.encodePacked(hex"ef0100", holder));
        _level(t, 1);
        _refused(nid(OWNER), t, _grantCall(t, FREEZE, nid(EOA)), _notContract(FREEZE, nid(EOA)));
    }

    // ------------------------------------------------------------------ creation

    /// Each of `init`'s six seats on a kind that offers it takes the four grantees; the DEX's admin holds bits 11 and 12.
    function test_creationSeats() public {
        bytes32[4] memory ids = _ids();
        for (uint256 i; i < 4; ++i) {
            bytes32 a = ids[i];
            IFactoryToken.TokenConfig memory c = _cfg(0);
            (c.roles.minter, c.roles.burner) = (a, a);
            IGovernance t = _token(0, c);
            assertTrue(t.hasRole(B.MINTABLE, a) && t.hasRole(B.BURNER, a), "minter, burner");
            c = _cfg(1);
            (c.roles.rateAdmin, c.roles.guardian) = (a, a);
            t = _token(1, c);
            assertTrue(t.hasRole(RATE, a) && t.hasRole(B.WRAP_DISABLEABLE, a), "rateAdmin, guardian");
            c = _cfg(8);
            c.roles.issuer = a;
            t = _token(8, c);
            assertTrue(t.hasRole(FREEZE, a) && t.hasRole(B.FORCE, a) && t.hasRole(B.PAUSE, a), "issuer");
            c = _cfg(8);
            c.roles.compliance = a;
            t = _token(8, c);
            assertTrue(t.hasRole(B.RECORD, a), "compliance");
            _is(t, 0, 0, 0);
            t = _dex(a);
            assertTrue(t.hasRole(B.LISTING, a) && t.hasRole(B.FEE_ROUTING, a), "the DEX's admin");
            _is(t, 0, 0, 0);
        }
    }

    // ------------------------------------------------------------------ a raise takes nothing from a holder

    function _freeze(IGovernance t, bytes32 by, bytes32 target) internal {
        _as(by, address(t), abi.encodeCall(IRegulatedToken.freeze, (target, bytes32(uint256(1)), 0, _u(t))));
        assertTrue(IRegulatedToken(address(t)).isFrozen(target), "it acts");
    }

    /// Holders granted at level 0 (a seat, whole, limited, a leaf; an EOA and a single-key UA) act after a raise to 1 and to
    /// 2; they can only be revoked or renounce, on their paths and delays; a holder the level takes replaces them.
    function test_raiseRestrictsLaterGrantsOnly() public {
        IFactoryToken.TokenConfig memory c = _cfg(8);
        c.roles.issuer = nid(EOA); // a seat
        IGovernance t = _token(8, c);
        bytes32 admin = nid(OWNER);
        bytes32 limited = nid(address(0xE0B));
        bytes32 leaf = keccak256("a leaf, a single-key UA");
        bytes32 r = nid(address(0xE0C)); // an EOA with a delegable grant
        reg.set(leaf, 0x0101);
        _full(admin, t, FREEZE, SINGLE, _grantCall(t, FREEZE, SINGLE));
        _full(admin, t, FREEZE, limited, _setCall(t, FREEZE, limited, _terms(10, false)));
        _full(admin, t, FREEZE, r, _setCall(t, FREEZE, r, _terms(10, true)));
        _full(r, t, FREEZE, leaf, _setCall(t, FREEZE, leaf, _terms(4, false)));
        bytes32[5] memory old = [nid(EOA), SINGLE, limited, leaf, r];
        uint256 n = t.holderCount(FREEZE);
        for (uint8 l = 1; l < 3; ++l) {
            _level(t, l);
            assertEq(t.holderCount(FREEZE), n);
            for (uint256 i; i < 5; ++i) {
                assertTrue(t.hasRole(FREEZE, old[i]));
                _freeze(t, old[i], keccak256(abi.encode(l, i)));
            }
        }
        _replaced(t);
    }

    function _replaced(IGovernance t) internal {
        bytes32 admin = nid(OWNER);
        // a new grant to the same form of holder is refused; so is any edit of an old one (`test_everyGrantPath_*`)
        _refused(admin, t, _grantCall(t, FREEZE, nid(address(0xE0D))), _notContract(FREEZE, nid(address(0xE0D))));
        // the revoke and the renounce work, each in two calls a delay apart as before
        _full(admin, t, FREEZE, nid(EOA), abi.encodeCall(t.revokeRole, (FREEZE, nid(EOA), _u(t))));
        _full(SINGLE, t, FREEZE, SINGLE, abi.encodeCall(t.renounceRole, (FREEZE, _u(t))));
        assertFalse(t.hasRole(FREEZE, nid(EOA)));
        assertFalse(t.hasRole(FREEZE, SINGLE));
        _full(admin, t, FREEZE, nid(holder), _grantCall(t, FREEZE, nid(holder)));
        _freeze(t, nid(holder), keccak256("the replacement"));
    }

    // ------------------------------------------------------------------ bit 3 (rule 3)

    /// At level 0 the EOA, the single-key UA and the `msig` hold the rate role and change a rate under the timelock; at 1 the
    /// `msig` is granted, at 2 the contract alone.
    function test_rateRoleFollowsTheLevel() public {
        bytes32[4] memory ids = _ids();
        uint8[4] memory upTo = [0, 0, 1, 2]; // the highest level that takes the id
        for (uint256 i; i < 4; ++i) {
            IGovernance t = _token(1);
            if (upTo[i] != 0) _level(t, upTo[i]);
            _full(nid(OWNER), t, RATE, ids[i], _grantCall(t, RATE, ids[i]));
            WrappedToken w = WrappedToken(payable(address(t)));
            _as(ids[i], address(t), abi.encodeCall(w.proposeRate, (address(usd), 100, 101, _u(t))));
            (, uint96 num,, uint64 eta) = w.pendingRate();
            assertEq(num, 100);
            assertGe(eta, block.timestamp + 2 days, "the rate timelock");
            _refused(ids[i], t, abi.encodeCall(w.executeRate, (_u(t))), _rateErr(address(w), ids[i]));
            vm.warp(eta);
            _as(ids[i], address(t), abi.encodeCall(w.executeRate, (_u(t))));
            (,,, eta) = w.pendingRate();
            assertEq(eta, 0, "executed");
        }
    }

    /// What an early `executeRate` answers, read from the call itself: any error but a role's.
    function _rateErr(address w, bytes32 who) internal returns (bytes memory err) {
        try this.asExt(who, w, abi.encodeCall(WrappedToken.executeRate, (EnvKit.codeUidOf(w)))) {
            revert("the timelock let it through");
        } catch (bytes memory e) {
            err = e;
            assertTrue(bytes4(e) != IGovernance.MissingRole.selector);
        }
    }
}

/// CTR-GOV-0038: the setter, its delay and the view. UNAUDITED.
contract GovHolderLevelSetterTest is HolderLevelBase {
    IGovernance internal t;

    function setUp() public override {
        super.setUp();
        t = _token(8);
    }

    /// Exactly one event of `t`, `topic0` with `data`; `topic0` 0: none.
    function _emits(uint8 l, bytes32 topic0, bytes memory data) internal {
        vm.recordLogs();
        _level(t, l);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, topic0 == 0 ? 0 : 1, "events");
        if (topic0 == 0) return;
        assertEq(logs[0].emitter, address(t));
        assertEq(logs[0].topics[0], topic0);
        assertEq(logs[0].data, data);
    }

    function _raises(uint8 from, uint8 to) internal {
        _emits(to, IGovernance.RoleHolderLevelSet.selector, abi.encode(from, to));
    }

    function _schedules(uint8 to, uint64 eta) internal {
        _emits(to, IGovernance.RoleHolderLevelScheduled.selector, abi.encode(to, eta));
    }

    function test_refusals() public {
        bytes32 u = _u(t);
        bytes32 bad = keccak256("another chain");
        _full(nid(OWNER), t, FREEZE, nid(holder), _grantCall(t, FREEZE, nid(holder)));
        bytes32[2] memory no = [nid(EOA), nid(holder)]; // a stranger, a role holder
        for (uint256 i; i < 2; ++i) {
            _refused(
                no[i],
                t,
                abi.encodeCall(t.setRoleHolderLevel, (3, bad)),
                abi.encodeWithSelector(IAdmin.NotAdmin.selector, no[i])
            );
        }
        _refused(
            nid(OWNER),
            t,
            abi.encodeCall(t.setRoleHolderLevel, (3, bad)),
            abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, u, bad)
        );
        _refused(
            nid(OWNER),
            t,
            abi.encodeCall(t.setRoleHolderLevel, (3, u)),
            abi.encodeWithSelector(IGovernance.RoleHolderLevelInvalid.selector, uint8(3))
        );
        _is(t, 0, 0, 0);
        _level(t, 2); // the control
        _is(t, 2, 0, 0);
    }

    /// Each raise at once, with nothing pending.
    function test_raiseAtOnce() public {
        uint256 s = vm.snapshotState();
        _raises(0, 1);
        _raises(1, 2);
        _is(t, 2, 0, 0);
        vm.revertToState(s);
        _raises(0, 2);
        _is(t, 2, 0, 0);
    }

    /// The level in force with nothing pending: no change, no event, no refusal.
    function test_equalWithNothingPending() public {
        for (uint8 l; l < 3; ++l) {
            if (l != 0) _level(t, l);
            _emits(l, 0, "");
            _is(t, l, 0, 0);
        }
    }

    /// A lower waits `D`, then holds by itself: one second before `eta` the old level refuses, at `eta` the grant lands.
    function test_lowerAtItsEta() public {
        _level(t, 2);
        uint64 eta = uint64(block.timestamp) + D;
        _schedules(0, eta);
        _is(t, 2, 0, eta);
        vm.warp(eta - 1);
        _is(t, 2, 0, eta);
        _refused(nid(OWNER), t, _grantCall(t, FREEZE, nid(EOA)), _notContract(FREEZE, nid(EOA)));
        vm.warp(eta);
        _is(t, 0, 0, 0);
        _full(nid(OWNER), t, FREEZE, nid(EOA), _grantCall(t, FREEZE, nid(EOA)));
        assertTrue(t.hasRole(FREEZE, nid(EOA)));
    }

    /// After `eta` the table reads from the lowered value: the old level is a raise again, the lowered one changes nothing.
    function test_afterMaturityTheLoweredValueIsInForce() public {
        _level(t, 2);
        _level(t, 1);
        vm.warp(block.timestamp + D);
        uint256 s = vm.snapshotState();
        _emits(1, 0, "");
        _is(t, 1, 0, 0);
        vm.revertToState(s);
        _raises(1, 2);
        _is(t, 2, 0, 0);
        vm.revertToState(s);
        _schedules(0, uint64(block.timestamp) + D);
        _is(t, 1, 0, uint64(block.timestamp) + D);
    }

    /// With a lower pending: the level in force ends it, a raise ends it, a second lower replaces it and restarts the delay.
    function test_pendingLower_everyRow() public {
        _level(t, 1);
        _level(t, 0);
        uint64 eta = uint64(block.timestamp) + D;
        vm.warp(block.timestamp + 1 hours);
        uint256 s = vm.snapshotState();
        _emits(1, IGovernance.RoleHolderLevelCancelled.selector, abi.encode(uint8(0), eta));
        _is(t, 1, 0, 0);
        vm.warp(eta);
        _is(t, 1, 0, 0);
        vm.revertToState(s);
        vm.recordLogs();
        _level(t, 2);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2, "ended, then raised");
        assertEq(logs[0].topics[0], IGovernance.RoleHolderLevelCancelled.selector);
        assertEq(logs[0].data, abi.encode(uint8(0), eta));
        assertEq(logs[1].topics[0], IGovernance.RoleHolderLevelSet.selector);
        assertEq(logs[1].data, abi.encode(uint8(1), uint8(2)));
        vm.warp(eta);
        _is(t, 2, 0, 0);
        // from 2: a lower to 1, then one to 0 in its place
        _schedules(1, uint64(block.timestamp) + D);
        vm.warp(block.timestamp + 1 hours);
        _schedules(0, uint64(block.timestamp) + D);
        _is(t, 2, 0, uint64(block.timestamp) + D);
        vm.warp(block.timestamp + D - 1);
        _is(t, 2, 0, uint64(block.timestamp) + 1);
        vm.warp(block.timestamp + 1);
        _is(t, 0, 0, 0);
    }

    /// `D` is the longer of the factory's notice period and `grantDelay`, read at the call: a later change moves no `eta`.
    function test_delayIsTheLonger_readAtTheCall() public {
        _level(t, 2);
        notice = 3 days;
        uint64 eta = uint64(block.timestamp) + 3 days;
        _schedules(0, eta);
        notice = 30 days;
        _is(t, 2, 0, eta);
        vm.warp(eta);
        _is(t, 0, 0, 0);
    }

    /// Direct calls, regular + state: each row of the table and a grant at the three levels (level 1 asks the registry's kind).
    function test_gas_setterAndGrant() public {
        uint256[7] memory g;
        g[0] = _gasOf(abi.encodeCall(t.grantRole, (FREEZE, MSIG, _u(t))));
        g[1] = _gasOf(abi.encodeCall(t.setRoleHolderLevel, (1, _u(t))));
        g[2] = _gasOf(abi.encodeCall(t.grantRole, (B.PAUSE, MSIG, _u(t))));
        g[3] = _gasOf(abi.encodeCall(t.setRoleHolderLevel, (2, _u(t))));
        g[4] = _gasOf(abi.encodeCall(t.grantRole, (B.PAUSE, nid(holder), _u(t))));
        g[5] = _gasOf(abi.encodeCall(t.setRoleHolderLevel, (0, _u(t))));
        g[6] = _gasOf(abi.encodeCall(t.setRoleHolderLevel, (2, _u(t))));
        string[7] memory n = [
            "grantRole proposed, level 0",
            "raise 0 to 1",
            "grantRole proposed, level 1, an msig",
            "raise 1 to 2",
            "grantRole proposed, level 2, a contract",
            "lower scheduled",
            "lower ended"
        ];
        uint256[7] memory pin = [uint256(94_097), 51_916, 89_950, 51_916, 87_208, 52_067, 52_075];
        for (uint256 i; i < 7; ++i) {
            emit log_named_uint(n[i], g[i]);
        }
        for (uint256 i; i < 7; ++i) {
            assertEq(g[i], pin[i], n[i]);
        }
    }

    function _gasOf(bytes memory cd) internal returns (uint256) {
        _as(nid(OWNER), address(t), cd);
        return vm.lastCallGas().gasTotalUsed;
    }

    /// `D = 0`: a lower is at once, one event, nothing pending.
    function test_noDelayLowersAtOnce() public {
        IFactoryToken.TokenConfig memory c = _cfg(8);
        c.grantDelay = 0;
        t = _token(8, c);
        _level(t, 2);
        _raises(2, 0); // the event of a change in force, a lower here
        _is(t, 0, 0, 0);
    }

    /// The DEX reads its own factory: the same line.
    function test_dexDelay() public {
        t = _dex(nid(OWNER));
        _raises(0, 2);
        _schedules(1, uint64(block.timestamp) + D);
        notice = 2 days;
        _schedules(0, uint64(block.timestamp) + 2 days);
        vm.warp(block.timestamp + 2 days);
        _is(t, 0, 0, 0);
    }

    /// `transferAdmin`, `acceptAdmin` and `renounceAdmin` move neither the level nor a pending lower.
    function test_pendingLowerAcrossTheAdmin() public {
        _level(t, 2);
        _level(t, 1);
        uint64 eta = uint64(block.timestamp) + D;
        uint256 s = vm.snapshotState();
        _as(nid(OWNER), address(t), abi.encodeCall(t.transferAdmin, (MSIG, _u(t))));
        _as(MSIG, address(t), abi.encodeCall(t.acceptAdmin, ()));
        _is(t, 2, 1, eta);
        uint256 s2 = vm.snapshotState();
        vm.warp(eta);
        _is(t, 1, 0, 0);
        vm.revertToState(s2);
        _as(MSIG, address(t), abi.encodeCall(t.setRoleHolderLevel, (2, _u(t)))); // the new admin ends it
        _is(t, 2, 0, 0);
        vm.revertToState(s);
        _as(nid(OWNER), address(t), abi.encodeCall(t.renounceAdmin, (_u(t))));
        assertEq(t.admin(), 0);
        _is(t, 2, 1, eta);
        vm.warp(eta);
        _is(t, 1, 0, 0);
        // an admin of 0: the level stays for good
        _refused(
            nid(OWNER),
            t,
            abi.encodeCall(t.setRoleHolderLevel, (0, _u(t))),
            abi.encodeWithSelector(IAdmin.NotAdmin.selector, nid(OWNER))
        );
        vm.warp(eta + 3650 days);
        _is(t, 1, 0, 0);
    }
}
