// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Errors} from "@openzeppelin/contracts/utils/Errors.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {V2Fixture, Rate, wrappedInit} from "./helpers/V2Fixture.sol";
import {RateAdminForwarder} from "./helpers/V2Mocks.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// Kind `WRAPPED` on `GovernanceLib` (CTR-TOK-0022): flags valid for the kind, the rate role and the guardian as roles,
/// `disableFeature(RATE_ADJUSTABLE)` cancels a pending change, the single-asset ABI rule, the leg count, and
/// `WrappedLib` writing only its own namespace.
contract WrappedTest is V2Fixture {
    using stdJson for string;

    uint8 constant RATE = 3;
    uint8 constant GUARD = 4;
    bytes32 constant NS_UNDERLYING = 0x38d6f7edefffa65376a58a6aced8a2c86698d3a0b5d15a785f69ed89d0cd1000;
    bytes32 constant NS_TOKEN = 0x83083067f3d1caf66741d4eeefa9d3f4f0e5b0793677731d6fee7e67b774ac00;

    MockERC20 usdc = new MockERC20("USD Coin", "USDC", 6);
    MockERC20 usdt = new MockERC20("Tether", "USDT", 6);
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    function initExt(address[] memory us, bytes memory d) external returns (address) {
        return _clone(_wrappedImpl(), address(this), us, d);
    }

    function _two() internal view returns (address[] memory us, uint256[] memory one) {
        us = new address[](2);
        (us[0], us[1]) = (address(usdc), address(usdt));
        one = new uint256[](2);
        (one[0], one[1]) = (1, 1);
    }

    function _wrap(WrappedToken t, MockERC20 u, address who, uint256 v) internal {
        u.mint(who, v);
        vm.startPrank(who);
        u.approve(address(t), v);
        t.wrap(address(u), v);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ flags and init

    function test_validFlags_wrappedKind() public {
        (address[] memory us, uint256[] memory one) = _two();
        Rate memory fixedRate;
        IFactoryToken.TokenConfig memory c = wrappedInit(us, one, one, 6, fixedRate, address(0), address(0));
        c.features |= 1 << GovernanceBits.MINTABLE; // a hybrid's bit (spec §5.2, governance T9): only with `maxSupply`
        vm.expectRevert(IWrappedToken.MaxSupplyInvalid.selector);
        this.initExt(us, abi.encode(c));
        c = wrappedInit(us, one, one, 6, fixedRate, address(0), address(0));
        c.roles.rateAdmin = nid(address(new RateAdminForwarder()));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleWithoutFeature.selector, RATE));
        this.initExt(us, abi.encode(c));
        // an EOA rate admin: granted at creation (level 0, CTR-GOV-0038), refused at level 2
        c = wrappedInit(us, one, one, 6, _adjustable(bob), address(0), wrapperOwner);
        IGovernance g = IGovernance(this.initExt(us, abi.encode(c)));
        assertTrue(g.hasRole(RATE, nid(bob)));
        bytes32 u = EnvKit.codeUidOf(address(g));
        vm.startPrank(wrapperOwner);
        g.setRoleHolderLevel(2, u);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, RATE, bob));
        g.grantRole(RATE, nid(bob), u);
        vm.stopPrank();
        // adjustable without an initial rate admin is valid: the owner grants the role later
        c = wrappedInit(us, one, one, 6, _adjustable(address(0)), address(0), wrapperOwner);
        WrappedToken t = WrappedToken(this.initExt(us, abi.encode(c)));
        assertTrue(t.rateAdjustable());
        assertEq(t.kind(), TokenStore.KIND_WRAPPED);
        assertEq(t.features(), (1 << GovernanceBits.PAYABLE) | (1 << RATE));
    }

    /// E6: the factory indexes the same `legs` the token reads; a direct `initialize` with 0 or 9 legs is refused by
    /// the token.
    function test_init_legCount() public {
        Rate memory fixedRate;
        uint256[] memory none;
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.UnderlyingCountInvalid.selector, 0));
        this.initExt(
            new address[](0),
            abi.encode(wrappedInit(new address[](0), none, none, 6, fixedRate, address(0), address(0)))
        );
        address[] memory nine = new address[](9);
        uint256[] memory ones = new uint256[](9);
        for (uint256 i; i < 9; ++i) {
            (nine[i], ones[i]) = (address(new MockERC20("X", "X", 6)), 1);
        }
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.UnderlyingCountInvalid.selector, 9));
        this.initExt(nine, abi.encode(wrappedInit(nine, ones, ones, 6, fixedRate, address(0), address(0))));
    }

    // ------------------------------------------------------------------ rate role (RATE_ADJUSTABLE)

    function test_rateRole_grantRevokeRenounce_leaveTheRate() public {
        RateAdminForwarder adm = new RateAdminForwarder();
        WrappedToken t = _single(address(usdc), 6, 1, 1, _adjustable(address(0)));
        vm.expectRevert(IWrappedToken.NotRateAdmin.selector);
        adm.exec(address(t), abi.encodeCall(t.proposeRate, (address(usdc), 101, 100, EnvKit.codeUidOf(address(t)))));
        vm.prank(wrapperOwner);
        t.grantRole(RATE, nid(address(adm)), EnvKit.codeUidOf(address(t)));
        adm.exec(address(t), abi.encodeCall(t.proposeRate, (address(usdc), 101, 100, EnvKit.codeUidOf(address(t)))));
        vm.prank(wrapperOwner);
        t.revokeRole(RATE, nid(address(adm)), EnvKit.codeUidOf(address(t)));
        vm.expectRevert(IWrappedToken.NotRateAdmin.selector);
        adm.exec(address(t), abi.encodeCall(t.cancelRate, (EnvKit.codeUidOf(address(t)))));
        // revoking leaves the pending change and the rate as they are
        (address u,,, uint64 eta) = t.pendingRate();
        assertEq(u, address(usdc));
        assertGt(eta, 0);
        assertTrue(t.rateAdjustable());
        vm.prank(wrapperOwner);
        t.grantRole(RATE, nid(address(adm)), EnvKit.codeUidOf(address(t)));
        adm.exec(address(t), abi.encodeCall(t.renounceRole, (RATE, EnvKit.codeUidOf(address(t)))));
        assertFalse(t.hasRole(RATE, nid(address(adm))));
        assertTrue(t.rateAdjustable());
    }

    function test_disableRateAdjustable_cancelsThePendingChange_andFixesTheRate() public {
        RateAdminForwarder adm = new RateAdminForwarder();
        WrappedToken t = _single(address(usdc), 6, 1, 1, _adjustable(address(adm)));
        adm.exec(address(t), abi.encodeCall(t.proposeRate, (address(usdc), 101, 100, EnvKit.codeUidOf(address(t)))));
        usdc.mint(alice, 10);
        vm.prank(alice);
        usdc.approve(address(t), 10);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapPausedForRateChange.selector, address(usdc)));
        t.wrap(10);
        vm.expectEmit(address(t));
        emit IGovernance.FeatureDisabled(RATE, nid(wrapperOwner));
        vm.expectEmit(address(t));
        emit IWrappedToken.RateChangeCancelled(address(usdc));
        vm.prank(wrapperOwner);
        t.disableFeature(RATE, EnvKit.codeUidOf(address(t)));
        (address u, uint96 n, uint96 d, uint64 eta) = t.pendingRate();
        assertEq(abi.encode(u, n, d, eta), abi.encode(address(0), uint96(0), uint96(0), uint64(0)));
        assertFalse(t.rateAdjustable());
        vm.prank(alice);
        t.wrap(10);
        vm.expectRevert(IWrappedToken.RateFixed.selector);
        adm.exec(address(t), abi.encodeCall(t.proposeRate, (address(usdc), 101, 100, EnvKit.codeUidOf(address(t)))));
        vm.expectRevert(IWrappedToken.RateFixed.selector);
        adm.exec(address(t), abi.encodeCall(t.executeRate, (EnvKit.codeUidOf(address(t)))));
    }

    function test_disableRateAdjustable_withNothingPending_emitsNoCancel() public {
        RateAdminForwarder adm = new RateAdminForwarder();
        WrappedToken t = _single(address(usdc), 6, 1, 1, _adjustable(address(adm)));
        vm.recordLogs();
        vm.prank(wrapperOwner);
        t.disableFeature(RATE, EnvKit.codeUidOf(address(t)));
        assertEq(vm.getRecordedLogs().length, 1); // FeatureDisabled only
    }

    // ------------------------------------------------------------------ guardian (WRAP_DISABLEABLE)

    function test_guardianRole_disableWrap_oneWay_andFlagGates() public {
        (address[] memory us, uint256[] memory one) = _two();
        WrappedToken t = _multi(us, one, one, _fixedRate(), bob); // an EOA guardian is allowed
        vm.prank(alice);
        vm.expectRevert(IWrappedToken.NotGuardian.selector);
        t.disableWrap(address(usdt), "x", EnvKit.codeUidOf(address(t)));
        vm.expectEmit(address(t));
        emit IWrappedToken.WrapDisabled(address(usdt), nid(bob), "depeg");
        vm.prank(bob);
        t.disableWrap(address(usdt), "depeg", EnvKit.codeUidOf(address(t)));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapDisabledFor.selector, address(usdt)));
        t.disableWrap(address(usdt), "again", EnvKit.codeUidOf(address(t)));
        // a disabled flag stops the role: the guardian keeps the role but has no power
        vm.prank(wrapperOwner);
        t.disableFeature(GUARD, EnvKit.codeUidOf(address(t)));
        assertTrue(t.hasRole(GUARD, nid(bob)));
        vm.prank(bob);
        vm.expectRevert(IWrappedToken.NotGuardian.selector);
        t.disableWrap(address(usdc), "late", EnvKit.codeUidOf(address(t)));
    }

    function test_guardianRenounces() public {
        (address[] memory us, uint256[] memory one) = _two();
        WrappedToken t = _multi(us, one, one, _fixedRate(), bob);
        vm.prank(bob);
        t.renounceRole(GUARD, EnvKit.codeUidOf(address(t)));
        vm.prank(bob);
        vm.expectRevert(IWrappedToken.NotGuardian.selector);
        t.disableWrap(address(usdt), "x", EnvKit.codeUidOf(address(t)));
    }

    // ------------------------------------------------------------------ single-asset ABI (CTR-TOK-0007)

    function test_singleAssetAbi_onlyWithExactlyOneLeg() public {
        (address[] memory us, uint256[] memory one) = _two();
        WrappedToken m = _multi(us, one, one, _fixedRate(), address(0));
        _wrap(m, usdc, alice, 100);
        vm.startPrank(alice);
        vm.expectRevert(IWrappedToken.UnderlyingRequired.selector);
        m.wrap(1);
        vm.expectRevert(IWrappedToken.UnderlyingRequired.selector);
        m.unwrap(1, alice);
        vm.expectRevert(IWrappedToken.UnderlyingRequired.selector);
        m.unwrap(1, alice, 0);
        vm.stopPrank();
        assertEq(m.underlying(), address(0));
        assertEq(m.underlyings().length, 2);

        WrappedToken s = _single(address(usdc), 6, 1, 1, _fixedRate());
        assertEq(s.underlying(), address(usdc));
        // the per-leg ABI works on one leg too
        _wrap(s, usdc, alice, 50);
        vm.prank(alice);
        (uint256 out, uint256 burned) = s.unwrap(address(usdc), 20, bob, 20);
        assertEq(out, 20);
        assertEq(burned, 20);
        assertEq(usdc.balanceOf(bob), 20);
    }

    // ------------------------------------------------------------------ storage (CTR-TOK-0024)

    /// `WrappedLib` keeps the legs in `scaas.underlying`: leg i at `keccak256(i ‖ NS)` (+1 rate, +2 reserve);
    /// a wrap and a rate proposal write nothing in `scaas.token`.
    function test_underlyingStateLivesInItsNamespace() public {
        RateAdminForwarder adm = new RateAdminForwarder();
        WrappedToken t = _single(address(usdc), 6, 3, 7, _adjustable(address(adm)));
        bytes32[12] memory tokBefore;
        for (uint256 i; i < 12; ++i) {
            tokBefore[i] = vm.load(address(t), bytes32(uint256(NS_TOKEN) + i));
        }
        usdc.mint(address(this), 1_000);
        usdc.approve(address(t), 1_000);
        t.wrap(1_000);
        adm.exec(address(t), abi.encodeCall(t.proposeRate, (address(usdc), 3, 7, EnvKit.codeUidOf(address(t)))));
        for (uint256 i; i < 12; ++i) {
            assertEq(vm.load(address(t), bytes32(uint256(NS_TOKEN) + i)), tokBefore[i]);
        }
        bytes32 leg0 = keccak256(abi.encode(uint256(0), NS_UNDERLYING));
        assertEq(address(uint160(uint256(vm.load(address(t), leg0)))), address(usdc));
        uint256 rate = uint256(vm.load(address(t), bytes32(uint256(leg0) + 1)));
        assertEq(rate & type(uint96).max, 3);
        assertEq(rate >> 96, 7);
        // the reserve holds `used` = ceil(floor(1000*3/7)*7/3) = 999 (CTR-TOK-0004 Change, owner 2026-12-04)
        assertEq(uint256(vm.load(address(t), bytes32(uint256(leg0) + 2))), 999);
        // nothing below slot 6 except the ERC-20 state: no `_legCount` in the linear layout
        for (uint256 s = 3; s < 8; ++s) {
            assertEq(vm.load(address(t), bytes32(s)), bytes32(0));
        }
    }

    /// Errors raised inside the external `WrappedLib` (OpenZeppelin's `FailedCall`, `SafeERC20FailedOperation`,
    /// `InsufficientBalance`) are in the token ABI only if `IWrappedToken` declares them.
    /// R4 (metatx split): an error raised only inside a linked library must still be in the token's ABI, so a client
    /// decodes it (`SigCheckGasStarved`, `ModeFeeInvalid`, `FeeRecipientRequired`, `HtsQueryFailed`, …). Checked for
    /// `WrappedLib` × `WrappedToken` and `MtxPipelineLib` × every kind's artifact.
    function test_libraryErrorsAreInTheTokenAbi() public view {
        _requireErrorsIn("WrappedLib", "WrappedToken");
        string[6] memory kinds = [
            "NormalToken",
            "WrappedToken",
            "NormalZetherToken",
            "WrappedZetherToken",
            "NormalPqzToken",
            "WrappedPqzToken"
        ];
        for (uint256 k; k < kinds.length; ++k) {
            _requireErrorsIn("MtxPipelineLib", kinds[k]);
            _requireErrorsIn("RoleHolderLevelLib", kinds[k]);
        }
        _requireErrorsIn("RoleHolderLevelLib", "SCaaSDex");
    }

    /// The same for the ledger bodies, the auditor list and the router's checks, moved to linked libraries (owner 2026-12-24):
    /// a frame of its own, for the artifacts of one test fill the memory gas.
    function test_movedLibraryErrorsAreInTheFaceAbi() public view {
        _requireErrorsIn("FaceLedgerLib", "NormalZetherRegulatedToken");
        _requireErrorsIn("FaceLedgerLib", "WrappedZetherRegulatedToken");
        _requireErrorsIn("FaceLedgerLib", "WrappedPqzRegulatedToken");
        _requireErrorsIn("ZetherAuditorLib", "NormalZetherToken");
        _requireErrorsIn("ZetherAuditorLib", "WrappedZetherToken");
        _requireErrorsIn("ZetherAuditorLib", "NormalZetherRegulatedToken");
        _requireErrorsIn("ZetherAuditorLib", "WrappedZetherRegulatedToken");
        _requireErrorsIn("GovernanceRouterLib", "GovernanceRouter");
    }

    function test_pqzAuditorErrorsAreInTheFaceAbi() public view {
        _requireErrorsIn("PqzAuditorLib", "NormalPqzToken");
        _requireErrorsIn("PqzAuditorLib", "WrappedPqzToken");
        _requireErrorsIn("PqzAuditorLib", "NormalPqzRegulatedToken");
        _requireErrorsIn("PqzAuditorLib", "WrappedPqzRegulatedToken");
    }

    /// The four libraries of the taxed payments, each against both faces it runs behind (review S3-02).
    function test_taxLibraryErrorsAreInTheFaceAbi_zether() public view {
        _requireErrorsIn("ZetherTaxLib", "NormalZetherRegulatedToken");
        _requireErrorsIn("ZetherTaxLib", "WrappedZetherRegulatedToken");
        _requireErrorsIn("ZetherPoolTaxLib", "NormalZetherRegulatedToken");
        _requireErrorsIn("ZetherPoolTaxLib", "WrappedZetherRegulatedToken");
    }

    function test_taxLibraryErrorsAreInTheFaceAbi_pqz() public view {
        _requireErrorsIn("PqzTaxLib", "NormalPqzRegulatedToken");
        _requireErrorsIn("PqzTaxLib", "WrappedPqzRegulatedToken");
        _requireErrorsIn("PqzPoolTaxLib", "NormalPqzRegulatedToken");
        _requireErrorsIn("PqzPoolTaxLib", "WrappedPqzRegulatedToken");
    }

    /// What the two families' libraries raise on every kind: the data contract that fails, and on PQZ a starved check.
    function test_storeAndGasErrorsAreInTheBaseFaceAbi() public view {
        string[4] memory kinds = ["NormalZetherToken", "WrappedZetherToken", "NormalPqzToken", "WrappedPqzToken"];
        for (uint256 k; k < 4; ++k) {
            (bytes4[] memory have,) = _errorSelectors(_artifact(kinds[k]));
            (bool store, bool starved) = (false, k < 2);
            for (uint256 j; j < have.length; ++j) {
                store = store || have[j] == SSTORE2.SSTORE2WriteFailed.selector;
                starved = starved || have[j] == UAKinds.UAVerifyGas.selector;
            }
            assertTrue(store && starved, string.concat(kinds[k], " ABI lacks SSTORE2WriteFailed or UAVerifyGas"));
        }
    }

    /// What a linked library raises on a call of the face's entry and the face named nowhere (`gen_faces.py` lists the entries
    /// and why each other error is out of reach): the PQZ kinds, `PqzStateLib` and `PqzPoolExitLib`.
    function test_linkedErrorsAreInThePqzFaceAbi() public view {
        bytes4[] memory want = new bytes4[](11);
        want[0] = IPqzToken.OpUnsupported.selector;
        want[1] = IPqzToken.RollOverSignedOnly.selector;
        want[2] = IPqzToken.SkipRange.selector;
        want[3] = IPqzToken.SkipTrivial.selector;
        want[4] = IPqzToken.VerifierFeeAboveMax.selector;
        want[5] = IPqzToken.VerifierFeePending.selector;
        want[6] = IPqzToken.VerifierFeeSame.selector;
        want[7] = IPqzToken.VerifierFeeNotReady.selector;
        want[8] = PqzSafety.SelfTestFailed.selector;
        want[9] = PqzSafety.NotPqz.selector;
        want[10] = IUARegistry.UAPqzHolder.selector;
        _requireSelectorsIn(want, "NormalPqzToken");
        _requireSelectorsIn(want, "WrappedPqzToken");
        _requireSelectorsIn(want, "NormalPqzRegulatedToken");
        _requireSelectorsIn(want, "WrappedPqzRegulatedToken");
    }

    /// The Zether kinds: a pool deposit's one leg, its key and its link, and the pool's paged views.
    function test_linkedErrorsAreInTheZetherFaceAbi() public view {
        bytes4[] memory want = new bytes4[](4);
        want[0] = IZetherPool.BadSigma.selector;
        want[1] = IZetherToken.PoolDepositLegs.selector;
        want[2] = IZetherToken.PoolSinkKey.selector;
        want[3] = IOpenFactory.PageTooLarge.selector;
        _requireSelectorsIn(want, "NormalZetherToken");
        _requireSelectorsIn(want, "WrappedZetherToken");
        _requireSelectorsIn(want, "NormalZetherRegulatedToken");
        _requireSelectorsIn(want, "WrappedZetherRegulatedToken");
    }

    /// `GovernanceLib` on every kind: `disableFeature(8 | 9)`; `enableFeature` on the regulated ones; a delegable grant of
    /// bit 32 on every one (the confidential faces named it before); `rescue`'s failed transfer on every one (the wrapped
    /// faces named it before).
    function test_governanceErrorsAreInTheFaceAbi_plain() public view {
        _requireGovernance(["NormalToken", "WrappedToken", "NormalZetherToken"], false);
        _requireGovernance(["WrappedZetherToken", "NormalPqzToken", "WrappedPqzToken"], false);
    }

    function test_governanceErrorsAreInTheFaceAbi_regulated() public view {
        _requireGovernance(["NormalRegulatedToken", "WrappedRegulatedToken", "NormalZetherRegulatedToken"], true);
        _requireGovernance(["WrappedZetherRegulatedToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"], true);
    }

    function _requireGovernance(string[3] memory kinds, bool regulated) internal view {
        bytes4[] memory want = new bytes4[](regulated ? 6 : 4);
        want[0] = IGovernance.FeatureNotDisableable.selector;
        want[1] = IGovernance.DelegableRefused.selector;
        want[2] = SafeERC20.SafeERC20FailedOperation.selector;
        want[3] = Errors.FailedCall.selector;
        if (regulated) {
            want[4] = IGovernance.FeatureNotEnableable.selector;
            want[5] = IGovernance.FeatureAlreadySet.selector;
        }
        for (uint256 k; k < kinds.length; ++k) {
            _requireSelectorsIn(want, kinds[k]);
        }
    }

    function _requireSelectorsIn(bytes4[] memory want, string memory tokName) internal view {
        (bytes4[] memory have,) = _errorSelectors(_artifact(tokName));
        for (uint256 i; i < want.length; ++i) {
            bool found;
            for (uint256 j; j < have.length; ++j) {
                found = found || have[j] == want[i];
            }
            assertTrue(found, string.concat(tokName, " ABI lacks ", vm.toString(abi.encodePacked(want[i]))));
        }
    }

    function _requireErrorsIn(string memory libName, string memory tokName) internal view {
        (bytes4[] memory want, string[] memory names) = _errorSelectors(_artifact(libName));
        (bytes4[] memory have,) = _errorSelectors(_artifact(tokName));
        assertGt(want.length, 0);
        for (uint256 i; i < want.length; ++i) {
            bool found;
            for (uint256 j; j < have.length; ++j) {
                found = found || have[j] == want[i];
            }
            assertTrue(
                found,
                string.concat(
                    tokName, " ABI lacks ", libName, ".", names[i], " ", vm.toString(abi.encodePacked(want[i]))
                )
            );
        }
    }

    function _artifact(string memory c) internal view returns (string memory) {
        return vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/", c, ".sol/", c, ".json"));
    }

    function _errorSelectors(string memory art) internal view returns (bytes4[] memory out, string[] memory names) {
        uint256 n;
        while (vm.keyExistsJson(art, _at(".abi[", n, "]"))) ++n;
        bytes4[] memory tmp = new bytes4[](n);
        string[] memory tmpN = new string[](n);
        uint256 k;
        for (uint256 i; i < n; ++i) {
            if (!_eq(art.readString(_at(".abi[", i, "].type")), "error")) continue;
            tmpN[k] = art.readString(_at(".abi[", i, "].name"));
            string memory sig = string.concat(tmpN[k], "(");
            for (
                uint256 j;
                vm.keyExistsJson(art, _at(".abi[", i, string.concat("].inputs[", vm.toString(j), "]")));
                ++j
            ) {
                sig = string.concat(
                    sig,
                    j == 0 ? "" : ",",
                    art.readString(_at(".abi[", i, string.concat("].inputs[", vm.toString(j), "].type")))
                );
            }
            tmp[k++] = bytes4(keccak256(bytes(string.concat(sig, ")"))));
        }
        out = new bytes4[](k);
        names = new string[](k);
        for (uint256 i; i < k; ++i) {
            (out[i], names[i]) = (tmp[i], tmpN[i]);
        }
    }

    function _at(string memory a, uint256 i, string memory b) internal pure returns (string memory) {
        return string.concat(a, vm.toString(i), b);
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
