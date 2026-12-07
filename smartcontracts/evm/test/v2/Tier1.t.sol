// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {kindArgs} from "../../script/KindModules.sol";

import {SigCheck} from "../../src/common/SigCheck.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {V2Fixture, UID_, normalInit} from "./helpers/V2Fixture.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IERC20MetaTx} from "../../src/metatx/IERC20MetaTx.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {plainEnv} from "../helpers/Catalogue.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// T2: tầng 1 `NormalToken` (TW2 §4, R141).
contract Tier1Test is V2Fixture {
    address minter = address(0x111);
    address bob = address(0xB0B);

    function setUp() public {
        vm.warp(1_800_000_000);
    }

    function test_initMintsToCreatorAndStoresMinter() public {
        NormalToken t = _normal(address(this), 500, minter);
        assertEq(t.balanceOf(address(this)), 500);
        assertEq(t.totalSupply(), 500);
        assertTrue(t.hasRole(1, nid(minter)));
        assertEq(t.decimals(), 0);
        assertEq(t.kind(), TokenStore.KIND_NORMAL);
    }

    function test_onlyMinterMints() public {
        NormalToken t = _normal(address(this), 0, minter);
        vm.prank(minter);
        t.mint(bob, 7, EnvKit.codeUidOf(address(t)));
        assertEq(t.balanceOf(bob), 7);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, uint8(1), bob));
        t.mint(bob, 1, EnvKit.codeUidOf(address(t)));
    }

    /// P1c: "zero minter means fixed supply" is now "no `MINTABLE` flag".
    function test_noMintableMeansFixedSupply() public {
        normalImpl = address(new NormalToken(address(this), kindArgs(0, address(this), "")));
        IFactoryToken.TokenConfig memory c = normalInit("Points", "PTS", 0, 100, address(this), address(0));
        c.features &= ~uint256(1 << 1); // no MINTABLE
        NormalToken t = NormalToken(_clone(normalImpl, address(this), new address[](0), abi.encode(c)));
        vm.prank(address(0));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, uint8(1)));
        t.mint(bob, 1, EnvKit.codeUidOf(address(t)));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, uint8(1), address(this)));
        t.renounceRole(1, EnvKit.codeUidOf(address(t)));
    }

    function test_renounceMinterIsOneWay() public {
        NormalToken t = _normal(address(this), 0, minter);
        vm.expectEmit(address(t));
        emit IGovernance.RoleRevoked(1, nid(minter), nid(minter));
        vm.prank(minter);
        t.renounceRole(1, EnvKit.codeUidOf(address(t)));
        assertFalse(t.hasRole(1, nid(minter)));
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, uint8(1), minter));
        t.mint(bob, 1, EnvKit.codeUidOf(address(t)));
    }

    function test_holderBurnsOwnBalance() public {
        NormalToken t = _normal(address(this), 100, address(0));
        vm.expectEmit(address(t));
        emit IERC20.Transfer(address(this), address(0), 40);
        t.burn(40);
        assertEq(t.totalSupply(), 60);
        assertEq(t.balanceOf(address(this)), 60);
    }

    /// `burn(uint256)` is allowlisted `AMOUNT(0)`: the fee is on the burned amount, taken after the burn.
    function test_gaslessBurnPaysAmountFee() public {
        uint256 pk = 0xA11CE;
        address alice = vm.addr(pk);
        address feeTaker = address(0xFEE);
        NormalToken t = _normal(alice, 1_000e6, address(0));
        MetaTxLib.MetaTransaction memory m = _call(alice, abi.encodeCall(t.burn, (100e6)), 1, RR | RF | PCT);
        m.fee = 10_000; // 1 %
        m.feeRecipient = feeTaker;
        vm.expectEmit(address(t));
        emit IERC20.Transfer(alice, address(0), 100e6);
        vm.expectEmit(address(t));
        emit IERC20.Transfer(alice, feeTaker, 1e6);
        _execCall(pk, address(t), m);
        assertEq(t.totalSupply(), 900e6);
        assertEq(t.balanceOf(alice), 899e6);
        assertEq(t.balanceOf(feeTaker), 1e6);
        assertEq(t.mtxNonce(MetaTxLib.pad(alice), 1), 1);
    }

    function test_initRefusesUnderlyings() public {
        normalImpl = address(new NormalToken(address(this), kindArgs(0, address(this), "")));
        address[] memory us = new address[](1);
        us[0] = address(0x1234);
        // E5/E6: the underlyings are the config's `legs`, a field of another kind for NORMAL
        IFactoryToken.TokenConfig memory c = normalInit("P", "P", 0, 0, address(this), address(0));
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(us[0], 1, 1);
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 2));
        this.cloneExt(normalImpl, us, abi.encode(c));
    }

    function cloneExt(address impl, address[] memory us, bytes memory d) external returns (address) {
        return _clone(impl, address(this), us, d);
    }

    function test_allowanceOnlyBetweenContracts() public {
        NormalToken t = _normal(address(this), 100, address(0));
        vm.expectRevert(abi.encodeWithSelector(IERC20MetaTx.SpenderNotContract.selector, bob));
        t.approve(bob, 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IERC20MetaTx.CallerNotContract.selector, bob));
        t.approve(address(this), 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IERC20MetaTx.CallerNotContract.selector, bob));
        t.transferFrom(address(this), bob, 0);
    }

    /// An EOA with an EIP-7702 designator (`0xef0100 ‖ addr`) has code but is not a contract here (CTR-TOK-0001); as a
    /// direct caller it is refused earlier, by `_msgSender()` (owner ruling 2026-10-30, D2).
    function test_allowance_7702DelegatedEoaRefused() public {
        NormalToken t = _normal(address(this), 100, address(0));
        vm.etch(bob, abi.encodePacked(hex"ef0100", address(this)));
        assertEq(bob.code.length, 23);
        vm.expectRevert(abi.encodeWithSelector(IERC20MetaTx.SpenderNotContract.selector, bob));
        t.approve(bob, 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SigCheck.CallerDelegated.selector, bob));
        t.approve(address(this), 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SigCheck.CallerDelegated.selector, bob));
        t.transferFrom(address(this), bob, 0);
    }

    function test_unwrapIsNotListedOnTier1() public {
        uint256 pk = 0xA11CE;
        NormalToken t = _normal(vm.addr(pk), 100, address(0));
        bytes4 sel = bytes4(keccak256("unwrap(uint256,address,uint256)"));
        MetaTxLib.MetaTransaction memory m = _call(vm.addr(pk), abi.encodeWithSelector(sel, 1, bob, 0), 1, RR);
        bytes memory s = _signCall(pk, address(t), m);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, sel));
        t.executeMetaTransaction(m, s);
    }
}
