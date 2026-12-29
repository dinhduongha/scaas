// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {V2Fixture, Rate} from "./helpers/V2Fixture.sol";
import {RateAdminForwarder} from "./helpers/V2Mocks.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {ITradeToken} from "../../src/trade/ITradeToken.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {DexLegs} from "../helpers/DexLegs.sol";
import {OrderJson} from "../helpers/OrderJson.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// A leg whose `mtxTrade` (ua-mtx-merge T6: the merged name) delivers `amount + skew` to `o.dex` (no signature, no checks): a lying underlying.
contract SkewLeg {
    mapping(address => uint256) public balanceOf;
    int256 public skew;

    function decimals() external pure returns (uint8) {
        return 0;
    }

    function setSkew(int256 s) external {
        skew = s;
    }

    function setBalance(address a, uint256 v) external {
        balanceOf[a] = v;
    }

    function mtxTrade(ITradeToken.UATradeOrder calldata o, IUARegistry.UASig calldata, ITradeToken.TradeFill calldata)
        external
    {
        balanceOf[o.dex] = uint256(int256(balanceOf[o.dex] + o.amount) + skew);
    }
}

/// Signature wrap of a SCaaS underlying (CTR-TOK-0020): the holder signs a `UAWrapOrder` in the underlying's domain, the
/// wrapper pulling for itself; no allowance anywhere. ua-mtx-merge R39: the merged `mtxWrapOrder(address, UAWrapOrder,
/// UASig)`, here an EOA holder (its id zero-padded, its own key) on tokens with no registry (C); the address `WrapOrder`
/// entry and this file's earlier form are in legacy/ua-mtx-merge/.
contract MtxWrapTest is V2Fixture {
    uint256 constant ALICE_PK = 0xA11CE;
    address alice = vm.addr(ALICE_PK);
    address bob = address(0xB0B);
    NormalToken u;
    WrappedToken w;

    function setUp() public {
        u = _normal(alice, 1_000_000, address(0)); // decimals 0
        w = _single(address(u), 0, 3, 1, _fixedRate()); // 1 u -> 3 w
    }

    function _order(uint256 amount, uint256 minOut, uint256 fee)
        internal
        view
        returns (ITradeToken.UAWrapOrder memory o)
    {
        o.from = MetaTxLib.pad(alice);
        o.wrappedToken = address(w);
        o.amount = amount;
        o.minMinted = minOut;
        o.minFill = amount;
        o.fee = fee;
        o.batch = 7;
        o.nonce = 1;
        o.validUntil = block.timestamp + 300;
    }

    function _sig(ITradeToken.UAWrapOrder memory o) internal view returns (IUARegistry.UASig memory a) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_PK, u.tradeOrderDigest(DexLegs.asTrade(o)));
        a.signature = abi.encodePacked(r, s, v);
    }

    IUARegistry.UASig internal none;

    function test_mtxWrapOrder_mintsAtTheRate_feeToTheSubmitter() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 1_000); // 0.1 % of 3000 = 3
        IUARegistry.UASig memory sig = _sig(o); // before the prank: an external call would consume it
        vm.expectEmit(address(w));
        emit IWrappedToken.UAWrapped(MetaTxLib.pad(alice), address(u), 1000, 2997); // net of the fee (W-Q); R18
        vm.prank(relayer);
        assertEq(w.mtxWrapOrder(address(u), o, sig), 3000);
        assertEq(w.balanceOf(alice), 2997);
        assertEq(w.balanceOf(relayer), 3);
        assertEq(u.balanceOf(address(w)), 1000);
        (,, uint256 reserve,,,) = w.legOf(address(u));
        assertEq(reserve, 1000);
        assertEq(u.allowance(alice, address(w)), 0);
        assertEq(u.pulled(u.tradeOrderDigest(DexLegs.asTrade(o))), 1000);
        assertGe(w.collateralValue(), w.totalSupply());
    }

    /// TS-D16: the wrap-by-signature entry is `mtxWrapOrder`; `mtxWrap` is the named entry of `wrap(uint256)`. The old
    /// `mtxWrap(address, TradeOrder, bytes)` and, since R39, the address `mtxWrapOrder(address, WrapOrder, bytes)` (the
    /// row's old selector `0x423d548d`) have no entry.
    function test_mtxWrapOrderRenamed() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        IUARegistry.UASig memory sig = _sig(o);
        assertEq(
            IWrappedToken.mtxWrapOrder.selector,
            bytes4(
                keccak256(
                    "mtxWrapOrder(address,(bytes32,address,uint256,uint256,uint256,uint256,address,bytes32,uint8,uint256,uint256,uint256),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                )
            ),
            "the row's selector"
        );
        bytes4 old = bytes4(
            keccak256(
                "mtxWrap(address,(address,address,uint256,uint256,uint256,uint256,address,address,address,uint8,uint256,uint256,uint256),bytes)"
            )
        );
        (bool ok, bytes memory ret) = address(w).call(abi.encodePacked(old, abi.encode(address(u), o, sig.signature)));
        assertFalse(ok);
        assertEq(ret.length, 0, "no such function");
        old = bytes4(
            keccak256(
                "mtxWrapOrder(address,(address,address,uint256,uint256,uint256,uint256,address,address,uint8,uint256,uint256,uint256),bytes)"
            )
        );
        assertEq(old, bytes4(0x423d548d), "the address entry's selector");
        (ok, ret) = address(w).call(abi.encodePacked(old, abi.encode(address(u), o, sig.signature)));
        assertFalse(ok);
        assertEq(ret.length, 0, "no such function");
        vm.prank(relayer);
        assertEq(w.mtxWrapOrder(address(u), o, sig), 3000);
    }

    /// The wallet's `UAWrapOrder` JSON, in the underlying's domain, wraps through the wrapper.
    function test_mtxWrapOrder_walletJson() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ALICE_PK, OrderJson.wrap(address(u), DexLegs.asTrade(o), true));
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, s, v);
        vm.prank(relayer);
        assertEq(w.mtxWrapOrder(address(u), o, a), 3000);
    }

    function test_mtxWrapOrder_toDestination() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        o.destination = MetaTxLib.pad(bob);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectEmit(address(w));
        emit IWrappedToken.UAWrapped(MetaTxLib.pad(bob), address(u), 1000, 3000); // the credited party (W-Q); R18
        vm.prank(relayer);
        w.mtxWrapOrder(address(u), o, sig);
        assertEq(w.balanceOf(bob), 3000);
        assertEq(w.balanceOf(alice), 0);
    }

    function test_mtxWrapOrder_signedMinimumIsThePrice() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3001, 0);
        IUARegistry.UASig memory sig = _sig(o);
        bytes32 h = u.tradeOrderDigest(DexLegs.asTrade(o));
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(ITradeToken.PriceLimit.selector, h));
        w.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_relayerBinding() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        o.relayer = bob;
        IUARegistry.UASig memory sig = _sig(o);
        bytes32 h = u.tradeOrderDigest(DexLegs.asTrade(o));
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(ITradeToken.WrongRelayer.selector, h, relayer));
        w.mtxWrapOrder(address(u), o, sig);
        vm.prank(bob);
        w.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_refusals() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnknownUnderlying.selector, address(0xDEAD)));
        w.mtxWrapOrder(address(0xDEAD), o, sig);
        o.wrappedToken = address(u);
        sig = _sig(o);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapOrderInvalid.selector, address(u)));
        w.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_nativeLegIsNotGasless() public {
        WrappedToken n = _single(address(0), 18, 1, 1, _fixedRate());
        ITradeToken.UAWrapOrder memory o = _order(1000, 1000, 0);
        o.wrappedToken = address(n);
        vm.expectRevert(IWrappedToken.NativeNotGasless.selector);
        n.mtxWrapOrder(address(0), o, none);
    }

    function test_mtxWrapOrder_pausedDuringARateChange() public {
        RateAdminForwarder adm = new RateAdminForwarder();
        WrappedToken a = _single(address(u), 0, 3, 1, _adjustable(address(adm)));
        adm.exec(address(a), abi.encodeCall(a.proposeRate, (address(u), 301, 100, EnvKit.codeUidOf(address(a)))));
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        o.wrappedToken = address(a);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapPausedForRateChange.selector, address(u)));
        a.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_anOutsideLegHasNoMtxTrade() public {
        MockERC20 usdc = new MockERC20("USD Coin", "USDC", 6);
        WrappedToken x = _single(address(usdc), 6, 1, 1, _fixedRate());
        ITradeToken.UAWrapOrder memory o = _order(1000, 1000, 0);
        o.wrappedToken = address(x);
        vm.expectRevert();
        x.mtxWrapOrder(address(usdc), o, none);
    }

    function test_mtxWrapOrder_isNotAllowlisted() public view {
        (bytes4[] memory s,,) = w.mtxSelectors();
        for (uint256 i; i < s.length; ++i) {
            assertTrue(s[i] != IWrappedToken.mtxWrapOrder.selector);
        }
    }

    // ------------------------------------------------------------------ more refusals

    function test_mtxWrapOrder_feeIsRoundedUp() public {
        WrappedToken x = _single(address(u), 0, 2999, 1000, _fixedRate()); // 1000 u -> 2999 x
        ITradeToken.UAWrapOrder memory o = _order(1000, 2999, 1_000); // 0.1 % of 2999 = 2.999 -> 3 (floor: 2)
        o.wrappedToken = address(x);
        IUARegistry.UASig memory sig = _sig(o);
        vm.prank(relayer);
        assertEq(x.mtxWrapOrder(address(u), o, sig), 2999);
        assertEq(x.balanceOf(relayer), 3);
        assertEq(x.balanceOf(alice), 2996);
    }

    function test_mtxWrapOrder_disabledLegIsRefused() public {
        address guardian = address(0x6A2D);
        WrappedToken g = _multi(_one(address(u)), _oneU(3), _oneU(1), _fixedRate(), guardian);
        vm.prank(guardian);
        g.disableWrap(address(u), "depeg", EnvKit.codeUidOf(address(g)));
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        o.wrappedToken = address(g);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapDisabledFor.selector, address(u)));
        g.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_tooSmallToMint() public {
        WrappedToken x = _single(address(u), 0, 1, 1000, _fixedRate()); // 999 u -> 0 x
        ITradeToken.UAWrapOrder memory o = _order(999, 1, 0);
        o.wrappedToken = address(x);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(IWrappedToken.WrapTooSmall.selector);
        x.mtxWrapOrder(address(u), o, sig);
    }

    /// The wrap remainder (owner 2026-12-04): the signed order is filled for `used` only, the multiple of the 1000-unit wrap
    /// unit; the other 500 stay with the holder (the order stays open for them). Red before the rule: 1500 pulled, 500 locked.
    function test_mtxWrapOrder_pullsOnlyTheMultiple() public {
        WrappedToken x = _single(address(u), 0, 1, 1000, _fixedRate());
        ITradeToken.UAWrapOrder memory o = _order(1500, 1, 0);
        o.wrappedToken = address(x);
        o.minFill = 1000;
        IUARegistry.UASig memory sig = _sig(o);
        uint256 before = u.balanceOf(alice);
        assertEq(x.mtxWrapOrder(address(u), o, sig), 1);
        assertEq(u.balanceOf(alice), before - 1000, "500 stay with the holder");
        assertEq(u.balanceOf(address(x)), 1000);
        (,, uint256 reserve,,,) = x.legOf(address(u));
        assertEq(reserve, 1000);
        assertEq(u.pulled(u.tradeOrderDigest(DexLegs.asTrade(o))), 1000);
    }

    /// A fill-or-kill order of a non-multiple is refused by the underlying (its `minFill`), nothing locked.
    function test_mtxWrapOrder_fillOrKillNonMultipleRefused() public {
        WrappedToken x = _single(address(u), 0, 1, 1000, _fixedRate());
        ITradeToken.UAWrapOrder memory o = _order(1500, 1, 0); // minFill = amount
        o.wrappedToken = address(x);
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(
            abi.encodeWithSelector(ITradeToken.BelowMinFill.selector, u.tradeOrderDigest(DexLegs.asTrade(o)))
        );
        x.mtxWrapOrder(address(u), o, sig);
    }

    function test_mtxWrapOrder_escrowFlagIsRefusedByTheUnderlying() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        o.flags = 3; // IOC | ESCROW: Path B wants a (amount, 0, 0) fill, the wrapper passes the price
        IUARegistry.UASig memory sig = _sig(o);
        vm.expectRevert(
            abi.encodeWithSelector(ITradeToken.EscrowFillShape.selector, u.tradeOrderDigest(DexLegs.asTrade(o)))
        );
        w.mtxWrapOrder(address(u), o, sig);
    }

    function _skewWrapper() internal returns (SkewLeg leg, WrappedToken x, ITradeToken.UAWrapOrder memory o) {
        leg = new SkewLeg();
        x = _single(address(leg), 0, 1, 1, _fixedRate());
        o = _order(1000, 1000, 0);
        o.wrappedToken = address(x);
    }

    function test_mtxWrapOrder_deliveredLessOrMoreThanSignedIsRefused() public {
        (SkewLeg leg, WrappedToken x, ITradeToken.UAWrapOrder memory o) = _skewWrapper();
        for (uint256 k; k < 2; ++k) {
            leg.setSkew(k == 0 ? -1 : int256(1));
            vm.expectRevert(
                abi.encodeWithSelector(IWrappedToken.WrapReceivedMismatch.selector, 1000, k == 0 ? 999 : 1001)
            );
            x.mtxWrapOrder(address(leg), o, none);
            assertEq(x.totalSupply(), 0);
            (,, uint256 reserve,,,) = x.legOf(address(leg));
            assertEq(reserve, 0);
        }
    }

    function test_mtxWrapOrder_reserveShortfallIsRefused() public {
        (SkewLeg leg, WrappedToken x, ITradeToken.UAWrapOrder memory o) = _skewWrapper();
        x.mtxWrapOrder(address(leg), o, none);
        assertGe(x.collateralValue(), x.totalSupply());
        leg.setBalance(address(x), 999); // below the reserve of 1000
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.ReserveShortfall.selector, address(leg), 999, 1000));
        x.mtxWrapOrder(address(leg), o, none);
    }

    function test_mtxWrapOrder_throughMtxExecuteIsNotAllowlisted() public {
        ITradeToken.UAWrapOrder memory o = _order(1000, 3000, 0);
        bytes memory data = abi.encodeCall(IWrappedToken.mtxWrapOrder, (address(u), o, _sig(o)));
        MetaTxLib.MetaTransaction memory m = _call(alice, data, 1, RR);
        bytes memory sig = _signCall(ALICE_PK, address(w), m);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, IWrappedToken.mtxWrapOrder.selector)
        );
        NormalToken(address(w)).executeMetaTransaction(m, sig);
    }
}
