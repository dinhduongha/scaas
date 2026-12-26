// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {ITradeToken, ILiquidityPullToken} from "../../src/trade/ITradeToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {DexLegs} from "../helpers/DexLegs.sol";
import {nid} from "../helpers/Ids.sol";
import {MockV2Factory, MockV2LiquidityPair} from "../liquidity/LiquidityMocks.sol";
import {UACall} from "./UACall.sol";
import {UADexBase} from "./UADex.t.sol";

/// CLI-SDK-0041 test (i): a 2-of-3 `msig` (two EOAs and a `p256` UA) signs as its own UA, under `trade`, with `keyData` and
/// `signature` empty: a `UATradeOrder` of a SCaaS token whose ledger is on (`mtxTrade` through the DEX's settlement), a
/// `LiquidityOrder` of two such inputs (`mtxLiquidityPull` through `mtxLiquidity`), `CancelUAOrder` and
/// `UAInvalidateNonces`. Each call is first refused with one change of the signature (`_bad`), then lands with the signature
/// those changed.
contract UAMsigOrdersTest is UADexBase {
    address internal constant RECV = address(0xC0FFEE);
    uint256 internal constant SHORT = 0; // one member below the threshold
    uint256 internal constant TWICE = 1; // the same member twice
    uint256 internal constant UNACCEPTED = 2; // the second member did not accept its slot
    uint256 internal constant PURPOSE = 3; // over `metatx`
    uint256 internal constant DOMAIN = 4; // the digest of the same struct in another contract's domain
    uint256 internal constant NBAD = 5;

    MockV2LiquidityPair internal pair;
    bytes internal key; // the structure's key data
    bytes32 internal ms;

    function setUp() public override {
        super.setUp();
        Member[] memory m = new Member[](3);
        m[0] = Member(UAKinds.EVM_EOA, _pad(alice), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(dave), 1);
        m[2] = Member(UAKinds.P256, uaP, 1);
        key = _msigKey(2, m);
        ms = UACall.register(lreg, UAKinds.MSIG, key, _none(), "", "");
        lreg.acceptMembership(ms, _acceptEoaSig(key, ALICE_PK));
        lreg.acceptMembership(ms, _acceptKeySig(key, UAKinds.P256, _key(UAKinds.P256)));
        vm.prank(alice);
        A.transferToUA(ms, 100_000);
        vm.prank(bob);
        B.transferToUA(ms, 100_000);
        pair = MockV2LiquidityPair(new MockV2Factory().createPair(address(A), address(B)));
    }

    // ----- signatures -----

    /// Member `id` over `h` under `purpose` in the structure.
    function _member(bytes32 id, bytes32 purpose, bytes32 h) internal view returns (IUARegistry.MemberSig memory s) {
        bytes32 md = _memberDigest(ms, purpose, h);
        s.index = _indexOf(key, id);
        s.sig = id == uaP
            ? _sig(_key(UAKinds.P256), UAKinds.uaMessage(UAKinds.P256, UAKinds.PURPOSE_MEMBER, md))
            : _nativeSig(lreg, id == _pad(alice) ? ALICE_PK : DAVE_PK, UAKinds.PURPOSE_MEMBER, md);
    }

    function _by(bytes32 a, bytes32 b, bytes32 purpose, bytes32 h) internal view returns (IUARegistry.UASig memory s) {
        s.members = new IUARegistry.MemberSig[](2);
        (s.members[0], s.members[1]) = (_member(a, purpose, h), _member(b, purpose, h));
        if (s.members[0].index > s.members[1].index) {
            (s.members[0], s.members[1]) = (s.members[1], s.members[0]);
        }
    }

    function _good(bytes32 h) internal view returns (IUARegistry.UASig memory) {
        return _by(_pad(alice), uaP, UAKinds.PURPOSE_TRADE, h);
    }

    /// `_good(h)` with the one change `i`; `other`: the digest of the same struct in another domain.
    function _bad(uint256 i, bytes32 h, bytes32 other) internal view returns (IUARegistry.UASig memory s) {
        assertNotEq(h, other, "the other domain's digest");
        if (i == SHORT) {
            s.members = new IUARegistry.MemberSig[](1);
            s.members[0] = _good(h).members[0];
        } else if (i == TWICE) {
            s = _good(h);
            s.members[1] = s.members[0];
        } else if (i == UNACCEPTED) {
            s = _by(_pad(alice), _pad(dave), UAKinds.PURPOSE_TRADE, h);
        } else if (i == PURPOSE) {
            s = _by(_pad(alice), uaP, UAKinds.PURPOSE_METATX, h);
        } else {
            s = _good(other);
        }
    }

    function _unauthorized() internal view returns (bytes memory) {
        return abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ms);
    }

    // ----- a trade order -----

    function _book(ITradeToken.UATradeOrder memory o, IUARegistry.UASig memory s)
        internal
        view
        returns (ISCaaSDex.Settlement[] memory)
    {
        return
            _s(DexLegs.uaLeg(address(A), o, s, 1000), _natLeg(address(B), _nat(bob, address(A), 2000, 1000, 0), 2000));
    }

    function test_tradeOrder_mtxTrade() public {
        ITradeToken.UATradeOrder memory o = _ua(ms, address(B), 1000, 2000, 0);
        (bytes32 h, bytes32 other) = (A.tradeOrderDigest(o), B.tradeOrderDigest(o));
        for (uint256 i; i < NBAD; ++i) {
            _expectOne(_book(o, _bad(i, h, other)), _unauthorized());
        }
        assertEq(A.pulled(h), 0);
        assertTrue(_settle(_book(o, _good(h))), "a 2-of-3 msig's order settles");
        assertEq(A.balanceOfUA(ms), 99_000);
        assertEq(B.balanceOfUA(ms), 102_000);
        assertEq(A.pulled(h), 1000);
    }

    /// The third member counts once it accepts its slot; any two do.
    function test_tradeOrder_theThirdMemberAfterItsAcceptance() public {
        lreg.acceptMembership(ms, _acceptEoaSig(key, DAVE_PK));
        ITradeToken.UATradeOrder memory o = _ua(ms, address(B), 1000, 2000, 0);
        bytes32 h = A.tradeOrderDigest(o);
        assertTrue(_settle(_book(o, _by(_pad(alice), _pad(dave), UAKinds.PURPOSE_TRADE, h))));
        assertEq(A.balanceOfUA(ms), 99_000);
    }

    // ----- a liquidity order -----

    function _order() internal view returns (ITradeToken.LiquidityOrder memory o) {
        o.from = ms;
        o.inputs = new ITradeToken.LiquidityToken[](2);
        o.inputs[0] = ITradeToken.LiquidityToken(address(A), 50_000);
        o.inputs[1] = ITradeToken.LiquidityToken(address(B), 50_000);
        o.outputs = new ITradeToken.LiquidityToken[](1);
        o.outputs[0] = ITradeToken.LiquidityToken(address(pair), 48_000);
        o.recipient = _pad(RECV);
        o.relayer = RELAYER;
        o.batch = 3;
        o.validUntil = block.timestamp + 300;
    }

    function _add(ITradeToken.LiquidityOrder memory o, IUARegistry.UASig memory s, bytes memory err) internal {
        ISCaaSDex.LiquidityPlan memory p;
        (p.order, p.auth, p.pull) = (o, s, new uint256[](2));
        (p.pull[0], p.pull[1]) = (o.inputs[0].amount, o.inputs[1].amount);
        ISCaaSDex.Interaction[] memory xs = new ISCaaSDex.Interaction[](3);
        xs[0] = ISCaaSDex.Interaction(address(A), abi.encodeCall(IERC20.transfer, (address(pair), 50_000)));
        xs[1] = ISCaaSDex.Interaction(address(B), abi.encodeCall(IERC20.transfer, (address(pair), 50_000)));
        xs[2] = ISCaaSDex.Interaction(address(pair), abi.encodeCall(MockV2LiquidityPair.mint, (address(dex))));
        if (err.length != 0) vm.expectRevert(err);
        vm.prank(RELAYER);
        dex.mtxLiquidity(p, xs);
    }

    function test_liquidityOrder_mtxLiquidityPull() public {
        ITradeToken.LiquidityOrder memory o = _order();
        SCaaSDex dex2 = SCaaSDex(
            f.createDex(
                1,
                abi.encode(ISCaaSDex.DexConfig(nid(address(this)), 200_000, TREASURY, false, 0, address(0), 0, 0)),
                "another"
            )
        );
        (bytes32 h, bytes32 other) = (dex.liquidityOrderDigest(o), dex2.liquidityOrderDigest(o));
        for (uint256 i; i < NBAD; ++i) {
            _add(o, _bad(i, h, other), _unauthorized());
        }
        assertEq(A.balanceOfUA(ms) + B.balanceOfUA(ms), 200_000);
        vm.expectCall(address(A), abi.encodeWithSelector(ILiquidityPullToken.mtxLiquidityPull.selector), 1);
        vm.expectCall(address(B), abi.encodeWithSelector(ILiquidityPullToken.mtxLiquidityPull.selector), 1);
        _add(o, _good(h), "");
        assertEq(A.balanceOfUA(ms), 50_000);
        assertEq(B.balanceOfUA(ms), 50_000);
        assertGt(pair.balanceOf(RECV), 48_000);
    }

    // ----- the cancels on the token -----

    function test_cancelUAOrder() public {
        ITradeToken.UATradeOrder memory o = _ua(ms, address(B), 1000, 2000, 0);
        (bytes32 c, bytes32 other) = (A.cancelOrderDigest(o), B.cancelOrderDigest(o));
        for (uint256 i; i < NBAD; ++i) {
            IUARegistry.UASig memory s = _bad(i, c, other);
            vm.expectRevert(_unauthorized());
            A.mtxCancelOrder(o, s);
        }
        bytes32 h = A.tradeOrderDigest(o);
        A.mtxCancelOrder(o, _good(c));
        assertEq(A.pulled(h), 1000);
        _expectOne(_book(o, _good(h)), abi.encodeWithSelector(ITradeToken.OrderClosed.selector, h));
    }

    /// The lane of an input token closes a trade order and a liquidity order of it (CLI-SDK-0041 (6)).
    function test_invalidateNonces() public {
        ITradeToken.UATradeOrder memory o = _ua(ms, address(B), 1000, 2000, 0);
        ITradeToken.LiquidityOrder memory l = _order();
        (o.batch, o.nonce) = (3, 0);
        (bytes32 v, bytes32 other) = (A.invalidateNoncesDigest(ms, 3, 1), B.invalidateNoncesDigest(ms, 3, 1));
        for (uint256 i; i < NBAD; ++i) {
            IUARegistry.UASig memory s = _bad(i, v, other);
            vm.expectRevert(_unauthorized());
            A.mtxInvalidateNonces(ms, 3, 1, s);
        }
        assertEq(A.minNonce(ms, 3), 0);
        A.mtxInvalidateNonces(ms, 3, 1, _good(v));
        assertEq(A.minNonce(ms, 3), 1);
        bytes32 h = A.tradeOrderDigest(o);
        _expectOne(_book(o, _good(h)), abi.encodeWithSelector(ITradeToken.NonceInvalidated.selector, h));
        h = dex.liquidityOrderDigest(l);
        _add(l, _good(h), abi.encodeWithSelector(ITradeToken.NonceInvalidated.selector, h));
    }
}
