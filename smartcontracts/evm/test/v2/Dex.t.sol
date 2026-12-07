// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {Test, Vm} from "forge-std/Test.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {DexLegs} from "../helpers/DexLegs.sol";
import {ITradeToken} from "../../src/trade/ITradeToken.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {UID_, normalInit} from "./helpers/V2Fixture.sol";
import {plainEnv, Catalogue} from "../helpers/Catalogue.sol";
import {SigCheck} from "../../src/common/SigCheck.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// A DEX release answering `factory()` (its deployer) on another chain.
contract OtherChainDex {
    address immutable F = msg.sender;

    function factory() external view returns (address) {
        return F;
    }

    function chainUid() external pure returns (bytes32) {
        return keccak256("other chain");
    }
}

/// A DEX release answering nothing the factory asks.
contract MutedDex {}

/// ERC-1271 makers that must not take other settlements down with them.
contract Burner1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4 r) {
        r = 0;
        while (true) {}
    }
}

contract Bomb1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        assembly { return(0, 200000) }
    }
}

/// `SCaaSDex` as a factory clone (CTR-DEX-0024) settling SCaaS legs (CTR-DEX-0016, -0017, -0011): one taker against many makers,
/// every leg pulled through its token's `mtxTrade`, every party paid in the same call, the fee split, conservation.
contract DexTest is Test {
    uint256 constant ALICE_PK = 0xA11CE;
    uint256 constant BOB_PK = 0xB0B;
    uint256 constant CAROL_PK = 0xCA401;
    address alice = vm.addr(ALICE_PK);
    address bob = vm.addr(BOB_PK);
    address carol = vm.addr(CAROL_PK);
    address registrar = address(0xF00D);
    address admin = address(0xAD);
    address treasury = address(0x7EA5);
    address relayer = address(0xBEEF);

    OpenFactory f;
    SCaaSDex dexImpl;
    SCaaSDex dex;
    NormalToken a; // the taker sells A
    NormalToken b; // the makers sell B

    function setUp() public {
        f = EnvKit.factory(registrar, UID_, 0);
        Catalogue.plain(
            f, IOpenFactory.TokenKind.NORMAL, 1, type(NormalToken).creationCode, address(0), address(0), false
        );
        dexImpl = SCaaSDex(Catalogue.dex(f, 1, type(SCaaSDex).creationCode, address(0)));
        a = NormalToken(
            f.createToken(
                IOpenFactory.TokenKind.NORMAL, 1, abi.encode(normalInit("A", "A", 0, 1e6, alice, address(0))), "a"
            )
        );
        IFactoryToken.TokenConfig memory cb = normalInit("B", "B", 0, 1e6, bob, address(0));
        b = NormalToken(f.createToken(IOpenFactory.TokenKind.NORMAL, 1, abi.encode(cb), "b"));
        vm.prank(bob);
        b.transfer(carol, 500_000);
        dex = SCaaSDex(
            f.createDex(
                1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 200_000, treasury, false, 0, address(0), 0, 0)), "dex"
            )
        );
        vm.prank(admin);
        dex.setMarket(address(a), address(b), true, EnvKit.codeUidOf(address(dex)));
    }

    // ------------------------------------------------------------------ helpers

    function _order(address from, NormalToken receiveToken, uint256 amount, uint256 receiveAmount, uint256 fee)
        internal
        view
        returns (ITradeToken.TradeOrder memory o)
    {
        o.from = from;
        o.receiveToken = address(receiveToken);
        o.amount = amount;
        o.receiveAmount = receiveAmount;
        o.fee = fee;
        o.dex = address(dex);
        o.batch = 1;
        o.nonce = 1;
        o.validUntil = block.timestamp + 300;
    }

    function _leg(uint256 pk, NormalToken sell, ITradeToken.TradeOrder memory o, uint256 fill)
        internal
        view
        returns (DexLegs.Leg memory l)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, sell.tradeOrderDigest(DexLegs.ua(o)));
        l = DexLegs.Leg(address(sell), o, abi.encodePacked(r, s, v), fill);
    }

    function _one(DexLegs.Settlement memory s) internal pure returns (DexLegs.Settlement[] memory ss) {
        ss = new DexLegs.Settlement[](1);
        ss[0] = s;
    }

    /// Alice sells 1000 A for at least 1900 B (fee 0.3 %); Bob sells 1000 B for 500 A, Carol 1000 B for 520 A (fee 0.1 %).
    function _book() internal view returns (DexLegs.Settlement memory s) {
        s.ref = "r1";
        s.makers = new DexLegs.Leg[](2);
        s.makers[0] = _leg(BOB_PK, b, _order(bob, a, 1000, 500, 1_000), 1000);
        s.makers[1] = _leg(CAROL_PK, b, _order(carol, a, 1000, 520, 1_000), 1000);
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 1020, 1900, 3_000), 1020); // 500 + 520 at the makers' prices
    }

    // ------------------------------------------------------------------ settle

    function test_settle_oneTakerTwoMakers_paysEveryone_splitsFees_conserves() public {
        DexLegs.Settlement[] memory ss = _one(_book()); // before the prank: _book makes external calls
        vm.recordLogs();
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0]);
        // taker: receives 2000 B gross, fee ceil(2000·0.3 %) = 6 → 1994; relayer share 20 % of 6 = 1, treasury 5
        assertEq(b.balanceOf(alice), 1994);
        assertEq(a.balanceOf(alice), 1e6 - 1020);
        // makers: 500 A and 520 A gross, fee ceil(0.5) = 1 each → 499 and 519; relayer floor(0.2) = 0
        assertEq(a.balanceOf(bob), 499);
        assertEq(a.balanceOf(carol), 519);
        assertEq(b.balanceOf(relayer), 1);
        assertEq(b.balanceOf(treasury), 5);
        assertEq(a.balanceOf(treasury), 2);
        assertEq(a.balanceOf(address(dex)), 0);
        assertEq(b.balanceOf(address(dex)), 0);
        uint256 legs;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == ISCaaSDex.UALegSettled.selector) ++legs;
        }
        assertEq(legs, 3);
    }

    function test_makerPriceRoundsInTheMakersFavour() public {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, b, _order(bob, a, 1000, 333, 0), 1000); // 1000 B for 333 A
        // a 600 B fill would pay ceil(600·333/1000) = ceil(199.8) = 200 A, but 600 < half-of-1000 floor? 600 ≥ 500: ok
        s.makers[0] = _leg(BOB_PK, b, _order(bob, a, 1000, 333, 0), 600);
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 200, 600, 0), 200);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(_one(s)));
        assertEq(a.balanceOf(bob), 200);
        assertEq(b.balanceOf(alice), 600);
    }

    function test_takerFeeChargedOnceOnTheAggregate() public {
        // each maker leg alone would give the taker 1000 B → ceil(3) = 3 + 3 = 6; on the aggregate 2000 → 6: same here,
        // so use a rate where the per-maker ceilings exceed the aggregate: 0.15 % → per-maker ceil(1.5)=2+2=4, aggregate 3
        DexLegs.Settlement memory s = _book();
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 1020, 1900, 1_500), 1020);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(_one(s)));
        assertEq(b.balanceOf(alice), 1997);
    }

    function test_pathB_escrowMakerRefundsTheRest() public {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        mo.flags = 3; // IOC | ESCROW
        s.makers[0] = _leg(BOB_PK, b, mo, 600);
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 300, 600, 0), 300);
        uint256 bobB = b.balanceOf(bob);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(_one(s)));
        assertEq(b.balanceOf(bob), bobB - 600); // pulled 1000, refunded 400
        assertEq(a.balanceOf(bob), 300);
        assertEq(b.balanceOf(address(dex)), 0);
    }

    function test_pathB_dexChecksTheMatchedPart() public {
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        mo.flags = 3;
        mo.minFill = 500; // signed: the matched 400 is below it
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, b, mo, 400);
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 200, 400, 0), 200);
        bytes32 h = b.tradeOrderDigest(DexLegs.ua(mo));
        vm.prank(relayer);
        vm.expectRevert(ISCaaSDex.NothingSettled.selector);
        dex.mtxSettle(DexLegs.wire(_one(s)));
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BelowMinFill.selector, h));
        vm.prank(address(dex));
        dex.settleOne(DexLegs.wire(s), relayer);
        // minFill 0: no floor, 400 of 1000 settles and 600 is refunded
        mo.minFill = 0;
        s.makers[0] = _leg(BOB_PK, b, mo, 400);
        uint256 bobB = b.balanceOf(bob);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(_one(s)));
        assertEq(b.balanceOf(bob), bobB - 400);
        assertEq(a.balanceOf(bob), 200);
        assertEq(b.balanceOf(address(dex)), 0);
    }

    function test_settle_makerAtTenPercent_settles() public {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        s.makers[0] = _leg(BOB_PK, b, mo, 100); // 10 % of the maker's order
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 50, 100, 0), 50);
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(_one(s)));
        assertTrue(ok[0]);
        assertEq(b.balanceOf(alice), 100);
        assertEq(a.balanceOf(bob), 50);
        assertEq(b.pulled(b.tradeOrderDigest(DexLegs.ua(mo))), 100);
    }

    function test_settle_minFill_remainderClosesBelowMinFill() public {
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        mo.minFill = 300;
        DexLegs.Settlement[] memory ss = new DexLegs.Settlement[](2);
        uint256[2] memory fills = [uint256(800), 200]; // the second is the remainder, below minFill
        for (uint256 i; i < 2; ++i) {
            ss[i].ref = bytes32(i + 1);
            ss[i].makers = new DexLegs.Leg[](1);
            ss[i].makers[0] = _leg(BOB_PK, b, mo, fills[i]);
            ITradeToken.TradeOrder memory to = _order(alice, b, fills[i] / 2, fills[i], 0);
            to.nonce = i + 1;
            ss[i].taker = _leg(ALICE_PK, a, to, fills[i] / 2);
        }
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0]);
        assertTrue(ok[1]);
        assertEq(b.pulled(b.tradeOrderDigest(DexLegs.ua(mo))), 1000);
    }

    function test_settle_pathAOrderFilledInFiveSettlements() public {
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        DexLegs.Settlement[] memory ss = new DexLegs.Settlement[](5);
        for (uint256 i; i < 5; ++i) {
            ss[i].ref = bytes32(i + 1);
            ss[i].makers = new DexLegs.Leg[](1);
            ss[i].makers[0] = _leg(BOB_PK, b, mo, 200);
            ITradeToken.TradeOrder memory to = _order(alice, b, 100, 200, 0);
            to.nonce = i + 1;
            ss[i].taker = _leg(ALICE_PK, a, to, 100);
        }
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        for (uint256 i; i < 5; ++i) {
            assertTrue(ok[i]);
        }
        assertEq(b.pulled(b.tradeOrderDigest(DexLegs.ua(mo))), 1000);
        assertEq(a.balanceOf(bob), 500);
        assertEq(b.balanceOf(alice), 1000);
    }

    function test_aFailingSettlementIsIsolated() public {
        DexLegs.Settlement[] memory ss = new DexLegs.Settlement[](2);
        ss[0] = _book();
        ss[0].makers[0].sig[0] = bytes1(uint8(ss[0].makers[0].sig[0]) ^ 1); // a bad maker signature
        ss[1] = _book();
        ss[1].ref = "r2";
        ss[1].makers[0].o.nonce = 2;
        ss[1].makers[0] = _leg(BOB_PK, b, ss[1].makers[0].o, 1000);
        ss[1].makers[1].o.nonce = 2;
        ss[1].makers[1] = _leg(CAROL_PK, b, ss[1].makers[1].o, 1000);
        ss[1].taker.o.nonce = 2;
        ss[1].taker = _leg(ALICE_PK, a, ss[1].taker.o, 1020);
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertFalse(ok[0]);
        assertTrue(ok[1]);
        assertEq(b.balanceOf(alice), 1994);
    }

    function test_checks() public {
        DexLegs.Settlement memory s = _book();
        s.taker.fill = 1019;
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.FillMismatch.selector, 1020, 1019));
        s = _book();
        s.makers[1] = s.makers[0];
        _expectOne(
            s, abi.encodeWithSelector(ISCaaSDex.DuplicateOrder.selector, b.tradeOrderDigest(DexLegs.ua(s.makers[0].o)))
        );
        s = _book();
        s.makers[0] = _leg(ALICE_PK, b, _order(alice, a, 1000, 500, 1_000), 1000);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.SelfTrade.selector, bytes32(uint256(uint160(alice)))));
        s = _book();
        s.makers[0].sellToken = address(a);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.TokenMismatch.selector));
        s = _book();
        ITradeToken.TradeOrder memory o = _order(alice, b, 1020, 1900, 3_000);
        o.relayer = address(0x5E1);
        s.taker = _leg(ALICE_PK, a, o, 1020);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.WrongRelayer.selector, relayer));
        s = _book();
        s.makers = new DexLegs.Leg[](0);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.NoMakers.selector));
        // fix2-dex (owner 2026-11-12): markets are open by default; a DEX made with bit 29 `CLOSED_MARKETS` refuses a
        // delisted pair
        dex = SCaaSDex(
            f.createDex(
                1,
                abi.encode(ISCaaSDex.DexConfig(nid(admin), 200_000, treasury, false, 0, address(0), 1 << 29, 0)),
                "closed"
            )
        );
        vm.startPrank(admin);
        dex.setMarket(address(a), address(b), true, EnvKit.codeUidOf(address(dex)));
        dex.setMarket(address(a), address(b), false, EnvKit.codeUidOf(address(dex)));
        vm.stopPrank();
        _expectOne(_book(), abi.encodeWithSelector(ISCaaSDex.MarketNotListed.selector, address(a), address(b)));
    }

    /// C6-9: a pair needs two distinct non-zero tokens.
    function test_C6_9_setMarketGuards() public {
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadMarket.selector, address(a), address(a)));
        dex.setMarket(address(a), address(a), true, EnvKit.codeUidOf(address(dex)));
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadMarket.selector, address(0), address(b)));
        dex.setMarket(address(0), address(b), true, EnvKit.codeUidOf(address(dex)));
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadMarket.selector, address(a), address(0)));
        dex.setMarket(address(a), address(0), false, EnvKit.codeUidOf(address(dex)));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ what only the DEX enforces

    function test_legSettled_receivedIsNetOfTheFee_everyField() public {
        DexLegs.Settlement[] memory ss = _one(_book());
        bytes32 hT = a.tradeOrderDigest(DexLegs.ua(ss[0].taker.o));
        bytes32 hB = b.tradeOrderDigest(DexLegs.ua(ss[0].makers[0].o));
        bytes32 hC = b.tradeOrderDigest(DexLegs.ua(ss[0].makers[1].o));
        vm.recordLogs();
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 n;
        // taker, then the makers in order
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != ISCaaSDex.UALegSettled.selector) continue;
            if (n == 0) _checkLeg(logs[i], hT, alice, 1020, 2000, 6, 1);
            if (n == 1) _checkLeg(logs[i], hB, bob, 1000, 500, 1, 0);
            if (n == 2) _checkLeg(logs[i], hC, carol, 1000, 520, 1, 0);
            ++n;
        }
        assertEq(n, 3);
    }

    function _checkLeg(Vm.Log memory lg, bytes32 h, address from, uint256 sold, uint256 gross, uint256 fee, uint256 rel)
        internal
        view
    {
        assertEq(lg.emitter, address(dex));
        assertEq(lg.topics[1], "r1");
        assertEq(lg.topics[2], h);
        assertEq(address(uint160(uint256(lg.topics[3]))), from);
        (address dest, uint256 s_, uint256 recv, uint256 dexFee, uint256 refund, uint256 rs, uint256 ts) =
            abi.decode(lg.data, (address, uint256, uint256, uint256, uint256, uint256, uint256));
        assertEq(dest, from);
        assertEq(s_, sold);
        assertEq(dexFee, fee);
        assertEq(recv + dexFee, gross); // `received` is net
        assertEq(refund, 0);
        assertEq(rs, rel);
        assertEq(rs + ts, dexFee);
    }

    function test_pathB_takerBelowItsLimit_priceLimit() public {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, b, _order(bob, a, 1000, 500, 0), 1000);
        ITradeToken.TradeOrder memory o = _order(alice, b, 500, 1050, 0); // wants 2.1 B per A, the maker gives 2
        o.flags = 3;
        s.taker = _leg(ALICE_PK, a, o, 500);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.PriceLimit.selector, a.tradeOrderDigest(DexLegs.ua(o))));
    }

    /// SOL-02 (review W-S): an ESCROW taker's limit with a product past 2^256 is `PriceLimit`, not a panic.
    function test_pathB_priceLimit_hugeReceiveAmount() public {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, b, _order(bob, a, 1000, 500, 0), 1000);
        ITradeToken.TradeOrder memory o = _order(alice, b, 500, 1 << 250, 0); // 500 · 2^250 > 2^256
        o.flags = 3;
        s.taker = _leg(ALICE_PK, a, o, 500);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.PriceLimit.selector, a.tradeOrderDigest(DexLegs.ua(o))));
    }

    /// CHAIN-03 (review T2, 2026-10-19): a 1 % taker fee on 2^250 B, its signed bound (`TradeLib`) and the relayer
    /// share (`_payLeg`) are `mulDiv`, not products past 2^256; every amount is the exact one.
    function test_settle_hugeAmounts_feeAndRelayerShare() public {
        NormalToken big = NormalToken(
            f.createToken(
                IOpenFactory.TokenKind.NORMAL, 1, abi.encode(normalInit("G", "G", 0, 1 << 251, bob, address(0))), "g"
            )
        );
        vm.prank(admin);
        dex.setMarket(address(a), address(big), true, EnvKit.codeUidOf(address(dex)));
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, big, _order(bob, a, 1 << 250, 500, 0), 1 << 250);
        s.taker = _leg(ALICE_PK, a, _order(alice, big, 500, 1 << 250, 10_000), 500);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        assertTrue(dex.mtxSettle(DexLegs.wire(ss))[0]);
        uint256 fee = (uint256(1) << 250) / 100 + 1; // ceil(2^250 · 1 %)
        uint256 share = fee / 5; // floor(fee · 20 %)
        assertEq(big.balanceOf(alice), (1 << 250) - fee);
        assertEq(big.balanceOf(relayer), share);
        assertEq(big.balanceOf(treasury), fee - share);
        assertEq(a.balanceOf(bob), 500);
    }

    function test_pathB_takerPartialMatch_refundsInA() public {
        DexLegs.Settlement memory s = _book();
        ITradeToken.TradeOrder memory o = _order(alice, b, 1200, 2000, 3_000);
        o.flags = 3; // IOC | ESCROW: pulls 1200, matched 1020; fee 0.3 % on the 2000 B received
        s.taker = _leg(ALICE_PK, a, o, 1020);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.recordLogs();
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(a.balanceOf(alice), 1e6 - 1020); // 180 came back
        assertEq(b.balanceOf(alice), 1994); // 2000 gross, fee 6
        assertEq(a.balanceOf(address(dex)), 0);
        assertEq(b.balanceOf(address(dex)), 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (
                logs[i].topics[0] != ISCaaSDex.UALegSettled.selector
                    || address(uint160(uint256(logs[i].topics[3]))) != alice
            ) continue;
            (, uint256 sold,,, uint256 refund,,) =
                abi.decode(logs[i].data, (address, uint256, uint256, uint256, uint256, uint256, uint256));
            assertEq(sold, 1020);
            assertEq(refund, 180);
        }
    }

    // What only the DEX enforces on a Path B leg (the token sees `TradeFill(amount, 0, 0, submitter)`): the signed
    // signed minFill, the signed fee rate, the refund recipient.

    function _escrowMaker(ITradeToken.TradeOrder memory mo, uint256 fill)
        internal
        view
        returns (DexLegs.Settlement memory s)
    {
        mo.flags = 3; // IOC | ESCROW
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(BOB_PK, b, mo, fill);
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 300, 600, 0), 300);
    }

    function test_pathB_signedMinFill_isEnforced() public {
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        mo.minFill = 1000; // fill-or-kill
        DexLegs.Settlement memory s = _escrowMaker(mo, 600);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.BelowMinFill.selector, b.tradeOrderDigest(DexLegs.ua(mo))));
    }

    function test_pathB_makerFeeIsAtTheSignedRate() public {
        DexLegs.Settlement[] memory ss = _one(_escrowMaker(_order(bob, a, 1000, 500, 10_000), 600)); // 1 %
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(a.balanceOf(bob), 297); // 300 gross, fee ceil(3) = 3 (not 6, not on the signed 500)
        assertEq(a.balanceOf(relayer) + a.balanceOf(treasury), 3);
    }

    function test_pathB_refundGoesToFrom_proceedsToDestination() public {
        address dest = address(0xDE57);
        ITradeToken.TradeOrder memory mo = _order(bob, a, 1000, 500, 0);
        mo.destination = dest;
        DexLegs.Settlement[] memory ss = _one(_escrowMaker(mo, 600));
        uint256 bobB = b.balanceOf(bob);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(b.balanceOf(bob), bobB - 600); // the 400 refund came back to `from`
        assertEq(b.balanceOf(dest), 0);
        assertEq(a.balanceOf(dest), 300);
    }

    // Path A: the token checks price and fee against the figures the DEX hands it, so they must be what it pays.

    function test_pathA_takerLimitOneAboveTheFill_tokenRefuses() public {
        DexLegs.Settlement memory s = _book(); // the taker receives 2000 B for 1020 A
        ITradeToken.TradeOrder memory o = _order(alice, b, 1020, 2001, 3_000);
        s.taker = _leg(ALICE_PK, a, o, 1020);
        _expectOne(s, abi.encodeWithSelector(ITradeToken.PriceLimit.selector, a.tradeOrderDigest(DexLegs.ua(o))));
    }

    function test_pathA_takerExactlyAtItsLimit_settles() public {
        DexLegs.Settlement memory s = _book();
        s.taker = _leg(ALICE_PK, a, _order(alice, b, 1020, 2000, 3_000), 1020);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        assertTrue(dex.mtxSettle(DexLegs.wire(ss))[0]);
        assertEq(b.balanceOf(alice), 1994);
    }

    function test_pathA_tokenSeesTheSettledFigures() public {
        DexLegs.Settlement[] memory ss = _one(_book());
        vm.recordLogs();
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != ITradeToken.UATradeFilled.selector) continue;
            (, uint256 rf, uint256 fee) = abi.decode(logs[i].data, (uint256, uint256, uint256));
            if (logs[i].emitter == address(a)) {
                assertEq(rf, 2000); // the taker's gross receive and fee
                assertEq(fee, 6);
            } else {
                assertEq(rf, address(uint160(uint256(logs[i].topics[2]))) == bob ? 500 : 520);
                assertEq(fee, 1);
            }
            ++seen;
        }
        assertEq(seen, 3);
    }

    function test_reverseDirectionOfAListedMarket() public {
        assertTrue(dex.marketListed(address(a), address(b)));
        assertTrue(dex.marketListed(address(b), address(a)));
        // and it settles with the roles swapped: Bob (sells B) is the taker, Alice and a second A-seller the makers
        DexLegs.Settlement memory s;
        s.ref = "rv";
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = _leg(ALICE_PK, a, _order(alice, b, 500, 1000, 0), 500);
        s.taker = _leg(BOB_PK, b, _order(bob, a, 1000, 500, 0), 1000);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        assertTrue(dex.mtxSettle(DexLegs.wire(ss))[0]);
        assertEq(a.balanceOf(bob), 500);
        assertEq(b.balanceOf(alice), 1000);
        vm.prank(admin);
        dex.setMarket(address(b), address(a), false, EnvKit.codeUidOf(address(dex)));
        assertFalse(dex.marketListed(address(a), address(b)));
    }

    function test_makerReceiveTokenIsNotTheTakersSellToken_tokenMismatch() public {
        DexLegs.Settlement memory s = _book();
        s.makers[0] = _leg(BOB_PK, b, _order(bob, b, 1000, 500, 1_000), 1000); // sells B for B; sellToken is right
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.TokenMismatch.selector));
    }

    function test_destination_proceedsGoThere_andNeverToTheDex() public {
        address dest = address(0xDE57);
        DexLegs.Settlement memory s = _book();
        ITradeToken.TradeOrder memory o = _order(alice, b, 1020, 1900, 3_000);
        o.destination = dest;
        s.taker = _leg(ALICE_PK, a, o, 1020);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(b.balanceOf(dest), 1994);
        assertEq(b.balanceOf(alice), 0);
        // to the DEX itself: conservation refuses it (a SCaaS payout is not measured, owner 2026-11-12)
        o.destination = address(dex);
        o.nonce = 2;
        s.taker = _leg(ALICE_PK, a, o, 1020);
        s.makers[0].o.nonce = 2;
        s.makers[0] = _leg(BOB_PK, b, s.makers[0].o, 1000);
        s.makers[1].o.nonce = 2;
        s.makers[1] = _leg(CAROL_PK, b, s.makers[1].o, 1000);
        s.taker = _leg(ALICE_PK, a, o, 1020);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.ConservationBroken.selector, address(b)));
    }

    /// A SCaaS payout is not measured (owner 2026-11-12): conservation refuses a destination that is the DEX.
    function test_makerDestinationIsTheDex_refused() public {
        DexLegs.Settlement memory s = _book();
        ITradeToken.TradeOrder memory o = _order(bob, a, 1000, 500, 1_000);
        o.destination = address(dex);
        s.makers[0] = _leg(BOB_PK, b, o, 1000);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.ConservationBroken.selector, address(a)));
    }

    /// Owner 2026-11-12: an unregistered token is outside; a deprecated release's token stays SCaaS (the DEX never reads
    /// deprecation; the earlier "deprecated is outside" test is in `legacy/ua-mtx-fix2-dex/`).
    function test_classification_unregisteredIsOutside_deprecatedStaysScaas() public {
        address impl = address(
            new NormalToken(
                address(f),
                Catalogue.argsOn(
                    f, IOpenFactory.TokenKind.NORMAL, f.latestTokenEnvVersion(IOpenFactory.TokenKind.NORMAL), ""
                )
            )
        ); // the env's pinned modules
        address u = f.createTokenUnregistered(
            IOpenFactory.TokenKind.NORMAL, impl, abi.encode(normalInit("C", "C", 0, 1e6, alice, address(0))), "c"
        );
        vm.startPrank(admin);
        dex.setMarket(address(a), u, true, EnvKit.codeUidOf(address(dex)));
        assertEq(dex.tokenKind(u), 2);
        assertEq(dex.tokenKind(address(a)), 1);
        vm.stopPrank();
        vm.prank(registrar);
        f.deprecateToken(IOpenFactory.TokenKind.NORMAL, 1, EnvKit.uidOf(address(f)), "x");
        vm.prank(admin);
        dex.setMarket(address(a), address(b), true, EnvKit.codeUidOf(address(dex)));
        assertEq(dex.tokenKind(address(a)), 1);
        assertEq(dex.tokenKind(address(b)), 1);
    }

    // ------------------------------------------------------------------ CTR-DEX-0011: the fee rounds up

    /// Bob sells `n` B for `n` A at no fee; Alice sells `n` A at `fee` ppm and receives `n` B gross. Returns the fee.
    function _swap(uint256 n, uint256 fee, uint256 nonce) internal returns (uint256 dexFee) {
        DexLegs.Settlement memory s;
        s.ref = "r";
        s.makers = new DexLegs.Leg[](1);
        ITradeToken.TradeOrder memory mo = _order(bob, a, n, n, 0);
        mo.nonce = nonce;
        s.makers[0] = _leg(BOB_PK, b, mo, n);
        ITradeToken.TradeOrder memory to = _order(alice, b, n, n, fee);
        to.nonce = nonce;
        s.taker = _leg(ALICE_PK, a, to, n);
        DexLegs.Settlement[] memory ss = _one(s);
        uint256 before = b.balanceOf(alice);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        dexFee = n - (b.balanceOf(alice) - before);
    }

    function test_feeRoundsUp() public {
        assertEq(_swap(333, 3_000, 1), 1); // ceil(0.999)
        assertEq(b.balanceOf(alice), 332);
        assertEq(_swap(1, 3_000, 2), 1); // a 1-unit receive pays 1 and receives 0
        assertEq(b.balanceOf(alice), 332);
        assertEq(_swap(1_000, 3_000, 3), 3); // an exact multiple is unchanged
    }

    function test_feeRoundsUp_splittingNeverPaysLess() public {
        uint256 ten;
        for (uint256 i; i < 10; ++i) {
            ten += _swap(100, 3_000, 10 + i);
        }
        uint256 one = _swap(1_000, 3_000, 30);
        assertEq(one, 3);
        assertEq(ten, 10);
        assertGe(ten, one);
    }

    function testFuzz_feeRoundsUp(uint256 n, uint256 fee) public {
        n = bound(n, 1, 400_000);
        fee = bound(fee, 0, 10_000);
        uint256 dexFee = _swap(n, fee, 1);
        assertLe(dexFee, n);
        assertGe(dexFee * 1e6, n * fee);
        if (dexFee != 0) assertLt((dexFee - 1) * 1e6, n * fee); // and the smallest such
    }

    // ------------------------------------------------------------------ a hostile ERC-1271 maker costs only its own settlement

    function _hostileMaker(address w) internal {
        vm.prank(bob);
        b.transfer(w, 1000);
        DexLegs.Settlement[] memory ss = new DexLegs.Settlement[](2);
        ss[0] = _book();
        ss[0].makers[0] = DexLegs.Leg(address(b), _order(w, a, 1000, 500, 1_000), hex"00", 1000);
        ss[1] = _book();
        ss[1].ref = "r2";
        ss[1].makers[0].o.nonce = 2;
        ss[1].makers[0] = _leg(BOB_PK, b, ss[1].makers[0].o, 1000);
        ss[1].makers[1].o.nonce = 2;
        ss[1].makers[1] = _leg(CAROL_PK, b, ss[1].makers[1].o, 1000);
        ss[1].taker.o.nonce = 2;
        ss[1].taker = _leg(ALICE_PK, a, ss[1].taker.o, 1020);
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle{gas: 3_000_000}(DexLegs.wire(ss));
        assertFalse(ok[0]);
        assertTrue(ok[1]);
        assertEq(b.balanceOf(alice), 1994);
    }

    function test_gasBurning1271Maker_othersStillSettle() public {
        _hostileMaker(address(new Burner1271()));
    }

    function test_returndataBomb1271Maker_othersStillSettle() public {
        _hostileMaker(address(new Bomb1271()));
    }

    /// Alice sells 1020 of an outside token (a `DexOrder`, pulled by the puller) against the SCaaS makers of `_book`.
    function test_takerSellsAnOutsideToken_settles() public {
        MockERC20 usdc = new MockERC20("USD Coin", "USDC", 6);
        usdc.mint(alice, 5000);
        vm.prank(admin);
        dex.setMarket(address(usdc), address(b), true, EnvKit.codeUidOf(address(dex)));
        assertEq(dex.tokenKind(address(usdc)), 2);
        assertEq(dex.tokenKind(address(b)), 1);
        address p = dex.puller();
        vm.prank(alice);
        usdc.approve(p, 1020);
        DexLegs.Settlement memory s = _book();
        for (uint256 i; i < 2; ++i) {
            ITradeToken.TradeOrder memory mo = s.makers[i].o;
            mo.receiveToken = address(usdc);
            s.makers[i] = _leg(i == 0 ? BOB_PK : CAROL_PK, b, mo, 1000);
        }
        s.taker = _dexLeg(ALICE_PK, address(usdc), s.taker.o, 1020);
        bytes32 h = dex.dexOrderDigest(address(usdc), s.taker.o);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(b.balanceOf(alice), 1994);
        assertEq(usdc.balanceOf(alice), 5000 - 1020);
        assertEq(usdc.balanceOf(bob), 499); // 500 less ceil(0.5) fee
        assertEq(usdc.balanceOf(carol), 519);
        assertEq(usdc.balanceOf(address(dex)), 0);
        assertEq(dex.pulled(h), 1020);
    }

    function _dexLeg(uint256 pk, address sellToken, ITradeToken.TradeOrder memory o, uint256 fill)
        internal
        view
        returns (DexLegs.Leg memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, dex.dexOrderDigest(sellToken, o));
        return DexLegs.Leg(sellToken, o, abi.encodePacked(r, s, v), fill);
    }

    function test_settleOneOnlyThroughSettle() public {
        DexLegs.Settlement memory s = _book();
        vm.expectRevert(ISCaaSDex.NotSelf.selector);
        dex.settleOne(DexLegs.wire(s), relayer);
    }

    function _expectOne(DexLegs.Settlement memory s, bytes memory err) internal {
        vm.prank(address(dex));
        vm.expectRevert(err);
        dex.settleOne(DexLegs.wire(s), relayer);
    }

    // ------------------------------------------------------------------ factory and admin (CTR-DEX-0024, CTR-DEX-0003)

    function test_createDex_registry_andInitializeOnce() public {
        assertTrue(f.isDex(address(dex)));
        assertEq(f.dexVersionOf(address(dex)), 1);
        assertFalse(f.isDex(address(dexImpl)));
        assertEq(dex.admin(), nid(admin));
        assertEq(dex.treasury(), treasury);
        assertEq(dex.relayerSharePpm(), 200_000);
        vm.expectRevert(ISCaaSDex.NotFactory.selector);
        dex.initialize(
            nid(address(this)), 1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0))
        );
        vm.prank(address(f));
        vm.expectRevert(ISCaaSDex.AlreadyInitialized.selector);
        dex.initialize(
            nid(address(this)), 1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0))
        );
        vm.prank(address(f));
        vm.expectRevert(IFactoryToken.EnvMissing.selector); // the release carries no env (chain-neutral spec §2.1)
        dexImpl.initialize(
            nid(address(this)), 1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0))
        );
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionUnknown.selector, 2));
        f.createDex(2, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "x");
    }

    function test_dexCatalogue_versionZeroRefused_latestTracksTheHighest() public {
        assertEq(f.latestDexVersion(), 1);
        bytes memory code = type(SCaaSDex).creationCode;
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionUnknown.selector, 0));
        f.deployDexImplementation(0, 1, code, "", EnvKit.uidOf(address(f)));
        address v5 = Catalogue.dex(f, 5, code, address(0));
        assertEq(f.latestDexVersion(), 5);
        address v2 = Catalogue.dex(f, 2, code, address(0)); // an older version does not lower it
        assertEq(f.latestDexVersion(), 5);
        assertEq(f.dexImplementationOf(2), v2);
        assertEq(f.dexImplementationOf(5), v5);
        assertEq(f.dexReleaseOf(2).envVersion, 1);
        address d =
            f.createDex(2, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "v2");
        assertEq(f.dexVersionOf(d), 2); // the requested version, not the latest
        assertEq(f.dexVersionOf(address(dex)), 1);
    }

    /// `deprecateDex` is registrar-only and immediate: `createDex` refuses that version (owner 2026-10-20), an existing
    /// DEX of it keeps its record.
    function test_deprecateDex_refusesNewDexOfThatVersion() public {
        vm.expectPartialRevert(IAdmin.NotAdmin.selector);
        f.deprecateDex(1, EnvKit.uidOf(address(f)), "x");
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionUnknown.selector, 9));
        f.deprecateDex(9, EnvKit.uidOf(address(f)), "x");
        vm.prank(registrar);
        vm.expectEmit(true, false, false, true, address(f));
        emit IOpenFactory.DexImplementationDeprecated(1, "bug");
        f.deprecateDex(1, EnvKit.uidOf(address(f)), "bug");
        assertTrue(f.isDexDeprecated(1));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionDeprecated.selector, 1));
        f.createDex(1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "after");
        assertEq(f.dexVersionOf(address(dex)), 1, "the existing DEX keeps its record");
    }

    function test_createDex_saltScopedByCreator_andNotReusable() public {
        ISCaaSDex.DexConfig memory cfg = ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0);
        vm.prank(address(0xA1));
        address d1 = f.createDex(1, abi.encode(cfg), "same");
        vm.prank(address(0xA2));
        address d2 = f.createDex(1, abi.encode(cfg), "same");
        assertTrue(d1 != d2);
        vm.prank(address(0xA1));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.SaltAlreadyUsed.selector, d1));
        f.createDex(1, abi.encode(cfg), "same");
    }

    function test_createDex_emitsDexCreated() public {
        address creator = address(0xA1);
        vm.expectEmit(false, true, false, true, address(f)); // the clone address is derived, not asserted
        emit IOpenFactory.DexCreated(address(0), nid(creator), 1, address(dexImpl)); // no owner (3r R1)
        vm.prank(creator);
        address d = f.createDex(
            1, abi.encode(ISCaaSDex.DexConfig(nid(address(0xADD)), 0, treasury, false, 0, address(0), 0, 0)), "ev"
        );
        assertEq(SCaaSDex(d).admin(), nid(address(0xADD)));
    }

    /// Where `deployDexImplementation(version, latest DEX env, code, "")` puts the release.
    /// Chain-neutral releases (plan T71): the factory's address and `implArgs` appended, no env.
    function _predictDex(uint64 version, bytes memory code) internal view returns (address) {
        return vm.computeCreate2Address(
            keccak256(abi.encode("dex", version)),
            keccak256(bytes.concat(code, abi.encode(address(f), bytes("")))),
            address(f)
        );
    }

    /// Plan 5g-Z2: the factory deploys the DEX release from init code on the DEX env it names (registrar only; the
    /// release answers `factory()` and accepts the env, `validateEnv`: chain-neutral releases carry no `chainUid()`); the
    /// release hashes in the event; a notice period applies.
    function test_deployDexImplementation() public {
        bytes memory code = type(SCaaSDex).creationCode;
        vm.expectPartialRevert(IOpenFactory.ReleaseNotApproved.selector);
        f.deployDexImplementation(3, 1, code, "", EnvKit.uidOf(address(f)));
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionAlreadyRegistered.selector, 1, address(dexImpl)));
        f.deployDexImplementation(1, 1, code, "", EnvKit.uidOf(address(f)));
        vm.prank(registrar);
        vm.expectRevert(
            abi.encodeWithSelector(IOpenFactory.EnvRefused.selector, _predictDex(3, type(OtherChainDex).creationCode))
        );
        f.deployDexImplementation(3, 1, type(OtherChainDex).creationCode, "", EnvKit.uidOf(address(f)));
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 255, 9)); // the env is named, explicit
        f.deployDexImplementation(3, 9, code, "", EnvKit.uidOf(address(f)));
        address muted = _predictDex(3, type(MutedDex).creationCode);
        address empty = _predictDex(3, "");
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.ImplementationFactoryMismatch.selector, muted));
        f.deployDexImplementation(3, 1, type(MutedDex).creationCode, "", EnvKit.uidOf(address(f))); // no factory()
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.ImplementationNotAContract.selector, empty));
        f.deployDexImplementation(3, 1, "", "", EnvKit.uidOf(address(f))); // an empty init code makes an account without code
        vm.expectPartialRevert(IAdmin.NotAdmin.selector);
        f.publishDexEnv(2, EnvKit.uidOf(address(f)), plainEnv(address(f), address(0xBEEF), UID_, address(0), false));
        vm.recordLogs();
        address v3 = Catalogue.dex(f, 3, code, address(0xBEEF));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Vm.Log memory l = logs[logs.length - 1];
        assertEq(l.topics[0], IOpenFactory.DexImplementationDeployed.selector);
        (uint16 ev, bytes32 eh, bytes32 ih, bytes32 ch,) =
            abi.decode(l.data, (uint16, bytes32, bytes32, bytes32, uint64));
        assertEq(ev, 2);
        assertEq(eh, keccak256(abi.encode(f.dexEnvOf(2))));
        assertEq(ih, keccak256(code));
        assertEq(ch, v3.codehash);
        // chain-neutral spec §2.1: the env's value is the clone's, from its code; the release has none
        assertEq(SCaaSDex(v3).SMART_KEY_ACCOUNT_IMPL(), address(0), "the release carries no env");
        address d3 =
            f.createDex(3, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "v3");
        assertEq(SCaaSDex(d3).SMART_KEY_ACCOUNT_IMPL(), address(0xBEEF), "the env's, in the clone's code");
        // the notice period
        OpenFactory g = EnvKit.factory(registrar, UID_, 1 days);
        Catalogue.dex(g, 1, code, address(0));
        uint64 from = uint64(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.DexVersionNotYetUsable.selector, 1, from));
        g.createDex(1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "early");
        vm.warp(from);
        assertTrue(
            g.isDex(
                g.createDex(
                    1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "on time"
                )
            )
        );
    }

    /// Owner ruling 2026-10-30 (D2): an admin with an EIP-7702 designator (its delegate's code calls) is refused.
    function test_adminOnly_delegatedAdminRefused() public {
        vm.etch(admin, abi.encodePacked(hex"ef0100", address(0x5EE9)));
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(SigCheck.CallerDelegated.selector, admin));
        dex.setFeeSplit(0, treasury, EnvKit.codeUidOf(address(dex)));
        vm.etch(admin, "");
        vm.prank(admin);
        dex.setFeeSplit(0, treasury, EnvKit.codeUidOf(address(dex)));
    }

    function test_adminOnly_feeSplitBounds() public {
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, uint8(11), address(this)));
        dex.setMarket(address(a), address(b), false, EnvKit.codeUidOf(address(dex)));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, uint8(12), address(this)));
        dex.setFeeSplit(0, treasury, EnvKit.codeUidOf(address(dex)));
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.FeeSplitInvalid.selector, 1, address(0)));
        dex.setFeeSplit(1, address(0), EnvKit.codeUidOf(address(dex)));
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.FeeSplitInvalid.selector, 1, address(dex)));
        dex.setFeeSplit(1, address(dex), EnvKit.codeUidOf(address(dex)));
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.FeeSplitInvalid.selector, 1_000_001, treasury));
        dex.setFeeSplit(1_000_001, treasury, EnvKit.codeUidOf(address(dex)));
        dex.setFeeSplit(1_000_000, address(0), EnvKit.codeUidOf(address(dex))); // all to the relayer: no treasury needed
        vm.stopPrank();
        DexLegs.Settlement[] memory ss = _one(_book());
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(b.balanceOf(relayer), 6);
    }

    function test_domainIsTheClone_saltedWithTheChain() public view {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) = dex.eip712Domain();
        assertEq(name, "SCaaS Dex");
        assertEq(version, "1");
        assertEq(chainId, block.chainid);
        assertEq(vc, address(dex));
        assertEq(salt, UID_);
        assertEq(dex.chainUid(), UID_);
        assertEq(dex.factory(), address(f));
    }
}
