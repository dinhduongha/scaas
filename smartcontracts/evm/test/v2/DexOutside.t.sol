// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {OrderJson} from "../helpers/OrderJson.sol";
import {domainOf} from "../metatx/NamedEntry.t.sol";
import {TradeLib} from "../../src/trade/TradeLib.sol";
import {Test, Vm} from "forge-std/Test.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {DexLegs} from "../helpers/DexLegs.sol";
import {DexPuller} from "../../src/dex/DexPuller.sol";
import {ITradeToken} from "../../src/trade/ITradeToken.sol";
import {MockERC20, FeeOnTransferERC20} from "../helpers/Mocks.sol";
import {Mock1271Wallet} from "../helpers/WalletMocks.sol";
import {Burner1271, Bomb1271} from "./Dex.t.sol";
import {Sweeper} from "../metatx/Sweeper7702.t.sol";
import {UID_, normalInit} from "./helpers/V2Fixture.sol";
import {plainEnv, Catalogue} from "../helpers/Catalogue.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {Erc7739Kit} from "../helpers/Erc7739Kit.sol";

/// ERC-1271 wallet that needs ~100 k gas to say "valid": passes under 400 k (a `SmartKeyAccount` clone), not under 50 k.
contract Work1271 {
    function isValidSignature(bytes32 d, bytes calldata) external pure returns (bytes4) {
        for (uint256 i; i < 600; i++) {
            d = keccak256(abi.encode(d, i));
        }
        return d == bytes32(0) ? bytes4(0) : bytes4(0x1626ba7e);
    }
}

/// Credits the recipient 1 % more than sent (a positive rebase on transfer).
contract RebaseUpERC20 is MockERC20 {
    constructor() MockERC20("Up", "UP", 18) {}

    function _update(address from, address to, uint256 v) internal override {
        super._update(from, to, v);
        if (from != address(0) && to != address(0)) super._update(address(0), to, v / 100);
    }
}

/// USDT-style: `transfer`/`transferFrom` return nothing.
contract NoReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function approve(address s, uint256 v) external {
        allowance[msg.sender][s] = v;
    }

    function transfer(address to, uint256 v) external {
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
    }

    function transferFrom(address from, address to, uint256 v) external {
        allowance[from][msg.sender] -= v;
        balanceOf[from] -= v;
        balanceOf[to] += v;
    }
}

/// Reverts every pull with 320 000 bytes of revert data.
contract BombERC20 {
    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }

    function transferFrom(address, address, uint256) external pure returns (bool) {
        assembly { revert(0, 320000) }
    }
}

/// W-O: an ERC-20 whose pull (`transferFrom`, mode 1), payout (`transfer`, mode 2) or `balanceOf` read by the DEX
/// (mode 3) reverts with the bytes of a starvation error that `mtxSettle` re-raises for the whole batch, or, with
/// `starve`, runs out of gas there instead.
contract ForgeStarvedERC20 is MockERC20 {
    uint8 public mode;
    bytes public err;
    address public dex;
    bool public starve;
    constructor() MockERC20("Forge", "FG", 18) {}

    function set(uint8 m, bytes calldata e, address d) external {
        (mode, err, dex) = (m, e, d);
    }

    function setStarve(bool b) external {
        starve = b;
    }

    function transferFrom(address from, address to, uint256 v) public override returns (bool) {
        if (mode == 1) _forge();
        return super.transferFrom(from, to, v);
    }

    function transfer(address to, uint256 v) public override returns (bool) {
        if (mode == 2) _forge();
        return super.transfer(to, v);
    }

    function balanceOf(address a) public view override returns (uint256) {
        if (mode == 3 && msg.sender == dex) _forge();
        return super.balanceOf(a);
    }

    function _forge() private view {
        if (starve) {
            while (true) {}
        }
        bytes memory e = err;
        assembly { revert(add(e, 0x20), mload(e)) }
    }
}

/// Code, no functions: "succeeds" at everything with no return data.
contract FallbackOnly {
    fallback() external {}
}

/// ERC-777-style hook token: every transfer calls `hook(from, to)` on `hookTarget`.
contract HookERC20 is MockERC20 {
    address public hookTarget;
    constructor() MockERC20("Hook", "HK", 18) {}

    function setHook(address h) external {
        hookTarget = h;
    }

    function _update(address from, address to, uint256 v) internal override {
        super._update(from, to, v);
        if (from != address(0) && hookTarget != address(0)) Reenter(hookTarget).hook();
    }
}

/// Re-enters the DEX's four external entries from a token hook and records the first selector each reverts with.
contract Reenter {
    ISCaaSDex immutable dex;
    bytes4[] public errs;

    constructor(ISCaaSDex d) {
        dex = d;
    }

    function n() external view returns (uint256) {
        return errs.length;
    }

    function hook() external {
        if (errs.length != 0) return;
        DexLegs.Settlement[] memory ss = new DexLegs.Settlement[](0);
        try dex.mtxSettle(DexLegs.wire(ss)) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.mtxCancelOrders(new ISCaaSDex.DexOrder[](0), new bytes[](0)) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.mtxInvalidateNonces(address(1), 0, 1, "") {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        DexLegs.Settlement memory st;
        try SCaaSDex(address(dex)).settleOne(DexLegs.wire(st), address(this)) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        DexLegs.ExchangePlan memory ep;
        try dex.mtxExchange(DexLegs.wire(ep), new ISCaaSDex.Interaction[](0)) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.mtxExchangeVia(DexLegs.wire(ep), address(this), "") {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
    }
}

/// Round 3zb + 3zc (O8, Fable F-3): the four power entries now in SCaaSDexGovernanceModule, called from inside a settlement
/// (a hook token's pull): each stub runs the guard before the module, so each is refused `ReentrancyGuardReentrantCall`
/// (a stub on `_forwardRaw` would reach the module's role check instead). Its own hook: the settlement's gas stays as above.
contract ReenterPowers {
    ISCaaSDex immutable dex;
    bytes4[] public errs;

    constructor(ISCaaSDex d) {
        dex = d;
    }

    function n() external view returns (uint256) {
        return errs.length;
    }

    function hook() external {
        if (errs.length != 0) return;
        bytes32 u = bytes32(0);
        try dex.setMarket(address(1), address(2), true, u) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.setExchangeTarget(address(1), true, u) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.setListedOnly(true, u) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
        try dex.setFeeSplit(1, address(1), u) {
            errs.push(0);
        } catch (bytes memory r) {
            errs.push(bytes4(r));
        }
    }
}

/// Outside-token legs (CTR-DEX-0018, -0022, -0008, -0002): the same `TradeOrder` signed in the DEX's domain as `DexOrder`, the
/// token's checks run by the DEX on its own state, the fill pulled through the `DexPuller` under the party's allowance
/// to the puller, `ESCROW` refused, cancels per DEX, the ERC-1271 cap by codehash, a bounded `MatchFailed` reason, a
/// starved signature check reverting the whole call, conservation catching inexact tokens.
contract DexOutsideTest is Test {
    // Starves the SCaaS taker's 400 k ERC-1271 check (the token's cap for a `work` clone). Measured (5 k steps) for that
    // batch: 305 k-745 k revert `SigCheckGasStarved` (below 305 k no data, from 750 k both settle); 530 k is mid-window.
    uint256 constant GAS_STARVED = 530_000;
    uint256 constant ALICE_PK = 0xA11CE;
    uint256 constant DAVE_PK = 0xDA7E;
    address alice = vm.addr(ALICE_PK);
    address dave = vm.addr(DAVE_PK);
    address admin = address(0xAD);
    address treasury = address(0x7EA5);
    address relayer = address(0xBEEF);
    OpenFactory f;
    SCaaSDex dex;
    address work; // the "SmartKeyAccount implementation" of this chain
    NormalToken a; // SCaaS: Alice, the taker, sells it
    MockERC20 usdc; // outside: Dave, the maker, sells it

    function setUp() public {
        work = address(new Work1271());
        f = EnvKit.factory(address(this), UID_, 0);
        Catalogue.plain(f, IOpenFactory.TokenKind.NORMAL, 1, type(NormalToken).creationCode, address(0), work, false);
        Catalogue.dex(f, 1, type(SCaaSDex).creationCode, work);
        a = NormalToken(
            f.createToken(
                IOpenFactory.TokenKind.NORMAL, 1, abi.encode(normalInit("A", "A", 0, 1e6, alice, address(0))), "a"
            )
        );
        dex = SCaaSDex(
            f.createDex(1, abi.encode(ISCaaSDex.DexConfig(nid(admin), 0, treasury, false, 0, address(0), 0, 0)), "dex")
        );
        usdc = _list(new MockERC20("USD Coin", "USDC", 6));
        _fund(usdc, dave);
    }

    // ------------------------------------------------------------------ helpers

    function _list(MockERC20 t) internal returns (MockERC20) {
        vm.prank(admin);
        dex.setMarket(address(a), address(t), true, EnvKit.codeUidOf(address(dex)));
        return t;
    }

    /// `who` holds 1e6 of `t` and approves the puller (read before the prank: an external call would consume it).
    function _fund(MockERC20 t, address who) internal {
        t.mint(who, 1e6);
        address p = dex.puller();
        vm.prank(who);
        t.approve(p, type(uint256).max);
    }

    function _order(address from, address receiveToken, uint256 amount, uint256 receiveAmount, uint256 nonce)
        internal
        view
        returns (ITradeToken.TradeOrder memory o)
    {
        o.from = from;
        o.receiveToken = receiveToken;
        o.amount = amount;
        o.receiveAmount = receiveAmount;
        o.dex = address(dex);
        o.batch = 1;
        o.nonce = nonce;
        o.validUntil = block.timestamp + 300;
    }

    function _outsideLeg(uint256 pk, address token, ITradeToken.TradeOrder memory o, uint256 fill)
        internal
        view
        returns (DexLegs.Leg memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, dex.dexOrderDigest(token, o));
        return DexLegs.Leg(token, o, abi.encodePacked(r, s, v), fill);
    }

    /// Dave's order: sells 2000 of `token` for 1000 A.
    function _dave(address token, uint256 nonce, uint256 fill) internal view returns (DexLegs.Leg memory) {
        return _outsideLeg(DAVE_PK, token, _order(dave, address(a), 2000, 1000, nonce), fill);
    }

    /// Alice sells 1000 A for at least 2000 of the maker's token, filled at the maker's price.
    function _settlement(DexLegs.Leg memory maker, uint256 takerNonce)
        internal
        view
        returns (DexLegs.Settlement memory s)
    {
        s.ref = bytes32(takerNonce);
        s.makers = new DexLegs.Leg[](1);
        s.makers[0] = maker;
        s.taker = _taker(_order(alice, maker.sellToken, 1000, 2000, takerNonce), (maker.fill + 1) / 2);
    }

    function _taker(ITradeToken.TradeOrder memory t, uint256 fill) internal view returns (DexLegs.Leg memory) {
        return DexLegs.Leg(address(a), t, _sig(ALICE_PK, a.tradeOrderDigest(DexLegs.ua(t))), fill);
    }

    function _one(DexLegs.Settlement memory s) internal pure returns (DexLegs.Settlement[] memory ss) {
        ss = new DexLegs.Settlement[](1);
        ss[0] = s;
    }

    function _two(DexLegs.Settlement memory s0, DexLegs.Settlement memory s1)
        internal
        pure
        returns (DexLegs.Settlement[] memory ss)
    {
        ss = new DexLegs.Settlement[](2);
        ss[0] = s0;
        ss[1] = s1;
    }

    function _expectOne(DexLegs.Settlement memory s, bytes memory err) internal {
        vm.prank(address(dex));
        vm.expectRevert(err);
        dex.settleOne(DexLegs.wire(s), relayer);
    }

    function _sig(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    // ------------------------------------------------------------------ the leg

    function test_outsideMaker_pulledThroughThePuller() public {
        DexLegs.Settlement memory s = _settlement(_dave(address(usdc), 1, 2000), 1);
        bytes32 h = dex.dexOrderDigest(address(usdc), s.makers[0].o);
        address p = dex.puller();
        DexLegs.Settlement[] memory ss = _one(s);
        vm.expectEmit(address(dex));
        emit ISCaaSDex.TradeFilled(h, dave, 2000, 1000, 0);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(usdc.balanceOf(alice), 2000);
        assertEq(a.balanceOf(dave), 1000);
        assertEq(usdc.balanceOf(dave), 1e6 - 2000);
        assertEq(usdc.balanceOf(address(dex)), 0);
        assertEq(usdc.balanceOf(p), 0);
        assertEq(dex.pulled(h), 2000);
        assertEq(usdc.allowance(dave, address(dex)), 0); // the DEX holds no allowance
    }

    function test_outsideOrder_isCheckedByTheDex() public {
        ITradeToken.TradeOrder memory mo = _order(dave, address(a), 2000, 1000, 1);
        mo.flags = 3; // IOC | ESCROW: refused for outside legs
        DexLegs.Settlement memory s = _settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 2000), 1);
        bytes32 h = dex.dexOrderDigest(address(usdc), mo);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.BadFlags.selector, h));
        s = _settlement(_dave(address(usdc), 1, 2000), 1);
        s.makers[0].sig[0] = bytes1(uint8(s.makers[0].sig[0]) ^ 1);
        h = dex.dexOrderDigest(address(usdc), s.makers[0].o);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, h));
        mo = _order(dave, address(a), 2000, 1000, 1);
        mo.validUntil = block.timestamp - 1;
        s = _settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 2000), 1);
        h = dex.dexOrderDigest(address(usdc), mo);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.OrderExpired.selector, h));
        mo = _order(address(usdc), address(a), 2000, 1000, 1); // `from` is the sell token itself
        s = _settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 2000), 1);
        h = dex.dexOrderDigest(address(usdc), mo);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.SelfOrder.selector, h));
        mo = _order(dave, address(a), 2000, 1000, 1);
        mo.flags = 1; // IOC alone is allowed
        s = _settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 1000), 1);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(dex.pulled(dex.dexOrderDigest(address(usdc), mo)), 2000); // IOC: closed at its one pull
    }

    /// Path A bounds on an outside leg are the DEX's (`TradeLib.record` on its own state): minimum fill, accumulation,
    /// remainder, close.
    function test_outsidePartialFills_accumulateOnTheDex_thenClosed() public {
        ITradeToken.TradeOrder memory dm = _order(dave, address(a), 2000, 1000, 1);
        dm.minFill = 1500; // signed: 998 is below it
        DexLegs.Settlement memory s = _settlement(_outsideLeg(DAVE_PK, address(usdc), dm, 998), 1);
        s.taker = _taker(_order(alice, address(usdc), 499, 998, 1), 499);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.BelowMinFill.selector, dex.dexOrderDigest(address(usdc), dm)));
        bytes32 h = dex.dexOrderDigest(address(usdc), _order(dave, address(a), 2000, 1000, 1));
        DexLegs.Settlement[] memory ss =
            _two(_settlement(_dave(address(usdc), 1, 1000), 1), _settlement(_dave(address(usdc), 1, 1000), 2));
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(dex.pulled(h), 2000);
        assertEq(usdc.balanceOf(alice), 2000);
        s = _settlement(_dave(address(usdc), 1, 1000), 3);
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.OrderClosed.selector, h));
    }

    function test_outsideLeg_belowHalfSettles() public {
        DexLegs.Settlement memory s = _settlement(_dave(address(usdc), 1, 998), 1); // minFill 0: 998 of 2000 settles
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(_one(s)));
        assertTrue(ok[0]);
        assertEq(dex.pulled(dex.dexOrderDigest(address(usdc), s.makers[0].o)), 998);
        assertEq(usdc.balanceOf(alice), 998);
    }

    /// The digest is EIP-712 over the DEX's salted domain and binds the sell token.
    function test_dexOrderDigest_isEip712OverTheDexDomain_andBindsTheSellToken() public {
        ITradeToken.TradeOrder memory o = _order(dave, address(a), 2000, 1000, 1);
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256("SCaaS Dex"),
                keccak256("1"),
                block.chainid,
                address(dex),
                UID_
            )
        );
        bytes32 orderStruct = keccak256(
            abi.encode(
                keccak256(
                    "TradeOrder(address from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,"
                    "uint256 fee,address relayer,address dex,address destination,uint8 flags,uint256 batch,uint256 nonce,"
                    "uint256 validUntil)"
                ),
                o
            )
        );
        bytes32 dexOrderType = keccak256(
            "DexOrder(address sellToken,TradeOrder order)TradeOrder(address from,address receiveToken,uint256 amount,"
            "uint256 receiveAmount,uint256 minFill,uint256 fee,address relayer,address dex,address destination,"
            "uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil)"
        );
        bytes32 h = keccak256(
            abi.encodePacked("\x19\x01", domain, keccak256(abi.encode(dexOrderType, address(usdc), orderStruct)))
        );
        assertEq(dex.dexOrderDigest(address(usdc), o), h);
        bytes32 cancelType = keccak256(
            "CancelDexOrder(DexOrder order)DexOrder(address sellToken,TradeOrder order)TradeOrder(address from,address receiveToken,"
            "uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,address relayer,address dex,address destination,"
            "uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil)"
        );
        assertEq(
            dex.cancelDexOrderDigest(address(usdc), o),
            keccak256(
                abi.encodePacked(
                    "\x19\x01",
                    domain,
                    keccak256(abi.encode(cancelType, keccak256(abi.encode(dexOrderType, address(usdc), orderStruct))))
                )
            )
        );
        assertEq(
            dex.invalidateNoncesDigest(dave, 1, 5),
            keccak256(
                abi.encodePacked(
                    "\x19\x01",
                    domain,
                    keccak256(
                        abi.encode(
                            keccak256("InvalidateNonces(address from,uint256 batch,uint256 minNonce)"), dave, 1, 5
                        )
                    )
                )
            )
        );
        // signed for another sell token: refused
        DexLegs.Settlement memory s = _settlement(_dave(address(usdc), 1, 2000), 1);
        s.makers[0].sig = _sig(DAVE_PK, dex.dexOrderDigest(address(a), o));
        _expectOne(s, abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, h));
    }

    /// The spender is the puller: an allowance to the DEX moves nothing.
    function test_pullUsesTheAllowanceToThePuller_notToTheDex() public {
        address p = dex.puller();
        vm.startPrank(dave);
        usdc.approve(p, 0);
        usdc.approve(address(dex), type(uint256).max);
        vm.stopPrank();
        DexLegs.Settlement memory s = _settlement(_dave(address(usdc), 1, 2000), 1);
        _expectOne(s, abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(usdc))); // W-O
        vm.prank(dave);
        usdc.approve(p, 2000);
        DexLegs.Settlement[] memory ss = _one(s);
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
    }

    function test_onlyTheDexPulls() public {
        DexPuller p = DexPuller(dex.puller());
        assertEq(p.dex(), address(dex));
        vm.expectRevert(abi.encodeWithSelector(DexPuller.NotDex.selector, address(this)));
        p.pull(address(usdc), dave, 1);
    }

    // ------------------------------------------------------------------ tokens that are not exact

    /// Owner 2026-11-12 (the outcome rule): 1980 arrive, alice signed 2000, she is credited 1961: below her floor.
    function test_feeOnTransferToken_belowTheFloorFails() public {
        MockERC20 fot = _list(new FeeOnTransferERC20());
        _fund(fot, dave);
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(fot), 1, 2000), 1));
        vm.prank(relayer);
        vm.expectRevert(ISCaaSDex.NothingSettled.selector);
        dex.mtxSettle(DexLegs.wire(ss));
        // a stray balance changes nothing: only what arrived is paid out (was: conservation, `ConservationBroken`)
        fot.mint(address(dex), 10_000);
        _expectOne(ss[0], abi.encodeWithSelector(ISCaaSDex.InsufficientOutput.selector, address(fot)));
    }

    /// Owner 2026-11-12 (the outcome rule; was `ConservationBroken`): 2020 arrive of the 2000 pulled, all of it is paid to
    /// alice (credited 1 % more again by the token), the DEX keeps nothing.
    function test_rebasingUpToken_moreArrives_paidOut() public {
        MockERC20 up = _list(new RebaseUpERC20());
        _fund(up, dave);
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(up), 1, 2000), 1));
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(up.balanceOf(alice), 2020 + 20);
        assertEq(up.balanceOf(address(dex)), 0);
    }

    /// `transfer`/`transferFrom` without a return value (USDT): settles through `SafeERC20`.
    function test_noReturnValueToken_settles() public {
        NoReturnERC20 t = new NoReturnERC20();
        vm.prank(admin);
        dex.setMarket(address(a), address(t), true, EnvKit.codeUidOf(address(dex)));
        t.mint(dave, 5000);
        address p = dex.puller();
        vm.prank(dave);
        t.approve(p, 2000);
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(t), 1, 2000), 1));
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(t.balanceOf(alice), 2000);
        assertEq(t.balanceOf(dave), 3000);
        assertEq(t.balanceOf(address(dex)), 0);
    }

    /// A contract with only a fallback is outside (the factory did not make it), so it never goes down `mtxTrade`;
    /// its empty answers fail the settlement.
    function test_fallbackOnlyToken_isOutside_andFails() public {
        address fb = address(new FallbackOnly());
        vm.prank(admin);
        dex.setMarket(address(a), fb, true, EnvKit.codeUidOf(address(dex)));
        assertEq(dex.tokenKind(fb), 2);
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(fb, 1, 2000), 1));
        vm.prank(relayer);
        vm.expectRevert(ISCaaSDex.NothingSettled.selector);
        dex.mtxSettle(DexLegs.wire(ss));
    }

    // ------------------------------------------------------------------ MatchFailed

    function test_matchFailed_carriesTheRevertData() public {
        ITradeToken.TradeOrder memory mo = _order(dave, address(a), 2000, 1000, 1);
        mo.validUntil = block.timestamp - 1;
        bytes32 h = dex.dexOrderDigest(address(usdc), mo);
        DexLegs.Settlement[] memory ss = _two(
            _settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 2000), 1), _settlement(_dave(address(usdc), 2, 2000), 2)
        );
        vm.expectEmit(address(dex));
        emit ISCaaSDex.MatchFailed(bytes32(uint256(1)), abi.encodeWithSelector(ITradeToken.OrderExpired.selector, h));
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertFalse(ok[0]);
        assertTrue(ok[1]);
    }

    /// An outside token reverting with 320 000 bytes: the puller copies none of it (W-O), `MatchFailed` carries the fixed
    /// `SafeERC20FailedOperation(token)`, and the next settlement still runs under a gas limit an unbounded copy would
    /// exhaust (`MAX_REASON` still bounds what a SCaaS token's revert could carry).
    function test_returnbombToken_reasonIsBounded_othersSettle() public {
        address bomb = address(new BombERC20());
        vm.prank(admin);
        dex.setMarket(address(a), bomb, true, EnvKit.codeUidOf(address(dex)));
        DexLegs.Settlement[] memory ss =
            _two(_settlement(_dave(bomb, 1, 2000), 1), _settlement(_dave(address(usdc), 2, 2000), 2));
        vm.recordLogs();
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle{gas: 3_000_000}(DexLegs.wire(ss));
        assertFalse(ok[0]);
        assertTrue(ok[1]);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes memory reason;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == ISCaaSDex.MatchFailed.selector) reason = abi.decode(logs[i].data, (bytes));
        }
        assertEq(reason, abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, bomb));
    }

    /// W-O: an outside token that reverts with the bytes of `SigCheckGasStarved` or `UAVerifyGas` (at the pull, at a
    /// payout, or reading the DEX's balance) fails only its own settlement: the DEX drops the token's revert data, the
    /// reason is `SafeERC20FailedOperation(token)`, and the other settlement in the call settles.
    function test_forgedStarvationFromAnOutsideToken_isOnlyMatchFailed() public {
        ForgeStarvedERC20 fg = new ForgeStarvedERC20();
        _list(fg);
        _fund(fg, dave);
        bytes[2] memory errs = [
            abi.encodeWithSelector(ISCaaSDex.SigCheckGasStarved.selector, 400_000, 0),
            abi.encodeWithSelector(ISCaaSDex.UAVerifyGas.selector)
        ];
        for (uint8 m = 1; m <= 3; ++m) {
            for (uint256 e; e < 2; ++e) {
                fg.set(m, errs[e], address(dex));
                uint256 n = 10 * m + e;
                DexLegs.Settlement[] memory ss = _two(
                    _settlement(_dave(address(fg), n, 2000), n), _settlement(_dave(address(usdc), n, 2000), n + 100)
                );
                vm.expectEmit(address(dex));
                emit ISCaaSDex.MatchFailed(
                    bytes32(n), abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(fg))
                );
                vm.prank(relayer);
                bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
                assertFalse(ok[0]);
                assertTrue(ok[1]);
            }
        }
    }

    /// F1 (5g review of W-O): a token call that runs out of gas (pull, payout or balance read) still gives an EMPTY
    /// `MatchFailed` reason, the node's `out_of_gas` (NODE-DEX-0006), not `SafeERC20FailedOperation`; the other
    /// settlement settles. The starved one goes second so that the 1/64 `mtxSettle` keeps can still emit its event.
    function test_starvedOutsideTokenCall_isAnEmptyMatchFailed() public {
        ForgeStarvedERC20 fg = new ForgeStarvedERC20();
        _list(fg);
        _fund(fg, dave);
        fg.setStarve(true);
        for (uint8 m = 1; m <= 3; ++m) {
            fg.set(m, "", address(dex));
            uint256 n = 10 * m;
            DexLegs.Settlement[] memory ss =
                _two(_settlement(_dave(address(usdc), n, 2000), n + 100), _settlement(_dave(address(fg), n, 2000), n));
            vm.expectEmit(address(dex));
            emit ISCaaSDex.MatchFailed(bytes32(n), "");
            vm.prank(relayer);
            bool[] memory ok = dex.mtxSettle{gas: 3_000_000}(DexLegs.wire(ss));
            assertTrue(ok[0]);
            assertFalse(ok[1]);
        }
    }

    /// C6-1: an outside token that burns every gas it is given (pull, payout or balance read) costs one settlement at
    /// most the DEX's per-call cap, so a later settlement in the same call (here first in order, 3 M of gas) still
    /// settles instead of being starved by the 63/64 the burner took.
    function test_C6_1_gasBurningTokenCannotStarveTheNextSettlement() public {
        ForgeStarvedERC20 fg = new ForgeStarvedERC20();
        _list(fg);
        _fund(fg, dave);
        fg.setStarve(true);
        for (uint8 m = 1; m <= 3; ++m) {
            fg.set(m, "", address(dex));
            uint256 n = 10 * m;
            DexLegs.Settlement[] memory ss =
                _two(_settlement(_dave(address(fg), n, 2000), n), _settlement(_dave(address(usdc), n, 2000), n + 100));
            vm.prank(relayer);
            bool[] memory ok = dex.mtxSettle{gas: 3_000_000}(DexLegs.wire(ss));
            assertFalse(ok[0]);
            assertTrue(ok[1], "the next settlement still had its gas");
        }
    }

    // ------------------------------------------------------------------ ERC-1271 (CTR-DEX-0008)

    /// The DEX exposes the `SmartKeyAccount` implementation it was built with, as the tokens do (the deploy compares).
    function test_smartKeyAccountImpl_isExposed() public view {
        assertEq(dex.SMART_KEY_ACCOUNT_IMPL(), work);
        assertEq(a.SMART_KEY_ACCOUNT_IMPL(), dex.SMART_KEY_ACCOUNT_IMPL());
    }

    function test_erc1271OutsideSigner_settles() public {
        Mock1271Wallet w = new Mock1271Wallet(dave);
        _fund(usdc, address(w));
        ITradeToken.TradeOrder memory mo = _order(address(w), address(a), 2000, 1000, 1);
        DexLegs.Settlement[] memory ss = _one(_settlement(_outsideLeg(DAVE_PK, address(usdc), mo, 2000), 1));
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(a.balanceOf(address(w)), 1000);
    }

    /// recheck2 P2-2 (CTR-ACC-0002): real wallets, a `SmartKeyAccount` clone and a `MandateWallet` (50 k cap), sign an
    /// outside order in ERC-7739 `TypedDataSign` over `DexOrder` (nesting `TradeOrder`, implicit); the raw digest is refused.
    function test_erc7739RealWallets_outsideMaker() public {
        uint256 pk = 0x7739;
        (address ska, address mw) = Erc7739Kit.wallets(pk, UID_);
        address[2] memory ws = [ska, mw];
        for (uint256 i; i < 2; ++i) {
            address w = ws[i];
            _fund(usdc, w);
            ITradeToken.TradeOrder memory mo = _order(w, address(a), 2000, 1000, 1);
            bytes32 h = dex.dexOrderDigest(address(usdc), mo);
            bytes32 c = keccak256(
                abi.encode(keccak256(bytes(Erc7739Kit.DEX_ORDER_TYPE)), address(usdc), TradeLib.hashStruct(mo))
            );
            assertEq(
                keccak256(abi.encodePacked(hex"1901", Erc7739Kit.separator(address(dex)), c)), h, "the kit rebuilds it"
            );
            DexLegs.Settlement memory st =
                _settlement(DexLegs.Leg(address(usdc), mo, Erc7739Kit.raw(pk, w, h), 2000), 10 + i);
            _expectOne(st, abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, h));
            st.makers[0].sig = Erc7739Kit.sign(
                pk, w, address(dex), "DexOrder", Erc7739Kit.DEX_ORDER_TYPE, Erc7739Kit.DEX_ORDER_TYPE, c
            );
            vm.prank(relayer);
            dex.mtxSettle(DexLegs.wire(_one(st)));
            assertEq(a.balanceOf(w), 1000, "positive control: the ERC-7739 order settles");
        }
    }

    /// 400 k for a clone of this chain's `SmartKeyAccount` implementation, 50 k for any other contract: in settle,
    /// cancel and invalidate alike.
    function test_erc1271Cap_400kOnlyForSmartKeyClones() public {
        address clone = Clones.clone(work);
        _fund(usdc, clone);
        _fund(usdc, work);
        ITradeToken.TradeOrder memory co = _order(clone, address(a), 2000, 1000, 1);
        ITradeToken.TradeOrder memory wo = _order(work, address(a), 2000, 1000, 1);
        bytes32 hc = dex.dexOrderDigest(address(usdc), co);
        bytes32 hw = dex.dexOrderDigest(address(usdc), wo);
        DexLegs.Settlement memory sw = _settlement(DexLegs.Leg(address(usdc), wo, hex"00", 2000), 1);
        _expectOne(sw, abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, hw));
        DexLegs.Settlement[] memory ss = _one(_settlement(DexLegs.Leg(address(usdc), co, hex"00", 1000), 1));
        vm.prank(relayer);
        dex.mtxSettle(DexLegs.wire(ss));
        assertEq(dex.pulled(hc), 1000);
        // cancel: the clone's item closes, the bare contract's is skipped
        ISCaaSDex.DexOrder[] memory os = new ISCaaSDex.DexOrder[](2);
        os[0] = ISCaaSDex.DexOrder(address(usdc), co);
        os[1] = ISCaaSDex.DexOrder(address(usdc), wo);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = hex"00";
        sigs[1] = hex"00";
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(hc), 2000);
        assertEq(dex.pulled(hw), 0);
        // invalidate
        dex.mtxInvalidateNonces(clone, 1, 5, hex"00");
        assertEq(dex.minNonce(clone, 1), 5);
        bytes32 d = dex.invalidateNoncesDigest(work, 1, 5);
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, d));
        dex.mtxInvalidateNonces(work, 1, 5, hex"00");
    }

    /// m8 (CTR-DEX-0008): a submitter that leaves too little gas for a capped ERC-1271 check reverts the whole call, even
    /// when another settlement in it succeeded; with enough gas the same call settles both.
    function test_starvedSigCheck_revertsTheWholeCall() public {
        address clone = Clones.clone(work);
        _fund(usdc, clone);
        ITradeToken.TradeOrder memory co = _order(clone, address(a), 2000, 1000, 1);
        DexLegs.Settlement[] memory ss = _two(
            _settlement(_dave(address(usdc), 1, 2000), 1), _settlement(DexLegs.Leg(address(usdc), co, hex"00", 2000), 2)
        );
        // F185: was `dex.mtxSettle{gas: 700_000}`. Under Amsterdam EIP-8037 moves the writes' state gas out of the call's
        // regular gas, so 700,000 leaves enough for the check and nothing starves, and the window that settles the first
        // settlement but starves the second one's check (620,000 to 650,000) is narrow and moves with the schedule: scan
        // for the smallest call gas whose revert is `SigCheckGasStarved`.
        bytes memory cd = abi.encodeCall(dex.mtxSettle, (DexLegs.wire(ss)));
        bool starved;
        for (uint256 g = 400_000; g <= 800_000 && !starved; g += 5_000) {
            uint256 snap = vm.snapshotState();
            vm.prank(relayer);
            (bool done, bytes memory ret) = address(dex).call{gas: g}(cd);
            vm.revertToState(snap);
            starved = !done && ret.length >= 4 && bytes4(ret) == ISCaaSDex.SigCheckGasStarved.selector;
        }
        assertTrue(starved, "a call gas starves the capped check and reverts the whole call");
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0] && ok[1]);
    }

    function _hostileMaker(address w) internal {
        DexLegs.Settlement[] memory ss = _two(
            _settlement(DexLegs.Leg(address(usdc), _order(w, address(a), 2000, 1000, 1), hex"00", 2000), 1),
            _settlement(_dave(address(usdc), 1, 2000), 2)
        );
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle{gas: 3_000_000}(DexLegs.wire(ss));
        assertFalse(ok[0]);
        assertTrue(ok[1]);
    }

    function test_gasBurning1271OutsideMaker_othersStillSettle() public {
        _hostileMaker(address(new Burner1271()));
    }

    function test_returndataBomb1271OutsideMaker_othersStillSettle() public {
        _hostileMaker(address(new Bomb1271()));
    }

    // ------------------------------------------------------------------ cancels (CTR-DEX-0002, CTR-DEX-0018)

    /// `CancelDexOrder` nests the `DexOrder` (TS-D19): the wallet's JSON is the digest; `pulled` stays keyed by the order
    /// digest. The pre-C6 `CancelOrder(bytes32 orderHash)`, the only change, is a skipped item; the nested one closes it.
    function test_cancelDexOrderNested() public {
        ITradeToken.TradeOrder memory o = _order(dave, address(a), 2000, 1000, 1);
        bytes32 h = dex.dexOrderDigest(address(usdc), o);
        bytes32 wallet = OrderJson.cancelDex(address(dex), address(usdc), TradeLib.core(o));
        assertEq(dex.cancelDexOrderDigest(address(usdc), o), wallet);
        ISCaaSDex.DexOrder[] memory os = new ISCaaSDex.DexOrder[](1);
        os[0] = ISCaaSDex.DexOrder(address(usdc), o);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = _sig(
            DAVE_PK,
            keccak256(
                abi.encodePacked(
                    "\x19\x01",
                    domainOf(address(dex)),
                    keccak256(abi.encode(keccak256("CancelOrder(bytes32 orderHash)"), h))
                )
            )
        );
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(h), 0, "the flat form is skipped");
        sigs[0] = _sig(DAVE_PK, wallet);
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(h), 2000);
    }

    function test_cancelOrders_skipsBadItems_andInvalidateNonces() public {
        ITradeToken.TradeOrder memory good = _order(dave, address(a), 2000, 1000, 1);
        ITradeToken.TradeOrder memory bad = _order(dave, address(a), 2000, 1000, 2);
        bytes32 hg = dex.dexOrderDigest(address(usdc), good);
        bytes32 hb = dex.dexOrderDigest(address(usdc), bad);
        ISCaaSDex.DexOrder[] memory os = new ISCaaSDex.DexOrder[](2);
        os[0] = ISCaaSDex.DexOrder(address(usdc), good);
        os[1] = ISCaaSDex.DexOrder(address(usdc), bad);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sig(DAVE_PK, dex.cancelDexOrderDigest(address(usdc), good));
        sigs[1] = _sig(0xBAD, dex.cancelDexOrderDigest(address(usdc), bad));
        vm.expectRevert(ISCaaSDex.LengthMismatch.selector);
        dex.mtxCancelOrders(os, new bytes[](1));
        vm.expectEmit(address(dex));
        emit ISCaaSDex.OrderCancelled(hg, dave);
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(hg), 2000);
        assertEq(dex.pulled(hb), 0);
        dex.mtxCancelOrders(os, sigs); // replay: a no-op, not an error
        DexLegs.Settlement memory st = _settlement(_dave(address(usdc), 1, 2000), 1);
        _expectOne(st, abi.encodeWithSelector(ISCaaSDex.OrderClosed.selector, hg));
        bytes memory inv = _sig(DAVE_PK, dex.invalidateNoncesDigest(dave, 1, 5));
        dex.mtxInvalidateNonces(dave, 1, 5, inv);
        assertEq(dex.minNonce(dave, 1), 5);
        st = _settlement(_dave(address(usdc), 2, 2000), 1);
        _expectOne(st, abi.encodeWithSelector(ISCaaSDex.NonceInvalidated.selector, hb));
        bytes32 d6 = dex.invalidateNoncesDigest(dave, 1, 6);
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, d6)); // signed for 5, replayed for 6
        dex.mtxInvalidateNonces(dave, 1, 6, inv);
    }

    /// Owner ruling 2026-10-30 (D1; no7702 review n5): Dave carries an EIP-7702 designator whose delegate says yes to
    /// every ERC-1271 question. His order fill, cancel and nonce invalidation signed for the delegate are refused (the
    /// DEX asks only his own key); signed by his own key, all three still work.
    function test_designatorMaker_delegate1271Refused_ownKeyWorks() public {
        vm.etch(dave, abi.encodePacked(hex"ef0100", address(new Sweeper())));
        bytes memory junk = _sig(0xBAD, bytes32(0)); // not Dave's key: only the delegate would accept it
        DexLegs.Leg memory ml = _dave(address(usdc), 1, 2000);
        bytes32 h = dex.dexOrderDigest(address(usdc), ml.o);
        ml.sig = junk;
        _expectOne(_settlement(ml, 1), abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, h));
        ISCaaSDex.DexOrder[] memory os = new ISCaaSDex.DexOrder[](1);
        os[0] = ISCaaSDex.DexOrder(address(usdc), _order(dave, address(a), 2000, 1000, 2));
        bytes32 h2 = dex.dexOrderDigest(address(usdc), os[0].order);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = junk;
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(h2), 0, "the delegate's cancel is skipped");
        bytes32 d = dex.invalidateNoncesDigest(dave, 1, 5);
        vm.expectRevert(abi.encodeWithSelector(ISCaaSDex.BadSignature.selector, d));
        dex.mtxInvalidateNonces(dave, 1, 5, junk);
        // his own key
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(usdc), 1, 2000), 1));
        vm.prank(relayer);
        assertTrue(dex.mtxSettle(DexLegs.wire(ss))[0]);
        assertEq(dex.pulled(h), 2000);
        sigs[0] = _sig(DAVE_PK, dex.cancelDexOrderDigest(address(usdc), os[0].order));
        dex.mtxCancelOrders(os, sigs);
        assertEq(dex.pulled(h2), 2000, "cancelled");
        dex.mtxInvalidateNonces(dave, 1, 5, _sig(DAVE_PK, d));
        assertEq(dex.minNonce(dave, 1), 5);
    }

    /// A gas-burning or returndata-bomb ERC-1271 signer in a cancel batch is skipped; the others are cancelled.
    function test_hostile1271InACancelBatch_isSkipped() public {
        address burner = address(new Burner1271());
        address bomb = address(new Bomb1271());
        ITradeToken.TradeOrder memory good = _order(dave, address(a), 2000, 1000, 1);
        bytes32 hg = dex.dexOrderDigest(address(usdc), good);
        ISCaaSDex.DexOrder[] memory os = new ISCaaSDex.DexOrder[](3);
        os[0] = ISCaaSDex.DexOrder(address(usdc), _order(burner, address(a), 2000, 1000, 1));
        os[1] = ISCaaSDex.DexOrder(address(usdc), _order(bomb, address(a), 2000, 1000, 1));
        os[2] = ISCaaSDex.DexOrder(address(usdc), good);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = hex"00";
        sigs[1] = hex"00";
        sigs[2] = _sig(DAVE_PK, dex.cancelDexOrderDigest(address(usdc), good));
        dex.mtxCancelOrders{gas: 1_000_000}(os, sigs);
        assertEq(dex.pulled(hg), 2000);
        assertEq(dex.pulled(dex.dexOrderDigest(address(usdc), os[0].order)), 0);
    }

    /// A hook token re-entering the DEX during a pull is refused on every entry: `nonReentrant` on `mtxSettle`,
    /// `mtxCancelOrders`, `mtxInvalidateNonces`, `mtxExchange` and `mtxExchangeVia`, `NotSelf` on `settleOne`.
    function test_hookTokenReentry_isRefused() public {
        HookERC20 hk = new HookERC20();
        _list(MockERC20(address(hk)));
        _fund(MockERC20(address(hk)), dave);
        Reenter r = new Reenter(ISCaaSDex(address(dex)));
        hk.setHook(address(r));
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(hk), 1, 2000), 1));
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0]);
        assertEq(r.n(), 6);
        bytes4 guard = bytes4(keccak256("ReentrancyGuardReentrantCall()"));
        assertEq(r.errs(0), guard);
        assertEq(r.errs(1), guard);
        assertEq(r.errs(2), guard);
        assertEq(r.errs(3), ISCaaSDex.NotSelf.selector);
        assertEq(r.errs(4), guard);
        assertEq(r.errs(5), guard);
    }

    /// Round 3zb + 3zc (O8, Fable F-3): the four moved power entries, re-entered during a pull, each refused by the guard.
    function test_hookTokenReentry_powerEntriesRefused() public {
        HookERC20 hk = new HookERC20();
        _list(MockERC20(address(hk)));
        _fund(MockERC20(address(hk)), dave);
        ReenterPowers r = new ReenterPowers(ISCaaSDex(address(dex)));
        hk.setHook(address(r));
        DexLegs.Settlement[] memory ss = _one(_settlement(_dave(address(hk), 1, 2000), 1));
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0]);
        assertEq(r.n(), 4);
        bytes4 guard = bytes4(keccak256("ReentrancyGuardReentrantCall()"));
        for (uint256 i; i < 4; ++i) {
            assertEq(r.errs(i), guard, "a power entry inside a settlement (O8)");
        }
    }

    /// `SigCheckGasStarved` raised by a SCaaS token's own check (Path A taker that is a `SmartKeyAccount` clone, so the
    /// token grants 400 k, with too little gas left at the token) reverts the whole `mtxSettle`, not just that
    /// settlement and not as `MatchFailed`.
    function test_starvedCheckInsideASCaaSLeg_revertsTheBatch() public {
        address w = Clones.clone(work);
        vm.prank(alice);
        a.transfer(w, 1000);
        ITradeToken.TradeOrder memory t = _order(w, address(usdc), 1000, 2000, 2);
        DexLegs.Settlement memory sw = _settlement(_dave(address(usdc), 2, 2000), 2);
        sw.taker = DexLegs.Leg(address(a), t, hex"00", 1000);
        DexLegs.Settlement[] memory ss = _two(_settlement(_dave(address(usdc), 1, 2000), 1), sw);
        vm.prank(relayer);
        vm.expectPartialRevert(ISCaaSDex.SigCheckGasStarved.selector);
        dex.mtxSettle{gas: GAS_STARVED}(DexLegs.wire(ss));
        vm.prank(relayer);
        bool[] memory ok = dex.mtxSettle(DexLegs.wire(ss));
        assertTrue(ok[0] && ok[1]);
    }
}
