// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";

import {Test} from "forge-std/Test.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {ZetherFixture, ZUID} from "./helpers/ZetherFixture.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherLayer} from "../../src/zether/ZetherLayer.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// Random shield / wrap-shield / transfer / roll-over / unshield / unshield-unwrap / unwrap / rate-change sequences on one
/// `WRAPPED_ZETHER` token (legs 1:1 and 3/7, rate-adjustable, bn254, no auditor), real proofs; the plaintext balances
/// are the ghost. Every value op does work (`_ensureAcc` rolls over, wrap-shields or shields first), the surplus
/// `collateral − supply` never drops except by a rate change (rounding against the holder), and the underlying paid
/// out equals a ghost per leg (CTR-ZTH-0022 a, review T5 I1). D19 (CTR-ZTH-0051): the shielded value is public units in
/// `SHIELD_POOL`: `totalSupply()` is unchanged by shield, transfer fees (multi-recipient `decoyFee` included) and unshield (wrap-shield mints and
/// unshield-unwrap burns exactly the pool's share), `balanceOf(SHIELD_POOL) == totalShielded · S`, and
/// `Σ balanceOf == totalSupply()`.
contract ZetherHandler is ZetherFixture {
    WrappedZetherToken public w;
    MockERC20[2] public leg;
    User[3] internal us;
    uint256[3] public acc;
    uint256[3] public pend;
    uint256[2] public paid;
    uint256 internal s0; // totalSupply before the op under test (storage: the stack is full)
    uint256[3] public feeUA; // public units the inner fee paid to each user's UA-ledger balance
    uint256 internal constant MAX = 1 << 30;
    uint256 internal constant MIN_DECOY = 1;

    function init() external {
        _stack();
        leg[0] = new MockERC20("USD", "USD", 6);
        leg[1] = new MockERC20("ODD", "ODD", 6);
        WrappedZetherToken impl = WrappedZetherToken(
            payable(Catalogue.release(
                    factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
                ))
        );
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.decimals) = ("Z", "Z", 6);
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.RATE_ADJUSTABLE);
        c.roles.rateAdmin = nid(address(this));
        c.lockedFeatures = 1 << GovernanceBits.RATE_ADJUSTABLE; // no owner: the rate admin survives creation on a locked bit (B-06, GD-14)
        c.rate = IFactoryToken.RateConfig(2 days, 1000);
        c.legs = new IFactoryToken.Leg[](2);
        c.legs[0] = IFactoryToken.Leg(address(leg[0]), 1, 1);
        c.legs[1] = IFactoryToken.Leg(address(leg[1]), 3, 7);
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: "",
            shieldScale: SCALE,
            maxShielded: MAX,
            confidentialFee: FEE,
            disclosureMode: 0,
            auditorMode: 0,
            minDecoyFee: MIN_DECOY,
            pqzVerifyMode: 0,
            pqzVerifierUA: bytes32(0),
            pqzVerifierFixed: false,
            proofStore: 0,
            verifierFee: 0,
            verifierFeeMax: 0,
            pqzOwnKey: false,
            pqzOpening: false,
            pqzProofCarry: 0,
            pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
            zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
        });
        w = WrappedZetherToken(
            payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "inv"))
        );
        tok = NormalZetherToken(address(w));
        _users();
        (us[0], us[1], us[2]) = (alice, bob, carol);
    }

    /// @dev At least `units` public units by a leg-0 wrap of `⌈units·den/num⌉` (the rate may have changed).
    function _public(NormalZetherToken t, address to, uint256 units) internal override {
        (uint96 num, uint96 den,,,,) = w.legOf(address(leg[0]));
        uint256 inAmt = (units * den + num - 1) / num;
        leg[0].mint(address(this), inAmt);
        leg[0].approve(address(t), inAmt);
        WrappedToken(payable(address(t))).wrap(address(leg[0]), inAmt);
        if (to != address(this)) t.transfer(to, units);
    }

    function surplus() public view returns (uint256) {
        return w.collateralValue() - w.totalSupply();
    }

    modifier noLoss() {
        uint256 sur0 = surplus();
        _;
        require(surplus() >= sur0, "surplus dropped");
    }

    function _ensureAcc(uint256 i) internal {
        if (acc[i] != 0) return;
        if (pend[i] == 0) _ws(i, 0, 7);
        if (pend[i] == 0) {
            _fund(tok, us[i], 7);
            pend[i] += 7;
        }
        tok.mtxRollOver(ZetherTypes.UA.unwrap(us[i].ua), 1);
        acc[i] += pend[i];
        pend[i] = 0;
    }

    function _ws(uint256 i, uint256 l, uint256 amt) internal {
        (uint96 num, uint96 den,,,,) = w.legOf(address(leg[l]));
        uint256 inAmt = (amt * SCALE * den + num - 1) / num; // ⌈k·S·den/num⌉
        (uint256 m,) = w.previewWrap(address(leg[l]), inAmt);
        if (m != amt * SCALE) return; // no exact amount at this rate
        leg[l].mint(address(this), inAmt);
        leg[l].approve(address(w), inAmt);
        s0 = w.totalSupply();
        w.mtxWrapShield(address(leg[l]), inAmt, ZetherTypes.UA.unwrap(us[i].ua));
        require(w.totalSupply() == s0 + amt * SCALE, "wrap-shield mints exactly to the pool");
        pend[i] += amt;
    }

    function wrapShield(uint8 i, uint8 l, uint256 amt) external noLoss {
        if (w.rateAdjustable() && _pendingRate()) return;
        _ws(i % 3, l % 2, bound(amt, 1, 50));
    }

    function shield(uint8 i, uint256 amt) external noLoss {
        amt = bound(amt, 1, 50);
        _public(tok, address(this), amt * SCALE);
        s0 = w.totalSupply();
        tok.mtxShield(ZetherTypes.UA.unwrap(ZetherTypes.toUA(us[i % 3].y)), amt);
        require(w.totalSupply() == s0, "shield moves, not burns");
        pend[i % 3] += amt;
    }

    function rollOver(uint8 i) external noLoss {
        i %= 3;
        tok.mtxRollOver(ZetherTypes.UA.unwrap(us[i].ua), 1);
        acc[i] += pend[i];
        pend[i] = 0;
    }

    function transfer(uint8 i, uint8 j, uint256 v) external noLoss {
        (i, j) = (i % 3, j % 3);
        if (i == j) j = (i + 1) % 3;
        if (_pendingRate()) return;
        _ensureAcc(i);
        v = bound(v, 1, acc[i]);
        _direct(tok, _proveTransfer(tok, us[i], us[j], v, acc[i], _none(), 0), _none());
        acc[i] -= v;
        pend[j] += v;
    }

    /// A transfer with the inner fee to a third UA's public balance (D19): the supply is unchanged.
    function transferFee(uint8 i, uint8 j, uint8 k, uint256 v) external noLoss {
        (i, j, k) = (i % 3, j % 3, k % 3);
        if (i == j) j = (i + 1) % 3;
        if (k == i) k = (i + 1) % 3;
        if (_pendingRate()) return;
        _ensureAcc(i);
        if (acc[i] <= FEE) return;
        v = bound(v, 1, acc[i] - FEE);
        s0 = w.totalSupply();
        _direct(tok, _proveTransfer(tok, us[i], us[j], v, acc[i], us[k].ua, 0), us[k].ua);
        require(w.totalSupply() == s0, "a fee does not change the supply");
        acc[i] -= v + FEE;
        pend[j] += v;
        feeUA[k] += FEE * SCALE;
    }

    /// A multi-recipient transfer from `i` to both other users (`j` real, the other a decoy of 0), `decoyFee` `d` in
    /// `[MIN_DECOY, 3]` paid to both legs and txFee to `k` (or none, `k % 4 == 3`), all from the pool to public
    /// UA-ledger balances (owner ruling 4): the supply is unchanged.
    function transferMultiDecoy(uint8 i, uint8 j, uint8 k, uint256 v, uint256 d) external noLoss {
        (i, j) = (i % 3, j % 3);
        if (i == j) j = (i + 1) % 3;
        if (_pendingRate()) return;
        _ensureAcc(i);
        d = bound(d, MIN_DECOY, 3);
        (ZetherTypes.UA ben, uint256 fee) = (k % 4 == 3 || k % 3 == i) ? (_none(), 0) : (us[k % 3].ua, FEE);
        if (acc[i] <= fee + 2 * d) return;
        v = bound(v, 1, acc[i] - fee - 2 * d);
        _multiDecoy(i, j, v, d, ben);
        acc[i] -= v + fee + 2 * d;
        pend[j] += v;
        if (fee != 0) feeUA[k % 3] += FEE * SCALE;
    }

    function _multiDecoy(uint256 i, uint256 j, uint256 v, uint256 d, ZetherTypes.UA ben) internal {
        uint256 o = 3 - i - j; // the decoy leg
        User[] memory to = new User[](2);
        (to[0], to[1]) = (us[j], us[o]);
        uint256[] memory vs = new uint256[](2);
        vs[0] = v;
        decoyFee = d;
        Tx memory t = _proveMulti(tok, us[i], to, vs, acc[i], ben, ZetherTypes.TransferMode.BUNDLE);
        decoyFee = 0;
        s0 = w.totalSupply();
        tok.mtxConfidentialTransfer(_zMulti(t.payload, ben), _namedAud(_zMulti(t.payload, ben)), 0, t.proof);
        require(w.totalSupply() == s0, "fees do not change the supply");
        feeUA[j] += d * SCALE;
        feeUA[o] += d * SCALE;
    }

    /// @dev `k % 4 == 3`: no beneficiary; else user `k % 3` gets the inner fee in public units (D19) when `acc` covers it.
    function _ben(uint8 k, uint256 i, uint256 amt) internal view returns (ZetherTypes.UA ben, uint256 fee) {
        if (k % 4 == 3 || acc[i] < amt + FEE) return (_none(), 0);
        return (us[k % 3].ua, FEE);
    }

    function unshieldUnwrap(uint8 i, uint8 l, uint256 amt, uint8 k) external noLoss {
        (i, l) = (i % 3, l % 2);
        if (_pendingRate()) return; // the fixture's _ensureAcc would wrap-shield
        _ensureAcc(i);
        amt = bound(amt, 1, acc[i]);
        (ZetherTypes.UA ben, uint256 fee) = _ben(k, i, amt);
        uint256 out = _uuOut(l, amt);
        if (out == 0) return;
        _uu(i, l, amt, out, ben);
        acc[i] -= amt + fee;
        if (fee != 0) feeUA[uint8(k % 3)] += fee * SCALE;
        paid[l] += out;
    }

    /// @dev The leg's payout for `amt` units, 0 when it is nothing or exceeds the reserve.
    function _uuOut(uint8 l, uint256 amt) internal view returns (uint256 out) {
        (out,) = w.previewUnwrap(address(leg[l]), amt * SCALE);
        (,, uint256 r,,,) = w.legOf(address(leg[l]));
        if (out > r) out = 0;
    }

    function _uu(uint8 i, uint8 l, uint256 amt, uint256 out, ZetherTypes.UA ben) internal {
        bytes memory pl = _unshieldPayload(tok, us[i]);
        bytes memory st = stm.unshieldUnwrapStatement(
            address(w), _zBurn(pl, ben), amt, bytes32(uint256(uint160(address(0xD00D)))), address(leg[l]), out, 0
        );
        s0 = w.totalSupply();
        w.mtxUnshieldUnwrap(
            _zBurn(pl, ben),
            IConfidentialWrappedToken.Unwrap(address(leg[l]), bytes32(uint256(uint160(address(0xD00D)))), amt, out),
            _proveU(us[i], st, amt, acc[i], ben, tok)
        );
        require(w.totalSupply() == s0 - amt * SCALE, "unshield-unwrap burns exactly from the pool");
    }

    function unshieldPublic(uint8 i, uint256 amt, uint8 k) external noLoss {
        i %= 3;
        if (_pendingRate()) return;
        _ensureAcc(i);
        amt = bound(amt, 1, acc[i]);
        (ZetherTypes.UA ben, uint256 fee) = _ben(k, i, amt);
        (bytes memory pl, bytes memory pr) = _proveUnshield(tok, us[i], amt, acc[i], address(this), ben, 0);
        s0 = w.totalSupply();
        tok.mtxUnshield(_zBurn(pl, ben), amt, bytes32(uint256(uint160(address(this)))), pr);
        require(w.totalSupply() == s0, "unshield moves, not mints");
        acc[i] -= amt + fee;
        if (fee != 0) feeUA[uint8(k % 3)] += fee * SCALE;
    }

    function unwrap(uint8 l, uint256 amt) external noLoss {
        l %= 2;
        uint256 bal = w.balanceOf(address(this));
        if (bal == 0) return;
        (uint256 out,) = w.previewUnwrap(address(leg[l]), bound(amt, 1, bal));
        (,, uint256 r,,,) = w.legOf(address(leg[l]));
        if (out == 0 || out > r) return;
        (uint256 o,) = w.unwrap(address(leg[l]), bound(amt, 1, bal), address(0xD00D), 0);
        paid[l] += o;
    }

    /// Propose ±(1..10)% on a leg, wait, execute; an undercollateralised decrease must be refused, nothing else.
    function rate(uint8 l, uint256 bps, bool up) external {
        l %= 2;
        bps = bound(bps, 1, 1000);
        (uint96 n, uint96 d,,,,) = w.legOf(address(leg[l]));
        (uint256 sn, uint256 sd) = n < 1e6 ? (uint256(n) * 1000, uint256(d) * 1000) : (uint256(n), uint256(d));
        // Down rounds up: a floored down-step at bps = maxRateStepBps overshoots it (RateStepTooLarge).
        uint256 nn = up ? sn * (10_000 + bps) / 10_000 : (sn * (10_000 - bps) + 9_999) / 10_000;
        if (nn == 0 || nn > type(uint96).max || sd > type(uint96).max) return;
        w.proposeRate(address(leg[l]), uint96(nn), uint96(sd), EnvKit.codeUidOf(address(w)));
        vm.warp(block.timestamp + 2 days);
        try w.executeRate(EnvKit.codeUidOf(address(w))) {}
        catch {
            w.cancelRate(EnvKit.codeUidOf(address(w)));
        }
        require(w.collateralValue() >= w.totalSupply(), "rate broke the invariant");
    }

    function _pendingRate() internal view returns (bool) {
        (address pu,,,) = w.pendingRate();
        return pu != address(0);
    }

    /// Every ghost balance holds (`[b]G == C − [x]D`), Σ == totalShielded, each reserve is the leg's balance, the
    /// payouts match, and the reserve covers the public and the shielded units.
    function check() external view {
        uint256 sum;
        for (uint256 i; i < 3; ++i) {
            require(_holds(tok, us[i], acc[i], true), "acc");
            require(_holds(tok, us[i], pend[i], false), "pending");
            sum += acc[i] + pend[i];
        }
        require(sum == w.totalShielded(), "sum == totalShielded");
        for (uint256 l; l < 2; ++l) {
            (,, uint256 r,,,) = w.legOf(address(leg[l]));
            require(leg[l].balanceOf(address(w)) == r, "balance == reserve");
            require(leg[l].balanceOf(address(0xD00D)) == paid[l], "paid ghost");
        }
        require(w.collateralValue() >= w.totalSupply(), "reserve >= totalSupply");
        require(w.balanceOf(SHIELD_POOL_) == w.totalShielded() * SCALE, "balanceOf(pool) == totalShielded x scale");
        // Σ balanceOf == totalSupply: the pool, this handler, the users' addresses and UA_POOL (Σ UA balances = the fees)
        uint256 holders = w.balanceOf(SHIELD_POOL_) + w.balanceOf(address(this)) + w.balanceOf(MetaTxLib.UA_POOL);
        for (uint256 i; i < 3; ++i) {
            holders += w.balanceOf(us[i].evm);
            require(w.balanceOfUA(ZetherTypes.UA.unwrap(us[i].ua)) == feeUA[i], "UA fee ghost");
        }
        require(holders == w.totalSupply(), "sum balanceOf == totalSupply");
    }
}

contract ZetherInvariantTest is Test {
    ZetherHandler internal h;

    function setUp() public {
        h = new ZetherHandler();
        h.init();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](10);
        (sel[0], sel[1], sel[2], sel[3]) =
        (h.shield.selector, h.wrapShield.selector, h.rollOver.selector, h.transfer.selector);
        (sel[4], sel[5], sel[6], sel[7]) =
        (h.unshieldUnwrap.selector, h.unshieldPublic.selector, h.unwrap.selector, h.rate.selector);
        (sel[8], sel[9]) = (h.transferFee.selector, h.transferMultiDecoy.selector);
        targetSelector(FuzzSelector(address(h), sel));
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 24
    function invariant_balancesConservationAndReserve() public view {
        h.check();
    }
}
