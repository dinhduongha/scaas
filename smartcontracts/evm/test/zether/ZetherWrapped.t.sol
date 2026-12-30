// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MtxDigest} from "../helpers/MtxDigest.sol";
import {ZetherFixture, ZUID} from "./helpers/ZetherFixture.sol";
import {IConfidentialToken, IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {ITradeToken} from "../../src/trade/ITradeToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {ZetherLayer} from "../../src/zether/ZetherLayer.sol";
import {IZetherToken, IZetherWrappedToken} from "../../src/zether/IZetherToken.sol";
import {IZetherSecondAuditor} from "../../src/zether/IZetherSecondAuditor.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {plainEnv, Catalogue} from "../helpers/Catalogue.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UACall} from "../ua/UACall.sol";
import {DexLegs} from "../helpers/DexLegs.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// A leg that calls back into the token when the token pays it out or pulls it (an ERC-777-style hook).
contract HookLeg is MockERC20 {
    address public target;
    bytes public payload;

    constructor() MockERC20("Hook", "HOOK", 6) {}

    function arm(address t, bytes calldata p) external {
        target = t;
        payload = p;
    }

    function _update(address from, address to, uint256 v) internal override {
        super._update(from, to, v);
        if (target != address(0) && (from == target || to == target)) {
            (bool ok, bytes memory ret) = target.call(payload);
            if (!ok) {
                assembly { revert(add(ret, 32), mload(ret)) }
            }
        }
    }
}

/// @notice Kind `WRAPPED_ZETHER` (CTR-ZTH-0044/0045): the legs' underlying straight into a shielded balance and back,
///         nothing minted either way; the reserve invariant counts the shielded value; `mtxWrap`, the native leg, the
///         direct unshield-unwrap binding its leg and `minOut`, relaying, re-entry.
/// A native-leg recipient: re-enters the token from `receive()`, or refuses the coin.
contract NativeRecipient {
    address t;
    bytes p;
    bool refuse;

    function arm(address t_, bytes memory p_, bool refuse_) external {
        (t, p, refuse) = (t_, p_, refuse_);
    }

    receive() external payable {
        require(!refuse, "refused");
        if (t != address(0)) {
            (bool ok, bytes memory ret) = t.call(p);
            if (!ok) {
                assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
            }
        }
    }
}

contract ZetherWrappedTest is ZetherFixture {
    WrappedZetherToken internal undImpl;
    WrappedZetherToken internal w;
    MockERC20 internal usd = new MockERC20("USD", "USD", 6);
    MockERC20 internal eur = new MockERC20("EUR", "EUR", 6);
    uint256 constant PAYER_PK = 0x9A7E5;
    address payer = vm.addr(PAYER_PK);
    bytes32 internal signer; // a SIGNING UA, receiver of `wrapToUA`

    function setUp() public {
        _stack();
        undImpl = WrappedZetherToken(
            payable(Catalogue.release(
                    factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
                ))
        );
        address[] memory legs = new address[](2);
        (legs[0], legs[1]) = (address(usd), address(eur));
        uint256[] memory nums = new uint256[](2);
        (nums[0], nums[1]) = (1, 2); // 1 EUR raw = 2 public units
        w = _wrapper(legs, nums, _ones(2), "zw", true);
        tok = NormalZetherToken(address(w));
        _users();
    }

    function _ones(uint256 n) internal pure returns (uint256[] memory o) {
        o = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            o[i] = 1;
        }
    }

    /// `PAYABLE | RATE_ADJUSTABLE | WRAP_DISABLEABLE`; the test is owner, rate admin (a contract) and guardian.
    function _wrapper(address[] memory legs, uint256[] memory nums, uint256[] memory dens, bytes32 salt, bool auditor)
        internal
        returns (WrappedZetherToken)
    {
        IFactoryToken.TokenConfig memory c;
        c.name = "Zether wrapped";
        c.symbol = "zW";
        c.decimals = 6;
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.RATE_ADJUSTABLE)
            | (1 << GovernanceBits.WRAP_DISABLEABLE);
        c.admin = nid(address(this));
        c.roles.rateAdmin = nid(address(this));
        c.roles.guardian = nid(address(this));
        c.rate = IFactoryToken.RateConfig(2 days, 1000);
        c.legs = new IFactoryToken.Leg[](legs.length);
        for (uint256 i; i < legs.length; ++i) {
            c.legs[i] = IFactoryToken.Leg(legs[i], nums[i], dens[i]);
        }
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: auditor ? ZetherKeys.pub(X_AUD, bls) : bytes(""),
            shieldScale: SCALE,
            maxShielded: uint256(1) << 40,
            confidentialFee: FEE,
            disclosureMode: dMode,
            auditorMode: auditor ? aMode : 0,
            minDecoyFee: 0,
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
        return
            WrappedZetherToken(
                payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), salt))
            );
    }

    /// Public units by a 1:1 USD wrap.
    function _public(NormalZetherToken t, address to, uint256 units) internal override {
        usd.mint(address(this), units);
        usd.approve(address(t), units);
        WrappedToken(payable(address(t))).wrap(address(usd), units);
        if (to != address(this)) t.transfer(to, units);
        minted[address(t)] += units;
    }

    /// The reserve invariant (CTR-ZTH-0044) and Σ plaintext == totalShielded.
    function _assertConservation(NormalZetherToken t, uint256 max) internal view override {
        User[3] memory us = [alice, bob, carol];
        uint256 sum;
        for (uint256 i; i < 3; ++i) {
            (uint256 a, uint256 p) = _balances(t, us[i], max);
            sum += a + p;
        }
        assertEq(sum, t.totalShielded(), "sum of plaintext balances == totalShielded");
        WrappedToken u = WrappedToken(payable(address(t)));
        assertEq(
            t.balanceOf(SHIELD_POOL_), t.totalShielded() * SCALE, "balanceOf(SHIELD_POOL) == totalShielded x scale"
        );
        assertGe(
            u.collateralValue(), t.totalSupply(), "reserve invariant (the shielded value sits in SHIELD_POOL, D19)"
        );
    }

    function _wrapShield(MockERC20 leg, uint256 amountIn, User memory to) internal {
        leg.mint(address(this), amountIn);
        leg.approve(address(w), amountIn);
        w.mtxWrapShield(address(leg), amountIn, ZetherTypes.UA.unwrap(to.ua));
    }

    function _reserve(address leg) internal view returns (uint256 r) {
        (,, r,,,) = w.legOf(leg);
    }

    // ------------------------------------------------------------------ wrap-shield

    function test_wrapShield_creditsShieldedUnits_mintsToThePool() public {
        usd.mint(address(this), 30 * SCALE);
        usd.approve(address(w), 30 * SCALE);
        uint64 seq = w.accountState(alice.ua).pendingSeq + 1;
        vm.expectEmit(true, true, false, true, address(w));
        emit IConfidentialToken.Shielded(ZetherTypes.UA.unwrap(alice.ua), address(this), 30, seq);
        w.mtxWrapShield(address(usd), 30 * SCALE, ZetherTypes.UA.unwrap(alice.ua));
        assertEq(w.totalSupply(), 30 * SCALE, "minted to the pool, D19");
        assertEq(w.balanceOf(SHIELD_POOL_), 30 * SCALE);
        assertEq(w.totalShielded(), 30);
        assertEq(_reserve(address(usd)), 30 * SCALE);
        assertTrue(_holds(tok, alice, 30, false));
        // the EUR leg at 2 public units per raw unit: 5·SCALE EUR = 10 shielded units
        _wrapShield(eur, 5 * SCALE, bob);
        assertTrue(_holds(tok, bob, 10, false));
        assertEq(w.totalShielded(), 40);
        assertEq(w.collateralValue(), 40 * SCALE);
        // round 3zc (CTR-GOV-0030): each shield-wrap counted, a pure wrap's counter is its supply
        assertEq(IWrappedToken(address(w)).totalWrapped(), w.totalSupply());
        _assertConservation(tok, 100);
    }

    function test_wrapShield_refusals() public {
        usd.mint(address(this), 100 * SCALE);
        usd.approve(address(w), 100 * SCALE);
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.AmountNotScaled.selector, 30 * SCALE + 1, SCALE));
        w.mtxWrapShield(address(usd), 30 * SCALE + 1, ZetherTypes.UA.unwrap(alice.ua));
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnknownUnderlying.selector, address(0xDEAD)));
        w.mtxWrapShield(address(0xDEAD), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        ZetherTypes.UA ghost = ZetherTypes.toUA(ZetherKeys.pub(0x6057, bls));
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ghost));
        w.mtxWrapShield(address(usd), SCALE, ZetherTypes.UA.unwrap(ghost));
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.NativeValueMismatch.selector, 1, 0));
        w.mtxWrapShield{value: 1}(address(usd), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        // a disabled leg (guardian, one-way) and a pending rate change pause the inflow
        w.disableWrap(address(eur), "depeg", EnvKit.codeUidOf(address(w)));
        eur.mint(address(this), SCALE);
        eur.approve(address(w), SCALE);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapDisabledFor.selector, address(eur)));
        w.mtxWrapShield(address(eur), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        w.proposeRate(address(usd), 11, 10, EnvKit.codeUidOf(address(w)));
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.WrapPausedForRateChange.selector, address(usd)));
        w.mtxWrapShield(address(usd), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        w.cancelRate(EnvKit.codeUidOf(address(w)));
        // the cap
        WrappedZetherToken small = _small();
        usd.mint(address(this), 101 * SCALE);
        usd.approve(address(small), 101 * SCALE);
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.AmountOutOfRange.selector, 101, 100));
        small.mtxWrapShield(address(usd), 101 * SCALE, ZetherTypes.UA.unwrap(alice.ua));
    }

    /// One USD leg 1:1, cap 100.
    function _small() internal returns (WrappedZetherToken z) {
        IFactoryToken.TokenConfig memory c;
        c.name = "S";
        c.symbol = "S";
        c.decimals = 6;
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.RATE_ADJUSTABLE);
        c.roles.rateAdmin = nid(address(this));
        c.lockedFeatures = 1 << GovernanceBits.RATE_ADJUSTABLE; // no owner: the rate admin survives creation on a locked bit (B-06, GD-14)
        c.rate = IFactoryToken.RateConfig(2 days, 1000);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: "",
            shieldScale: SCALE,
            maxShielded: 100,
            confidentialFee: FEE,
            disclosureMode: 0,
            auditorMode: 0,
            minDecoyFee: 0,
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
        z = WrappedZetherToken(
            payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "small"))
        );
    }

    // ------------------------------------------------------------------ unshield-unwrap

    function _shielded(uint256 usdUnits, uint256 eurRaw) internal {
        if (usdUnits != 0) _wrapShield(usd, usdUnits * SCALE, alice);
        if (eurRaw != 0) _wrapShield(eur, eurRaw, alice);
        tok.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
    }

    function _unwrapProof(uint256 amount, uint256 b, address recipient, address u, uint256 minOut, bytes32 envB)
        internal
        view
        returns (bytes memory pl, bytes memory pr)
    {
        return _unwrapProofB(amount, b, recipient, u, minOut, envB, _none());
    }

    function _unwrapProofB(
        uint256 amount,
        uint256 b,
        address recipient,
        address u,
        uint256 minOut,
        bytes32 envB,
        ZetherTypes.UA ben
    ) internal view returns (bytes memory pl, bytes memory pr) {
        pl = _unshieldPayload(tok, alice);
        bytes memory st = stm.unshieldUnwrapStatement(
            address(w), _zBurn(pl, ben), amount, bytes32(uint256(uint160(recipient))), u, minOut, envB
        );
        pr = _proveU(alice, st, amount, b, ben, tok);
    }

    /// D19: the beneficiary fee of an unshield-unwrap leaves the pool for the beneficiary's public balance; the amount
    /// is burnt from the pool and paid by the leg.
    function test_unshieldUnwrap_beneficiaryFee_toPublicBalance() public {
        _shielded(60, 40 * SCALE); // 60 + 80 shielded
        uint256 s0 = w.totalSupply();
        (bytes memory pl, bytes memory pr) = _unwrapProofB(10, 140, address(0xD00D), address(usd), 0, 0, carol.ua);
        w.mtxUnshieldUnwrap(
            _zBurn(pl, carol.ua),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr
        );
        assertEq(usd.balanceOf(address(0xD00D)), 10 * SCALE);
        assertEq(w.totalSupply(), s0 - 10 * SCALE, "only the unwrapped amount is burnt, the fee stays supply");
        assertEq(w.totalShielded(), s0 / SCALE - 10 - FEE);
        assertEq(w.balanceOf(SHIELD_POOL_), w.totalShielded() * SCALE, "pool == totalShielded x scale");
        assertEq(w.balanceOfUA(ZetherTypes.UA.unwrap(carol.ua)), FEE * SCALE, "fee: public units to the beneficiary");
        assertGe(WrappedToken(payable(address(w))).collateralValue(), w.totalSupply());
    }

    /// CTR-ZTH-0005's Change of 2026-12-08 (Task 35): the unshield-unwrap's beneficiary is under an unshield's recipient
    /// rule. `SHIELD_POOL` is refused with the error an unshield to it gives, no state moved; a native id is paid
    /// `fee · shieldScale` on its public balance beside it.
    function test_unshieldUnwrap_beneficiary_nativeIdPaid_shieldPoolRefused() public {
        _shielded(60, 40 * SCALE); // 60 + 80 shielded
        bytes32 sp = MetaTxLib.pad(MetaTxLib.SHIELD_POOL);
        (bool ok, bytes memory unshieldErr) =
            address(w).call(abi.encodeCall(IZetherToken.mtxUnshield, (_zBurn("", _none()), 10, sp, "")));
        assertFalse(ok);
        assertEq(unshieldErr, abi.encodeWithSignature("ShieldPoolNotPayable()"), "the unshield's error");
        IConfidentialWrappedToken.Unwrap memory x =
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 0);
        (bytes memory pl, bytes memory pr) =
            _unwrapProofB(10, 140, address(0xD00D), address(usd), 0, 0, ZetherTypes.UA.wrap(sp));
        uint256 ts = w.totalShielded();
        bytes memory feeErr;
        (ok, feeErr) = address(w)
            .call(abi.encodeCall(IZetherWrappedToken.mtxUnshieldUnwrap, (_zBurn(pl, ZetherTypes.UA.wrap(sp)), x, pr)));
        assertFalse(ok, "a fee to SHIELD_POOL is refused");
        assertEq(feeErr, unshieldErr, "with the unshield's error");
        assertEq(w.totalShielded(), ts, "no state moved");
        ZetherTypes.UA nat = ZetherTypes.UA.wrap(bytes32(uint256(uint160(address(0xFEE0)))));
        (pl, pr) = _unwrapProofB(10, 140, address(0xD00D), address(usd), 0, 0, nat);
        w.mtxUnshieldUnwrap(_zBurn(pl, nat), x, pr);
        assertEq(w.balanceOf(address(0xFEE0)), FEE * SCALE, "fee: public units to the native id");
        assertEq(w.totalShielded(), ts - 10 - FEE);
        assertEq(w.balanceOf(SHIELD_POOL_), w.totalShielded() * SCALE, "pool == totalShielded x scale");
    }

    function test_unshieldUnwrap_paysTheLeg_burnsFromThePool() public {
        _shielded(60, 40 * SCALE); // 60 + 80 shielded
        (bytes memory pl, bytes memory pr) = _unwrapProof(40, 140, address(0xD00D), address(eur), 20 * SCALE, 0);
        vm.expectEmit(true, true, false, true, address(w));
        emit IConfidentialToken.Unshielded(ZetherTypes.UA.unwrap(alice.ua), 40, bytes32(uint256(0xD00D)), address(0));
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(eur), bytes32(uint256(uint160(address(0xD00D)))), 40, 20 * SCALE),
            pr
        );
        assertEq(eur.balanceOf(address(0xD00D)), 20 * SCALE, "40 units at 2 per raw EUR");
        assertEq(_reserve(address(eur)), 20 * SCALE);
        assertEq(w.totalSupply(), 100 * SCALE, "40 units burnt from the pool, D19");
        // round 3zc (CTR-GOV-0030): the unshield-unwrap's burn (all of `amount·shieldScale`) leaves the counter
        assertEq(IWrappedToken(address(w)).totalWrapped(), 100 * SCALE, "the counter follows the burn");
        assertEq(w.balanceOf(SHIELD_POOL_), 100 * SCALE);
        assertEq(w.totalShielded(), 100);
        assertTrue(_holds(tok, alice, 100, true));
        // the USD leg, 1:1
        (pl, pr) = _unwrapProof(60, 100, address(0xD00D), address(usd), 0, 0);
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 60, 0),
            pr
        );
        assertEq(usd.balanceOf(address(0xD00D)), 60 * SCALE);
        _assertConservation(tok, 200);
    }

    function test_unshieldUnwrap_refusals() public {
        _shielded(10, 0);
        // more than the leg's reserve: EUR holds nothing
        (bytes memory pl, bytes memory pr) = _unwrapProof(10, 10, address(0xD00D), address(eur), 0, 0);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.InsufficientReserve.selector, address(eur), 5 * SCALE, 0));
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(eur), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr
        );
        // minOut above what the leg pays
        (pl, pr) = _unwrapProof(10, 10, address(0xD00D), address(usd), 10 * SCALE + 1, 0);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnwrapBelowMin.selector, 10 * SCALE, 10 * SCALE + 1));
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(
                address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 10 * SCALE + 1
            ),
            pr
        );
        // the token itself as recipient
        (pl, pr) = _unwrapProof(10, 10, address(w), address(usd), 0, 0);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnwrapRecipientInvalid.selector, address(w)));
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(w)))), 10, 0),
            pr
        );
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnknownUnderlying.selector, address(0xDEAD)));
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(0xDEAD), bytes32(uint256(uint160(address(w)))), 10, 0),
            pr
        );
    }

    /// A direct proof binds the leg and `minOut` (controller ruling, pending the owner): copied from a pending call it
    /// cannot pick another leg, drop `minOut`, or go through `mtxUnshield`; a plain unshield proof does not fit here.
    function test_unshieldUnwrap_directProofBindsLegAndMinOut() public {
        _shielded(30, 30 * SCALE);
        (bytes memory pl, bytes memory pr) = _unwrapProof(10, 90, address(0xD00D), address(usd), 10 * SCALE, 0);
        vm.expectRevert(IZetherToken.ProofRejected.selector);
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(eur), bytes32(uint256(uint160(address(0xD00D)))), 10, 5 * SCALE),
            pr
        ); // other leg
        vm.expectRevert(IZetherToken.ProofRejected.selector);
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr
        ); // minOut dropped
        vm.expectRevert(IZetherToken.ProofRejected.selector);
        w.mtxUnshield(_zBurn(pl, _none()), 10, bytes32(uint256(uint160(address(0xD00D)))), pr); // into public units instead
        (bytes memory pl2, bytes memory pr2) = _proveUnshield(tok, alice, 10, 90, address(0xD00D), _none(), 0);
        vm.expectRevert(IZetherToken.ProofRejected.selector);
        w.mtxUnshieldUnwrap(
            _zBurn(pl2, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr2
        );
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 10 * SCALE),
            pr
        );
        assertEq(
            stm.unwrapBinding(address(usd), 10 * SCALE),
            keccak256(abi.encode(keccak256("SCAAS-ZETHER-UNWRAP-V1"), address(usd), 10 * SCALE))
        );
    }

    /// Relayed: the envelope binding; the signer's signature covers the leg and `minOut` (they are in `data`).
    function test_unshieldUnwrap_relayed() public {
        _shielded(30, 0);
        _public(tok, payer, 100);
        MetaTxLib.MetaTransaction memory m = MetaTxLib.MetaTransaction({
            from: payer,
            data: "",
            batch: 1,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER | MetaTxLib.MODE_FEE_FIXED,
            relayer: relayer,
            fee: 9,
            feeRecipient: address(0)
        });
        (bytes memory pl, bytes memory pr) =
            _unwrapProof(10, 30, address(0xB0C), address(usd), 0, _addrBinding(NormalZetherToken(address(w)), m));
        m.data = abi.encodeCall(
            IZetherWrappedToken.mtxUnshieldUnwrap,
            (
                _zBurn(pl, _none()),
                IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xB0C)))), 10, 0),
                pr
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(w), m));
        bytes memory sig = abi.encodePacked(r, s, v);
        vm.expectRevert(IZetherToken.ProofRejected.selector); // lifted out: the direct binding differs
        w.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xB0C)))), 10, 0),
            pr
        );
        vm.prank(relayer);
        w.executeMetaTransaction(m, sig);
        assertEq(usd.balanceOf(address(0xB0C)), 10 * SCALE);
        assertEq(w.balanceOf(relayer), 9);
        assertTrue(_holds(tok, alice, 20, true));
    }

    // ------------------------------------------------------------------ disclosure carried over (CTR-ZTH-0040/0043)

    /// The disclosure reads (`disclosure()`, `transferEntry`, `auditorKey()`, `verifier()`, `chainUid()`) work on kind 3
    /// as on kind 2: every opening of a transfer opens through the canonical `ZetherDisclosure`.
    function test_disclosureOnTheWrappedKind() public {
        _shielded(50, 0);
        Tx memory t = _proveTransfer(tok, alice, bob, 21, 50, _none(), 0);
        bytes32 ref = _direct(tok, t, _none());
        assertEq(address(w.disclosure()), address(dis));
        assertEq(w.auditorKey(), ZetherKeys.pub(X_AUD, bls));
        assertEq(w.transferEntry(ref).length, 16 + 4 * 128, "the single format stores R = salt, then B");
        (bytes memory ct,) = dis.transferCiphertext(address(w), ref, 0);
        bytes memory dOut = new bytes(128);
        for (uint256 i; i < 128; ++i) {
            dOut[i] = ct[128 + i];
        }
        assertTrue(_vta(tok, ref, 0, 21, ITransferDisclosure.OpeningKind.SENDER_S, abi.encode(t.s)));
        assertTrue(
            _vta(
                tok,
                ref,
                0,
                21,
                ITransferDisclosure.OpeningKind.RECEIVER_X,
                _cpOpening(tok, bob.x, ref, 0, 21, ITransferDisclosure.OpeningKind.RECEIVER_X, dOut)
            )
        );
        assertTrue(
            _vta(
                tok,
                ref,
                0,
                21,
                ITransferDisclosure.OpeningKind.AUDITOR,
                _cpOpening(tok, X_AUD, ref, 0, 21, ITransferDisclosure.OpeningKind.AUDITOR, dOut)
            )
        );
        assertTrue(
            _vta(
                tok,
                ref,
                0,
                21,
                ITransferDisclosure.OpeningKind.SENDER_CP,
                _cpOpening(tok, t.s, ref, 0, 21, ITransferDisclosure.OpeningKind.SENDER_CP, bob.y)
            )
        );
        assertFalse(_vta(tok, ref, 0, 22, ITransferDisclosure.OpeningKind.SENDER_S, abi.encode(t.s)));
    }

    // ------------------------------------------------------------------ reserve invariant (CTR-ZTH-0044)

    /// A rate decrease that the public supply alone would allow, but the shielded value would not.
    function test_executeRate_countsTheShieldedValue() public {
        WrappedZetherToken z = _small();
        usd.mint(address(this), 100 * SCALE);
        usd.approve(address(z), 100 * SCALE);
        z.mtxWrapShield(address(usd), 100 * SCALE, ZetherTypes.UA.unwrap(alice.ua));
        assertEq(z.totalSupply(), 100 * SCALE, "minted to SHIELD_POOL (D19)");
        z.proposeRate(address(usd), 9, 10, EnvKit.codeUidOf(address(z)));
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(
            abi.encodeWithSelector(IWrappedToken.RateChangeUndercollateralized.selector, 90 * SCALE, 100 * SCALE)
        );
        z.executeRate(EnvKit.codeUidOf(address(z)));
    }

    /// The kind's own flag rules (CTR-ZTH-0047) and `disableFeature(RATE_ADJUSTABLE)` cancelling a pending change
    /// (CTR-TOK-0006), restated on this kind.
    function test_kindFlags_andDisableFeatureCancelsAPendingRate() public {
        w.proposeRate(address(usd), 11, 10, EnvKit.codeUidOf(address(w)));
        (address pu,,,) = w.pendingRate();
        assertEq(pu, address(usd));
        w.disableFeature(GovernanceBits.RATE_ADJUSTABLE, EnvKit.codeUidOf(address(w)));
        (pu,,,) = w.pendingRate();
        assertEq(pu, address(0), "the pending change is gone");
        assertFalse(w.rateAdjustable());
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.decimals, c.features) = ("F", "F", 6, 1 << GovernanceBits.FREEZE);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: "",
            shieldScale: SCALE,
            maxShielded: 100,
            confidentialFee: FEE,
            disclosureMode: 0,
            auditorMode: 0,
            minDecoyFee: 0,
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
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, GovernanceBits.FREEZE));
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "freeze");
        c.features = 1 << GovernanceBits.MINTABLE; // a hybrid's bit (spec §5.2, governance T9): only with `maxSupply`
        vm.expectRevert(IWrappedToken.MaxSupplyInvalid.selector);
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "mint");
        // `initialSupply` / `initialHolder` are the `NORMAL*` kinds' (CTR-TOK-0025): refused, never silently ignored
        c.features = 0;
        c.initialSupply = 1;
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 1));
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "supply");
        (c.initialSupply, c.initialHolder) = (0, address(this));
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 1));
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "holder");
    }

    // ------------------------------------------------------------------ mtxWrap and shield, gasless (CTR-TOK-0020, MT-3)

    /// An EOA holding a SCaaS underlying cannot approve (CTR-TOK-0001): it wraps by signature (`mtxWrap`, inherited) and
    /// shields through `mtxExecute`, paying no gas.
    function test_mtxWrapThenRelayedShield_noApproveAnywhere() public {
        Catalogue.plain(
            factory, IOpenFactory.TokenKind.NORMAL, 1, type(NormalToken).creationCode, address(0), address(0), false
        );
        IFactoryToken.TokenConfig memory pc;
        (pc.name, pc.symbol, pc.decimals, pc.features) = ("Points", "PTS", 6, 1 << GovernanceBits.PAYABLE);
        (pc.initialSupply, pc.initialHolder) = (50 * SCALE, payer);
        NormalToken pts = NormalToken(factory.createToken(IOpenFactory.TokenKind.NORMAL, 1, abi.encode(pc), "pts"));
        address[] memory legs = new address[](1);
        legs[0] = address(pts);
        WrappedZetherToken z = _wrapper(legs, _ones(1), _ones(1), "zpts", false);
        ITradeToken.UAWrapOrder memory o; // the merged wrap order (R39): the payer's id, its own key
        (o.from, o.wrappedToken, o.amount, o.minMinted, o.minFill) =
        (MetaTxLib.pad(payer), address(z), 20 * SCALE, 20 * SCALE, 20 * SCALE);
        (o.batch, o.nonce, o.validUntil) = (7, 1, block.timestamp + 300);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PAYER_PK, pts.tradeOrderDigest(DexLegs.asTrade(o)));
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, s, v);
        vm.prank(relayer);
        z.mtxWrapOrder(address(pts), o, a);
        assertEq(z.balanceOf(payer), 20 * SCALE);
        MetaTxLib.MetaTransaction memory m = MetaTxLib.MetaTransaction({
            from: payer,
            data: abi.encodeCall(IConfidentialToken.mtxShield, (ZetherTypes.UA.unwrap(bob.ua), 20)),
            batch: 2,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: relayer,
            fee: 0,
            feeRecipient: address(0)
        });
        (v, r, s) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(z), m));
        vm.prank(relayer);
        z.executeMetaTransaction(m, abi.encodePacked(r, s, v));
        assertEq(z.balanceOf(payer), 0);
        assertEq(z.totalShielded(), 20);
        assertEq(pts.allowance(payer, address(z)), 0);
    }

    // ------------------------------------------------------------------ the native leg (CTR-TOK-0026)

    function test_nativeLeg_wrapShieldPayable_notGasless() public {
        address[] memory legs = new address[](1);
        uint256[] memory dens = new uint256[](1);
        dens[0] = 1e12; // 1e12 wei = 1 public unit
        WrappedZetherToken z = _wrapper(legs, _ones(1), dens, "native", false);
        vm.deal(address(this), 1 ether);
        z.mtxWrapShield{value: 3e16}(address(0), 3e16, ZetherTypes.UA.unwrap(alice.ua));
        assertEq(z.totalShielded(), 3);
        assertEq(address(z).balance, 3e16);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.NativeValueMismatch.selector, 0, 3e16));
        z.mtxWrapShield(address(0), 3e16, ZetherTypes.UA.unwrap(alice.ua));
    }

    /// The native leg's unshield-unwrap payout (review T5 m3): a recipient re-entering from `receive()` hits the guard,
    /// a refusing one reverts the whole call with nothing debited, an accepting one is paid exactly.
    function test_nativeLeg_unshieldUnwrapPayout() public {
        address[] memory legs = new address[](1);
        uint256[] memory dens = new uint256[](1);
        dens[0] = 1e12;
        WrappedZetherToken z = _wrapper(legs, _ones(1), dens, "native2", false);
        NormalZetherToken zt = NormalZetherToken(address(z));
        vm.deal(address(this), 1 ether);
        z.mtxWrapShield{value: 3e16}(address(0), 3e16, ZetherTypes.UA.unwrap(alice.ua)); // 1 shielded unit = SCALE·1e12 wei
        zt.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
        NativeRecipient rc = new NativeRecipient();
        bytes memory pl = _unshieldPayload(zt, alice);
        bytes memory st = stm.unshieldUnwrapStatement(
            address(z), _zBurn(pl, _none()), 2, bytes32(uint256(uint160(address(rc)))), address(0), 0, 0
        );
        bytes memory pr = _proveU(alice, st, 2, 3, _none(), zt);
        rc.arm(address(z), abi.encodeCall(IZetherToken.mtxRollOver, (ZetherTypes.UA.unwrap(bob.ua), 1)), false);
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        z.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(0), bytes32(uint256(uint160(address(rc)))), 2, 0),
            pr
        );
        rc.arm(address(0), "", true);
        vm.expectRevert();
        z.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(0), bytes32(uint256(uint160(address(rc)))), 2, 0),
            pr
        );
        assertEq(z.totalShielded(), 3, "nothing debited");
        rc.arm(address(0), "", false);
        z.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(0), bytes32(uint256(uint160(address(rc)))), 2, 0),
            pr
        );
        assertEq(address(rc).balance, 2e16);
        assertEq(address(z).balance, 1e16);
        (,, uint256 res,,,) = z.legOf(address(0));
        assertEq(res, 1e16);
        assertEq(z.totalShielded(), 1);
    }

    // ------------------------------------------------------------------ re-entry and the allowlist

    /// A hook leg that calls the token back mid-payout or mid-pull hits the contract-wide guard.
    function test_reentryThroughAHookLegRefused() public {
        HookLeg hook = new HookLeg();
        address[] memory legs = new address[](1);
        legs[0] = address(hook);
        WrappedZetherToken z = _wrapper(legs, _ones(1), _ones(1), "hook", false);
        hook.mint(address(this), 50 * SCALE);
        hook.approve(address(z), 50 * SCALE);
        z.mtxWrapShield(address(hook), 30 * SCALE, ZetherTypes.UA.unwrap(alice.ua));
        z.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
        hook.arm(address(z), abi.encodeCall(IZetherToken.mtxRollOver, (ZetherTypes.UA.unwrap(bob.ua), 1)));
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        z.mtxWrapShield(address(hook), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        bytes memory pl = _unshieldPayload(NormalZetherToken(address(z)), alice);
        bytes memory st = stm.unshieldUnwrapStatement(
            address(z), _zBurn(pl, _none()), 10, bytes32(uint256(uint160(address(0xD00D)))), address(hook), 0, 0
        );
        bytes memory pr = _proveU(alice, st, 10, 30, _none(), NormalZetherToken(address(z)));
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        z.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(hook), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr
        );
        hook.arm(address(0), "");
        z.mtxUnshieldUnwrap(
            _zBurn(pl, _none()),
            IConfidentialWrappedToken.Unwrap(address(hook), bytes32(uint256(uint160(address(0xD00D)))), 10, 0),
            pr
        );
        assertEq(hook.balanceOf(address(0xD00D)), 10 * SCALE);
    }

    /// W-Q(f) / CTR-MTX-0018: the kind's restated `disableFeature` and `executeRate` carry the guard too; a hook leg that
    /// calls either mid-pull gets `Reentrancy` (before 5g: the entry's own refusal).
    function test_reentryIntoTheRestatedAdminEntriesRefused() public {
        HookLeg hook = new HookLeg();
        address[] memory legs = new address[](1);
        legs[0] = address(hook);
        WrappedZetherToken z = _wrapper(legs, _ones(1), _ones(1), "hook2", false);
        hook.mint(address(this), SCALE);
        hook.approve(address(z), SCALE);
        bytes[2] memory calls = [
            abi.encodeCall(z.disableFeature, (GovernanceBits.RATE_ADJUSTABLE, EnvKit.codeUidOf(address(z)))),
            abi.encodeCall(z.executeRate, (EnvKit.codeUidOf(address(z))))
        ];
        for (uint256 i; i < 2; ++i) {
            hook.arm(address(z), calls[i]);
            vm.expectRevert(IMetaTx.Reentrancy.selector);
            z.mtxWrapShield(address(hook), SCALE, ZetherTypes.UA.unwrap(alice.ua));
        }
    }

    function test_allowlistPinned_wrappedZether() public {
        (bytes4[] memory s, uint8[] memory c, uint8[] memory a) = w.mtxSelectors();
        assertEq(s.length, 20);
        assertEq(s[11], IConfidentialWrappedToken.mtxWrapShield.selector);
        assertEq(s[12], IZetherWrappedToken.mtxUnshieldUnwrap.selector);
        assertEq(s[13], WrappedToken.wrapToUA.selector);
        assertEq(s[14], WrappedToken.unwrapToUA.selector);
        assertEq(c[13], 1, "wrapToUA ABSOLUTE");
        assertEq(a[13], 0);
        assertEq(c[14], 2, "unwrapToUA AMOUNT(1)");
        assertEq(a[14], 1);
        assertEq(s[6], IConfidentialToken.mtxShield.selector);
        assertEq(s[7], IZetherToken.mtxConfidentialTransfer.selector);
        assertEq(s[8], IZetherToken.mtxConfidentialTransferCompact.selector);
        assertEq(s[9], IZetherToken.mtxConfidentialTransferSingle.selector);
        assertEq(s[10], IZetherToken.mtxUnshield.selector);
        assertEq(s[15], IZetherToken.mtxRollOver.selector);
        assertEq(s[16], IZetherToken.mtxRollOverBatch.selector);
        assertEq(s[17], IZetherToken.mtxRollOverSigned.selector);
        assertEq(s[18], IZetherToken.mtxSetRollOverMode.selector);
        assertEq(s[19], IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor.selector);
        for (uint256 i = 15; i < 20; ++i) {
            assertEq(c[i], 1, "roll-overs and the second auditor's transfer ABSOLUTE");
            assertEq(a[i], 0);
        }
        for (uint256 i = 6; i < 13; ++i) {
            assertEq(c[i], 1, "ABSOLUTE");
            assertEq(a[i], 0);
        }
        assertEq(c[4], 2);
        assertEq(a[4], 1, "unwrap(address,uint256,address,uint256) AMOUNT(1) as on UNDERLYING");
        // the static shape of wrap-shield is pinned: a longer `data` is refused at step 3
        MetaTxLib.MetaTransaction memory m = MetaTxLib.MetaTransaction({
            from: payer,
            data: bytes.concat(
                abi.encodeCall(
                    IConfidentialWrappedToken.mtxWrapShield, (address(usd), SCALE, ZetherTypes.UA.unwrap(alice.ua))
                ),
                hex"00"
            ),
            batch: 1,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: relayer,
            fee: 0,
            feeRecipient: address(0)
        });
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(w), m));
        bytes memory sig = abi.encodePacked(r, sg, v);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(IMetaTx.MtxDataShape.selector, IConfidentialWrappedToken.mtxWrapShield.selector)
        );
        w.executeMetaTransaction(m, sig);
        assertEq(w.kind(), TokenStore.KIND_WRAPPED_ZETHER);
        (, string memory n,,,,,) = w.eip712Domain();
        assertEq(n, "SCaaS ZetherToken");
    }

    /// Relay `data` on lane `batch`; `err` non-empty: expect that revert.
    function _relay(bytes memory data, uint256 batch, bytes memory err) internal {
        MetaTxLib.MetaTransaction memory m = _envOf(batch);
        m.data = data;
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(w), m));
        vm.prank(relayer);
        if (err.length != 0) vm.expectRevert(err);
        w.executeMetaTransaction(m, abi.encodePacked(r, sg, v));
    }

    /// K6 and CTR-MTX-0019 on kind 3 (review T5 m2): `_mtxRule` refuses these inside `mtxExecute`, not only the view.
    function test_allowlistRefusals_wrappedZether() public {
        bytes[6] memory refused = [
            abi.encodeWithSignature("unwrap(uint256,address)", 1, payer),
            abi.encodeWithSignature(
                "proposeRate(address,uint96,uint96,bytes32)", address(usd), 1, 1, EnvKit.codeUidOf(address(w))
            ),
            abi.encodeWithSignature("cancelRate(bytes32)", EnvKit.codeUidOf(address(w))),
            abi.encodeWithSignature("executeRate(bytes32)", EnvKit.codeUidOf(address(w))),
            abi.encodeWithSignature(
                "disableWrap(address,bytes32,bytes32)", address(usd), bytes32(0), EnvKit.codeUidOf(address(w))
            ),
            abi.encodeWithSelector(IWrappedToken.mtxWrapOrder.selector)
        ];
        for (uint256 i; i < refused.length; ++i) {
            _relay(
                refused[i], 100 + i, abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, bytes4(refused[i]))
            );
        }
    }

    /// A registered SIGNING UA (`schnorr-bn254`) for `wrapToUA` (CTR-UA-0028).
    function _signingUA() internal returns (bytes32 ua) {
        bytes memory y = ZetherKeys.pub(0xA07, false);
        ua = UAKinds.uaOf(UAKinds.SCHNORR_BN254, y);
        bytes32 m = reg.uaMessage(
            UAKinds.SCHNORR_BN254,
            UAKinds.PURPOSE_POP_V2,
            UAKinds.registrationDigest(ua, UAKinds.SCHNORR_BN254, 0, UAKinds.kemRecordHash(ua, 0, ""), 0)
        );
        UACall.register(
            reg,
            UAKinds.SCHNORR_BN254,
            y,
            UACall.attrs("", 0, ""),
            ZetherKeys.sign("scaas.ua.schnorr.v1", 0xA07, m, false),
            ""
        );
    }

    /// UA-5a (CTR-UA-0026): `NORMAL_ZETHER` inherits `burn` on the UA allowlist from `NormalToken`; a derived signer
    /// burns its public UA balance through `UA_POOL`.
    function test_normalZether_burnUnderUA() public {
        signer = _signingUA();
        NormalZetherToken nz = _newToken(false, "nz");
        NormalZetherToken(address(nz)).mint(address(this), 100, EnvKit.codeUidOf(address(nz)));
        nz.transferToUA(signer, 100);
        MetaTxLib.UAMetaTransaction memory m = MetaTxLib.UAMetaTransaction({
            from: signer,
            data: abi.encodeCall(NormalToken.burn, (40)),
            batch: 1,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: relayer,
            fee: 0,
            feeRecipient: address(0)
        });
        bytes32 um = reg.uaMessage(UAKinds.SCHNORR_BN254, UAKinds.PURPOSE_METATX, nz.mtxDigest(m));
        bytes memory auth =
            abi.encode(ZetherKeys.pub(0xA07, false), ZetherKeys.sign("scaas.ua.schnorr.v1", 0xA07, um, false));
        vm.prank(relayer);
        nz.mtxExecute(m, UACall.auth(m.from, auth));
        assertEq(nz.balanceOfUA(signer), 60);
        assertEq(nz.totalSupply(), 60);
    }

    /// Every selector kind 3 publishes runs relayed once (review T4 I1). On this two-leg token the two single-asset
    /// entries reach the call and revert `UnderlyingRequired`, and `unwrapToUA` reverts `UALegNotLedger` (its legs are
    /// outside tokens): the rule let them through.
    function test_everyListedSelectorRuns_wrappedZether() public {
        _shielded(70, 0);
        _public(tok, payer, 100 * SCALE);
        usd.mint(payer, 100 * SCALE);
        vm.prank(payer);
        usd.approve(address(w), type(uint256).max);
        (bytes4[] memory s,,) = w.mtxSelectors();
        assertEq(s.length, 20);
        signer = _signingUA();
        uint256 bal = 70;
        for (uint256 i; i < s.length; ++i) {
            // the owner-signed pair and the second auditor's transfer have their own relayed tests (ZetherUA5c, ZetherSecondAuditor)
            if (
                s[i] == IZetherToken.mtxRollOverSigned.selector || s[i] == IZetherToken.mtxSetRollOverMode.selector
                    || s[i] == IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor.selector
            ) continue;
            bytes memory data = _k3Call(s[i], bal, _addrBinding(NormalZetherToken(address(w)), _envOf(300 + i)));
            uint256 sc = w.accountState(alice.ua).sendCounter;
            bool single = s[i] == bytes4(keccak256("wrap(uint256)"))
                || s[i] == bytes4(keccak256("unwrap(uint256,address,uint256)"));
            bytes memory err = single ? abi.encodeWithSelector(IWrappedToken.UnderlyingRequired.selector) : bytes("");
            if (s[i] == WrappedToken.unwrapToUA.selector) {
                err = abi.encodeWithSelector(IUALedger.UALegNotLedger.selector, address(usd));
            }
            _relay(data, 300 + i, err);
            if (w.accountState(alice.ua).sendCounter != sc) bal -= 10;
        }
        assertEq(w.balanceOfUA(signer), SCALE, "wrapToUA");
        assertEq(bal, 20, "three transfers, an unshield, an unshield-unwrap");
        assertTrue(_holds(tok, alice, 20, true));
        assertTrue(_holds(tok, bob, 3 + 3 * 10 + 1, false), "shield; transfers; wrap-shield");
        assertEq(w.mtxNonce(MetaTxLib.pad(payer), 55), 1, "cancelNonce");
        assertEq(w.balanceOf(payer), (100 + 10 - 5 - 3) * SCALE, "wrap; unwrap; shield");
        assertEq(
            usd.balanceOf(payer), (100 - 10 + 5 - 1 - 1 - 1) * SCALE, "wrap; unwrap; wrap-shield; addReserve; wrapToUA"
        );
        assertEq(w.balanceOf(address(0xB0C)), 10 * SCALE, "unshield");
        assertEq(usd.balanceOf(address(0xB0C)), 10 * SCALE, "unshield-unwrap");
    }

    /// The envelope `_relay` signs on lane `batch`, without `data` (which the binding leaves out).
    function _envOf(uint256 batch) internal view returns (MetaTxLib.MetaTransaction memory m) {
        m = MetaTxLib.MetaTransaction({
            from: payer,
            data: "",
            batch: batch,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: relayer,
            fee: 0,
            feeRecipient: address(0)
        });
    }

    function _k3Call(bytes4 sel, uint256 bal, bytes32 b) internal view returns (bytes memory) {
        if (sel == IMetaTx.cancelNonce.selector) return abi.encodeCall(IMetaTx.cancelNonce, (55));
        if (sel == bytes4(keccak256("wrap(uint256)"))) return abi.encodeWithSignature("wrap(uint256)", SCALE);
        if (sel == bytes4(keccak256("unwrap(uint256,address,uint256)"))) {
            return abi.encodeWithSignature("unwrap(uint256,address,uint256)", SCALE, payer, SCALE);
        }
        if (sel == bytes4(keccak256("wrap(address,uint256)"))) {
            return abi.encodeWithSignature("wrap(address,uint256)", address(usd), 10 * SCALE);
        }
        if (sel == bytes4(keccak256("unwrap(address,uint256,address,uint256)"))) {
            return abi.encodeWithSignature("unwrap(address,uint256,address,uint256)", address(usd), 5 * SCALE, payer, 0);
        }
        if (sel == bytes4(keccak256("addReserve(address,uint256)"))) {
            return abi.encodeWithSignature("addReserve(address,uint256)", address(usd), SCALE);
        }
        if (sel == WrappedToken.wrapToUA.selector) {
            return abi.encodeCall(WrappedToken.wrapToUA, (address(usd), SCALE, signer));
        }
        if (sel == WrappedToken.unwrapToUA.selector) {
            return abi.encodeCall(WrappedToken.unwrapToUA, (address(usd), SCALE, signer, 0));
        }
        if (sel == IConfidentialWrappedToken.mtxWrapShield.selector) {
            return abi.encodeCall(
                IConfidentialWrappedToken.mtxWrapShield, (address(usd), SCALE, ZetherTypes.UA.unwrap(bob.ua))
            );
        }
        if (sel == IZetherWrappedToken.mtxUnshieldUnwrap.selector) {
            (bytes memory pl, bytes memory pr) = _unwrapProof(10, bal, address(0xB0C), address(usd), 0, b);
            return abi.encodeCall(
                IZetherWrappedToken.mtxUnshieldUnwrap,
                (
                    _zBurn(pl, _none()),
                    IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(uint160(address(0xB0C)))), 10, 0),
                    pr
                )
            );
        }
        return _zetherOpCall(sel, bal, b);
    }

    // ------------------------------------------------------------------ plan 5h Task 3b: UA-5c (a)(b), D20

    function _uaUnwrapProof(WrappedZetherToken z, uint256 amount, uint256 b, bytes32 recipient, address u, bytes32 envB)
        internal
        view
        returns (bytes memory pl, bytes memory pr)
    {
        NormalZetherToken t = NormalZetherToken(address(z));
        pl = _unshieldPayload(t, alice);
        bytes memory st = stm.unshieldUnwrapStatement(address(z), _zBurn(pl, _none()), amount, recipient, u, 0, envB);
        pr = _proveU(alice, st, amount, b, _none(), t);
    }

    /// UA-5c (b): an unshield-unwrap to a derived UA pays it in a SCaaS ledger leg (`transferToUA`); an outside leg
    /// reverts `UALegNotLedger` (after the proof, atomically).
    function test_unshieldUnwrap_toUA_ledgerLeg() public {
        NormalZetherToken legTok = _newToken(false, "leg");
        NormalZetherToken(address(legTok)).mint(address(this), 100 * SCALE, EnvKit.codeUidOf(address(legTok)));
        address[] memory one = new address[](1);
        one[0] = address(legTok);
        WrappedZetherToken z = _wrapper(one, _ones(1), _ones(1), "zl", true);
        legTok.approve(address(z), 100 * SCALE);
        z.mtxWrapShield(address(legTok), 100 * SCALE, ZetherTypes.UA.unwrap(alice.ua));
        z.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
        bytes32 to = ZetherTypes.UA.unwrap(carol.ua);
        (bytes memory pl, bytes memory pr) = _uaUnwrapProof(z, 40, 100, to, address(legTok), 0);
        z.mtxUnshieldUnwrap(_zBurn(pl, _none()), IConfidentialWrappedToken.Unwrap(address(legTok), to, 40, 0), pr);
        assertEq(legTok.balanceOfUA(to), 40 * SCALE, "the leg's own UA ledger");
        assertEq(z.totalSupply(), 60 * SCALE, "burnt from the pool");
        assertEq(legTok.balanceOf(address(z)), 60 * SCALE, "the reserve paid the leg units");

        _shielded(30, 0);
        (pl, pr) = _uaUnwrapProof(w, 10, 30, to, address(usd), 0);
        vm.expectRevert(abi.encodeWithSelector(IUALedger.UALegNotLedger.selector, address(usd)));
        w.mtxUnshieldUnwrap(_zBurn(pl, _none()), IConfidentialWrappedToken.Unwrap(address(usd), to, 10, 0), pr);
    }

    /// UA-5c (a): `mtxUnshieldUnwrap` is on the UA allowlist (its statement carries the UA envelope binding);
    /// `mtxWrapShield` is not, the rollovers are (a UA wrap-shields by `uaWrap` then `mtxShield`).
    function test_uaAllowlist_wrappedZether() public {
        _shielded(30, 0);
        bytes32 b = ZetherTypes.UA.unwrap(bob.ua);
        MetaTxLib.UAMetaTransaction memory m = MetaTxLib.UAMetaTransaction({
            from: b,
            data: "",
            batch: 1,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: relayer,
            fee: 0,
            feeRecipient: address(0)
        });
        (bytes memory pl, bytes memory pr) =
            _uaUnwrapProof(w, 10, 30, bytes32(uint256(0xD00D)), address(usd), w.envelopeBinding(m));
        m.data = abi.encodeCall(
            IZetherWrappedToken.mtxUnshieldUnwrap,
            (_zBurn(pl, _none()), IConfidentialWrappedToken.Unwrap(address(usd), bytes32(uint256(0xD00D)), 10, 0), pr)
        );
        bytes memory au = _bobAuth(m);
        vm.prank(relayer);
        w.mtxExecute(m, UACall.auth(m.from, au));
        assertEq(usd.balanceOf(address(0xD00D)), 10 * SCALE);
        bytes memory off = abi.encodeCall(IConfidentialWrappedToken.mtxWrapShield, (address(usd), SCALE, b));
        m.data = off;
        m.nonce = w.mtxNonce(b, 1);
        bytes memory auth = _bobAuth(m);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IUALedger.MetaTxUnknownOp.selector, bytes4(off)));
        w.mtxExecute(m, UACall.auth(m.from, auth));
        // the roll-over is on the UA allowlist of the kind (owner 2026-10-20), fee 0
        m.data = abi.encodeCall(IZetherToken.mtxRollOver, (b, 1));
        m.nonce = w.mtxNonce(b, 1);
        auth = _bobAuth(m);
        vm.prank(relayer);
        w.mtxExecute(m, UACall.auth(m.from, auth));
    }

    function _bobAuth(MetaTxLib.UAMetaTransaction memory m) internal view returns (bytes memory) {
        return abi.encode(
            bytes(""), ZetherKeys.schnorr(bob.x, reg.uaMessage(_zkind(), UAKinds.PURPOSE_METATX, w.mtxDigest(m)), bls)
        );
    }
}
