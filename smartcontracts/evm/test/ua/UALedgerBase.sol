// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs} from "../../script/KindModules.sol";

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {ZetherSchnorrBls12381Verifier} from "../../src/ua/verifiers/PairingVerifiers.sol";
import {normalInit, wrappedInit, Rate} from "../v2/helpers/V2Fixture.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {plainEnv} from "../helpers/Catalogue.sol";
import {UACall} from "./UACall.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";

/// The UA ledger fixture (accounts.md CTR-UA-0018/0019/0026): a registry at `REG_L` on context A (chain 31337, `chainUidA`)
/// with the stand-in verifier for the eight classical kinds and the real `zether-bls12381` verifier; a `NORMAL` clone and a
/// one-leg 1:1 `WRAPPED` clone bound to it; two registered SIGNING UAs (`p256`, `bip340`) and a registered Zether UA
/// (a SIGNING UA since UA-6, U8: it receives and signs with a Schnorr by `x`). UA-5a
/// (CTR-UA-0028): `wrpL`, a one-leg 1:1 wrapper of the ledger token `tok` (its reserve wrapped by this fixture, a contract
/// that may approve, CTR-TOK-0001), and `wrpN`, a one-leg 1:1 wrapper of the native coin.
abstract contract UALedgerBase is UARegistryBase {
    using MetaTxLib for MetaTxLib.UAMetaTransfer;
    using MetaTxLib for MetaTxLib.UAMetaTransaction;

    address internal constant REG_L = 0x5Ca0000000000000000000000000000000000003;
    uint256 internal constant ALICE_PK = 0xA11CE;
    uint256 internal constant BOB_PK = 0xB0B;
    uint256 internal constant ZX = 0xA11CE5; // the Zether UA's `x`
    address internal constant RELAYER = address(0xBEEF);
    address internal constant FEE_TO = address(0xFEE);
    uint32 internal constant RR = MetaTxLib.MODE_RESTRICT_RELAYER;
    uint32 internal constant RF = MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT;
    uint32 internal constant PCT = MetaTxLib.MODE_FEE_PERCENT;
    uint32 internal constant FIX = MetaTxLib.MODE_FEE_FIXED;
    address internal constant POOL = MetaTxLib.UA_POOL;

    /// The test plays the factory: it registered no token, so the leg check (CTR-GOV-0005, spec §6.1) reads every leg as an
    /// outside leg and asks it nothing.
    function isRegisteredToken(address) external pure returns (bool) {
        return false;
    }

    UARegistry internal lreg;
    NormalToken internal tok;
    WrappedToken internal wrp;
    WrappedToken internal wrpL; // leg: `tok` (a SCaaS ledger token)
    WrappedToken internal wrpN; // leg: the native coin
    MockERC20 internal und;
    address internal alice;
    address internal bob;
    bytes32 internal uaP; // p256 (0x0101)
    bytes32 internal uaB; // bip340 (0x0103)
    bytes32 internal uaZ; // zether-bls12381 (0x0141)

    function setUp() public virtual override {
        super.setUp();
        UARegistry.KindConfig[] memory base = _cfgs(address(mock));
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            c[i] = base[i];
        }
        c[base.length] = UARegistry.KindConfig(
            UAKinds.ZETHER_BLS12381, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0
        );
        lreg = _deploy(REG_L, chainUidA, address(0), false, BUDGET, address(0), true, c);
        uaP = _register(lreg, UAKinds.P256, _key(UAKinds.P256));
        uaB = _register(lreg, UAKinds.BIP340, _key(UAKinds.BIP340));
        bytes memory y = ZetherKeys.pub(ZX, true);
        bytes32 z = lreg.uaOf(UAKinds.ZETHER_BLS12381, y);
        uaZ = UACall.register(
            lreg,
            UAKinds.ZETHER_BLS12381,
            y,
            _none(),
            ZetherKeys.schnorr(
                ZX,
                lreg.uaMessage(UAKinds.ZETHER_BLS12381, UAKinds.PURPOSE_POP_V2, _regDigest(z, UAKinds.ZETHER_BLS12381)),
                true
            ),
            ""
        );
        (alice, bob) = (vm.addr(ALICE_PK), vm.addr(BOB_PK));
        vm.warp(1_800_000_000);
        tok = NormalToken(
            EnvKit.clone(
                address(new NormalToken(address(this), kindArgs(0, address(this), ""))),
                EnvKit.env(chainUidA, REG_L, _fixtureSka(), false)
            )
        );
        tok.initialize(
            nid(address(this)), 1, abi.encode(normalInit("Points", "PTS", 6, 1_000_000, alice, address(this)))
        );
        und = new MockERC20("Und", "UND", 6);
        wrp = WrappedToken(
            EnvKit.clone(
                address(new WrappedToken(address(this), kindArgs(1, address(this), ""))),
                EnvKit.env(chainUidA, REG_L, _fixtureSka(), false)
            )
        );
        address[] memory us = new address[](1);
        uint256[] memory one = new uint256[](1);
        (us[0], one[0]) = (address(und), 1);
        Rate memory fixedRate;
        wrp.initialize(
            nid(address(this)), 1, abi.encode(wrappedInit(us, one, one, 6, fixedRate, address(0), address(0)))
        );
        wrpL = _wrapper(address(tok));
        wrpN = _wrapper(address(0));
    }

    /// A one-leg 1:1 wrapper of `leg`, ledger on (`REG_L`), `PAYABLE`, fixed rate.
    function _wrapper(address leg) internal returns (WrappedToken) {
        return _wrapperAt(leg, 1, 1);
    }

    /// The same at rate `num/den` (units per leg unit).
    function _wrapperAt(address leg, uint256 num, uint256 den) internal returns (WrappedToken w) {
        w = WrappedToken(
            EnvKit.clone(
                address(new WrappedToken(address(this), kindArgs(1, address(this), ""))),
                EnvKit.env(chainUidA, REG_L, _fixtureSka(), false)
            )
        );
        address[] memory us = new address[](1);
        uint256[] memory n = new uint256[](1);
        uint256[] memory d = new uint256[](1);
        (us[0], n[0], d[0]) = (leg, num, den);
        Rate memory fixedRate;
        w.initialize(nid(address(this)), 1, abi.encode(wrappedInit(us, n, d, 6, fixedRate, address(0), address(0))));
    }

    // ----- structs -----

    function _t(bytes32 from, bytes32 to, uint256 value) internal view returns (MetaTxLib.UAMetaTransfer memory t) {
        t = MetaTxLib.UAMetaTransfer({
            from: from,
            to: to,
            value: value,
            entryRef: 0,
            batch: 1,
            nonce: tok.mtxNonce(from, 1),
            validUntil: block.timestamp + 300,
            mode: RR,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
    }

    function _m(address token, bytes32 from, bytes memory data)
        internal
        view
        returns (MetaTxLib.UAMetaTransaction memory m)
    {
        m = MetaTxLib.UAMetaTransaction({
            from: from,
            data: data,
            batch: 1,
            nonce: NormalToken(token).mtxNonce(from, 1),
            validUntil: block.timestamp + 300,
            mode: RR,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
    }

    // ----- authorization: a native id signs the v3 digest itself; a derived UA through the registry (`metatx`) -----

    function _authFor(bytes32 from, bytes32 digest) internal view returns (bytes memory) {
        if (from == _pad(alice)) return _ecdsa(ALICE_PK, digest);
        if (from == _pad(bob)) return _ecdsa(BOB_PK, digest);
        uint16 kind = lreg.kindOf(from);
        if (from == uaZ) return _zAuth(UAKinds.PURPOSE_METATX, digest);
        bytes memory k = kind == UAKinds.P256 ? _key(UAKinds.P256) : _key(UAKinds.BIP340);
        return _auth(lreg, kind, k, UAKinds.PURPOSE_METATX, digest);
    }

    /// The Zether UA signs like a stored kind (UA-6 U8): `abi.encode(bytes(""), Schnorr by x over ua_msg)`.
    function _zAuth(bytes32 purpose, bytes32 digest) internal view returns (bytes memory) {
        return
            abi.encode(
                bytes(""), ZetherKeys.schnorr(ZX, lreg.uaMessage(UAKinds.ZETHER_BLS12381, purpose, digest), true)
            );
    }

    function _authT(address token, MetaTxLib.UAMetaTransfer memory t) internal view returns (bytes memory) {
        return _authFor(t.from, NormalToken(token).mtxTransferDigest(t));
    }

    function _authM(address token, MetaTxLib.UAMetaTransaction memory m) internal view returns (bytes memory) {
        return _authFor(m.from, NormalToken(token).mtxDigest(m));
    }

    function _xfer(MetaTxLib.UAMetaTransfer memory t) internal {
        bytes memory a = _authT(address(tok), t);
        vm.prank(RELAYER);
        tok.mtxExecuteTransfer(t, UACall.auth(t.from, a));
    }

    function _xferReverts(MetaTxLib.UAMetaTransfer memory t, bytes memory err) internal {
        bytes memory a = _authT(address(tok), t);
        vm.expectRevert(err);
        vm.prank(RELAYER);
        tok.mtxExecuteTransfer(t, UACall.auth(t.from, a));
    }

    /// `amount` of alice's native balance into `ua`.
    function _fund(bytes32 ua, uint256 amount) internal {
        vm.prank(alice);
        tok.transferToUA(ua, amount);
    }

    /// One-leg 1:1 wrapper units for `who`, by a direct wrap.
    function _wrapFor(address who, uint256 amount) internal {
        und.mint(who, amount);
        vm.startPrank(who);
        und.approve(address(wrp), amount);
        wrp.wrap(amount);
        vm.stopPrank();
    }

    /// `wrpL` units for `who`: this fixture (the `tok` minter, a contract) mints `tok`, wraps it and passes the units on.
    function _wrapL(address who, uint256 amount) internal {
        _wrapLOn(wrpL, who, amount);
    }

    /// The same on any wrapper `w` of `tok`, at its rate: returns the units minted (and passed on).
    function _wrapLOn(WrappedToken w, address who, uint256 amount) internal returns (uint256 minted) {
        tok.mint(address(this), amount, EnvKit.codeUidOf(address(tok)));
        tok.approve(address(w), amount);
        minted = w.wrap(amount);
        w.transfer(who, minted);
    }
}
