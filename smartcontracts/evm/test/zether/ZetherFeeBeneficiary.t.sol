// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherFixture} from "./helpers/ZetherFixture.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UACall} from "../ua/UACall.sol";

/// @notice CTR-ZTH-0005's Change of 2026-12-08 (Zether pool L2 plan, Task 35) on `NORMAL_ZETHER`: the inner fee's
///         beneficiary takes any UA under an unshield's recipient rule (CTR-ZTH-0051). On every entry that names one
///         (the single, multi and compact transfers, the unshield): a native id and a registered SIGNING UA of another
///         kind are paid `fee · shieldScale` from `SHIELD_POOL`, a registered Zether UA as before; `SHIELD_POOL`,
///         `UA_POOL`, the token itself and an unregistered derived UA are refused with the error an unshield to the same
///         recipient gives; zero pays nothing. The unshield-unwrap's rows are in `ZetherWrapped.t`.
contract ZetherFeeBeneficiaryTest is ZetherFixture {
    uint256 internal constant V = 10;
    uint256 internal constant ENTRIES = 4; // 0 single, 1 multi (the token's default form), 2 compact, 3 unshield
    bytes32 internal constant PAYEE = bytes32(uint256(uint160(address(0xB0C)))); // the unshield entry's own recipient
    bytes32 internal nat = bytes32(uint256(uint160(address(0xFEE0))));
    uint256 internal bal = 500; // alice's acc balance, as the proofs need it

    function setUp() public {
        _deploy(false);
        _fund(tok, alice, bal);
        tok.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
    }

    // ------------------------------------------------------------------ paid

    function test_paid_nativeId_everyEntry() public {
        for (uint256 k; k < ENTRIES; ++k) {
            _paid(k, nat);
        }
    }

    /// A registered SIGNING derived UA of another kind (`schnorr-bn254`): paid on the UA ledger (`UATransfer`).
    function test_paid_signingUaOfAnotherKind_everyEntry() public {
        bytes32 s = _signingUa();
        for (uint256 k; k < ENTRIES; ++k) {
            _paid(k, s);
        }
    }

    /// The positive control: a registered Zether UA is paid as before.
    function test_paid_zetherUa_everyEntry() public {
        for (uint256 k; k < ENTRIES; ++k) {
            _paid(k, ZetherTypes.UA.unwrap(carol.ua));
        }
    }

    /// The fee is no registration: a fee to a native id writes nothing in the registry.
    function test_feeToNativeId_isNoRegistration() public {
        vm.record();
        _paid(0, nat);
        (, bytes32[] memory writes) = vm.accesses(address(reg));
        assertEq(writes.length, 0, "no registry write");
        assertFalse(reg.isRegistered(nat), "no record");
    }

    // ------------------------------------------------------------------ refused, with the unshield's error

    function test_refused_shieldPool_everyEntry() public {
        _refusedEverywhere(MetaTxLib.pad(MetaTxLib.SHIELD_POOL), abi.encodeWithSignature("ShieldPoolNotPayable()"));
    }

    function test_refused_uaPool_everyEntry() public {
        _refusedEverywhere(MetaTxLib.pad(MetaTxLib.UA_POOL), abi.encodeWithSignature("UAPoolNotPayable()"));
    }

    function test_refused_tokenItself_everyEntry() public {
        _refusedEverywhere(MetaTxLib.pad(address(tok)), abi.encodeWithSignature("TransferToSelf()"));
    }

    /// An unregistered derived id: an unregistered Zether key's UA (no longer `AccountNotRegistered`, the zether-kind
    /// check of before plan 5h's public fee), and a bare id.
    function test_refused_unregisteredDerivedUa_everyEntry() public {
        bytes32 ghost = ZetherTypes.UA.unwrap(ZetherTypes.toUA(ZetherKeys.pub(0x6057, true)));
        _refusedEverywhere(ghost, abi.encodeWithSignature("UANotRegistered(bytes32)", ghost));
        bytes32 bare = bytes32(uint256(1) << 200);
        _refusedEverywhere(bare, abi.encodeWithSignature("UANotRegistered(bytes32)", bare));
    }

    // ------------------------------------------------------------------ zero

    /// No beneficiary: no fee leaves `SHIELD_POOL`, `totalShielded` falls by the unshield's amount only, the sender's
    /// debit is `v` alone.
    function test_zeroBeneficiary_paysNothing_everyEntry() public {
        for (uint256 k; k < ENTRIES; ++k) {
            uint256 ts = tok.totalShielded();
            uint256 pool = tok.balanceOf(SHIELD_POOL_);
            (bool ok, bytes memory err) = address(tok).call(_entry(k, bytes32(0)));
            assertTrue(ok, string(abi.encodePacked("zero beneficiary refused: ", err)));
            bal -= V;
            uint256 out = k == 3 ? V : 0;
            assertEq(tok.totalShielded(), ts - out, "totalShielded: no fee");
            assertEq(tok.balanceOf(SHIELD_POOL_), pool - out * SCALE, "nothing more out of SHIELD_POOL");
            assertTrue(_holds(tok, alice, bal, true), "the sender's debit is v alone");
        }
        _assertConservation(tok, 1000);
    }

    // ------------------------------------------------------------------ helpers

    /// Entry `k` with beneficiary `ben` from alice's balance `bal`, value `V` (to bob, or unshielded to `PAYEE`).
    function _entry(uint256 k, bytes32 ben) internal view returns (bytes memory) {
        ZetherTypes.UA b = ZetherTypes.UA.wrap(ben);
        if (k == 0) {
            Tx memory t = _proveTransfer(tok, alice, bob, V, bal, b, 0);
            return abi.encodeCall(
                IZetherToken.mtxConfidentialTransferSingle,
                (_zSingle(t.payload, b), _namedAud(_zSingle(t.payload, b)), 0, t.proof)
            );
        }
        if (k == 3) {
            (bytes memory pl, bytes memory pr) = _proveUnshieldTo(tok, alice, V, bal, PAYEE, b, 0);
            return abi.encodeCall(IZetherToken.mtxUnshield, (_zBurn(pl, b), V, PAYEE, pr));
        }
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory vs = new uint256[](1);
        vs[0] = V;
        ZetherTypes.TransferMode mode = k == 1 ? _defaultForm(tok) : ZetherTypes.TransferMode.HASH;
        Tx memory m = _proveMulti(tok, alice, to, vs, bal, b, mode);
        bytes4 sel = k == 1
            ? IZetherToken.mtxConfidentialTransfer.selector
            : IZetherToken.mtxConfidentialTransferCompact.selector;
        return abi.encodeWithSelector(sel, _zMulti(m.payload, b), _namedAud(_zMulti(m.payload, b)), 0, m.proof);
    }

    /// Entry `k` pays `ben` exactly `FEE · SCALE` from `SHIELD_POOL`; `totalShielded` falls by the fee (and the
    /// unshield's amount); the pool invariant holds.
    function _paid(uint256 k, bytes32 ben) internal {
        uint256 ts = tok.totalShielded();
        uint256 before = tok.balanceOfUA(ben);
        (bool ok, bytes memory err) = address(tok).call(_entry(k, ben));
        assertTrue(ok, string(abi.encodePacked("fee refused: ", err)));
        bal -= V + FEE;
        uint256 out = k == 3 ? V : 0;
        assertEq(tok.balanceOfUA(ben), before + FEE * SCALE, "fee x scale paid");
        assertEq(tok.totalShielded(), ts - FEE - out, "totalShielded falls by the fee");
        assertEq(
            tok.balanceOf(SHIELD_POOL_), tok.totalShielded() * SCALE, "balanceOf(SHIELD_POOL) == totalShielded x scale"
        );
        assertTrue(_holds(tok, alice, bal, true), "the sender's debit is v + fee");
    }

    /// On every entry: an unshield to `bad` and a fee to `bad` fail with the same error, `want`; the refused fee
    /// changes no state; the same entry then pays a native id (the positive control beside it).
    function _refusedEverywhere(bytes32 bad, bytes memory want) internal {
        for (uint256 k; k < ENTRIES; ++k) {
            (bytes memory pl, bytes memory pr) = _proveUnshieldTo(tok, alice, V, bal, bad, _none(), 0);
            (bool ok, bytes memory unshieldErr) =
                address(tok).call(abi.encodeCall(IZetherToken.mtxUnshield, (_zBurn(pl, _none()), V, bad, pr)));
            assertFalse(ok, "the unshield to it is refused");
            assertEq(unshieldErr, want, "the unshield's error");
            uint256 ts = tok.totalShielded();
            uint256 pool = tok.balanceOf(SHIELD_POOL_);
            uint64 sc = tok.accountState(alice.ua).sendCounter;
            bytes memory feeErr;
            (ok, feeErr) = address(tok).call(_entry(k, bad));
            assertFalse(ok, "the fee to it is refused");
            assertEq(feeErr, unshieldErr, "the fee's error is the unshield's");
            assertEq(tok.totalShielded(), ts, "no state: totalShielded");
            assertEq(tok.balanceOf(SHIELD_POOL_), pool, "no state: SHIELD_POOL");
            assertEq(tok.accountState(alice.ua).sendCounter, sc, "no state: sendCounter");
            _paid(k, nat);
        }
    }

    /// A registered `schnorr-bn254` UA (SIGNING, not a Zether kind).
    function _signingUa() internal returns (bytes32 s) {
        uint256 x = 0xBEEF1;
        bytes memory y = ZetherKeys.pub(x, false);
        s = reg.uaOf(UAKinds.SCHNORR_BN254, y);
        bytes32 pd = UAKinds.registrationDigest(s, UAKinds.SCHNORR_BN254, 0, UAKinds.kemRecordHash(s, 0, ""), 0);
        UACall.register(
            reg,
            UAKinds.SCHNORR_BN254,
            y,
            UACall.attrs("", 0, ""),
            ZetherKeys.sign(
                "scaas.ua.schnorr.v1", x, reg.uaMessage(UAKinds.SCHNORR_BN254, UAKinds.PURPOSE_POP_V2, pd), false
            ),
            ""
        );
        assertTrue(UAKinds.isSigning(reg.kindOf(s)), "a SIGNING kind");
    }
}
