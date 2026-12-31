// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs} from "../../script/KindModules.sol";

import {Vm} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {PqzOffchainBase} from "../pqz/helpers/PqzOffchainBase.sol";
import {PQZ_UID} from "../pqz/helpers/PqzRegistryBase.sol";
import {PqzLayer} from "../../src/pqz/PqzLayer.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzSecondAuditorTax} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {NormalPqzRegulatedToken} from "../../src/regulated/NormalPqzRegulatedToken.sol";
import {WrappedPqzRegulatedToken} from "../../src/regulated/WrappedPqzRegulatedToken.sol";
import {NormalRegulatedToken} from "../../src/regulated/NormalRegulatedToken.sol";
import {WrappedRegulatedToken} from "../../src/regulated/WrappedRegulatedToken.sol";
import {NormalZetherRegulatedToken} from "../../src/regulated/NormalZetherRegulatedToken.sol";
import {WrappedZetherRegulatedToken} from "../../src/regulated/WrappedZetherRegulatedToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes} from "../../src/governance/GovernanceRouterBase.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {Catalogue, pqzEnv, plainEnv, regArgs} from "../helpers/Catalogue.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {Holder} from "../as/helpers/RegFixture.sol";
import {UACall} from "../ua/UACall.sol";
import {nid} from "../helpers/Ids.sol";
import {PqzNamed} from "../pqz/helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;
using PqzNamed for IPqzTaxedPayment;

/// Test only: the masks `GovernanceLib` receives from each PQZ kind (bit 24 on 4, 5, 12, 13).
contract Bit24Masks4 is NormalPqzToken {
    constructor(address f_, bytes memory a) NormalPqzToken(f_, a) {}

    function masks() external pure returns (uint256, uint256, uint256) {
        return (_validBits(), _roleBits(), _delayedRelaxBits());
    }
}

contract Bit24Masks5 is WrappedPqzToken {
    constructor(address f_, bytes memory a) WrappedPqzToken(f_, a) {}

    function masks() external pure returns (uint256, uint256, uint256) {
        return (_validBits(), _roleBits(), _delayedRelaxBits());
    }
}

contract Bit24Masks12 is NormalPqzRegulatedToken {
    constructor(address f_, bytes memory a) NormalPqzRegulatedToken(f_, a) {}

    function masks() external pure returns (uint256, uint256, uint256) {
        return (_validBits(), _roleBits(), _delayedRelaxBits());
    }
}

contract Bit24Masks13 is WrappedPqzRegulatedToken {
    constructor(address f_, bytes memory a) WrappedPqzRegulatedToken(f_, a) {}

    function masks() external pure returns (uint256, uint256, uint256) {
        return (_validBits(), _roleBits(), _delayedRelaxBits());
    }
}

/// Group 3h, T61 (spec 2026-11-06-pqz-proof-path §5, O10; CTR-PQZ-0035 draft): bit 24 `PQZ_PROOF`, valid on the PQZ kinds 4, 5,
/// 12, 13 only; any holder (EOA, single-key UA, `msig`, contract), granted with the issuer seat (`ISSUER_BITS`), never
/// delay-relaxed; `setProofStore(next)` gated by `use(24)`, `NONE` <-> `LOG` from the next debit, the
/// current value a no-op without an event; disabling the bit freezes the value; relayed by the router as `mtxSetProofStore`
/// over `UASetProofStore` (fee mode `NONE`), the token's allow-list unchanged. The PQZ precompile is mocked. UNAUDITED.
contract GovProofBitTest is PqzOffchainBase {
    uint8 internal constant BIT = 24;
    uint256 internal constant LANE = 9;
    uint256 internal constant NKEY = 0x24B17;
    bytes32 internal constant EV_SET = keccak256("ProofStoreSet(uint8,uint8)");
    bytes32 internal constant EV_PROOF = keccak256("PqzDebitProof(address,bytes32,uint64,bytes,bytes)");
    bytes internal constant PROOF = hex"c0ffee";

    GovernanceRouter internal router;
    OpenFactory internal f;
    bytes32 internal nId; // a native holder that signs router ops with `NKEY`
    bytes32 internal owner_;

    function setUp() public {
        _offStack();
        nId = nid(vm.addr(NKEY));
        owner_ = nid(address(this));
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, PQZ_UID, 0, address(router));
        IFactoryToken.Env memory e = pqzEnv(address(f), PQZ_UID, address(reg), address(pqv));
        Catalogue.release(f, IOpenFactory.TokenKind.NORMAL_PQZ, 1, e, type(NormalPqzToken).creationCode);
        Catalogue.release(f, IOpenFactory.TokenKind.WRAPPED_PQZ, 1, e, type(WrappedPqzToken).creationCode);
        Catalogue.release(
            f, IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED, 1, e, type(NormalPqzRegulatedToken).creationCode, regArgs()
        );
        Catalogue.release(
            f,
            IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED,
            1,
            e,
            type(WrappedPqzRegulatedToken).creationCode,
            regArgs()
        );
        vm.startPrank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(f)));
        f.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_PQZ, true, EnvKit.uidOf(address(f)));
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED, true, EnvKit.uidOf(address(f)));
        f.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED, true, EnvKit.uidOf(address(f)));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ tokens

    /// A token of PQZ kind `k` (4, 5, 12, 13) with bit 24 set (unless `withBit` is false), `issuer` its issuer seat (0: none),
    /// the test its owner, `delay` its grant delay.
    function _tok24(uint8 k, bytes32 issuer, bool withBit, uint64 delay) internal returns (NormalPqzToken t) {
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        (c.admin, c.grantDelay, c.lockedFeatures) = (owner_, delay, 0);
        if (k == 5 || k == 13) {
            c.features = 1 << GovernanceBits.PAYABLE;
            c.roles.minter = 0;
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(new MockERC20("USD", "USD", 6)), 1, 1);
        }
        if (withBit) c.features |= uint256(1) << BIT;
        if (k >= 12) c.lockedFeatures = uint256(1) << GovernanceBits.DENYLIST; // round 3s: no deny list, no terms, a seat of 24 alone
        c.roles.issuer = issuer;
        t = NormalPqzToken(
            f.createToken(IOpenFactory.TokenKind(k), 1, abi.encode(c), keccak256(abi.encode(k, issuer, withBit, delay)))
        );
    }

    function _setEvents(address t) internal returns (uint256 n) {
        Vm.Log[] memory ls = vm.getRecordedLogs();
        for (uint256 i; i < ls.length; ++i) {
            if (ls[i].emitter == t && ls[i].topics[0] == EV_SET) ++n;
        }
    }

    /// `UASetProofStore(next)` for `from`, signed by `sign` (native `NKEY`, or a derived id's filler signature), relayed by
    /// a relayer the struct does not bind (fee mode `NONE`: the envelope's relayer and fee recipient set, zero in the digest).
    function _routerSet(bytes32 from, address target, uint8 next) internal {
        MetaTxLib.UAEnvelope memory u = MetaTxLib.UAEnvelope(
            from, LANE, router.mtxNonce(from, LANE), block.timestamp + 300, 0, address(0xBEEF), 0, address(0xFEE)
        );
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(GovernanceRouterTypes.UA_SET_PROOF_STORE, u.from),
                abi.encode(target),
                abi.encode(next, EnvKit.codeUidOf(target)),
                abi.encode(u.batch, u.nonce, u.validUntil, u.mode, address(0), u.fee, address(0))
            )
        );
        IUARegistry.UASig memory auth;
        if (from == nId) {
            (uint8 vv, bytes32 r, bytes32 ss) =
                vm.sign(NKEY, MessageHashUtils.toTypedDataHash(_sepOf(address(router)), sh));
            auth.signature = abi.encodePacked(r, ss, vv);
        } else {
            auth = UACall.auth(from, _mlAuth());
        }
        vm.prank(address(0x4E1A));
        router.mtxSetProofStore(u, target, next, EnvKit.codeUidOf(target), auth);
    }

    // ------------------------------------------------------------------ the kinds

    function _validKind(uint8 k) internal {
        (uint256 v, uint256 r, uint256 d) = k == 4
            ? new Bit24Masks4(address(f), kindArgs(4, address(f), "")).masks()
            : k == 5
                ? new Bit24Masks5(address(f), kindArgs(5, address(f), "")).masks()
                : k == 12
                    ? new Bit24Masks12(address(f), kindArgs(12, address(f), regArgs())).masks()
                    : new Bit24Masks13(address(f), kindArgs(13, address(f), regArgs())).masks();
        uint256 m = uint256(1) << BIT;
        assertTrue(v & m != 0, "valid");
        assertTrue(r & m != 0, "a role bit (a power)");
        assertEq(d & m, 0, "never delay-relaxed");
        assertTrue(GovernanceBits.ISSUER_BITS & m != 0, "granted with the issuer seat");
        NormalPqzToken t = _tok24(k, nId, true, 0);
        assertTrue(IGovernance(address(t)).features() & m != 0);
        assertTrue(IGovernance(address(t)).hasRole(BIT, nId), "init grants it to the issuer");
        assertTrue(IGovernance(address(t)).validBits() & m != 0);
        _readsLevel(address(t));
    }

    /// CTR-GOV-0038: `roleHolderLevel()` of every kind answers the three stored fields (bytes 20 to 29 of the governance
    /// storage's slot 4), each in its place.
    function _readsLevel(address t) internal {
        uint64 eta = uint64(block.timestamp) + 1 days;
        vm.store(
            t,
            bytes32(uint256(0x0a3a361961b35589cdb03530b6f9e23a4db6ca9a0dad5ddf5d7761c7fabc8700) + 4),
            bytes32(uint256(eta) << 176 | uint256(1) << 168 | uint256(2) << 160)
        );
        (uint8 level, uint8 pending, uint64 at) = IGovernance(t).roleHolderLevel();
        assertEq(level, 2, "level");
        assertEq(pending, 1, "pending");
        assertEq(at, eta, "eta");
    }

    function test_bit24_validKinds_4() public {
        _validKind(4);
    }

    function test_bit24_validKinds_5() public {
        _validKind(5);
    }

    function test_bit24_validKinds_12() public {
        _validKind(12);
    }

    function test_bit24_validKinds_13() public {
        _validKind(13);
    }

    /// Every other kind refuses it: 0-3 and 8-11 (Zether's 2, 3, 10, 11 among them) have it outside `validBits()`, and a
    /// creation that sets it reverts `FeatureInvalidForKind(24)` (kind 0 and kind 2 through a factory).
    function test_bit24_otherKindsRefused() public {
        uint256 m = uint256(1) << BIT;
        address[8] memory impls = [
            address(new NormalToken(address(f), kindArgs(0, address(f), ""))),
            address(new WrappedToken(address(f), kindArgs(1, address(f), ""))),
            address(new NormalZetherToken(address(f), kindArgs(2, address(f), ""))),
            address(new WrappedZetherToken(address(f), kindArgs(3, address(f), ""))),
            address(new NormalRegulatedToken(address(f), kindArgs(8, address(f), regArgs()))),
            address(new WrappedRegulatedToken(address(f), kindArgs(9, address(f), regArgs()))),
            address(new NormalZetherRegulatedToken(address(f), kindArgs(10, address(f), regArgs()))),
            address(new WrappedZetherRegulatedToken(address(f), kindArgs(11, address(f), regArgs())))
        ];
        for (uint256 i; i < 8; ++i) {
            assertEq(IGovernance(impls[i]).validBits() & m, 0, vm.toString(i));
            _readsLevel(impls[i]);
        }
        // the creation path: a PQZ kind's config with the bit, on kind 4's own factory refused nowhere else (the control)
        _tok24(4, 0, true, 0);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features |= m;
        Catalogue.release(factory, IOpenFactory.TokenKind.NORMAL, 1, _plain(), type(NormalToken).creationCode);
        vm.prank(registrar);
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL, true, EnvKit.uidOf(address(factory)));
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: "",
            shieldScale: 0,
            maxShielded: 0,
            confidentialFee: 0,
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
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, BIT));
        factory.createToken(IOpenFactory.TokenKind.NORMAL, 1, abi.encode(c), "plain-24");
    }

    function _plain() internal view returns (IFactoryToken.Env memory) {
        return plainEnv(address(factory), address(0), PQZ_UID, address(reg), false);
    }

    // ------------------------------------------------------------------ the holders (O10: any)

    function _holderSets(NormalPqzToken t, bytes32 h, bool viaRouter) internal {
        if (viaRouter) {
            _routerSet(h, address(t), PqzCore.LOG);
        } else {
            vm.prank(address(uint160(uint256(h))));
            t.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(t)));
        }
        assertEq(t.proofStore(), PqzCore.LOG);
    }

    function test_bit24_anyHolder_eoa() public {
        // a native EOA id: direct, and through the router with its own key
        address a = vm.addr(0xE0A);
        _holderSets(_tok24(4, nid(a), true, 0), nid(a), false);
        _holderSets(_tok24(12, nId, true, 0), nId, true);
    }

    function test_bit24_anyHolder_singleKey() public {
        bytes32 ua = _mldsaUA(77); // a derived single-key `mldsa65` UA (its precompile mocked)
        _holderSets(_tok24(5, ua, true, 0), ua, true);
        _holderSets(_tok24(13, ua, true, 1 days), ua, true);
    }

    function test_bit24_anyHolder_msig() public {
        bytes32 ms = keccak256("bit 24 msig");
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ms), "");
        _holderSets(_tok24(4, ms, true, 0), ms, true);
        _holderSets(_tok24(12, ms, true, 1 days), ms, true);
    }

    function test_bit24_anyHolder_contract() public {
        address h = address(new Holder());
        _holderSets(_tok24(5, nid(h), true, 0), nid(h), false);
        _holderSets(_tok24(13, nid(h), true, 1 days), nid(h), false);
    }

    /// Kinds 4 and 5 have no issuer bit but this one: `roles.issuer` takes it alone (a plain PQZ kind's init grant path),
    /// and without the bit the seat is refused as before (`RoleWithoutFeature`).
    function test_bit24_plainKindIssuerGrant() public {
        for (uint8 k = 4; k <= 5; ++k) {
            NormalPqzToken t = _tok24(k, nId, true, 0);
            assertTrue(IGovernance(address(t)).hasRole(BIT, nId));
            assertEq(IGovernance(address(t)).holderCount(BIT), 1);
            IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
            (c.admin, c.lockedFeatures, c.roles.issuer) = (owner_, 0, nId);
            if (k == 5) {
                c.features = 1 << GovernanceBits.PAYABLE;
                c.roles.minter = 0;
                c.legs = new IFactoryToken.Leg[](1);
                c.legs[0] = IFactoryToken.Leg(address(new MockERC20("USD", "USD", 6)), 1, 1);
            }
            vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleWithoutFeature.selector, GovernanceBits.FREEZE));
            f.createToken(IOpenFactory.TokenKind(k), 1, abi.encode(c), keccak256(abi.encode("no bit", k)));
        }
    }

    /// Not delay-relaxed: on a regulated kind with a grant delay, the owner's `disableFeature(24)` and `revokeRole` apply at
    /// once (bits 5-7 wait the delay there).
    function test_bit24_notDelayed() public {
        for (uint8 k = 12; k <= 13; ++k) {
            NormalPqzToken t = _tok24(k, nId, true, 1 days);
            IGovernance(address(t)).revokeRole(BIT, nId, EnvKit.codeUidOf(address(IGovernance(address(t)))));
            assertFalse(IGovernance(address(t)).hasRole(BIT, nId), "revoked at once");
            IGovernance(address(t)).disableFeature(BIT, EnvKit.codeUidOf(address(IGovernance(address(t)))));
            assertEq(IGovernance(address(t)).features() & (uint256(1) << BIT), 0, "disabled at once");
        }
    }

    // ------------------------------------------------------------------ the power

    function test_setProofStore_gated() public {
        NormalPqzToken t = _tok24(4, nId, true, 0);
        bytes32 stranger = nid(address(0x5742));
        vm.prank(address(0x5742));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, BIT, stranger));
        t.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(t)));
        NormalPqzToken off = _tok24(4, 0, false, 0);
        vm.prank(vm.addr(NKEY));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, BIT));
        off.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(off)));
        vm.prank(vm.addr(NKEY));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.ProofStoreInvalid.selector, uint8(2)));
        t.setProofStore(2, EnvKit.codeUidOf(address(t)));
        assertEq(t.proofStore(), PqzCore.NONE);
    }

    /// CTR-PQZ-0082: `LOG` on a `HASH` token, direct and through the router, on the four kinds; the same two calls on an `OFFCHAIN`
    /// `PROOF` token land. `NONE` stays the no-op, a value above keeps its own refusal, and a stranger learns nothing.
    function test_setProofStore_logOnHashToken() public {
        (vMode, vUA, vOwnKey) = (PqzCore.OFFCHAIN, vA, true);
        uint8[4] memory kinds = [4, 5, 12, 13];
        for (uint256 i; i < 4; ++i) {
            pCarry = PqzCore.CARRY_HASH;
            NormalPqzToken h = _tok24(kinds[i], nId, true, 0);
            pCarry = 0;
            NormalPqzToken p = _tok24(kinds[i], nId, true, 1 hours); // the delay: another salt
            vm.prank(address(0x5742));
            vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, BIT, nid(address(0x5742))));
            h.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(h)));
            vm.prank(vm.addr(NKEY));
            vm.expectRevert(IPqzToken.ProofStoreNeedsProof.selector);
            h.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(h)));
            vm.prank(vm.addr(NKEY));
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.ProofStoreInvalid.selector, uint8(2)));
            h.setProofStore(2, EnvKit.codeUidOf(address(h)));
            uint256 nonce = router.mtxNonce(nId, LANE);
            (bool ok, bytes memory r) = address(this).call(abi.encodeCall(this.routerSetExt, (address(h), PqzCore.LOG)));
            assertFalse(ok, "relayed");
            assertEq(r, abi.encodeWithSelector(IPqzToken.ProofStoreNeedsProof.selector), "relayed: the token's refusal");
            assertEq(router.mtxNonce(nId, LANE), nonce, "the nonce not spent");
            _routerSet(nId, address(h), PqzCore.NONE);
            assertEq(h.proofStore(), PqzCore.NONE);
            vm.prank(vm.addr(NKEY));
            p.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(p)));
            assertEq(p.proofStore(), PqzCore.LOG, "direct");
            _routerSet(nId, address(p), PqzCore.NONE);
            _routerSet(nId, address(p), PqzCore.LOG);
            assertEq(p.proofStore(), PqzCore.LOG, "relayed");
        }
    }

    function routerSetExt(address target, uint8 next) external {
        _routerSet(nId, target, next);
    }

    /// The current value: no write, no event; a change: `ProofStoreSet(previous, next)`.
    function test_setProofStore_noop() public {
        NormalPqzToken t = _tok24(5, nId, true, 0);
        vm.recordLogs();
        vm.prank(vm.addr(NKEY));
        t.setProofStore(PqzCore.NONE, EnvKit.codeUidOf(address(t)));
        assertEq(_setEvents(address(t)), 0, "same value: no event");
        vm.recordLogs();
        vm.prank(vm.addr(NKEY));
        t.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(t)));
        Vm.Log[] memory ls = vm.getRecordedLogs();
        assertEq(ls.length, 1);
        assertEq(ls[0].topics[0], EV_SET);
        assertEq(ls[0].data, abi.encode(PqzCore.NONE, PqzCore.LOG));
        vm.recordLogs();
        vm.prank(vm.addr(NKEY));
        t.setProofStore(PqzCore.LOG, EnvKit.codeUidOf(address(t)));
        assertEq(_setEvents(address(t)), 0, "same value again: no event");
        assertEq(uint8(uint256(vm.load(address(t), PqzCore._STORAGE)) >> 184), PqzCore.LOG, "slot 0 byte 23");
        assertEq(uint8(uint256(vm.load(address(t), PqzCore._STORAGE)) >> 176), 0, "byte 22, pqzVerifyMode, untouched");
    }

    function _debit(NormalPqzToken t, uint64 k, uint8 mode) internal {
        IPqzToken.PqzTransferArgs memory a = _ts(_payloadFor(t, alice, bob, bytes32(0), _out(40 + k, false)));
        vm.recordLogs();
        t.mtxConfidentialTransferSingle(a, PROOF, _pqAuth(), "", noVerdict());
        Vm.Log[] memory ls = vm.getRecordedLogs();
        uint256 n;
        for (uint256 i; i < ls.length; ++i) {
            if (ls[i].emitter == address(t) && ls[i].topics[0] == EV_PROOF) ++n;
        }
        assertEq(n, mode == PqzCore.LOG ? 1 : 0, "the debit logs by the mode set before it");
        assertEq(t.pqzDebitRecord(alice, k).proofStore, mode, "its record");
    }

    /// `NONE` -> `LOG` -> `NONE`, each effective from the next debit.
    function test_proofStore_change_appliesNextDebit() public {
        NormalPqzToken t = _tok24(4, nId, true, 0);
        _shieldOn(t, alice, 10);
        _debit(t, 0, PqzCore.NONE);
        _routerSet(nId, address(t), PqzCore.LOG);
        _debit(t, 1, PqzCore.LOG);
        _debit(t, 2, PqzCore.LOG);
        _routerSet(nId, address(t), PqzCore.NONE);
        _debit(t, 3, PqzCore.NONE);
    }

    /// Disabling the bit freezes the current value: no holder can change it, debits go on in it.
    function _frozen(uint8 mode) internal {
        NormalPqzToken t = _tok24(12, nId, true, 1 days);
        _shieldOn(t, alice, 10);
        if (mode != PqzCore.NONE) _routerSet(nId, address(t), mode);
        IGovernance(address(t)).disableFeature(BIT, EnvKit.codeUidOf(address(IGovernance(address(t)))));
        vm.prank(vm.addr(NKEY));
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, BIT));
        t.setProofStore(mode == PqzCore.NONE ? PqzCore.LOG : PqzCore.NONE, EnvKit.codeUidOf(address(t)));
        assertEq(t.proofStore(), mode, "frozen");
        _debit(t, 0, mode);
    }

    function test_disable24_freezesValue_none() public {
        _frozen(PqzCore.NONE);
    }

    function test_disable24_freezesValue_log() public {
        _frozen(PqzCore.LOG);
    }

    /// The router op with a relayer and fee recipient the struct does not bind (fee mode `NONE`), for a native holder; the
    /// nonce spent once; a replay refused.
    function test_router_UASetProofStore() public {
        NormalPqzToken t = _tok24(13, nId, true, 0);
        _routerSet(nId, address(t), PqzCore.LOG);
        assertEq(t.proofStore(), PqzCore.LOG);
        assertEq(router.mtxNonce(nId, LANE), 1);
        _routerSet(nId, address(t), PqzCore.NONE);
        assertEq(t.proofStore(), PqzCore.NONE);
        assertEq(router.mtxNonce(nId, LANE), 2);
    }

    /// `setProofStore` is a direct entry (the router relays it): on none of the four kinds' `mtxSelectors()`, and their lists
    /// are T60's (the hash of each kind's list pinned at 6dbb5d3d).
    function test_mtxSelectors_unchanged() public {
        bytes32[4] memory pin = [MTX_SELECTORS_4, MTX_SELECTORS_5, MTX_SELECTORS_12, MTX_SELECTORS_13];
        uint8[4] memory ks = [4, 5, 12, 13];
        for (uint256 i; i < 4; ++i) {
            NormalPqzToken t = _tok24(ks[i], nId, true, 0);
            (bytes4[] memory s,,) = IMetaTx(address(t)).mtxSelectors();
            for (uint256 j; j < s.length; ++j) {
                assertTrue(s[j] != IPqzToken.setProofStore.selector, "not allow-listed");
            }
            assertEq(keccak256(abi.encode(s)), pin[i], vm.toString(ks[i]));
            if (i < 2) continue;
            // the regulated kinds: the base kind's list, then the taxed payment, then its form with a second auditor
            assertEq(s[s.length - 2], IPqzTaxedPayment.mtxConfidentialPayWithTax.selector);
            assertEq(s[s.length - 1], IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector);
            assembly ("memory-safe") { mstore(s, sub(mload(s), 2)) }
            assertEq(keccak256(abi.encode(s)), pin[i - 2], "the base kind's list before it");
        }
    }

    // keccak256(abi.encode(mtxSelectors().selectors)) at 6dbb5d3d (T60), before bit 24: 10 entries on 4 and 12, 18 on 5 and 13;
    // the three-key model (CTR-PQZ-0040, -0041): the two single-transfer selectors move (`PqzTransferArgs`) and `mtxRollOverSigned`
    // is appended, 11 / 19: 4 0xf6b2b024… -> 0x7af66375…, 5 0x2138d643… -> 0xeb88d7e0…; pqz-pool L2 Task 10 (PQP-0020) appends
    // `mtxPoolDepositHidden`, 12 / 20: 4 0x7af66375… -> 0xa4971055…, 5 0xeb88d7e0… -> 0x2b101408…; the taxed payment (PTX-0030)
    // appends `mtxConfidentialPayWithTax` on 12 and 13 only, 13 / 21: 12 0xa4971055… -> 0x3355ad38…, 13 0x2b101408… -> 0x20f1cbac…
    // CTR-GOV-0037 (the payments' three auditor fields move their selectors, the lists' order kept):
    // 4 0xa4971055… -> 0x44f83839…, 5 0x2b101408… -> 0x54fb2572…, 12 0x3355ad38… -> 0xe7c3c51a…, 13 0x20f1cbac… -> 0xcca0a5e1…
    // SAU-0030 appends `mtxConfidentialTransferSecondAuditor` to the base kinds' lists, 13 / 21 (12 and 13: before the taxed payment):
    // 4 0x44f83839… -> 0xb580ef62…, 5 0x54fb2572… -> 0x3289db40…, 12 0xe7c3c51a… -> 0x6bdda781…, 13 0xcca0a5e1… -> 0x74d50a08…
    // its taxed form `mtxConfidentialPayWithTaxSecondAuditor` last on 12 and 13 only, 15 / 23: 12 0x6bdda781… -> 0xa5b32d09…,
    // 13 0x74d50a08… -> 0xcbf81b9d…
    bytes32 internal constant MTX_SELECTORS_4 = 0xb580ef6216075c26cf62e4f2d50ac402addbd572e924ec1351e7648694df60eb;
    bytes32 internal constant MTX_SELECTORS_5 = 0x3289db40e53fa45ab043b2065be971eb54b6c83a2b9ffec67401482ef256b4e4;
    bytes32 internal constant MTX_SELECTORS_12 = 0xa5b32d090c3604266a46e9d20404eb64c86dced9abf15af789f55dcd9ab1d5db;
    bytes32 internal constant MTX_SELECTORS_13 = 0xcbf81b9dcb0c9c5488b60bfdbbb66870da398226f79093d735fbec8742ea9946;
}
