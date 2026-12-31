// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../src/governance/GovernanceRouterBase.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {ZetherFixture, ZUID} from "../zether/helpers/ZetherFixture.sol";
import {PqzOffchainBase} from "../pqz/helpers/PqzOffchainBase.sol";
import {PQZ_UID} from "../pqz/helpers/PqzRegistryBase.sol";
import {Catalogue, regArgs} from "../helpers/Catalogue.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {SdkGasOps} from "./SdkGasOps.sol";
import {SdkGasMetered} from "./SdkGasMeter.sol";
import {_sgPqzKeep, SdkGasPqzFix} from "./SdkGasFixtures.sol";
import {IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {NormalPqzRegulatedToken} from "../../src/regulated/NormalPqzRegulatedToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {MockWallet} from "../ua/UARegistryBase.sol";

/// The router's confidential-token entries signed by the reference signer (a native key), each on a router-configured
/// factory with a notice period of 0 (a change applies at once): the op's digest `(typehash, from, target, words…, E)` in the
/// router's domain, relayer and fee recipient unbound, fee `NONE`.
abstract contract SdkGasRouterConfOps is SdkGasOps {
    GovernanceRouter internal gcRouter;
    /// the op under measurement: its typehash, selector, target and the words after `target` (each static)
    bytes32 internal gcTh;
    bytes4 internal gcSel;
    address internal gcT;
    bytes internal gcWords;
    /// G2: the target the derived reference signer signs for, where it is another one (its own seats), else 0
    mapping(address => address) internal gcUaTarget;

    /// the signer where it is a contract wallet whose owner is the reference signer (ERC-1271), else 0
    bytes32 internal gcWallet;

    /// The op's envelope, from `gcWallet` where one signs.
    function _gcE(uint256 nonce) internal view returns (MetaTxLib.UAEnvelope memory e) {
        e = _sgE(nonce);
        if (gcWallet != 0) e.from = gcWallet;
    }

    /// The op's target: `gcT`, or its twin whose seats the derived signer holds (in its run).
    function _gcT() internal view returns (address) {
        address t = gcUaTarget[gcT];
        return sgKind != 0 && t != address(0) ? t : gcT;
    }

    /// `gcSel(E, target, words…, auth)`: every argument static but the envelope's tail and the signature.
    function _gc(address c, uint256 nonce) internal view returns (bytes memory) {
        bytes32 d = MtxDigest.typed(
            c,
            keccak256(
                bytes.concat(
                    abi.encode(gcTh, _gcE(nonce).from, _gcT()),
                    gcWords,
                    abi.encode(SG_LANE, nonce, block.timestamp + 600, uint32(0), address(0), uint256(0), address(0))
                )
            )
        );
        bytes memory head = bytes.concat(abi.encode(_gcE(nonce)), abi.encode(_gcT()), gcWords);
        IUARegistry.UASig memory auth = _sgUaSig(d);
        if (gcWallet != 0) (auth.keyData, auth.signature) = ("", _sgSign(sgPk, d)); // its owner's key, in every run
        bytes memory sig = abi.encode(auth);
        // the `UASig` tuple's offset (the head's length plus its own word), then its body (`abi.encode` of a dynamic
        // tuple: its offset word first, dropped)
        bytes memory body = new bytes(sig.length - 32);
        for (uint256 i; i < body.length; ++i) {
            body[i] = sig[i + 32];
        }
        return bytes.concat(gcSel, head, abi.encode(head.length + 32), body);
    }

    /// The op applied, not measured, for each signer that has a target of its own: a step before a row. Each signer's lane is as
    /// it was after it, so the next row's fresh lane is one.
    function _gcApply(bytes32 th, bytes4 sel, address t, bytes memory w) internal {
        (gcTh, gcSel, gcT, gcWords) = (th, sel, t, w);
        _gcOnce();
        if (gcUaTarget[t] == address(0)) return;
        (sgKind, sgKeyData, sgSk) = (sgUaKind, sgUaKey, sgUaSk);
        _gcOnce();
        (sgKind, sgKeyData, sgSk) = (0, "", 0);
    }

    function _gcOnce() private {
        address r = address(gcRouter);
        (bool ok,) = r.call(_gc(r, 0));
        assertTrue(ok, "a step before a row");
        _setNonce(r, _sgFrom(), SG_LANE, 0);
    }

    function _gcRow(string memory entry, string memory variant, bytes32 th, bytes4 sel, address t, bytes memory w)
        internal
    {
        (gcTh, gcSel, gcT, gcWords) = (th, sel, t, w);
        _both("gov_router", entry, variant, address(gcRouter), gcWallet != 0 ? gcWallet : _sgFrom(), _gc);
    }
}

/// The PQZ verifier, verifier-fee and proof-store entries (variant `pqz`) on an `OFFCHAIN` `NORMAL_PQZ` token whose admin and
/// issuer seat (bit 24 `PQZ_PROOF` granted with it) is the signer, the verifier transferable, the verifier fee 0 with a cap:
/// `mtxPqzSetVerifier` to another verifier (applied at once), `mtxPqzRevokeVerifier` of the current one, `mtxSetVerifierFee` 0
/// to 1 (a first write), `mtxSetProofStore` `NONE` to `LOG` (a first write), each from the same state; then, the verifier
/// revoked, `mtxPqzSetVerifier` again (variant `revoked`: the verifier and its shape are first writes too). The fixture's `PQZ`
/// precompile is mocked; none of these entries calls it. `mtxPqzCancelVerifier` is `SdkGasRouterPqzNoticeTest`'s.
contract SdkGasRouterPqzTest is SdkGasRouterConfOps, PqzOffchainBase {
    NormalPqzToken internal gcTok;

    function setUp() public {
        _sgSkaSetup(PQZ_UID); // G4: the registry, the router and the releases as a deploy configures them
        _offStack();
        _sgDeployRegistry(address(reg), PQZ_UID, _sgPqzKeep(address(mlv), address(pqv)));
        sgPk = 0xA11CE;
        gcRouter = new GovernanceRouter(PQZ_UID, address(reg), sgSka, false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        OpenFactory f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, PQZ_UID, _gcNotice(), address(gcRouter));
        Catalogue.release(f, IOpenFactory.TokenKind.NORMAL_PQZ, 1, _penv(), type(NormalPqzToken).creationCode);
        if (_gcNotice() != 0) vm.warp(block.timestamp + 30 days); // the release waits out the factory's notice period
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(f)));
        (vMode, vUA, vFixed, vOwnKey, vFeeMax) = (PqzCore.OFFCHAIN, vA, false, true, 10);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        (vMode, vUA, vFixed, vOwnKey, vFeeMax) = (0, bytes32(0), false, false, 0);
        c.features |= uint256(1) << GovernanceBits.PQZ_PROOF;
        (c.admin, c.roles.issuer) = (_sgFrom(), _sgFrom());
        gcTok = NormalPqzToken(f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "sg-router-pqz"));
        _holders(address(gcTok));
        // G2: the same token with the derived reference signer its admin and issuer seat
        (c.admin, c.roles.issuer) = (_sgUaSignerOn(address(reg)), UAKinds.uaOf(sgUaKind, sgUaKey));
        address twin = f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "sg-router-pqz-ua");
        _holders(twin);
        gcUaTarget[address(gcTok)] = twin;
    }

    function _fixtureSka() internal view override returns (address) {
        return sgSka;
    }

    /// The factory's notice period, stored by the token at its creation.
    function _gcNotice() internal pure virtual returns (uint64) {
        return 0;
    }

    function test_sdkGas_routerPqz() public virtual {
        address t = address(gcTok);
        bytes32 u = EnvKit.codeUidOf(t);
        GovernanceRouter r = gcRouter;
        IPqzToken.PqzVerifyConfig memory c = gcTok.pqzVerifyConfig();
        assertTrue(c.verifier == vA && c.pqzVerifierEpoch == 0 && c.pending == 0, "a verifier in force, none waiting");
        assertTrue(c.verifierFee == 0 && gcTok.proofStore() == 0, "the fee and the proof store to change");
        _gcRow("mtxPqzSetVerifier", "pqz", T.UA_PQZ_SET_VERIFIER, r.mtxPqzSetVerifier.selector, t, abi.encode(vB, u));
        _gcRow(
            "mtxPqzRevokeVerifier", "pqz", T.UA_PQZ_REVOKE_VERIFIER, r.mtxPqzRevokeVerifier.selector, t, abi.encode(u)
        );
        _gcRow(
            "mtxSetVerifierFee", "pqz", T.UA_SET_VERIFIER_FEE, r.mtxSetVerifierFee.selector, t, abi.encode(uint64(1), u)
        );
        _gcRow("mtxSetProofStore", "pqz", T.UA_SET_PROOF_STORE, r.mtxSetProofStore.selector, t, abi.encode(uint8(1), u));
        _gcApply(T.UA_PQZ_REVOKE_VERIFIER, r.mtxPqzRevokeVerifier.selector, t, abi.encode(u));
        assertTrue(gcTok.pqzVerifyConfig().verifier == 0, "no verifier");
        assertTrue(NormalPqzToken(gcUaTarget[t]).pqzVerifyConfig().verifier == 0, "no verifier on the twin");
        _gcRow(
            "mtxPqzSetVerifier", "revoked", T.UA_PQZ_SET_VERIFIER, r.mtxPqzSetVerifier.selector, t, abi.encode(vB, u)
        );
    }
}

/// `mtxPqzCancelVerifier` (variant `pqz`) of a transfer that waits: on the same token under a factory with a notice period, where
/// the first `mtxPqzSetVerifier` only proposes. Without one nothing ever waits, and the call returns before it writes.
contract SdkGasRouterPqzNoticeTest is SdkGasRouterPqzTest {
    function _gcNotice() internal pure override returns (uint64) {
        return 1 days;
    }

    function test_sdkGas_routerPqz() public override {
        address t = address(gcTok);
        bytes32 u = EnvKit.codeUidOf(t);
        GovernanceRouter r = gcRouter;
        _gcApply(T.UA_PQZ_SET_VERIFIER, r.mtxPqzSetVerifier.selector, t, abi.encode(vB, u));
        assertTrue(gcTok.pqzVerifyConfig().pending == vB, "a transfer waits");
        assertTrue(NormalPqzToken(gcUaTarget[t]).pqzVerifyConfig().pending == vB, "a transfer waits on the twin");
        _gcRow(
            "mtxPqzCancelVerifier", "pqz", T.UA_PQZ_CANCEL_VERIFIER, r.mtxPqzCancelVerifier.selector, t, abi.encode(u)
        );
    }
}

/// `mtxSetAuditorKey` (variant `zether`) on a `NORMAL_ZETHER` token with bit 32 `AUDITOR` granted to the signer, at notice 0:
/// the new key with its real proof of possession (the fixture's BLS12-381 stack), applied at once.
contract SdkGasRouterZetherTest is SdkGasRouterConfOps, ZetherFixture {
    uint256 internal constant XB = 0xB0D1E5;

    function setUp() public {
        _sgSkaSetup(ZUID); // G4: the registry, the router and the releases as a deploy configures them
        _stack();
        _sgDeployRegistry(address(reg), ZUID, _sgNoKeep());
        _users();
        sgPk = 0xA11CE;
        gcRouter = new GovernanceRouter(ZUID, address(reg), sgSka, false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        OpenFactory f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, ZUID, 0, address(gcRouter));
        Catalogue.release(f, IOpenFactory.TokenKind.NORMAL_ZETHER, 1, _zenv(), type(NormalZetherToken).creationCode);
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER, true, EnvKit.uidOf(address(f)));
        IFactoryToken.TokenConfig memory c = _cfg(true, uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        tok = NormalZetherToken(f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "sg-router-aud"));
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, _sgFrom(), EnvKit.codeUidOf(address(tok)));
        _sgUaSignerOn(address(reg)); // G2: the derived reference signer
    }

    /// G2: the derived signer holds `AUDITOR` too, in its run only.
    function _sgUaPrep(address) internal override {
        IGovernance(address(tok))
            .grantRole(GovernanceBits.AUDITOR, UAKinds.uaOf(sgUaKind, sgUaKey), EnvKit.codeUidOf(address(tok)));
    }

    /// `mtxSetAuditorKey(E, target, newKey, epoch, pop, chainUid, auth)`: the struct signs `keccak256(newKey)`.
    function _auditorKey(address c, uint256 nonce) internal view returns (bytes memory) {
        (bytes memory y, bytes32 u) = (ZetherKeys.pub(XB, bls), EnvKit.codeUidOf(address(tok)));
        bytes32 d = MtxDigest.typed(
            c,
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_SET_AUDITOR_KEY, _sgFrom(), address(tok)),
                    abi.encode(keccak256(y), uint32(1), u),
                    abi.encode(SG_LANE, nonce, block.timestamp + 600, uint32(0), address(0), uint256(0), address(0))
                )
            )
        );
        return abi.encodeCall(
            GovernanceRouter.mtxSetAuditorKey,
            (_sgE(nonce), address(tok), y, uint32(1), _auditorPop(tok, XB, 1), u, _sgUaSig(d))
        );
    }

    function _fixtureSka() internal view override returns (address) {
        return sgSka;
    }

    /// `mtxEnrolAuditorKey(E, target, key, pop, chainUid, auth)`: the struct signs `keccak256(key)`.
    function _enrolKey(address c, uint256 nonce) internal view returns (bytes memory) {
        (bytes memory y, bytes32 u) = (ZetherKeys.pub(XB, bls), EnvKit.codeUidOf(address(tok)));
        bytes32 d = MtxDigest.typed(
            c,
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_ENROL_AUDITOR_KEY, _sgFrom(), address(tok)),
                    abi.encode(keccak256(y), u),
                    abi.encode(SG_LANE, nonce, block.timestamp + 600, uint32(0), address(0), uint256(0), address(0))
                )
            )
        );
        return abi.encodeCall(
            GovernanceRouter.mtxEnrolAuditorKey, (_sgE(nonce), address(tok), y, _listPop(tok, XB), u, _sgUaSig(d))
        );
    }

    function _listed(bytes32 a) private view returns (bool on) {
        (on,,) = tok.listedAuditor(a);
    }

    function _unassigned(bytes32 a, bytes32 ua) private view {
        (bytes32 own, uint32 group) = tok.uaAuditorState(ua);
        bool none = own == 0 && group == 0 && tok.groupAuditor(7) == 0;
        assertTrue(_listed(a) && none, "a listed auditor, nothing assigned");
    }

    function test_sdkGas_routerZether() public {
        _both("gov_router", "mtxSetAuditorKey", "zether", address(gcRouter), _sgFrom(), _auditorKey);
    }

    /// The six ops of the auditor list (ABS-0003 to ABS-0006) on the same token, every assignment a first write: an enrolment
    /// with its proof of possession; with that entry enabled, the three assignments and its disabling; then its enabling.
    function test_sdkGas_routerZetherAuditorList() public {
        (address t, address s, bytes32 a) = (address(tok), vm.addr(sgPk), _uaOfKey(XB));
        (bytes32 u, GovernanceRouter r) = (EnvKit.codeUidOf(t), gcRouter);
        _both("gov_router", "mtxEnrolAuditorKey", "zether", address(r), _sgFrom(), _enrolKey);
        (bytes memory key, bytes memory pop) = (ZetherKeys.pub(XB, bls), _listPop(tok, XB));
        vm.prank(s);
        tok.enrolAuditorKey(key, pop, u);
        bytes32 ua = ZetherTypes.UA.unwrap(alice.ua);
        _unassigned(a, ua);
        _gcRow("mtxSetUaAuditor", "zether", T.UA_SET_UA_AUDITOR, r.mtxSetUaAuditor.selector, t, abi.encode(ua, a, u));
        _gcRow(
            "mtxSetUaAuditorGroup",
            "zether",
            T.UA_SET_UA_AUDITOR_GROUP,
            r.mtxSetUaAuditorGroup.selector,
            t,
            abi.encode(ua, uint32(7), u)
        );
        _gcRow(
            "mtxSetGroupAuditor",
            "zether",
            T.UA_SET_GROUP_AUDITOR,
            r.mtxSetGroupAuditor.selector,
            t,
            abi.encode(uint32(7), a, u)
        );
        _gcRow("mtxDisableAuditor", "zether", T.UA_DISABLE_AUDITOR, r.mtxDisableAuditor.selector, t, abi.encode(a, u));
        vm.prank(s);
        tok.disableAuditor(a, u);
        assertFalse(_listed(a), "the entry to enable is off");
        _gcRow("mtxEnableAuditor", "zether", T.UA_ENABLE_AUDITOR, r.mtxEnableAuditor.selector, t, abi.encode(a, u));
    }
}

/// I3 (owner 2026-11-19, ruling 4: the new auditor's consent is an attached signature): `mtxSetAuditorUA` (variant `pqz`) on
/// an `OFFCHAIN` `NORMAL_PQZ` token with bit 32 `AUDITOR` granted to the signer, at notice 0, to a registered ML-DSA-65 UA
/// holding a PQZ key, applied at once; and on the same token under a grant delay (variant `delay`), where the call makes the same
/// checks and writes a proposal of three new slots. The row is without the consent's verify cost: the fixture's ML-DSA precompile is
/// mocked (the consent a filler signature over its stored key); the SDK adds the consent's verify row by the auditor's kind.
/// The call sits on EIP-7976's calldata floor (the consent's 3,309 bytes): measured inside the transaction (`SdkGasMetered`).
contract SdkGasRouterPqzAuditorTest is SdkGasRouterConfOps, SdkGasMetered, PqzOffchainBase {
    NormalPqzToken internal gcTok;
    NormalPqzToken internal gcTokDelay;
    bytes32 internal gcAud;

    /// The table is measured at the committed set (`gen_set.py`), as `SdkGasConfPqzTest`'s: the entry hashes the new auditor's
    /// stored PQZ key, whose length is the set's, so at another set the rows run and nothing is pinned.
    function _sgPinned() internal view override returns (bool) {
        string memory f = vm.readFile("src/pqz/PqzSet.sol");
        string memory committed = vm.split(vm.split(f, "The committed one is ")[1], ";")[0];
        return keccak256(bytes(PqzSet.NAME)) == keccak256(bytes(committed));
    }

    function setUp() public {
        _sgSkaSetup(PQZ_UID); // G4: the registry, the router and the releases as a deploy configures them
        _offStack();
        _sgDeployRegistry(address(reg), PQZ_UID, _sgPqzKeep(address(mlv), address(pqv)));
        sgPk = 0xA11CE;
        gcRouter = new GovernanceRouter(PQZ_UID, address(reg), sgSka, false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        OpenFactory f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, PQZ_UID, 0, address(gcRouter));
        Catalogue.release(f, IOpenFactory.TokenKind.NORMAL_PQZ, 1, _penv(), type(NormalPqzToken).creationCode);
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(f)));
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        gcTok = NormalPqzToken(f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "sg-router-pqz-aud"));
        IGovernance(address(gcTok)).grantRole(GovernanceBits.AUDITOR, _sgFrom(), EnvKit.codeUidOf(address(gcTok)));
        gcAud = _pqzUA(_pk(41), 41);
        bytes32 derived = _sgUaSignerOn(address(reg)); // G2: the derived reference signer
        c.grantDelay = 1 hours;
        gcTokDelay = NormalPqzToken(
            f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "sg-router-pqz-aud-delay")
        );
        (IGovernance g, bytes32 u) = (IGovernance(address(gcTokDelay)), EnvKit.codeUidOf(address(gcTokDelay)));
        for (uint256 i; i < 2; ++i) {
            if (i == 1) vm.warp(block.timestamp + 1 hours); // the second call of each grant
            g.grantRole(GovernanceBits.AUDITOR, _sgFrom(), u);
            g.grantRole(GovernanceBits.AUDITOR, derived, u);
        }
        assertEq(g.holderCount(GovernanceBits.AUDITOR), 2, "both signers hold the bit");
    }

    /// G2: the derived signer holds `AUDITOR` too, in its run only.
    function _sgUaPrep(address) internal override {
        IGovernance(address(gcTok))
            .grantRole(GovernanceBits.AUDITOR, UAKinds.uaOf(sgUaKind, sgUaKey), EnvKit.codeUidOf(address(gcTok)));
    }

    function _fixtureSka() internal view override returns (address) {
        return sgSka;
    }

    /// `mtxSetAuditorUA(E, target, newAuditor, epoch, consent, chainUid, auth)`.
    function _auditorUA(address c, uint256 nonce) internal view returns (bytes memory) {
        bytes32 u = EnvKit.codeUidOf(address(gcTok));
        bytes32 d = MtxDigest.typed(
            c,
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_SET_AUDITOR_UA, _sgFrom(), address(gcTok)),
                    abi.encode(gcAud, uint32(1), u),
                    abi.encode(SG_LANE, nonce, block.timestamp + 600, uint32(0), address(0), uint256(0), address(0))
                )
            )
        );
        return abi.encodeCall(
            GovernanceRouter.mtxSetAuditorUA, (_sgE(nonce), address(gcTok), gcAud, uint32(1), _pqAuth(), u, _sgUaSig(d))
        );
    }

    function test_sdkGas_routerPqzAuditor() public {
        _audRows("pqz");
        gcTok = gcTokDelay;
        _audRows("delay");
        address r = address(gcRouter);
        (bool ok,) = r.call(_auditorUA(r, 0));
        (, bytes32 pending,,,) = gcTok.auditorState();
        assertTrue(ok && pending == gcAud && gcTok.auditorUA() != gcAud, "the call proposes under the delay");
    }

    function _audRows(string memory v) internal {
        (address r, string memory k) = (address(gcRouter), "mtxSetAuditorUA");
        bytes32 before = gcTok.auditorUA();
        assertTrue(before != gcAud, "a change of auditor");
        uint256 s = vm.snapshotState();
        _measureMetered(_k("gov_router", k, "fresh", v), r, _auditorUA(r, 0));
        vm.revertToState(s);
        _setNonce(r, _sgFrom(), SG_LANE, 1);
        _measureMetered(_k("gov_router", k, "used", v), r, _auditorUA(r, 1));
        vm.revertToState(s);
        _sgUaPrep(r);
        (sgKind, sgKeyData, sgSk) = (sgUaKind, sgUaKey, sgUaSk); // the revert below restores the native signer
        _measureMetered(_k("gov_router", k, "ua", v), r, _auditorUA(r, 0));
        vm.revertToState(s);
        assertEq(gcTok.auditorUA(), before, "each row from the same state");
    }
}

/// The six entries of the confidential tax configuration (PTX-0005 to PTX-0008; variant `pqz_reg`) on a kind 12 token with
/// features 23, 33 and 34, at notice 0. The signer holds bits 23 and 33. `mtxSetTaxAccountOf` (bit 34) is
/// signed by a wallet of the signer, so its rows carry that ERC-1271 check, the `ua` one the same call. Every write is a first
/// write (the default account, class 1, `minAmt`, the floors, one seller's entry); the retirement is of class 1.
contract SdkGasRouterPqzTaxTest is SdkGasRouterConfOps, SdkGasPqzFix {
    address internal gcTok;
    bytes32 internal gcWallet34;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        sgPk = 0xA11CE;
        gcRouter = new GovernanceRouter(PQZ_UID, address(reg), sgSka, false, EnvKit.nextCreate(2)); // names the factory built next
        OpenFactory f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, PQZ_UID, 0, address(gcRouter));
        IOpenFactory.TokenKind k = _kind();
        Catalogue.release(f, k, 1, _penv(), type(NormalPqzRegulatedToken).creationCode, regArgs());
        vm.prank(registrar);
        f.setTokenKindEnabled(k, true, EnvKit.uidOf(address(f)));
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.features = (c.features & ~REG_FEATURES) | (uint256(1) << GovernanceBits.TAX)
            | (uint256(1) << GovernanceBits.RELAY_FEE_MIN) | (uint256(1) << GovernanceBits.TAX_ACCOUNT);
        (c.admin, c.grantDelay, c.roles.issuer, c.roles.compliance) = (nid(address(this)), 0, _sgFrom(), 0);
        c.reg.taxRecipient = nid(address(0x7A0));
        gcTok = f.createToken(k, 1, abi.encode(c), "sg-router-tax");
        bytes32 w34 = nid(address(new MockWallet(vm.addr(sgPk), 0, 0, address(reg))));
        IGovernance(gcTok).grantRole(GovernanceBits.RELAY_FEE_MIN, _sgFrom(), EnvKit.codeUidOf(gcTok));
        IGovernance(gcTok).grantRole(GovernanceBits.TAX_ACCOUNT, w34, EnvKit.codeUidOf(gcTok));
        gcWallet34 = w34;
        _sgUaSignerOn(address(reg)); // the derived reference signer
    }

    /// The derived signer holds bits 23 and 33 too, in its run only.
    function _sgUaPrep(address) internal override {
        (bytes32 ua, bytes32 u) = (UAKinds.uaOf(sgUaKind, sgUaKey), EnvKit.codeUidOf(gcTok));
        IGovernance(gcTok).grantRole(GovernanceBits.TAX, ua, u);
        IGovernance(gcTok).grantRole(GovernanceBits.RELAY_FEE_MIN, ua, u);
    }

    function _nothingSet(IConfidentialTax x) private view {
        (uint64 min,,,) = x.confMinAmt();
        assertTrue(x.confTaxAccount() == 0 && min == 0 && x.liveTaxClassCount() == 0, "nothing set yet");
    }

    function test_sdkGas_routerPqzTax() public {
        (address t, address s) = (gcTok, vm.addr(sgPk));
        (bytes32 u, GovernanceRouter r) = (EnvKit.codeUidOf(t), gcRouter);
        string memory v = "pqz_reg";
        _nothingSet(IConfidentialTax(t));
        _gcRow(
            "mtxSetConfTaxAccount",
            v,
            T.UA_SET_CONF_TAX_ACCOUNT,
            r.mtxSetConfTaxAccount.selector,
            t,
            abi.encode(carol, u)
        );
        vm.prank(s);
        IConfidentialTax(t).setConfTaxAccount(carol, u);
        // before the class: `minAmt` shares its slot with the used classes, so after one it would be no first write
        _gcRow("mtxSetConfMinAmt", v, T.UA_SET_CONF_MIN_AMT, r.mtxSetConfMinAmt.selector, t, abi.encode(uint64(10), u));
        _gcRow(
            "mtxSetConfTaxClass",
            v,
            T.UA_SET_CONF_TAX_CLASS,
            r.mtxSetConfTaxClass.selector,
            t,
            abi.encode(uint8(1), uint8(1), uint32(80_000), uint32(0), false, uint64(0), u)
        );
        vm.prank(s);
        IConfidentialTax(t).setConfTaxClass(1, 1, 80_000, 0, false, 0, u);
        assertEq(IConfidentialTax(t).confTaxClass(1).retiresAt, 0, "a live class");
        _gcRow(
            "mtxRetireConfTaxClass",
            v,
            T.UA_RETIRE_CONF_TAX_CLASS,
            r.mtxRetireConfTaxClass.selector,
            t,
            abi.encode(uint8(1), u)
        );
        _gcRow(
            "mtxSetConfFeeFloors",
            v,
            T.UA_SET_CONF_FEE_FLOORS,
            r.mtxSetConfFeeFloors.selector,
            t,
            abi.encode(uint32(10_000), uint64(0), u)
        );
        gcWallet = gcWallet34;
        _gcRow(
            "mtxSetTaxAccountOf",
            v,
            T.UA_SET_TAX_ACCOUNT_OF,
            r.mtxSetTaxAccountOf.selector,
            t,
            abi.encode(bob, carol, u)
        );
    }
}
