// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PqzOffchainBase} from "../pqz/helpers/PqzOffchainBase.sol";
import {PQZ_UID} from "../pqz/helpers/PqzRegistryBase.sol";
import {ZetherFixture, ZUID} from "../zether/helpers/ZetherFixture.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes} from "../../src/governance/GovernanceRouterBase.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {Catalogue, pqzEnv, zetherEnv} from "../helpers/Catalogue.sol";
import {ZetherVerifierBase} from "../../src/zether/ZetherVerifier.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";

/// The router's typed ops of bit 32 (set-auditor spec §8, plan A6, CTR-GOV-0031): a native holder signs `UASetAuditorKey` /
/// `UASetAuditorUA` (fee mode `NONE`, relayer and fee recipient unbound), any relayer submits; the struct binds the target, the
/// new auditor (`keccak256(newKey)` on Zether), the epoch and the target's chain word; the new auditor's consent rides beside
/// it and is forwarded as given. A sibling word, another epoch and a struct over another key are refused. UNAUDITED.
abstract contract RouterSig {
    uint256 internal constant LANE = 9;
    uint256 internal constant NKEY = 0x32B17;

    /// `words` the op's words after `target`; `u` the envelope; the digest under `router`'s domain.
    function _digest(
        GovernanceRouter router,
        bytes32 th,
        MetaTxLib.UAEnvelope memory u,
        address target,
        bytes memory words
    ) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(th, u.from),
                abi.encode(target),
                words,
                abi.encode(u.batch, u.nonce, u.validUntil, u.mode, address(0), u.fee, address(0))
            )
        );
        (, string memory n, string memory v, uint256 cid, address vc, bytes32 salt,) = router.eip712Domain();
        bytes32 sep = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(n)),
                keccak256(bytes(v)),
                cid,
                vc,
                salt
            )
        );
        return MessageHashUtils.toTypedDataHash(sep, sh);
    }
}

contract GovRouterAuditorPqzTest is PqzOffchainBase, RouterSig {
    GovernanceRouter internal router;
    OpenFactory internal f;
    bytes32 internal nId;
    bytes32 internal a1;

    function setUp() public {
        _offStack();
        nId = nid(vm.addr(NKEY));
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, PQZ_UID, 0, address(router));
        Catalogue.release(
            f,
            IOpenFactory.TokenKind.NORMAL_PQZ,
            1,
            pqzEnv(address(f), PQZ_UID, address(reg), address(pqv)),
            type(NormalPqzToken).creationCode
        );
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(f)));
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        tok = NormalPqzToken(f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "router-aud"));
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, nId, EnvKit.codeUidOf(address(tok)));
        a1 = _pqzUA(_pk(41), 41);
    }

    function _send(bytes32 ua, uint32 epoch, bytes32 signedWord, bytes32 sentWord, bytes32 signedUA)
        internal
        returns (bool ok, bytes memory ret)
    {
        MetaTxLib.UAEnvelope memory u = MetaTxLib.UAEnvelope(
            nId, LANE, router.mtxNonce(nId, LANE), block.timestamp + 300, 0, address(0xBEEF), 0, address(0xFEE)
        );
        bytes32 d = _digest(
            router, GovernanceRouterTypes.UA_SET_AUDITOR_UA, u, address(tok), abi.encode(signedUA, epoch, signedWord)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NKEY, d);
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        vm.prank(address(0x4E1A));
        (ok, ret) = address(router)
            .call(
                abi.encodeCall(
                    GovernanceRouter.mtxSetAuditorUA, (u, address(tok), ua, epoch, _pqAuth(), sentWord, auth)
                )
            );
    }

    /// The op applies (delay 0) and forwards the consent as given: `requireAuthorized(a1, PURPOSE_AUDITOR_CONSENT, d, consent)`.
    function test_router_setAuditorUA() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 d = MessageHashUtils.toTypedDataHash(
            _sepOf(address(tok)),
            keccak256(
                abi.encode(
                    keccak256("AuditorConsent(address token,bytes32 auditor,uint32 epoch,bytes32 chainUid)"),
                    address(tok),
                    a1,
                    uint32(1),
                    uid
                )
            )
        );
        vm.expectCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (a1, UAKinds.PURPOSE_AUDITOR_CONSENT, d, _pqAuth()))
        );
        (bool ok,) = _send(a1, 1, uid, uid, a1);
        assertTrue(ok, "applied");
        assertEq(tok.auditorUA(), a1);
    }

    /// A sibling word (signed and sent) is the token's `ChainUidMismatch`; another epoch the token's `AuditorEpochMismatch`; a
    /// struct over another UA than sent, or another word than sent, a refused signature; nothing applied.
    function test_router_setAuditorUA_refusals() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 other = bytes32(uint256(uid) ^ 1);
        (bool ok, bytes memory ret) = _send(a1, 1, other, other, a1);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, other));
        (ok, ret) = _send(a1, 2, uid, uid, a1);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IConfidentialToken.AuditorEpochMismatch.selector, uint32(1), uint32(2)));
        (ok,) = _send(a1, 1, uid, uid, aud);
        assertFalse(ok, "the struct names another UA");
        (ok,) = _send(a1, 1, other, uid, a1);
        assertFalse(ok, "the struct names another word");
        assertEq(tok.auditorUA(), aud, "nothing applied");
    }

    // ------------------------------------------------------------------ the auditor list (ABS-0005, ABS-0006)

    /// `sel` relayed for nothing with `args`, over a signature of the struct `th` and its `words` after `target`;
    /// `two`: an op of two words before the chain word.
    function _list(bytes32 th, bytes memory words, bytes4 sel, bytes memory args, bool two)
        internal
        returns (bool ok, bytes memory ret)
    {
        MetaTxLib.UAEnvelope memory u = MetaTxLib.UAEnvelope(
            nId, LANE, router.mtxNonce(nId, LANE), block.timestamp + 300, 0, address(0xBEEF), 0, address(0xFEE)
        );
        bytes memory cd = _listCall(sel, u, args, _signed(th, u, words), two);
        vm.prank(address(0x4E1A));
        (ok, ret) = address(router).call(cd);
    }

    function _signed(bytes32 th, MetaTxLib.UAEnvelope memory u, bytes memory words)
        internal
        view
        returns (IUARegistry.UASig memory auth)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NKEY, _digest(router, th, u, address(tok), words));
        auth.signature = abi.encodePacked(r, s, v);
    }

    function _listCall(
        bytes4 sel,
        MetaTxLib.UAEnvelope memory u,
        bytes memory args,
        IUARegistry.UASig memory auth,
        bool two
    ) internal view returns (bytes memory) {
        if (two) {
            (bytes32 x, bytes32 y, bytes32 word) = abi.decode(args, (bytes32, bytes32, bytes32));
            return abi.encodeWithSelector(sel, u, address(tok), x, y, word, auth);
        }
        (bytes32 a, bytes32 w) = abi.decode(args, (bytes32, bytes32));
        if (sel == GovernanceRouter.mtxEnrolAuditorUA.selector) {
            return abi.encodeWithSelector(sel, u, address(tok), a, _pqAuth(), w, auth);
        }
        return abi.encodeWithSelector(sel, u, address(tok), a, w, auth);
    }

    /// Signed words and sent words are the same.
    function _run(bytes32 th, bytes4 sel, bytes memory args, bool two) internal {
        (bool ok, bytes memory ret) = _list(th, args, sel, args, two);
        assertTrue(ok, string(ret));
    }

    function _no(bytes32 th, bytes memory words, bytes4 sel, bytes memory args, bool two) internal {
        uint256 n = router.mtxNonce(nId, LANE);
        (bool ok,) = _list(th, words, sel, args, two);
        assertFalse(ok, "refused");
        assertEq(router.mtxNonce(nId, LANE), n, "the lane");
    }

    /// The six ops relayed by anyone for nothing: enrolled with the consent as given, assigned to a UA and a group, disabled,
    /// enabled again.
    function test_router_auditorList() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 g = bytes32(uint256(7));
        bytes32 d = MessageHashUtils.toTypedDataHash(
            _sepOf(address(tok)),
            keccak256(
                abi.encode(
                    keccak256("AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)"),
                    address(tok),
                    a1,
                    uint64(0),
                    uid
                )
            )
        );
        vm.expectCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (a1, UAKinds.PURPOSE_AUDITOR_CONSENT, d, _pqAuth()))
        );
        _run(
            GovernanceRouterTypes.UA_ENROL_AUDITOR_UA,
            GovernanceRouter.mtxEnrolAuditorUA.selector,
            abi.encode(a1, uid),
            false
        );
        _run(
            GovernanceRouterTypes.UA_SET_GROUP_AUDITOR,
            GovernanceRouter.mtxSetGroupAuditor.selector,
            abi.encode(g, a1, uid),
            true
        );
        _run(
            GovernanceRouterTypes.UA_SET_UA_AUDITOR_GROUP,
            GovernanceRouter.mtxSetUaAuditorGroup.selector,
            abi.encode(bob, g, uid),
            true
        );
        (uint8 level, bytes32 a,) = tok.auditorOf(bob);
        assertEq(level, 1);
        assertEq(a, a1);
        _run(
            GovernanceRouterTypes.UA_SET_UA_AUDITOR,
            GovernanceRouter.mtxSetUaAuditor.selector,
            abi.encode(bob, a1, uid),
            true
        );
        (level,,) = tok.auditorOf(bob);
        assertEq(level, 2);
        _run(
            GovernanceRouterTypes.UA_DISABLE_AUDITOR,
            GovernanceRouter.mtxDisableAuditor.selector,
            abi.encode(a1, uid),
            false
        );
        (bool listed,) = tok.auditorListed(a1);
        assertFalse(listed);
        _run(
            GovernanceRouterTypes.UA_ENABLE_AUDITOR,
            GovernanceRouter.mtxEnableAuditor.selector,
            abi.encode(a1, uid),
            false
        );
        (listed,) = tok.auditorListed(a1);
        assertTrue(listed);
    }

    /// A relayer that changes a named field sends another struct than the signed one; each refusal leaves the lane unspent.
    function test_router_auditorList_refusals() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 g = bytes32(uint256(7));
        bytes32 th = GovernanceRouterTypes.UA_ENROL_AUDITOR_UA;
        bytes4 sel = GovernanceRouter.mtxEnrolAuditorUA.selector;
        _no(th, abi.encode(aud, uid), sel, abi.encode(a1, uid), false); // another auditor
        _no(th, abi.encode(a1, uid ^ g), sel, abi.encode(a1, uid), false); // another chain word
        _no(th, abi.encode(a1, uid ^ g), sel, abi.encode(a1, uid ^ g), false); // the token's own word check
        _run(th, sel, abi.encode(a1, uid), false);
        th = GovernanceRouterTypes.UA_SET_UA_AUDITOR;
        sel = GovernanceRouter.mtxSetUaAuditor.selector;
        _no(th, abi.encode(g, a1, uid), sel, abi.encode(uid, a1, uid), true); // another UA
        _no(th, abi.encode(g, a1, uid), sel, abi.encode(g, bytes32(0), uid), true); // another auditor
        _no(th, abi.encode(g, a1, uid), sel, abi.encode(g, a1, uid ^ g), true); // another chain word
        _no(GovernanceRouterTypes.UA_SET_GROUP_AUDITOR, abi.encode(g, a1, uid), sel, abi.encode(g, a1, uid), true); // another op
        _run(th, sel, abi.encode(g, a1, uid), true);
        th = GovernanceRouterTypes.UA_DISABLE_AUDITOR;
        sel = GovernanceRouter.mtxDisableAuditor.selector;
        _no(th, abi.encode(a1, uid), sel, abi.encode(g, uid), false);
        _run(th, sel, abi.encode(a1, uid), false);
    }
}

contract GovRouterAuditorZetherTest is ZetherFixture, RouterSig {
    GovernanceRouter internal router;
    OpenFactory internal f;
    bytes32 internal nId;
    uint256 internal constant XB = 0xB0D1E5;

    function setUp() public {
        _stack();
        _users();
        nId = nid(vm.addr(NKEY));
        router = new GovernanceRouter(ZUID, address(reg), address(0), false, EnvKit.nextCreate(2)); // G-3: names the factory built next
        f = new OpenFactory(nid(registrar));
        EnvKit.configure(f, ZUID, 0, address(router));
        Catalogue.release(
            f,
            IOpenFactory.TokenKind.NORMAL_ZETHER,
            1,
            zetherEnv(
                address(f),
                ZUID,
                address(reg),
                address(ver),
                address(burnVer),
                address(ZetherVerifierBase(address(ver)).innerProduct()),
                address(dis)
            ),
            type(NormalZetherToken).creationCode
        );
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER, true, EnvKit.uidOf(address(f)));
        IFactoryToken.TokenConfig memory c = _cfg(true, uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        tok = NormalZetherToken(f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "router-aud"));
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, nId, EnvKit.codeUidOf(address(tok)));
    }

    function _send(bytes memory key, uint32 epoch, bytes memory pop, bytes32 word, bytes memory signedKey)
        internal
        returns (bool ok, bytes memory ret)
    {
        MetaTxLib.UAEnvelope memory u = MetaTxLib.UAEnvelope(
            nId, LANE, router.mtxNonce(nId, LANE), block.timestamp + 300, 0, address(0xBEEF), 0, address(0xFEE)
        );
        bytes32 d = _digest(
            router,
            GovernanceRouterTypes.UA_SET_AUDITOR_KEY,
            u,
            address(tok),
            abi.encode(keccak256(signedKey), epoch, word)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NKEY, d);
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        vm.prank(address(0x4E1A));
        (ok, ret) = address(router)
            .call(abi.encodeCall(GovernanceRouter.mtxSetAuditorKey, (u, address(tok), key, epoch, pop, word, auth)));
    }

    /// The op applies (delay 0) with the new key's proof forwarded; a broken proof is the token's `AuditorConsentInvalid`; a
    /// struct over another key than sent a refused signature; another epoch `AuditorEpochMismatch`.
    function test_router_setAuditorKey() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes memory y = ZetherKeys.pub(XB, bls);
        bytes memory pop = _auditorPop(tok, XB, 1);
        bytes memory bad = bytes.concat(pop);
        bad[159] = bytes1(uint8(bad[159]) ^ 1);
        (bool ok, bytes memory ret) = _send(y, 1, bad, uid, y);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IZetherToken.AuditorConsentInvalid.selector));
        (ok,) = _send(y, 1, pop, uid, ZetherKeys.pub(X_AUD, bls));
        assertFalse(ok, "the struct names another key");
        (ok, ret) = _send(y, 2, pop, uid, y);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IConfidentialToken.AuditorEpochMismatch.selector, uint32(1), uint32(2)));
        (ok,) = _send(y, 1, pop, uid, y);
        assertTrue(ok, "applied");
        assertEq(tok.auditorKey(), y);
    }

    // ------------------------------------------------------------------ the auditor list (ABS-0005, ABS-0006)

    /// `sel` relayed for nothing with `args`, over a signature of the struct `th` and its `words` after `target`; `two`: an op of
    /// two words before the chain word.
    function _list(bytes32 th, bytes memory words, bytes4 sel, bytes memory args, bool two)
        internal
        returns (bool ok, bytes memory ret)
    {
        MetaTxLib.UAEnvelope memory u = MetaTxLib.UAEnvelope(
            nId, LANE, router.mtxNonce(nId, LANE), block.timestamp + 300, 0, address(0xBEEF), 0, address(0xFEE)
        );
        bytes memory cd = _listCall(sel, u, args, _signed(th, u, words), two);
        vm.prank(address(0x4E1A));
        (ok, ret) = address(router).call(cd);
    }

    function _signed(bytes32 th, MetaTxLib.UAEnvelope memory u, bytes memory words)
        internal
        view
        returns (IUARegistry.UASig memory auth)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NKEY, _digest(router, th, u, address(tok), words));
        auth.signature = abi.encodePacked(r, s, v);
    }

    function _listCall(
        bytes4 sel,
        MetaTxLib.UAEnvelope memory u,
        bytes memory args,
        IUARegistry.UASig memory auth,
        bool two
    ) internal view returns (bytes memory) {
        if (sel == GovernanceRouter.mtxEnrolAuditorKey.selector) {
            (bytes memory key, bytes memory pop, bytes32 word) = abi.decode(args, (bytes, bytes, bytes32));
            return abi.encodeWithSelector(sel, u, address(tok), key, pop, word, auth);
        }
        if (two) {
            (bytes32 x, bytes32 y, bytes32 word) = abi.decode(args, (bytes32, bytes32, bytes32));
            return abi.encodeWithSelector(sel, u, address(tok), x, y, word, auth);
        }
        (bytes32 a, bytes32 w) = abi.decode(args, (bytes32, bytes32));
        return abi.encodeWithSelector(sel, u, address(tok), a, w, auth);
    }

    /// Signed words and sent words are the same.
    function _run(bytes32 th, bytes4 sel, bytes memory args, bool two) internal {
        (bool ok, bytes memory ret) = _list(th, args, sel, args, two);
        assertTrue(ok, string(ret));
    }

    /// The six ops relayed by anyone for nothing: enrolled, assigned to a UA and a group, disabled, enabled again.
    function test_router_auditorList() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 g = bytes32(uint256(7));
        bytes32 x = _uaOfKey(XB);
        bytes32 bobId = _uaOfKey(0xB0B);
        bytes memory y = ZetherKeys.pub(XB, bls);
        bytes memory sent = abi.encode(y, _listPop(tok, XB), uid);
        (bool ok, bytes memory ret) = _list(
            GovernanceRouterTypes.UA_ENROL_AUDITOR_KEY,
            abi.encode(keccak256(y), uid),
            GovernanceRouter.mtxEnrolAuditorKey.selector,
            sent,
            false
        );
        assertTrue(ok, string(ret));
        _run(
            GovernanceRouterTypes.UA_SET_GROUP_AUDITOR,
            GovernanceRouter.mtxSetGroupAuditor.selector,
            abi.encode(g, x, uid),
            true
        );
        _run(
            GovernanceRouterTypes.UA_SET_UA_AUDITOR_GROUP,
            GovernanceRouter.mtxSetUaAuditorGroup.selector,
            abi.encode(bobId, g, uid),
            true
        );
        (uint8 level, bytes32 a) = tok.auditorOf(bobId);
        assertEq(level, 1);
        assertEq(a, x);
        _run(
            GovernanceRouterTypes.UA_SET_UA_AUDITOR,
            GovernanceRouter.mtxSetUaAuditor.selector,
            abi.encode(bobId, x, uid),
            true
        );
        (level,) = tok.auditorOf(bobId);
        assertEq(level, 2);
        _run(
            GovernanceRouterTypes.UA_DISABLE_AUDITOR,
            GovernanceRouter.mtxDisableAuditor.selector,
            abi.encode(x, uid),
            false
        );
        (bool listed,) = tok.auditorListed(x);
        assertFalse(listed);
        _run(
            GovernanceRouterTypes.UA_ENABLE_AUDITOR,
            GovernanceRouter.mtxEnableAuditor.selector,
            abi.encode(x, uid),
            false
        );
        (listed,) = tok.auditorListed(x);
        assertTrue(listed);
    }

    /// A relayer that changes a named field sends another struct than the signed one; each refusal leaves the lane unspent.
    function test_router_auditorList_refusals() public {
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        bytes32 x = _uaOfKey(XB);
        bytes32 g = bytes32(uint256(7));
        bytes memory y = ZetherKeys.pub(XB, bls);
        bytes32 th = GovernanceRouterTypes.UA_ENROL_AUDITOR_KEY;
        bytes4 sel = GovernanceRouter.mtxEnrolAuditorKey.selector;
        bytes memory sent = abi.encode(y, _listPop(tok, XB), uid);
        _no(th, abi.encode(keccak256("another key"), uid), sel, sent, false);
        _no(th, abi.encode(keccak256(y), uid ^ g), sel, sent, false);
        (bool ok, bytes memory ret) =
            _list(th, abi.encode(keccak256(y), uid), sel, abi.encode(y, _auditorPop(tok, XB, 1), uid), false);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IZetherToken.AuditorConsentInvalid.selector), "the consent as given");
        (ok,) = _list(th, abi.encode(keccak256(y), uid), sel, sent, false);
        assertTrue(ok, "the control");
        th = GovernanceRouterTypes.UA_SET_UA_AUDITOR;
        sel = GovernanceRouter.mtxSetUaAuditor.selector;
        _no(th, abi.encode(g, x, uid), sel, abi.encode(uid, x, uid), true); // another UA
        _no(th, abi.encode(g, x, uid), sel, abi.encode(g, bytes32(0), uid), true); // another auditor
        _no(th, abi.encode(g, x, uid), sel, abi.encode(g, x, uid ^ g), true); // another chain word
        _no(GovernanceRouterTypes.UA_SET_GROUP_AUDITOR, abi.encode(g, x, uid), sel, abi.encode(g, x, uid), true); // another op
        _run(th, sel, abi.encode(g, x, uid), true);
        th = GovernanceRouterTypes.UA_DISABLE_AUDITOR;
        sel = GovernanceRouter.mtxDisableAuditor.selector;
        _no(th, abi.encode(x, uid), sel, abi.encode(g, uid), false);
        _run(th, sel, abi.encode(x, uid), false);
    }

    function _no(bytes32 th, bytes memory words, bytes4 sel, bytes memory args, bool two) internal {
        uint256 n = router.mtxNonce(nId, LANE);
        (bool ok,) = _list(th, words, sel, args, two);
        assertFalse(ok, "refused");
        assertEq(router.mtxNonce(nId, LANE), n, "the lane");
    }
}
