// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {
    ZetherNamedBase,
    singleJson,
    multiJson,
    typedDigest,
    F_PAY,
    T_G1,
    T_LEG,
    T_MULTI,
    T_SINGLE
} from "./ZetherTyped.t.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";

/// ABS-0001 to ABS-0008, ABS-0011, ABS-0015 on the Zether transfers (ABS-0014, the Zether rows; the taxed payment's are in
/// `ZetherTax.t.sol`, the pool's in `pool/PoolAuditorLink.t.sol`, the router's in `GovRouterAuditor.t.sol`): the list, its
/// assignments, a payment's named auditor and flag at the landing, and the record. Each refusal has a control and changes one
/// thing. UNAUDITED.
contract ZetherAuditorListTest is ZetherNamedBase {
    uint8 internal constant BIT = 32;
    uint256 internal constant X_B = 0xB0D1E5;
    uint256 internal constant X_C = 0xC0D1E5;
    uint256 internal constant X_D = 0xD0D1E5;
    uint32 internal constant GROUP = 7;
    uint256 internal constant BAL = 1000;
    /// `ZetherLib.ZetherStorage`'s namespace; the slots of `test/v2/layout/namespaces.json`.
    uint256 internal constant NS = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
    uint256 internal constant META = 17;
    uint256 internal constant UA_AUDITORS = 21;
    uint256 internal constant UA_GROUPS = 22;
    uint256 internal constant GROUP_AUDITORS = 23;
    uint256 internal constant ENTRY_UA = 24;
    uint256 internal constant SHARED = 1 << 40;
    address internal holder = address(0xA0D);
    bytes32 internal uid;
    bytes32 internal a; // alice, bob, carol as words
    bytes32 internal b;
    bytes32 internal c;
    bytes32 internal uaA; // the shared auditor, then the listed ones
    bytes32 internal uaB;
    bytes32 internal uaC;
    bytes32 internal uaD;

    /// A token with an auditor, `alice` with `BAL` in `acc`; with `list`, bit 32 and its holder. The delay is `notice_`.
    function _go(uint64 notice_, bool list) internal {
        notice = notice_;
        _stack();
        vm.warp(block.timestamp + notice_); // the release is usable after the notice
        _users();
        IFactoryToken.TokenConfig memory cfg = _cfg(true, uint256(1) << 40);
        if (list) cfg.features |= uint256(1) << BIT;
        (cfg.admin, cfg.lockedFeatures) = (nid(address(this)), 0);
        tok = NormalZetherToken(factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(cfg), "list"));
        uid = EnvKit.codeUidOf(address(tok));
        if (list) IGovernance(address(tok)).grantRole(BIT, nid(holder), uid);
        (a, b, c) = (ZetherTypes.UA.unwrap(alice.ua), ZetherTypes.UA.unwrap(bob.ua), ZetherTypes.UA.unwrap(carol.ua));
        (uaA, uaB, uaC, uaD) = (_uaOfKey(X_AUD), _uaOfKey(X_B), _uaOfKey(X_C), _uaOfKey(X_D));
        _fund(tok, alice, BAL);
        tok.mtxRollOver(a, 1);
    }

    // ------------------------------------------------------------------ the setters, as `holder`

    function _enrol(uint256 x) internal {
        (bytes memory key, bytes memory pop) = (ZetherKeys.pub(x, bls), _listPop(tok, x));
        vm.prank(holder);
        tok.enrolAuditorKey(key, pop, uid);
    }

    function _enable(bytes32 auditor) internal {
        vm.prank(holder);
        tok.enableAuditor(auditor, uid);
    }

    function _disable(bytes32 auditor) internal {
        vm.prank(holder);
        tok.disableAuditor(auditor, uid);
    }

    function _own(bytes32 ua, bytes32 auditor) internal {
        vm.prank(holder);
        tok.setUaAuditor(ua, auditor, uid);
    }

    function _join(bytes32 ua, uint32 group) internal {
        vm.prank(holder);
        tok.setUaAuditorGroup(ua, group, uid);
    }

    function _groupIs(uint32 group, bytes32 auditor) internal {
        vm.prank(holder);
        tok.setGroupAuditor(group, auditor, uid);
    }

    function _share(uint256 x, uint32 epoch) internal {
        (bytes memory key, bytes memory pop) = (ZetherKeys.pub(x, bls), _auditorPop(tok, x, epoch));
        vm.prank(holder);
        tok.setAuditorKey(key, epoch, pop, uid);
    }

    function _notListed(bytes32 auditor) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, auditor);
    }

    function _notAssigned(bytes32 auditor, bytes32 resolved) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, auditor, resolved);
    }

    function _rejected() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IZetherToken.ProofRejected.selector);
    }

    // ------------------------------------------------------------------ payments of 10 units from `alice`

    /// To `bob`, for the auditor and the flag named last; `spent` already left `alice`'s `acc`.
    function _built(uint256 spent) internal view returns (Tx memory) {
        return _proveTransfer(tok, alice, bob, 10, BAL - spent, _none(), 0);
    }

    /// The payment's points without a proof, for a refusal that the statement view makes too.
    function _bare() internal view returns (Tx memory r) {
        r.payload = _payload(tok, alice, bob, 10, 0x5E, tok.accountState(alice.ua));
    }

    /// The payment with its proof for `x`'s auditor, made in a state where it is listed; that state is undone.
    function _ahead(uint256 x) internal returns (Tx memory r) {
        _nameAuditor(x, 0);
        uint256 snap = vm.snapshotState();
        _enrol(x);
        vm.warp(block.timestamp + notice);
        r = _built(0);
        vm.revertToState(snap);
    }

    function _pay(uint256 spent) internal returns (bytes32) {
        return _direct(tok, _built(spent), _none());
    }

    function _two(uint256 spent, ZetherTypes.TransferMode mode)
        internal
        view
        returns (IZetherToken.ZetherMulti memory t, bytes memory proof)
    {
        User[] memory to = new User[](2);
        (to[0], to[1]) = (bob, carol);
        uint256[] memory vs = new uint256[](2);
        (vs[0], vs[1]) = (4, 6);
        Tx memory x = _proveMulti(tok, alice, to, vs, BAL - spent, _none(), mode);
        return (_zMulti(x.payload, _none()), x.proof);
    }

    function _bareTwo() internal view returns (bytes memory) {
        User[] memory to = new User[](2);
        (to[0], to[1]) = (bob, carol);
        return _multiPayload(tok, alice, to, new uint256[](2), 0x5E, tok.accountState(alice.ua));
    }

    /// `r` for `auditorUA` under `check` is refused with `err`; the token writes no slot of its own before it.
    function _refused(Tx memory r, bytes32 auditorUA, uint8 check, bytes memory err) internal {
        IZetherToken.ZetherSingle memory t = _zSingle(r.payload, _none());
        vm.record();
        vm.expectRevert(err);
        tok.mtxConfidentialTransferSingle(t, auditorUA, check, r.proof);
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        assertEq(writes.length, 0, "no state written");
    }

    /// The checks before the proof pass: with no proof at all it is the proof that is refused.
    function _reachesProof(Tx memory r, bytes32 auditorUA, uint8 check) internal {
        _refused(Tx(r.payload, "", 0), auditorUA, check, _rejected());
    }

    function _slot(bytes32 key, uint256 field) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, NS + field));
    }

    function _word(bytes32 key, uint256 field) internal view returns (bytes32) {
        return vm.load(address(tok), _slot(key, field));
    }

    /// The entry's two words and what they answer.
    function _record(bytes32 ref, bytes32 uaWord, uint256 meta, uint256 keyOf) internal view {
        assertEq(_word(ref, ENTRY_UA), uaWord, "the UA word");
        assertEq(uint256(_word(ref, META)), meta, "the meta word");
        assertEq(tok.entryAuditorUA(ref), uaWord);
        (bool shared, uint8 check, uint32 epoch) = tok.entryAuditorMeta(ref);
        assertEq((shared ? SHARED : 0) | uint256(check) << 32 | epoch, meta, "the view");
        assertEq(tok.auditorKeyOf(ref), ZetherKeys.pub(keyOf, bls), "the entry's key");
    }

    // ------------------------------------------------------------------ flag 0 (ABS-0001; tests 1, 3, 12)

    /// The shared auditor, one that is nobody's, the sender's and the recipient's each land under flag 0 and are recorded.
    function test_flag0_everyListedAuditorLands() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _enrol(X_D);
        _own(a, uaC);
        _own(b, uaD);
        _record(_pay(0), 0, SHARED, X_AUD);
        _nameAuditor(X_B, 0);
        _record(_pay(10), uaB, 0, X_B);
        _nameAuditor(X_C, 0);
        _record(_pay(20), uaC, 0, X_C);
        _nameAuditor(X_D, 0);
        _record(_pay(30), uaD, 0, X_D);
        assertTrue(_holds(tok, bob, 40, false));
    }

    /// The same on both stored forms of the multi-recipient transfer.
    function test_flag0_multi_listedAuditorLands() public {
        _go(0, true);
        _enrol(X_B);
        _nameAuditor(X_B, 0);
        (IZetherToken.ZetherMulti memory t, bytes memory proof) = _two(0, ZetherTypes.TransferMode.BUNDLE);
        _record(tok.mtxConfidentialTransfer(t, uaB, 0, proof), uaB, 0, X_B);
        (t, proof) = _two(10, ZetherTypes.TransferMode.HASH);
        _record(tok.mtxConfidentialTransferCompact(t, uaB, 0, proof), uaB, 0, X_B);
    }

    /// Off the list: an auditor never enrolled, a party that is no auditor, 0, a disabled one; the control the same after
    /// `enableAuditor`.
    function test_unlisted_refused() public {
        _go(0, true);
        Tx memory r = _ahead(X_B);
        _refused(r, uaB, 0, _notListed(uaB));
        _refused(r, c, 0, _notListed(c));
        _refused(r, 0, 0, _notListed(0));
        _enrol(X_B);
        _disable(uaB);
        _refused(r, uaB, 0, _notListed(uaB));
        _enable(uaB);
        _direct(tok, r, _none());
    }

    /// Test 3: no assignment word is read under flag 0, so every assignment may change between the proof and the landing.
    function test_flag0_readsNoAssignment() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _own(a, uaB);
        _join(a, GROUP);
        _groupIs(GROUP, uaB);
        _nameAuditor(X_B, 0);
        Tx memory r = _built(0);
        _own(a, uaC);
        _groupIs(GROUP, uaC);
        _join(a, GROUP + 1);
        vm.record();
        _direct(tok, r, _none());
        assertFalse(_readsAssignment(), "an assignment read");
        _nameAuditor(X_C, 1);
        vm.record();
        _pay(10);
        assertTrue(_readsAssignment(), "the control: flag 1 reads one");
    }

    function _readsAssignment() internal returns (bool) {
        (bytes32[] memory reads,) = vm.accesses(address(tok));
        bytes32[5] memory s = [
            _slot(a, UA_AUDITORS),
            _slot(b, UA_AUDITORS),
            _slot(a, UA_GROUPS),
            _slot(b, UA_GROUPS),
            _slot(bytes32(uint256(GROUP)), GROUP_AUDITORS)
        ];
        for (uint256 i; i < reads.length; ++i) {
            for (uint256 j; j < 5; ++j) {
                if (reads[i] == s[j]) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ between the proof and the landing (tests 2, 6)

    /// The auditor disabled after the proof: refused, then the same bytes land once it is enabled again.
    function test_disabledBeforeTheLanding() public {
        _go(0, true);
        _enrol(X_B);
        _nameAuditor(X_B, 0);
        Tx memory r = _built(0);
        _disable(uaB);
        _refused(r, uaB, 0, _notListed(uaB));
        _enable(uaB);
        _direct(tok, r, _none());
        assertTrue(_holds(tok, bob, 10, false));
    }

    /// The shared auditor replaced after the proof: refused; rebuilt it lands, and the old bytes never do after it.
    function test_sharedReplacedBeforeTheLanding() public {
        _go(0, true);
        Tx memory old = _built(0);
        _share(X_B, 1);
        _refused(old, uaA, 0, _notListed(uaA));
        _nameAuditor(X_B, 0);
        _record(_pay(0), 0, SHARED | 1, X_B);
        IZetherToken.ZetherSingle memory t = _zSingle(old.payload, _none());
        _share(X_AUD, 2);
        vm.expectRevert(); // the counter it signed is spent, though its auditor is listed again
        tok.mtxConfidentialTransferSingle(t, uaA, 0, old.proof);
    }

    // ------------------------------------------------------------------ flags 1 and 2 (ABS-0015; test 4)

    /// The checked side's auditor lands at each level and every other listed one is refused; a disabled level is skipped.
    function _levels(bytes32 side, bytes32 other, uint8 check) internal {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _enrol(X_D);
        _own(other, uaD);
        // shared
        _nameAuditor(X_D, check);
        _refused(_built(0), uaD, check, _notAssigned(uaD, uaA));
        _nameAuditor(X_AUD, check);
        _record(_pay(0), 0, SHARED | uint256(check) << 32, X_AUD);
        // the group's
        _join(side, GROUP);
        _groupIs(GROUP, uaC);
        Tx memory shared = _built(10);
        _refused(shared, uaA, check, _notAssigned(uaA, uaC));
        _nameAuditor(X_C, check);
        _record(_pay(10), uaC, uint256(check) << 32, X_C);
        // its own
        Tx memory group = _built(20);
        _own(side, uaB);
        _refused(group, uaC, check, _notAssigned(uaC, uaB));
        _nameAuditor(X_B, check);
        Tx memory own = _built(20);
        _reachesProof(own, uaB, check);
        // its own disabled: off the list, and the resolution falls to the group's
        _disable(uaB);
        _refused(own, uaB, check, _notListed(uaB));
        _landed(group, uaC, check);
        // the group's disabled too: the shared one
        _nameAuditor(X_AUD, check);
        Tx memory last = _built(30);
        _refused(last, uaA, check, _notAssigned(uaA, uaC));
        _disable(uaC);
        _landed(last, uaA, check);
        assertTrue(_holds(tok, bob, 40, false));
    }

    function _landed(Tx memory r, bytes32 auditorUA, uint8 check) internal {
        tok.mtxConfidentialTransferSingle(_zSingle(r.payload, _none()), auditorUA, check, r.proof);
    }

    function test_flag1_senderAtEachLevel() public {
        _levels(_uaOfKey(0xA11CE), _uaOfKey(0xB0B), 1); // `ZetherFixture._users`
    }

    function test_flag2_recipientAtEachLevel() public {
        _levels(_uaOfKey(0xB0B), _uaOfKey(0xA11CE), 2);
    }

    /// Between the proof and the landing the group's auditor, then the group, change: refused, then rebuilt.
    function test_flag1_groupChanged() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _join(a, GROUP);
        _groupIs(GROUP, uaB);
        _nameAuditor(X_B, 1);
        Tx memory r = _built(0);
        _groupIs(GROUP, uaC);
        _refused(r, uaB, 1, _notAssigned(uaB, uaC));
        _groupIs(GROUP, uaB);
        _join(a, GROUP + 1);
        _refused(r, uaB, 1, _notAssigned(uaB, uaA));
        _join(a, GROUP);
        _landed(r, uaB, 1);
    }

    /// Flag 2 holds every leg's recipient: legs of two auditors are refused, legs of one land; flag 1 reads the sender alone.
    function test_multi_flag2_everyLeg() public {
        _go(0, true);
        _enrol(X_B);
        _own(b, uaB);
        _nameAuditor(X_B, 2);
        (IZetherToken.ZetherMulti memory t, bytes memory proof) = _two(0, ZetherTypes.TransferMode.BUNDLE);
        vm.expectRevert(_notAssigned(uaB, uaA));
        tok.mtxConfidentialTransfer(t, uaB, 2, proof);
        _own(c, uaB);
        _record(tok.mtxConfidentialTransfer(t, uaB, 2, proof), uaB, 2 << 32, X_B);
        _nameAuditor(X_B, 1);
        (t, proof) = _two(10, ZetherTypes.TransferMode.HASH);
        vm.expectRevert(_notAssigned(uaB, uaA));
        tok.mtxConfidentialTransferCompact(t, uaB, 1, proof);
        _own(a, uaB);
        _record(tok.mtxConfidentialTransferCompact(t, uaB, 1, proof), uaB, 1 << 32, X_B);
    }

    /// The mirror: the first leg's recipient is the one with another auditor.
    function test_multi_flag2_firstLeg() public {
        _go(0, true);
        _enrol(X_B);
        _own(c, uaB);
        _nameAuditor(X_B, 2);
        (IZetherToken.ZetherMulti memory t, bytes memory proof) = _two(0, ZetherTypes.TransferMode.BUNDLE);
        vm.expectRevert(_notAssigned(uaB, uaA));
        tok.mtxConfidentialTransfer(t, uaB, 2, proof);
        _own(b, uaB);
        _record(tok.mtxConfidentialTransfer(t, uaB, 2, proof), uaB, 2 << 32, X_B);
    }

    /// Relayed under flag 1, each form: the signed flag is the one the call runs with. The sender's auditor is another one:
    /// refused; assigned, the same bytes land and the entry records the flag.
    function test_relayed_flag1_single() public {
        _go(0, true);
        _enrol(X_B);
        _nameAuditor(X_B, 1);
        MetaTxLib.UAEnvelope memory e = _uaEnv(a, 0, 0);
        Tx memory x = _proveTransfer(tok, alice, bob, 10, BAL, _none(), _uaBindingOf(tok, e));
        IZetherToken.ZetherSingle memory t = _zSingle(x.payload, _none());
        IUARegistry.UASig memory sig = _paySig(
            "UAZetherTransferSingle",
            "ZetherSingle",
            string.concat(",", T_G1, ",", T_SINGLE),
            _msg(a, _payMsg(singleJson(t), uaB, 1, x.proof), e)
        );
        vm.expectRevert(_notAssigned(uaB, uaA));
        tok.mtxConfidentialTransferSingle(e, t, uaB, 1, x.proof, sig);
        _own(a, uaB);
        _record(tok.mtxConfidentialTransferSingle(e, t, uaB, 1, x.proof, sig), uaB, 1 << 32, X_B);
    }

    function test_relayed_flag1_multi() public {
        _relayedMulti("UAZetherTransfer", ZetherTypes.TransferMode.BUNDLE);
    }

    function test_relayed_flag1_compact() public {
        _relayedMulti("UAZetherTransferCompact", ZetherTypes.TransferMode.HASH);
    }

    function _relayedMulti(string memory primary, ZetherTypes.TransferMode mode) internal {
        _go(0, true);
        _enrol(X_B);
        _nameAuditor(X_B, 1);
        MetaTxLib.UAEnvelope memory e = _uaEnv(a, 0, 0);
        User[] memory to = new User[](2);
        (to[0], to[1]) = (bob, carol);
        uint256[] memory vs = new uint256[](2);
        (vs[0], vs[1]) = (4, 6);
        Tx memory x = _proveMulti(tok, alice, to, vs, BAL, _none(), mode, _uaBindingOf(tok, e));
        IZetherToken.ZetherMulti memory t = _zMulti(x.payload, _none());
        IUARegistry.UASig memory sig = _paySig(
            primary,
            "ZetherMulti",
            string.concat(",", T_G1, ",", T_LEG, ",", T_MULTI),
            _msg(a, _payMsg(multiJson(t), uaB, 1, x.proof), e)
        );
        vm.expectRevert(_notAssigned(uaB, uaA));
        _sendMulti(e, t, x.proof, sig, mode);
        _own(a, uaB);
        _record(_sendMulti(e, t, x.proof, sig, mode), uaB, 1 << 32, X_B);
    }

    function _sendMulti(
        MetaTxLib.UAEnvelope memory e,
        IZetherToken.ZetherMulti memory t,
        bytes memory proof,
        IUARegistry.UASig memory sig,
        ZetherTypes.TransferMode mode
    ) internal returns (bytes32) {
        if (mode == ZetherTypes.TransferMode.HASH) {
            return tok.mtxConfidentialTransferCompact(e, t, uaB, 1, proof, sig);
        }
        return tok.mtxConfidentialTransfer(e, t, uaB, 1, proof, sig);
    }

    function _paySig(string memory primary, string memory arg, string memory nested, string memory message)
        internal
        view
        returns (IUARegistry.UASig memory)
    {
        return _uaAuth(alice, typedDigest(address(tok), primary, _fields(true, arg, F_PAY), nested, message));
    }

    // ------------------------------------------------------------------ the bound fields (ABS-0011; test 5)

    /// A copied direct call with another flag or another auditor passes the token's checks and fails its proof.
    function test_direct_changedField_refused() public {
        _go(0, true);
        _enrol(X_B);
        Tx memory r = _built(0);
        _refused(r, uaA, 1, _rejected());
        _refused(r, uaA, 2, _rejected());
        _refused(r, uaB, 0, _rejected());
        _direct(tok, r, _none());
    }

    /// The direct statement's word 6 is ABS-0011's digest of the two fields, and 0 without the copy.
    function test_direct_bindingWord() public {
        _go(0, true);
        IZetherToken.ZetherSingle memory t = _zSingle(_built(0).payload, _none());
        bytes memory st = stm.transferStatementSingle(address(tok), t, uaA, 2, 0);
        assertEq(_zWord(st, 160), keccak256("ZTX_V1_DIRECT"));
        assertEq(_zWord(st, 192), keccak256(abi.encode(keccak256("SCAAS-ZETHER-AUDITOR-V1"), uaA, uint8(2))));
        audOut = true;
        t = _zSingle(_built(0).payload, _none());
        st = stm.transferStatementSingle(address(tok), t, 0, 0, 0);
        assertEq(_zWord(st, 160), keccak256("ZTX_V1_DIRECT"));
        assertEq(_zWord(st, 192), 0);
        bytes32 ref = _pay(0);
        _record(ref, 0, 0, X_AUD);
    }

    /// The statement views name only what the landing would take: an auditor not enrolled, one before its `eta` and a disabled
    /// one are refused; the control in force.
    function test_statementViews_unlisted_refused() public {
        _go(1 days, true);
        _nameAuditor(X_B, 0);
        IZetherToken.ZetherSingle memory t = _zSingle(_bare().payload, _none());
        IZetherToken.ZetherMulti memory m = _zMulti(_bareTwo(), _none());
        _viewsRefuse(t, m);
        _enrol(X_B);
        _viewsRefuse(t, m);
        vm.warp(block.timestamp + 1 days);
        stm.transferStatementSingle(address(tok), t, uaB, 0, 0);
        stm.transferStatement(address(tok), m, ZetherTypes.TransferMode.BUNDLE, uaB, 0, 0);
        _disable(uaB);
        _viewsRefuse(t, m);
    }

    function _viewsRefuse(IZetherToken.ZetherSingle memory t, IZetherToken.ZetherMulti memory m) internal {
        vm.expectRevert(_notListed(uaB));
        stm.transferStatementSingle(address(tok), t, uaB, 0, 0);
        vm.expectRevert(_notListed(uaB));
        stm.transferStatement(address(tok), m, ZetherTypes.TransferMode.BUNDLE, uaB, 0, 0);
    }

    /// Without the copy each field is refused when it is not 0; with it a flag above 2 is.
    function test_fields_outOfRange() public {
        _go(0, true);
        _enrol(X_B);
        Tx memory r = _built(0);
        bytes memory bad = abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3));
        _refused(r, uaA, 3, bad);
        audOut = true;
        r = _built(0);
        bytes memory off = abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector);
        _refused(r, uaA, 0, off);
        _refused(r, uaB, 0, off);
        _refused(r, 0, 1, off);
        _direct(tok, r, _none());
    }

    /// `FULL`: a copy without a named auditor is refused, as is no copy.
    function test_fullToken_namesOne() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        _go(0, true);
        Tx memory r = _built(0);
        _refused(r, 0, 0, _notListed(0));
        audOut = true;
        _refused(_bare(), 0, 0, abi.encodeWithSelector(IZetherToken.AuditorRequired.selector));
        audOut = false;
        _direct(tok, r, _none());
    }

    /// Test 7: each refusal answers before the proof is looked at, whatever the proof.
    function test_refusals_beforeTheProof() public {
        _go(0, true);
        _enrol(X_B);
        Tx memory r = _built(0);
        r.proof = "";
        _refused(r, uaC, 0, _notListed(uaC));
        _refused(r, uaB, 1, _notAssigned(uaB, uaA));
        _refused(r, uaA, 3, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
        _reachesProof(r, uaA, 1);
    }

    // ------------------------------------------------------------------ parties (test 8)

    /// A listed auditor as the sender, the recipient or a leg's recipient of the payment that names it.
    function test_namedAuditorAsParty_refused() public {
        _go(0, true);
        _enrol(alice.x);
        _enrol(bob.x);
        _enrol(carol.x);
        bytes memory err = abi.encodeWithSelector(IZetherToken.AuditorKeyAsParty.selector);
        _nameAuditor(alice.x, 0);
        _refused(_bare(), a, 0, err);
        _nameAuditor(bob.x, 0);
        _refused(_bare(), b, 0, err);
        _nameAuditor(carol.x, 0);
        IZetherToken.ZetherMulti memory t = _zMulti(_bareTwo(), _none());
        vm.expectRevert(err);
        tok.mtxConfidentialTransfer(t, c, 0, "");
        _record(_pay(0), c, 0, carol.x); // no party of this one
    }

    // ------------------------------------------------------------------ the list (ABS-0003, ABS-0006; test 9)

    /// Enrolment asks the auditor's own consent to this token's list on this chain.
    function test_enrol_refusals() public {
        _go(0, true);
        bytes memory key = ZetherKeys.pub(X_B, bls);
        bytes memory good = _listPop(tok, X_B);
        bytes memory bad = abi.encodeWithSelector(IZetherToken.AuditorConsentInvalid.selector);
        _enrolRefused(key, _listPop(tok, X_C), bad); // another key's
        _enrolRefused(key, _popOver(X_B, _listDigest(tok, uaC, address(tok), uid)), bad); // another UA's
        _enrolRefused(key, _popOver(X_B, _listDigest(tok, uaB, address(0xBAD), uid)), bad); // another token's
        _enrolRefused(key, _popOver(X_B, _listDigest(tok, uaB, address(tok), uid ^ bytes32(uint256(1)))), bad);
        _enrolRefused(key, _popOver(X_B, _listDigest(tok, uaB, address(tok), 1, uid)), bad); // a key version, 0 here
        uint256 chain = vm.getChainId();
        vm.chainId(chain + 1);
        bytes memory elsewhere = _listPop(tok, X_B);
        vm.chainId(chain);
        _enrolRefused(key, elsewhere, bad); // another chain id's
        _enrolRefused(key, _auditorPop(tok, X_B, 0), bad); // the shared line's, its epoch 0 as the key version
        _enrolRefused(key, "", bad);
        bytes memory inv = abi.encodeWithSelector(IZetherToken.AuditorKeyInvalid.selector);
        _enrolRefused(ver.identity(), good, inv);
        _enrolRefused(bytes.concat(key, hex"00"), good, inv);
        _enrolRefused("", good, inv);
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorEnrolled(uaB, uint64(block.timestamp));
        _enrol(X_B);
        _enrolRefused(key, good, abi.encodeWithSelector(IConfidentialToken.AuditorAlreadyListed.selector, uaB));
        (bool on,, bytes memory stored) = tok.listedAuditor(uaB);
        assertTrue(on);
        assertEq(stored, key);
        (bool listed, bool shared) = tok.auditorListed(uaB);
        assertTrue(listed && !shared);
    }

    function _enrolRefused(bytes memory key, bytes memory pop, bytes memory err) internal {
        vm.prank(holder);
        vm.expectRevert(err);
        tok.enrolAuditorKey(key, pop, uid);
    }

    /// The delay: before `eta` an entry is neither named nor assigned nor resolved; a waiting entry is disabled at once; an
    /// enabled-again one waits again with its key; a new consent also brings it back.
    function test_delay_enrolAndEnable() public {
        _go(1 days, true);
        Tx memory r = _ahead(X_B);
        uint64 eta = uint64(block.timestamp) + 1 days;
        _enrol(X_B);
        (bool on, uint64 at,) = tok.listedAuditor(uaB);
        assertTrue(on);
        assertEq(at, eta);
        vm.warp(eta - 1);
        _refused(r, uaB, 0, _notListed(uaB));
        vm.startPrank(holder);
        vm.expectRevert(_notListed(uaB));
        tok.setUaAuditor(a, uaB, uid);
        vm.expectRevert(_notListed(uaB));
        tok.setGroupAuditor(GROUP, uaB, uid);
        vm.stopPrank();
        vm.warp(eta);
        _own(a, uaB);
        _reachesProof(r, uaB, 1);
        _disable(uaB);
        _refused(r, uaB, 0, _notListed(uaB));
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorEnabled(uaB, eta + 1 days);
        _enable(uaB);
        _refused(r, uaB, 0, _notListed(uaB));
        _disable(uaB); // while it waits
        vm.warp(eta + 1 days);
        _refused(r, uaB, 0, _notListed(uaB));
        _enrol(X_B); // a new consent
        vm.warp(eta + 2 days);
        _direct(tok, r, _none());
    }

    /// An unknown auditor is neither enabled nor disabled; nor an entry in the state it is in already.
    function test_enableDisable_refusals() public {
        _go(0, true);
        vm.startPrank(holder);
        vm.expectRevert(_notListed(uaB));
        tok.enableAuditor(uaB, uid);
        vm.expectRevert(_notListed(uaB));
        tok.disableAuditor(uaB, uid);
        vm.expectRevert(_notListed(uaA));
        tok.disableAuditor(uaA, uid); // the shared auditor has no entry
        vm.stopPrank();
        _enrol(X_B);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialToken.AuditorAlreadyListed.selector, uaB));
        tok.enableAuditor(uaB, uid);
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorDisabled(uaB);
        _disable(uaB);
        vm.prank(holder);
        vm.expectRevert(_notListed(uaB));
        tok.disableAuditor(uaB, uid);
    }

    /// The shared line and the list: a replaced shared auditor is off the list, or on it by its entry; disabling the entry of
    /// the shared auditor leaves it listed; both at once is recorded as shared.
    function test_sharedAndListed() public {
        _go(0, true);
        _enrol(X_B);
        _share(X_B, 1);
        (bool listed, bool shared) = tok.auditorListed(uaA);
        assertFalse(listed || shared, "replaced, no entry");
        (listed, shared) = tok.auditorListed(uaB);
        assertTrue(listed && shared);
        _nameAuditor(X_B, 0);
        _record(_pay(0), 0, SHARED | 1, X_B);
        _disable(uaB);
        (listed, shared) = tok.auditorListed(uaB);
        assertTrue(listed && shared, "still the shared one");
        _reachesProof(_built(10), uaB, 0);
        _enable(uaB);
        _share(X_AUD, 2);
        (listed, shared) = tok.auditorListed(uaB);
        assertTrue(listed && !shared, "by its entry");
        _record(_pay(10), uaB, 0, X_B);
    }

    // ------------------------------------------------------------------ the assignments (ABS-0002, ABS-0004; test 11)

    function test_auditorOf_order() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _of(0, uaA);
        _join(a, GROUP);
        _of(0, uaA); // a group with no auditor
        vm.expectEmit(address(tok));
        emit IConfidentialToken.GroupAuditorSet(GROUP, uaC);
        _groupIs(GROUP, uaC);
        _of(1, uaC);
        vm.expectEmit(address(tok));
        emit IConfidentialToken.UaAuditorSet(a, uaB);
        _own(a, uaB);
        _of(2, uaB);
        (bytes32 own, uint32 group) = tok.uaAuditorState(a);
        assertEq(own, uaB);
        assertEq(group, GROUP);
        assertEq(tok.groupAuditor(GROUP), uaC);
        _disable(uaB);
        _of(1, uaC);
        _disable(uaC);
        _of(0, uaA);
        _enable(uaC);
        _of(1, uaC);
        _enable(uaB);
        _of(2, uaB);
        _own(a, 0);
        _of(1, uaC);
        _groupIs(GROUP, 0);
        _of(0, uaA);
    }

    function _of(uint8 level, bytes32 auditor) internal view {
        (uint8 l, bytes32 x) = tok.auditorOf(a);
        assertEq(l, level, "level");
        assertEq(x, auditor, "auditor");
    }

    /// An assignment names an entry enabled now, never the shared auditor without one, never the UA itself, never group 0.
    function test_assign_refusals() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(alice.x);
        vm.startPrank(holder);
        vm.expectRevert(_notListed(uaA));
        tok.setUaAuditor(a, uaA, uid);
        vm.expectRevert(_notListed(uaC));
        tok.setGroupAuditor(GROUP, uaC, uid);
        vm.expectRevert(IZetherToken.AuditorKeyAsParty.selector);
        tok.setUaAuditor(a, a, uid);
        vm.expectRevert(IConfidentialToken.AuditorGroupZero.selector);
        tok.setGroupAuditor(0, uaB, uid);
        tok.setUaAuditor(b, a, uid); // the control: another UA's auditor
        tok.setUaAuditorGroup(a, 0, uid);
        vm.stopPrank();
        assertEq(uint256(_word(a, UA_GROUPS)), 0);
        assertEq(_word(b, UA_AUDITORS), a);
    }

    // ------------------------------------------------------------------ authority (ABS-0005; test 10)

    /// The six setters: `MissingRole` for a stranger, `ChainUidMismatch` for another chain's word.
    function test_authority_everySetter() public {
        _go(0, true);
        _enrol(X_C);
        bytes32 other = uid ^ bytes32(uint256(1));
        bytes[6] memory good = _calls(uid);
        bytes[6] memory bad = _calls(other);
        bytes memory missing = abi.encodeWithSelector(IGovernance.MissingRole.selector, BIT, nid(address(0x5757)));
        bytes memory word = abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, other);
        for (uint256 i; i < 6; ++i) {
            _raw(address(0x5757), good[i], missing);
            _raw(holder, bad[i], word);
            _raw(holder, good[i], "");
        }
    }

    function _calls(bytes32 w) internal view returns (bytes[6] memory d) {
        d[0] = abi.encodeCall(tok.enrolAuditorKey, (ZetherKeys.pub(X_B, bls), _listPop(tok, X_B), w));
        d[1] = abi.encodeCall(tok.setUaAuditor, (a, uaB, w));
        d[2] = abi.encodeCall(tok.setGroupAuditor, (GROUP, uaB, w));
        d[3] = abi.encodeCall(tok.setUaAuditorGroup, (a, GROUP, w));
        d[4] = abi.encodeCall(tok.disableAuditor, (uaB, w));
        d[5] = abi.encodeCall(tok.enableAuditor, (uaB, w));
    }

    function _raw(address who, bytes memory data, bytes memory err) internal {
        vm.prank(who);
        (bool ok, bytes memory ret) = address(tok).call(data);
        assertEq(ok, err.length == 0, "outcome");
        assertEq(ret, err, "the named refusal");
    }

    /// `ZetherAuditorLib._holder` reads `msg.sender` where the token reads `_msgSender()`: equal while no setter of bit 32 runs
    /// as a self-call. No setter is on the token's allow-list, though its holder signs; the token itself holds no role.
    function test_authority_noSetterByRelay() public {
        _go(0, true);
        IGovernance(address(tok)).grantRole(BIT, a, uid); // alice's UA, which can sign an envelope
        _enrol(X_C);
        bytes[6] memory six = _calls(uid);
        bytes[7] memory d;
        for (uint256 i; i < 6; ++i) {
            d[i] = six[i];
        }
        d[6] = abi.encodeCall(tok.setAuditorKey, (ZetherKeys.pub(X_B, bls), 1, _auditorPop(tok, X_B, 1), uid));
        for (uint256 i; i < 7; ++i) {
            MetaTxLib.UAMetaTransaction memory m;
            (m.from, m.data, m.validUntil) = (a, d[i], block.timestamp + 300);
            IUARegistry.UASig memory sig = _uaAuth(alice, tok.mtxDigest(m));
            vm.expectRevert(abi.encodeWithSelector(IUALedger.MetaTxUnknownOp.selector, bytes4(d[i])));
            tok.mtxExecute(m, sig);
            _raw(address(tok), d[i], abi.encodeWithSelector(IGovernance.MissingRole.selector, BIT, nid(address(tok))));
        }
    }

    /// Each call is one use of a limited grant.
    function test_authority_useExhausted() public {
        _go(0, true);
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        holder = address(0xA0E);
        IGovernance(address(tok)).setGrant(BIT, nid(holder), g, uid);
        _enrol(X_B);
        _raw(
            holder,
            abi.encodeCall(tok.disableAuditor, (uaB, uid)),
            abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5))
        );
    }

    /// The feature disabled: every setter refused, the list and the assignments stay, a payment under them lands.
    function test_featureDisabled_listStays() public {
        _go(0, true);
        _enrol(X_B);
        _own(a, uaB);
        IGovernance(address(tok)).disableFeature(BIT, uid);
        bytes[6] memory d = _calls(uid);
        for (uint256 i; i < 6; ++i) {
            _raw(holder, d[i], abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, BIT));
        }
        _of(2, uaB);
        _nameAuditor(X_B, 1);
        _record(_pay(0), uaB, 1 << 32, X_B);
    }

    // ------------------------------------------------------------------ the record (ABS-0008; test 12)

    /// A token created without bit 32 writes today's word only: nothing at epoch 0 and flag 0, the flag alone else.
    function test_record_withoutBit32() public {
        _go(0, false);
        vm.record();
        bytes32 ref = _pay(0);
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        for (uint256 i; i < writes.length; ++i) {
            assertTrue(writes[i] != _slot(ref, META) && writes[i] != _slot(ref, ENTRY_UA), "a record word written");
        }
        _record(ref, 0, 0, X_AUD);
        audCheck = 2;
        _record(_pay(10), 0, 2 << 32, X_AUD);
        _nameAuditor(X_B, 0);
        _refused(_bare(), uaB, 0, _notListed(uaB));
    }

    /// Each entry answers its own auditor, flag and epoch after a disable, a new assignment and a shared replacement.
    function test_record_unmovedByLaterChanges() public {
        _go(0, true);
        _enrol(X_B);
        _enrol(X_C);
        _own(a, uaB);
        bytes32 r0 = _pay(0);
        _nameAuditor(X_B, 1);
        bytes32 r1 = _pay(10);
        _disable(uaB);
        _own(a, uaC);
        _share(X_D, 1);
        _record(r0, 0, SHARED, X_AUD);
        _record(r1, uaB, 1 << 32, X_B);
        _nameAuditor(X_D, 2);
        _record(_pay(20), 0, SHARED | 2 << 32 | 1, X_D);
    }
}
