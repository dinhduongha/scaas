// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {PqzOffchainBase} from "./helpers/PqzOffchainBase.sol";
import {PqzPackedRef} from "./helpers/PqzPackedRef.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {UACall} from "../ua/UACall.sol";

/// ABS-0001 to ABS-0008, ABS-0010, ABS-0015 on the PQZ transfers (ABS-0014, the PQZ rows; the taxed payment's are in
/// `PqzTax.t.sol`, the pool's in `pool/PqzPoolAuditorLink.t.sol`, the router's in `GovRouterAuditor.t.sol`, the envelope's in
/// `PqzTyped.t.sol`): the list, its assignments, a payment's named auditor, key version and flag at the landing, and the record.
/// Each refusal has a control and changes one thing. The proofs are mocked (the fixture). UNAUDITED.
contract PqzAuditorListTest is PqzOffchainBase {
    uint8 internal constant BIT = 32;
    uint32 internal constant GROUP = 7;
    bytes internal constant PROOF = hex"c0de";
    bytes32 internal constant LIST_CONSENT =
        keccak256("AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)");
    bytes32 internal constant SHARED_CONSENT =
        keccak256("AuditorConsent(address token,bytes32 auditor,uint32 epoch,bytes32 chainUid)");
    /// `PqzCore.PqzStorage`'s namespace; the slots of `test/v2/layout/namespaces.json`.
    uint256 internal constant NS = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
    uint256 internal constant META = 26;
    uint256 internal constant KEY_OWNER = 30;
    uint256 internal constant UA_AUDITORS = 31;
    uint256 internal constant UA_GROUPS = 32;
    uint256 internal constant GROUP_AUDITORS = 33;
    uint256 internal constant ENTRY_UA = 34;
    uint256 internal constant SHARED = 1 << 40;
    address internal holder = address(0xA0D);
    bytes32 internal uid;
    bytes32 internal a1; // the auditors to list
    bytes32 internal a2;
    bytes32 internal a3;
    uint256 internal seed = 1000; // of the next payment's ciphertext

    function setUp() public {}

    /// A token with an auditor, `alice` with an entry; with `list`, bit 32 and its holder. The delay is `notice_`.
    function _go(uint64 notice_, bool list) internal {
        notice = notice_;
        _stack();
        _mockOp(7, 1);
        vm.warp(block.timestamp + notice_); // the release is usable after the notice
        _auditors();
        bit32 = list;
        tok = _newToken("list");
        _after();
        _fund(tok, alice, 100);
        _roll(tok, alice, 1);
    }

    function _auditors() internal {
        (a1, a2, a3) = (_pqzUA(_pk(41), 11), _pqzUA(_pk(42), 12), _pqzUA(_pk(43), 13));
    }

    bool internal bit32;

    function _after() internal {
        uid = EnvKit.codeUidOf(address(tok));
        if (bit32) IGovernance(address(tok)).grantRole(BIT, nid(holder), uid);
    }

    function _cfg(uint256 maxShielded) internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = super._cfg(maxShielded);
        if (bit32) c.features |= uint256(1) << BIT;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
    }

    // ------------------------------------------------------------------ the setters, as `holder`

    function _enrol(bytes32 a) internal {
        vm.prank(holder);
        tok.enrolAuditorUA(a, _pqAuth(), uid);
    }

    function _enable(bytes32 a) internal {
        vm.prank(holder);
        tok.enableAuditor(a, uid);
    }

    function _disable(bytes32 a) internal {
        vm.prank(holder);
        tok.disableAuditor(a, uid);
    }

    function _own(bytes32 ua, bytes32 a) internal {
        vm.prank(holder);
        tok.setUaAuditor(ua, a, uid);
    }

    function _join(bytes32 ua, uint32 group) internal {
        vm.prank(holder);
        tok.setUaAuditorGroup(ua, group, uid);
    }

    function _groupIs(uint32 group, bytes32 a) internal {
        vm.prank(holder);
        tok.setGroupAuditor(group, a, uid);
    }

    function _share(bytes32 a, uint32 epoch) internal {
        vm.prank(holder);
        tok.setAuditorUA(a, epoch, _pqAuth(), uid);
    }

    /// `ua`'s registry key at version `v`, proven, so current.
    function _rotate(bytes32 ua, uint64 v, bytes memory pk) internal {
        bytes memory pop = abi.encodePacked("pqzver", ua, v);
        reg.setPqzKey(ua, v, pk, keccak256(pop), UACall.sig(new bytes(ML65_SIG)));
        reg.storePqzPop(ua, v, pop);
    }

    // ------------------------------------------------------------------ the refusals

    function _notListed(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, a);
    }

    function _notAssigned(bytes32 a, bytes32 resolved) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, a, resolved);
    }

    function _moved(bytes32 a, uint64 signed, uint64 current) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.AuditorKeyMoved.selector, a, signed, current);
    }

    function _unregistered(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.AccountNotRegistered.selector, a);
    }

    function _reused(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.KeyReused.selector, a);
    }

    function _asParty(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.AuditorAsParty.selector, a);
    }

    bytes internal constant REJECTED = abi.encodePacked(IPqzToken.ProofRejected.selector);

    // ------------------------------------------------------------------ payments of `alice`

    /// A payment to `bob` with the copies on.
    function _built() internal returns (IPqzToken.PqzTransferArgs memory) {
        return _ts(_payloadFor(tok, alice, bob, 0, _out(++seed, true)));
    }

    function _land(IPqzToken.PqzTransferArgs memory t, bytes32 a, uint64 v, uint8 check) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingle(t, a, v, check, PROOF, _pqAuth(), "", noVerdict());
    }

    function _pay(bytes32 a, uint64 v, uint8 check) internal returns (bytes32) {
        return _land(_built(), a, v, check);
    }

    /// To `bob` and `carol`.
    function _two() internal returns (IPqzToken.PqzMultiArgs memory) {
        return _multiOf("");
    }

    function _multiOf(bytes memory memo) internal returns (IPqzToken.PqzMultiArgs memory) {
        bytes32[] memory rec = new bytes32[](2);
        (rec[0], rec[1]) = (bob, carol);
        return
            _ms(
                _mpayload(
                    tok.pqzAccount(alice, 0).pendingCount, 0, alice, 0, rec, _blob(++seed, _outLen(2, true)), memo
                )
            );
    }

    function _landTwo(IPqzToken.PqzMultiArgs memory t, bytes32 a, uint8 check) internal returns (bytes32) {
        return tok.mtxConfidentialTransfer(t, a, 0, check, PROOF, _pqAuth(), "", noVerdict());
    }

    /// `t` is refused with `err`; the token writes no slot of its own before it.
    function _refused(IPqzToken.PqzTransferArgs memory t, bytes32 a, uint64 v, uint8 check, bytes memory err) internal {
        vm.record();
        vm.expectRevert(err);
        tok.mtxConfidentialTransferSingle(t, a, v, check, PROOF, _pqAuth(), "", noVerdict());
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        assertEq(writes.length, 0, "no state written");
    }

    /// The checks before the proof pass: it is the proof that is refused.
    function _reachesProof(IPqzToken.PqzTransferArgs memory t, bytes32 a, uint64 v, uint8 check) internal {
        _mockOp(1, 0);
        _refused(t, a, v, check, REJECTED);
        _mockOp(1, 1);
    }

    function _slot(bytes32 key, uint256 field) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, NS + field));
    }

    function _word(bytes32 key, uint256 field) internal view returns (bytes32) {
        return vm.load(address(tok), _slot(key, field));
    }

    /// The entry's two words, what they answer, and the key its `AUDITOR` disclosure statement names.
    function _record(bytes32 ref, bytes32 uaWord, uint256 meta, bytes32 auditor, bytes memory key) internal view {
        _recordAt(ref, uaWord, meta, auditor, 0, key);
    }

    /// The same under the auditor's key version `v` (which the entry's tail records: `PqzOwnTag.test_kv_auditorRotated`).
    function _recordAt(bytes32 ref, bytes32 uaWord, uint256 meta, bytes32 auditor, uint64 v, bytes memory key)
        internal
        view
    {
        assertEq(_word(ref, ENTRY_UA), uaWord, "the UA word");
        assertEq(uint256(_word(ref, META)), meta, "the meta word");
        assertEq(tok.entryAuditorUA(ref), uaWord);
        (bool shared, uint8 check, uint32 epoch) = tok.entryAuditorMeta(ref);
        assertEq((shared ? SHARED : 0) | uint256(check) << 32 | epoch, meta, "the view");
        assertEq(tok.auditorUAOf(ref), auditor, "the entry's auditor");
        assertEq(_cut(tok.disclosureStatement(ref, 0, 7, 2, v), 288, PqzCt.PK), key, "the entry's key");
    }

    function _audKey() internal view returns (bytes memory) {
        return _cut(txStmt, 640 + 2 * PqzCt.PK, PqzCt.PK);
    }

    // ------------------------------------------------------------------ flag 0 (ABS-0001; tests 1, 3, 12)

    /// The shared auditor, one that is nobody's, the sender's and the recipient's each land under flag 0 and are recorded.
    function test_flag0_everyListedAuditorLands() public {
        _go(0, true);
        _enrol(a1);
        _enrol(a2);
        _enrol(a3);
        _own(alice, a2);
        _own(bob, a3);
        _record(_pay(aud, 0, 0), 0, SHARED, aud, _audKey());
        _record(_pay(a1, 0, 0), a1, 0, a1, _pk(41));
        _record(_pay(a2, 0, 0), a2, 0, a2, _pk(42));
        _record(_pay(a3, 0, 0), a3, 0, a3, _pk(43));
    }

    /// The same on both stored forms of the multi-recipient transfer; the statement names the auditor's key.
    function test_flag0_multi_listedAuditorLands() public {
        _go(0, true);
        _enrol(a1);
        IPqzToken.PqzMultiArgs memory t = _two();
        bytes memory st = tok.transferStatement(t, a1, 0, 0, 0);
        vm.expectCall(PQZ, abi.encodePacked(uint8(7), uint32(st.length), st, PROOF));
        _record(_landTwo(t, a1, 0), a1, 0, a1, _pk(41));
        t = _multiOf(_multiMemo());
        bytes32 ref = tok.mtxConfidentialTransferCompact(t, a1, 0, 0, PROOF, _pqAuth(), "", noVerdict());
        assertEq(_word(ref, ENTRY_UA), a1);
    }

    /// The memo of two legs on the stored-hash form: the payload's salt first.
    function _multiMemo() internal view returns (bytes memory) {
        return bytes.concat(salt, _slice(_blob(0x3e30, 128), 0, 2 + 40 * 2));
    }

    /// Off the list: an auditor never enrolled, a UA that is no auditor, 0, a disabled one; the control the same after
    /// `enableAuditor`.
    function test_unlisted_refused() public {
        _go(0, true);
        IPqzToken.PqzTransferArgs memory t = _built();
        _refused(t, a1, 0, 0, _notListed(a1));
        _refused(t, carol, 0, 0, _notListed(carol));
        _refused(t, 0, 0, 0, _notListed(0));
        _enrol(a1);
        _disable(a1);
        _refused(t, a1, 0, 0, _notListed(a1));
        _enable(a1);
        _land(t, a1, 0, 0);
    }

    /// Test 3: no assignment word is read under flag 0, so every assignment may change between signing and landing.
    function test_flag0_readsNoAssignment() public {
        _go(0, true);
        _enrol(a1);
        _enrol(a2);
        _own(alice, a1);
        _join(alice, GROUP);
        _groupIs(GROUP, a1);
        IPqzToken.PqzTransferArgs memory t = _built();
        _own(alice, a2);
        _groupIs(GROUP, a2);
        _join(alice, GROUP + 1);
        vm.record();
        _land(t, a1, 0, 0);
        assertFalse(_readsAssignment(), "an assignment read");
        t = _built();
        vm.record();
        _land(t, a2, 0, 1);
        assertTrue(_readsAssignment(), "the control: flag 1 reads one");
    }

    function _readsAssignment() internal returns (bool) {
        (bytes32[] memory reads,) = vm.accesses(address(tok));
        bytes32[5] memory s = [
            _slot(alice, UA_AUDITORS),
            _slot(bob, UA_AUDITORS),
            _slot(alice, UA_GROUPS),
            _slot(bob, UA_GROUPS),
            _slot(bytes32(uint256(GROUP)), GROUP_AUDITORS)
        ];
        for (uint256 i; i < reads.length; ++i) {
            for (uint256 j; j < 5; ++j) {
                if (reads[i] == s[j]) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ between signing and landing (tests 2, 6)

    /// The auditor disabled after signing: refused, then the same bytes land once it is enabled again.
    function test_disabledBeforeTheLanding() public {
        _go(0, true);
        _enrol(a1);
        IPqzToken.PqzTransferArgs memory t = _built();
        _disable(a1);
        _refused(t, a1, 0, 0, _notListed(a1));
        _enable(a1);
        _land(t, a1, 0, 0);
    }

    /// The shared auditor replaced after signing: refused; rebuilt it lands, and the old bytes never do after it, though
    /// their auditor is listed again (the proof is over the counter of its statement).
    function test_sharedReplacedBeforeTheLanding() public {
        _go(0, true);
        IPqzToken.PqzTransferArgs memory old = _built();
        bytes memory st = tok.transferSingleStatement(old, aud, 0, 0, 0);
        _share(a1, 1);
        _refused(old, aud, 0, 0, _notListed(aud));
        _record(_pay(a1, 0, 0), 0, SHARED | 1, a1, _pk(41));
        _share(aud, 2);
        _mockOp(1, 0);
        vm.mockCall(PQZ, abi.encodePacked(uint8(1), uint32(st.length), st, PROOF), abi.encode(uint256(1)));
        _refused(old, aud, 0, 0, REJECTED);
    }

    /// The auditor's key rotated after signing, a listed one's and the shared one's: `AuditorKeyMoved`, for good; rebuilt at
    /// the new version it lands under the new key and the older entry keeps the older one.
    function test_keyRotatedBeforeTheLanding() public {
        _go(0, true);
        _enrol(a1);
        bytes32 r0 = _pay(a1, 0, 0);
        IPqzToken.PqzTransferArgs memory t = _built();
        _rotate(a1, 1, _pk(51));
        _refused(t, a1, 0, 0, _moved(a1, 0, 1));
        _refused(t, a1, 2, 0, _moved(a1, 2, 1));
        _recordAt(_land(t, a1, 1, 0), a1, 0, a1, 1, _pk(51));
        _record(r0, a1, 0, a1, _pk(41));
        t = _built();
        _rotate(aud, 1, _pk(52));
        _refused(t, aud, 0, 0, _moved(aud, 0, 1));
        _recordAt(_land(t, aud, 1, 0), 0, SHARED, aud, 1, _pk(52));
    }

    /// The key gone unusable is refused by its UA; the control is the same payment with the key back.
    function test_keyUnusable_refused() public {
        _go(0, true);
        _enrol(a1);
        (address ptr, bytes32 h,) = reg.pqzKeyAt(a1, 0);
        IPqzToken.PqzTransferArgs memory t = _built();
        _keyIs(a1, 0, address(0), 0);
        _refused(t, a1, 0, 0, _unregistered(a1));
        _keyIs(a1, 0, ptr, h);
        _land(t, a1, 0, 0);
    }

    // ------------------------------------------------------------------ flags 1 and 2 (ABS-0015; test 4)

    /// The checked side's auditor lands at each level and every other listed one is refused; a disabled level is skipped.
    function _levels(bool sender) internal {
        _go(0, true);
        (bytes32 side, bytes32 other) = sender ? (alice, bob) : (bob, alice);
        uint8 check = sender ? 1 : 2;
        _enrol(a1);
        _enrol(a2);
        _enrol(a3);
        _own(other, a3);
        // shared
        _refused(_built(), a3, 0, check, _notAssigned(a3, aud));
        _record(_pay(aud, 0, check), 0, SHARED | uint256(check) << 32, aud, _audKey());
        // the group's
        _join(side, GROUP);
        _groupIs(GROUP, a2);
        _refused(_built(), aud, 0, check, _notAssigned(aud, a2));
        _record(_pay(a2, 0, check), a2, uint256(check) << 32, a2, _pk(42));
        // its own
        _own(side, a1);
        _refused(_built(), a2, 0, check, _notAssigned(a2, a1));
        IPqzToken.PqzTransferArgs memory own = _built();
        _reachesProof(own, a1, 0, check);
        // its own disabled: off the list, and the resolution falls to the group's
        _disable(a1);
        _refused(own, a1, 0, check, _notListed(a1));
        _record(_land(own, a2, 0, check), a2, uint256(check) << 32, a2, _pk(42));
        // the group's disabled too: the shared one
        IPqzToken.PqzTransferArgs memory last = _built();
        _refused(last, aud, 0, check, _notAssigned(aud, a2));
        _disable(a2);
        _refused(last, a2, 0, check, _notListed(a2));
        _land(last, aud, 0, check);
    }

    function test_flag1_senderAtEachLevel() public {
        _levels(true);
    }

    function test_flag2_recipientAtEachLevel() public {
        _levels(false);
    }

    /// Between signing and landing the group's auditor, then the group, then the UA's own change: refused, then as signed.
    function test_flag1_assignmentChanged() public {
        _go(0, true);
        _enrol(a1);
        _enrol(a2);
        _join(alice, GROUP);
        _groupIs(GROUP, a1);
        IPqzToken.PqzTransferArgs memory t = _built();
        _groupIs(GROUP, a2);
        _refused(t, a1, 0, 1, _notAssigned(a1, a2));
        _groupIs(GROUP, a1);
        _join(alice, GROUP + 1);
        _refused(t, a1, 0, 1, _notAssigned(a1, aud));
        _join(alice, GROUP);
        _own(alice, a2);
        _refused(t, a1, 0, 1, _notAssigned(a1, a2));
        _own(alice, 0);
        _land(t, a1, 0, 1);
    }

    /// Flag 2 holds every leg's recipient: legs of two auditors are refused, legs of one land; flag 1 reads the sender alone.
    function test_multi_flag2_everyLeg() public {
        _go(0, true);
        _enrol(a1);
        _own(bob, a1);
        IPqzToken.PqzMultiArgs memory t = _two();
        vm.expectRevert(_notAssigned(a1, aud));
        _multi(t, a1, 2);
        _own(carol, a1);
        _record(_landTwo(t, a1, 2), a1, 2 << 32, a1, _pk(41));
        t = _two();
        vm.expectRevert(_notAssigned(a1, aud));
        _multi(t, a1, 1);
        _own(alice, a1);
        _record(_landTwo(t, a1, 1), a1, 1 << 32, a1, _pk(41));
    }

    function _multi(IPqzToken.PqzMultiArgs memory t, bytes32 a, uint8 check) internal {
        tok.mtxConfidentialTransfer(t, a, 0, check, PROOF, _pqAuth(), "", noVerdict());
    }

    // ------------------------------------------------------------------ the signed fields (ABS-0010; test 5)

    /// A copied direct call with another flag, another auditor or another key version passes the token's checks and fails the
    /// holder's `PqzAuth`, which names the three; the signed ones land.
    function test_direct_changedField_refused() public {
        _go(0, true);
        _enrol(a1);
        _own(alice, a1);
        IPqzToken.PqzTransferArgs memory t = _built();
        _onlySigned(tok.transferSingleStatement(t, a1, 0, 0, 0), a1, 0, 0);
        bytes memory err = abi.encodeWithSelector(IPqzToken.AuthRejected.selector);
        _refused(t, a1, 0, 1, err);
        _refused(t, aud, 0, 0, err);
        uint256 snap = vm.snapshotState();
        _rotate(a1, 1, _pk(51));
        _refused(t, a1, 1, 0, err);
        vm.revertToState(snap);
        _land(t, a1, 0, 0);
    }

    /// The registry accepts `alice`'s signature over one `PqzAuth` only: `st`, `PROOF` and the three fields.
    function _onlySigned(bytes memory st, bytes32 a, uint64 v, uint8 check) internal {
        bytes32 d = new PqzPackedRef()
            .digest(1, st, PROOF, [a, bytes32(uint256(v)), bytes32(uint256(check))], _sepOf(address(tok)));
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, alice, UAKinds.PURPOSE_ZETHER_AUTH),
            "another digest"
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (alice, UAKinds.PURPOSE_ZETHER_AUTH, d, _pqAuth())),
            ""
        );
    }

    /// Without the copies each field is refused when it is not 0; with them a flag above 2 is.
    function test_fields_outOfRange() public {
        _go(0, true);
        _enrol(a1);
        _refused(_built(), aud, 0, 3, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
        IPqzToken.PqzTransferArgs memory t = _ts(_payloadFor(tok, alice, bob, 0, _out(++seed, false)));
        bytes memory off = abi.encodeWithSelector(IPqzToken.AuditorForbidden.selector);
        _refused(t, aud, 0, 0, off);
        _refused(t, a1, 0, 0, off);
        _refused(t, 0, 1, 0, off);
        _refused(t, 0, 0, 1, off);
        bytes32 ref = _land(t, 0, 0, 0);
        assertEq(_word(ref, ENTRY_UA), 0);
        assertEq(uint256(_word(ref, META)), 0, "no copy: nothing recorded");
    }

    /// `FULL`: copies without a named auditor are refused, as are no copies.
    function test_fullToken_namesOne() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        _go(0, true);
        IPqzToken.PqzTransferArgs memory t = _built();
        _refused(t, 0, 0, 0, _notListed(0));
        IPqzToken.PqzTransferArgs memory none = _ts(_payloadFor(tok, alice, bob, 0, _out(++seed, false)));
        _refused(none, 0, 0, 0, abi.encodeWithSelector(IPqzToken.AuditorRequired.selector));
        _land(t, aud, 0, 0);
    }

    /// Test 7: each refusal answers before the proof is looked at, in ABS-0001's order: the list, the version, the flag, the
    /// assignment.
    function test_refusals_beforeTheProof_inOrder() public {
        _go(0, true);
        _enrol(a1);
        _mockOp(1, 0);
        IPqzToken.PqzTransferArgs memory t = _built();
        _refused(t, a2, 9, 3, _notListed(a2));
        _refused(t, a1, 9, 3, _moved(a1, 9, 0));
        _refused(t, a1, 0, 3, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
        _refused(t, a1, 0, 1, _notAssigned(a1, aud));
        _refused(t, a1, 0, 0, REJECTED);
    }

    /// ABS-0001, C2-5: the `shieldIn` of a payment is pulled before its checks; a refusal by the auditor's name undoes it.
    function test_refusal_withShieldIn_movesNothing() public {
        _go(0, true);
        _public(tok, address(this), 5 * SCALE);
        IPqzToken.PqzTransferArgs memory t = _built();
        t.shieldIn = 5;
        bytes32 before = _publicState();
        vm.expectRevert(_notListed(a1));
        tok.mtxConfidentialTransferSingle(t, a1, 0, 0, PROOF, _pqAuth(), "", noVerdict());
        IPqzToken.PqzMultiArgs memory m = _two();
        m.shieldIn = 5;
        vm.expectRevert(_notListed(a1));
        _multi(m, a1, 0);
        assertEq(_publicState(), before, "nothing moved");
        _enrol(a1);
        _land(t, a1, 0, 0); // the control: the same payment
        assertEq(tok.balanceOf(address(this)), 0, "pulled");
    }

    function _publicState() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                tok.balanceOf(address(this)),
                tok.balanceOf(MetaTxLib.SHIELD_POOL),
                tok.totalSupply(),
                tok.pqzAccount(alice, 0)
            )
        );
    }

    // ------------------------------------------------------------------ parties (test 8)

    /// A listed auditor as the sender, the recipient or a leg's recipient of the payment that names it; the control a
    /// payment of which it is no party.
    function test_namedAuditorAsParty_refused() public {
        _go(0, true);
        _enrol(alice);
        _enrol(bob);
        _enrol(carol);
        IPqzToken.PqzTransferArgs memory t = _built();
        _refused(t, alice, 0, 0, _asParty(alice));
        _refused(t, bob, 0, 0, _asParty(bob));
        IPqzToken.PqzMultiArgs memory m = _two();
        vm.expectRevert(_asParty(carol));
        _multi(m, carol, 0);
        assertEq(tok.auditorUAOf(_land(t, carol, 0, 0)), carol);
    }

    // ------------------------------------------------------------------ the list (ABS-0003, ABS-0006; test 9)

    function _listDigest(address t, bytes32 a, uint64 v, bytes32 word) internal view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(_sepOf(t), keccak256(abi.encode(LIST_CONSENT, t, a, v, word)));
    }

    function _noConsent(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, a);
    }

    /// The registry accepts `a`'s consent over `d` only.
    function _consentOnly(bytes32 a, bytes32 d) internal {
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, a, UAKinds.PURPOSE_AUDITOR_CONSENT),
            abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, a)
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (a, UAKinds.PURPOSE_AUDITOR_CONSENT, d, _pqAuth())),
            ""
        );
    }

    /// Enrolment asks the auditor's own consent to this token's list on this chain.
    function test_enrol_refusals() public {
        _go(0, true);
        NormalPqzToken t2 = _newToken("list-2");
        bytes32 other = uid ^ bytes32(uint256(1));
        uint256 chain = vm.getChainId();
        vm.chainId(chain + 1);
        bytes32 elsewhere = _listDigest(address(tok), a1, 0, uid);
        vm.chainId(chain);
        bytes32[6] memory signed = [
            _listDigest(address(tok), a2, 0, uid), // another auditor's
            _listDigest(address(t2), a1, 0, uid), // another token's
            _listDigest(address(tok), a1, 1, uid), // another key version's
            _listDigest(address(tok), a1, 0, other), // another chain word's
            elsewhere, // another chain id's
            MessageHashUtils.toTypedDataHash( // the shared line's at epoch 0: the typehash alone differs
                _sepOf(address(tok)),
                keccak256(abi.encode(SHARED_CONSENT, address(tok), a1, uint32(0), uid))
            )
        ];
        for (uint256 i; i < 6; ++i) {
            _consentOnly(a1, signed[i]);
            _enrolRefused(a1, _noConsent(a1));
        }
        bytes32 plain = _mldsaUA(14); // no PQZ key
        _enrolRefused(plain, _unregistered(plain));
        _consentOnly(a1, _listDigest(address(tok), a1, 0, uid));
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorEnrolled(a1, uint64(block.timestamp));
        _enrol(a1);
        _enrolRefused(a1, abi.encodeWithSelector(IConfidentialToken.AuditorAlreadyListed.selector, a1));
        (bool on,, uint64 v) = tok.listedAuditor(a1);
        assertTrue(on);
        assertEq(v, 0);
        (bool listed, bool shared) = tok.auditorListed(a1);
        assertTrue(listed && !shared);
    }

    function _enrolRefused(bytes32 a, bytes memory err) internal {
        vm.prank(holder);
        vm.expectRevert(err);
        tok.enrolAuditorUA(a, _pqAuth(), uid);
    }

    /// The delay: before `eta` an entry is neither named nor assigned nor resolved; a waiting entry is disabled at once; an
    /// enabled-again one waits again; a new consent also brings it back.
    function test_delay_enrolAndEnable() public {
        _go(1 days, true);
        IPqzToken.PqzTransferArgs memory t = _built();
        uint64 eta = uint64(block.timestamp) + 1 days;
        _enrol(a1);
        (bool on, uint64 at,) = tok.listedAuditor(a1);
        assertTrue(on);
        assertEq(at, eta);
        vm.warp(eta - 1);
        _refused(t, a1, 0, 0, _notListed(a1));
        vm.startPrank(holder);
        vm.expectRevert(_notListed(a1));
        tok.setUaAuditor(alice, a1, uid);
        vm.expectRevert(_notListed(a1));
        tok.setGroupAuditor(GROUP, a1, uid);
        vm.stopPrank();
        vm.warp(eta);
        _own(alice, a1);
        _reachesProof(t, a1, 0, 1);
        _disable(a1);
        _refused(t, a1, 0, 0, _notListed(a1));
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorEnabled(a1, eta + 1 days);
        _enable(a1);
        _refused(t, a1, 0, 0, _notListed(a1));
        _disable(a1); // while it waits
        vm.warp(eta + 1 days);
        _refused(t, a1, 0, 0, _notListed(a1));
        _enrol(a1); // a new consent
        vm.warp(eta + 2 days);
        _land(t, a1, 0, 0);
    }

    /// An unknown auditor is neither enabled nor disabled; nor an entry in the state it is in already.
    function test_enableDisable_refusals() public {
        _go(0, true);
        vm.startPrank(holder);
        vm.expectRevert(_notListed(a1));
        tok.enableAuditor(a1, uid);
        vm.expectRevert(_notListed(a1));
        tok.disableAuditor(a1, uid);
        vm.expectRevert(_notListed(aud));
        tok.disableAuditor(aud, uid); // the shared auditor has no entry
        vm.stopPrank();
        _enrol(a1);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialToken.AuditorAlreadyListed.selector, a1));
        tok.enableAuditor(a1, uid);
        vm.expectEmit(address(tok));
        emit IConfidentialToken.AuditorDisabled(a1);
        _disable(a1);
        vm.prank(holder);
        vm.expectRevert(_notListed(a1));
        tok.disableAuditor(a1, uid);
    }

    /// ABS-0003, ABS-0006: an entry comes back without a consent only while its key is the consented one; after a rotation the
    /// consent of the older version enrols nobody, a disabled entry or an auditor never enrolled, and one for the new version does.
    function test_enable_keyChanged_needsConsent() public {
        _go(0, true);
        _consentOnly(a1, _listDigest(address(tok), a1, 0, uid));
        _enrol(a1);
        _disable(a1);
        _enrol(a1); // the control: the same bytes before the rotation
        _disable(a1);
        bytes memory pop = abi.encodePacked("pqzver", a1, uint64(1));
        reg.setPqzKey(a1, 1, _pk(51), keccak256(pop), UACall.sig(new bytes(ML65_SIG)));
        assertEq(reg.pqzKeyLatest(a1), 1);
        _enrol(a1); // key 1 waits for its proof: the current version is 0 still
        _disable(a1);
        reg.storePqzPop(a1, 1, pop);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuditorConsentRequired.selector, a1));
        tok.enableAuditor(a1, uid);
        _enrolRefused(a1, _noConsent(a1));
        _consentOnly(a2, _listDigest(address(tok), a2, 0, uid));
        _rotate(a2, 1, _pk(52));
        _enrolRefused(a2, _noConsent(a2));
        _consentOnly(a1, _listDigest(address(tok), a1, 1, uid));
        _enrol(a1);
        (,, uint64 v) = tok.listedAuditor(a1);
        assertEq(v, 1);
        _disable(a1);
        _enable(a1); // the control: the key of the last consent
        assertEq(_word(keccak256(_pk(41)), KEY_OWNER), a1, "the old key's owner stays");
        assertEq(_word(keccak256(_pk(51)), KEY_OWNER), a1);
    }

    /// ABS-0003: a key one auditor brought is no other's, at enrolment, after a disable or a rotation of the first, at a new
    /// consent and at `setAuditorUA`. The registry refuses a second owner of a proven key, so its answer is mocked here.
    function test_keyReused_refused() public {
        _go(0, true);
        _enrol(a1);
        (address ptr, bytes32 h,) = reg.pqzKeyAt(a1, 0);
        _enrol(a2);
        _disable(a2);
        _keyIs(a2, 0, ptr, h);
        _enrolRefused(a2, _reused(a2)); // back with a new consent
        _keyIs(a3, 0, ptr, h);
        _enrolRefused(a3, _reused(a3));
        vm.prank(holder);
        vm.expectRevert(_reused(a3));
        tok.setAuditorUA(a3, 1, _pqAuth(), uid);
        _disable(a1);
        _enrolRefused(a3, _reused(a3)); // the first one disabled
        _rotate(a1, 1, _pk(51));
        _enrolRefused(a3, _reused(a3)); // and rotated
        _enrol(a1); // the same auditor with its own new key
        (ptr, h,) = reg.pqzKeyAt(a3, 0);
        _keyIs(a3, 0, ptr, h);
        _enrol(a3); // the control: its own key
    }

    /// ABS-0003: on the shared line the confirmation alone binds the key: a proposal, a cancelled one too, binds none.
    function test_keyOwner_sharedLine_atTheConfirmation() public {
        _go(1 days, true);
        bytes32 h = keccak256(_pk(43));
        _share(a3, 1);
        assertEq(_word(h, KEY_OWNER), 0, "proposed");
        _share(aud, 1); // the proposer's cancel
        assertEq(_word(h, KEY_OWNER), 0, "cancelled");
        _share(a3, 1);
        vm.warp(block.timestamp + 1 days);
        assertEq(_word(h, KEY_OWNER), 0, "waiting");
        _share(a3, 1);
        assertEq(tok.auditorUA(), a3);
        assertEq(_word(h, KEY_OWNER), a3, "confirmed");
    }

    /// A payment by a new auditor writes no key word.
    function test_payment_writesNoKeyOwner() public {
        _go(0, true);
        _enrol(a1);
        IPqzToken.PqzTransferArgs memory t = _built();
        _rotate(a1, 1, _pk(51));
        vm.record();
        _land(t, a1, 1, 0);
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        for (uint256 i; i < writes.length; ++i) {
            assertTrue(writes[i] != _slot(keccak256(_pk(51)), KEY_OWNER), "a key word written");
        }
        assertEq(_word(keccak256(_pk(51)), KEY_OWNER), 0);
    }

    function _keyIs(bytes32 ua, uint64 v, address ptr, bytes32 h) internal {
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (ua)), abi.encode(v, ptr, h, ptr != address(0)));
    }

    /// The shared line and the list: a replaced shared auditor is off the list, or on it by its entry; disabling the entry of
    /// the shared auditor leaves it listed; both at once is recorded as shared.
    function test_sharedAndListed() public {
        _go(0, true);
        _enrol(a1);
        _share(a1, 1);
        (bool listed, bool shared) = tok.auditorListed(aud);
        assertFalse(listed || shared, "replaced, no entry");
        (listed, shared) = tok.auditorListed(a1);
        assertTrue(listed && shared);
        _record(_pay(a1, 0, 0), 0, SHARED | 1, a1, _pk(41));
        _disable(a1);
        (listed, shared) = tok.auditorListed(a1);
        assertTrue(listed && shared, "still the shared one");
        _reachesProof(_built(), a1, 0, 0);
        _enable(a1);
        _share(aud, 2);
        (listed, shared) = tok.auditorListed(a1);
        assertTrue(listed && !shared, "by its entry");
        _record(_pay(a1, 0, 0), a1, 0, a1, _pk(41));
    }

    // ------------------------------------------------------------------ the assignments (ABS-0002, ABS-0004; test 11)

    function test_auditorOf_order() public {
        _go(0, true);
        _enrol(a1);
        _enrol(a2);
        _of(0, aud, 0);
        _join(alice, GROUP);
        _of(0, aud, 0); // a group with no auditor
        vm.expectEmit(address(tok));
        emit IConfidentialToken.GroupAuditorSet(GROUP, a2);
        _groupIs(GROUP, a2);
        _of(1, a2, 0);
        vm.expectEmit(address(tok));
        emit IConfidentialToken.UaAuditorSet(alice, a1);
        _own(alice, a1);
        _of(2, a1, 0);
        (bytes32 own, uint32 group) = tok.uaAuditorState(alice);
        assertEq(own, a1);
        assertEq(group, GROUP);
        assertEq(tok.groupAuditor(GROUP), a2);
        _rotate(a1, 1, _pk(51));
        _of(2, a1, 1); // the current version
        _disable(a1);
        _of(1, a2, 0);
        _disable(a2);
        _of(0, aud, 0);
        _enable(a2);
        _of(1, a2, 0);
        _enrol(a1);
        _of(2, a1, 1);
        _own(alice, 0);
        _of(1, a2, 0);
        _groupIs(GROUP, 0);
        _of(0, aud, 0);
    }

    function _of(uint8 level, bytes32 auditor, uint64 version) internal view {
        (uint8 l, bytes32 x, uint64 v) = tok.auditorOf(alice);
        assertEq(l, level, "level");
        assertEq(x, auditor, "auditor");
        assertEq(v, version, "version");
    }

    /// An assignment names an entry enabled now, never the shared auditor without one, never the UA itself, never group 0.
    function test_assign_refusals() public {
        _go(0, true);
        _enrol(a1);
        _enrol(alice);
        vm.startPrank(holder);
        vm.expectRevert(_notListed(aud));
        tok.setUaAuditor(alice, aud, uid);
        vm.expectRevert(_notListed(a2));
        tok.setGroupAuditor(GROUP, a2, uid);
        vm.expectRevert(_asParty(alice));
        tok.setUaAuditor(alice, alice, uid);
        vm.expectRevert(IConfidentialToken.AuditorGroupZero.selector);
        tok.setGroupAuditor(0, a1, uid);
        tok.setUaAuditor(bob, alice, uid); // the control: another UA's auditor
        tok.setUaAuditorGroup(alice, 0, uid);
        vm.stopPrank();
        assertEq(uint256(_word(alice, UA_GROUPS)), 0);
        assertEq(_word(bob, UA_AUDITORS), alice);
    }

    // ------------------------------------------------------------------ authority (ABS-0005; test 10)

    /// The six setters: `MissingRole` for a stranger, `ChainUidMismatch` for another chain's word.
    function test_authority_everySetter() public {
        _go(0, true);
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
        d[0] = abi.encodeCall(tok.enrolAuditorUA, (a1, _pqAuth(), w));
        d[1] = abi.encodeCall(tok.setUaAuditor, (alice, a1, w));
        d[2] = abi.encodeCall(tok.setGroupAuditor, (GROUP, a1, w));
        d[3] = abi.encodeCall(tok.setUaAuditorGroup, (alice, GROUP, w));
        d[4] = abi.encodeCall(tok.disableAuditor, (a1, w));
        d[5] = abi.encodeCall(tok.enableAuditor, (a1, w));
    }

    function _raw(address who, bytes memory data, bytes memory err) internal {
        vm.prank(who);
        (bool ok, bytes memory ret) = address(tok).call(data);
        assertEq(ok, err.length == 0, "outcome");
        assertEq(ret, err, "the named refusal");
    }

    /// Each call is one use of a limited grant.
    function test_authority_useExhausted() public {
        _go(0, true);
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        holder = address(0xA0E);
        IGovernance(address(tok)).setGrant(BIT, nid(holder), g, uid);
        _enrol(a1);
        _raw(
            holder,
            abi.encodeCall(tok.disableAuditor, (a1, uid)),
            abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5))
        );
    }

    /// The feature disabled: every setter refused, the list and the assignments stay, a payment under them lands.
    function test_featureDisabled_listStays() public {
        _go(0, true);
        _enrol(a1);
        _own(alice, a1);
        IGovernance(address(tok)).disableFeature(BIT, uid);
        bytes[6] memory d = _calls(uid);
        for (uint256 i; i < 6; ++i) {
            _raw(holder, d[i], abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, BIT));
        }
        _of(2, a1, 0);
        _record(_pay(a1, 0, 1), a1, 1 << 32, a1, _pk(41));
        _record(_pay(aud, 0, 0), 0, SHARED, aud, _audKey()); // the word by the creation's bit, not the live one
    }

    // ------------------------------------------------------------------ the record (ABS-0008; test 12)

    /// A token created without bit 32 writes today's word only: nothing at epoch 0 and flag 0, the flag alone else.
    function test_record_withoutBit32() public {
        _go(0, false);
        vm.record();
        bytes32 ref = _pay(aud, 0, 0);
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        for (uint256 i; i < writes.length; ++i) {
            assertTrue(writes[i] != _slot(ref, META) && writes[i] != _slot(ref, ENTRY_UA), "a record word written");
        }
        _record(ref, 0, 0, aud, _audKey());
        _record(_pay(aud, 0, 2), 0, 2 << 32, aud, _audKey());
        _refused(_built(), a1, 0, 0, _notListed(a1));
    }

    /// Each entry answers its own auditor, key and flag after a disable, a rotation, a new assignment and a shared replacement.
    function test_record_unmovedByLaterChanges() public {
        _go(0, true);
        _enrol(a1);
        _enrol(a2);
        _own(alice, a1);
        bytes32 r0 = _pay(aud, 0, 0);
        bytes32 r1 = _pay(a1, 0, 1);
        _disable(a1);
        _rotate(a1, 1, _pk(51));
        _own(alice, a2);
        _share(a3, 1);
        _record(r0, 0, SHARED, aud, _audKey());
        _record(r1, a1, 1 << 32, a1, _pk(41));
        _record(_pay(a3, 0, 2), 0, SHARED | 2 << 32 | 1, a3, _pk(43));
    }

    // ------------------------------------------------------------------ an `OFFCHAIN` token (tests 1, 15)

    /// The key is the token's class and scope: a list auditor needs its record of this token at enrolment, and the verdict is
    /// over the statement with that key; a verdict over the shared auditor's statement is refused.
    function test_offchainToken_scopedKey() public {
        bit32 = true;
        _offStack();
        _auditors();
        tok = _offToken("list-off", vA, false);
        _after();
        _enrolRefused(a1, _unregistered(a1)); // a registry key only
        _scoped(a1, address(tok), _spk(++keySeed), false);
        _enrol(a1);
        _shieldOn(tok, alice, 100);
        IPqzToken.PqzTransferArgs memory t = _built();
        bytes memory st = tok.transferSingleStatement(t, a1, 0, 0, 0);
        (address ptr,,) = reg.pqzScopedKeyAt(a1, address(tok), 0);
        assertEq(_cut(st, 640 + 2 * PqzCt.PK, PqzCt.PK), SSTORE2.read(ptr), "pk_a: the scoped key");
        IPqzToken.PqzSignedVerdict memory other = _sv(tok, tok.transferSingleStatement(t, aud, 0, 0, 0));
        vm.expectRevert();
        tok.mtxConfidentialTransferSingle(t, a1, 0, 0, VPROOF, _pqAuth(), "", other);
        assertEq(
            tok.auditorUAOf(tok.mtxConfidentialTransferSingle(t, a1, 0, 0, VPROOF, _pqAuth(), "", _sv(tok, st))), a1
        );
    }

    /// ABS-0003, ABS-0006: the version is the scoped key's, not the registry key's (0 throughout): after a rotation of the scoped
    /// key alone the old consent enrols nobody and the entry does not come back without a new one.
    function test_offchainToken_scopedKeyRotated_needsConsent() public {
        bit32 = true;
        _offStack();
        _auditors();
        tok = _offToken("list-off", vA, false);
        _after();
        _scoped(a1, address(tok), _spk(++keySeed), false);
        _consentOnly(a1, _listDigest(address(tok), a1, 0, uid));
        _enrol(a1);
        _disable(a1);
        _enable(a1); // the controls: both ways back before the rotation
        _disable(a1);
        _enrol(a1);
        _disable(a1);
        assertEq(_scoped(a1, address(tok), _spk(++keySeed), false), 1);
        (uint64 v,,,) = reg.pqzKeyOf(a1);
        assertEq(v, 0, "the registry key stays");
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuditorConsentRequired.selector, a1));
        tok.enableAuditor(a1, uid);
        _enrolRefused(a1, _noConsent(a1));
        _consentOnly(a1, _listDigest(address(tok), a1, 1, uid));
        _enrol(a1);
        (,, v) = tok.listedAuditor(a1);
        assertEq(v, 1);
    }
}
