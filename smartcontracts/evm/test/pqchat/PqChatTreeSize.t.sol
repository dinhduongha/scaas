// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {PqChatTreeModel} from "./PqChatTreeModel.sol";

/// ARCH-POS-0033 (owner 2026-11-30, design A): the tree's size per session, `PqChatSession.treeLeaves`, fixed at creation in
/// the signed record: 512 (depth 9) or 1,024 (depth 10) in modes 1 and 2, 0 in mode 0, anything else `PqChatShape`; the
/// bound `pathRefreshBound` at most the size - 2; `TREE_CHANGES_MAX` 20 at 512 and 8 at 1,024 (the controller call of plan
/// gas-8037 T2 step 3b); a session of 1,024 takes no ML-DSA-87 signer on its tree records (`PqChatTreeSigner`), a session
/// of 512 does. Each refusal beside its positive twin. **UNAUDITED.**
contract PqChatTreeSizeTest is PqChatTreeModel {
    bytes32 internal A;
    bytes32 internal B;
    bytes32 internal C;
    bytes32 internal D;
    bytes32 internal X; // an ML-DSA-87 UA with KEM version 1

    function setUp() public override {
        super.setUp();
        (A, B, C, D) = (person["A"], person["B"], person["C"], person["D"]);
        bytes memory key = new bytes(2592);
        for (uint256 i; i < key.length; ++i) {
            key[i] = bytes1(uint8(i) ^ 0x87);
        }
        IUARegistry.UAAttrs memory a;
        X = _register(p, UAKinds.MLDSA87, key, a, _pop(p, UAKinds.MLDSA87, key, a), "");
        (keyOf_[X], kindOf_[X]) = (key, UAKinds.MLDSA87);
        _setKem(X, 1, _variant("H", uint256(keccak256("an ML-DSA-87 member"))));
    }

    /// `uas` (key 1 each), sorted here.
    function _members(bytes32[] memory uas) internal pure returns (IPqChat.MemberKey[] memory mk) {
        for (uint256 i = 1; i < uas.length; ++i) {
            for (uint256 j = i; j > 0 && uas[j - 1] > uas[j]; --j) {
                (uas[j - 1], uas[j]) = (uas[j], uas[j - 1]);
            }
        }
        mk = new IPqChat.MemberKey[](uas.length);
        for (uint256 i; i < uas.length; ++i) {
            mk[i] = _mk(uas[i], 1);
        }
    }

    function _l(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](2);
        (l[0], l[1]) = a < b ? (a, b) : (b, a);
    }

    function _l3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](3);
        (l[0], l[1], l[2]) = (a, b, c);
    }

    /// The session record `_openB` signs, `size` its `treeLeaves`, `bound` its `pathRefreshBound`; refused with `err`.
    function _refusedOpen(uint8 mode, uint16 size, uint32 bound, bytes memory err) internal {
        IPqChat.PqChatSession memory s;
        (s.creator, s.nonce, s.homeChain, s.homeChatContract) = (A, ++nonceN, homeChain_, address(vchat));
        (s.admins, s.members, s.groupMode, s.sealedInfo) = (_list(A), _members(_l3(A, B, C)), mode, hex"5ea1");
        (s.pathRefreshBound, s.treeLeaves) = (bound, size);
        if (mode != 0) s.confirmTag = keccak256("epoch 0's tag");
        IPqChat.Wrap[] memory w = _wraps(s.members, PqChatTypes.sessionId(s.creator, s.nonce));
        s.wrapHashes = _hashes(w);
        IUARegistry.UASig memory sg = _sig(s.creator, h.session(s));
        vm.expectRevert(err);
        vchat.createSession(s, w, sg);
    }

    /// The size at creation: 512 and 1,024 in both tree modes, the bound up to the size - 2; 0, 256, 513, 2,048 and, in
    /// mode 0, any size other than 0 are `PqChatShape`; `sessionOf` returns the size, the tree's slot 3 holds it.
    function test_theSizeAtCreation() public {
        _open(); // the vectors in this call's memory
        bytes memory shape = abi.encodeWithSelector(IPqChat.PqChatShape.selector);
        uint16[4] memory bad = [uint16(0), 256, 513, 2048];
        for (uint256 i; i < bad.length; ++i) {
            _refusedOpen(1, bad[i], 0, shape);
            _refusedOpen(2, bad[i], 0, shape);
        }
        _refusedOpen(0, 512, 0, shape);
        _refusedOpen(1, 512, 511, shape);
        _refusedOpen(2, 1024, 1023, shape);
        uint16[2] memory sizes = [uint16(512), 1024];
        for (uint256 i; i < 2; ++i) {
            for (uint8 mode = 1; mode <= 2; ++mode) {
                (treeMode, treeSize) = (mode, sizes[i]);
                M memory m = _openB(_members(_l3(A, B, C)), _list(A), sizes[i] - 2);
                (IPqChat.PqChatSession memory s,) = vchat.sessionOf(m.sid);
                assertEq(s.treeLeaves, sizes[i]);
                assertEq(s.groupMode, mode);
                assertEq(s.pathRefreshBound, sizes[i] - 2);
                assertEq(_at(vchat, _t(m.sid) + 3) >> 168 & 0xffffffff, sizes[i], "the size in slot 3");
            }
        }
    }

    /// `n` Adds of fresh keys of `ua` at leaves `leaf..`.
    function _adds(bytes32 ua, uint256 n, uint32 leaf) internal returns (Ch[] memory adds) {
        adds = new Ch[](n);
        for (uint256 i; i < n; ++i) {
            uint64 kid = 100 + uint64(i);
            _setKem(ua, kid, _variant("H", uint256(keccak256(abi.encode(ua, kid)))));
            adds[i] = Ch(true, leaf + uint32(i), ua, kid);
        }
    }

    /// `TREE_CHANGES_MAX` per size: at 1,024 a commit of 9 changes is `PqChatShape` and 8 lands; at 512 the same 9 land
    /// (A's own 8 keys: one UA holds at most 8, so the ninth Add is of D).
    function test_changesPerSize() public {
        _open(); // the vectors in this call's memory
        treeSize = 1024;
        M memory m = _openB(_members(_l3(A, B, C)), _list(A), 0);
        Ch[] memory nine = new Ch[](9);
        Ch[] memory eight = _adds(A, 7, 3);
        for (uint256 i; i < 7; ++i) {
            nine[i] = eight[i];
        }
        nine[7] = Ch(true, 10, D, 1);
        nine[8] = Ch(true, 11, B, 200);
        _setKem(B, 200, _variant("H", uint256(keccak256("B's second"))));
        (Step memory x,) = _build(m, 0, nine, _list(A));
        _refused(x, abi.encodeWithSelector(IPqChat.PqChatShape.selector));
        Ch[] memory e8 = new Ch[](8);
        for (uint256 i; i < 8; ++i) {
            e8[i] = nine[i];
        }
        (Step memory st, M memory n) = _build(m, 0, e8, _list(A));
        _land(st, n, m);
        treeSize = 512;
        M memory k = _openB(_members(_l3(A, B, C)), _list(A), 0);
        (st, n) = _build(k, 0, nine, _list(A));
        _land(st, n, k);
    }

    /// A session of 1,024 refuses an ML-DSA-87 creator, author, leaver and remover by name (`PqChatTreeSigner`), before
    /// the signature is read; a session of 512 takes each (the controls).
    function test_mldsa87SignersAt1024() public {
        _open(); // the vectors in this call's memory
        bytes memory e = abi.encodeWithSelector(IPqChat.PqChatTreeSigner.selector, X, UAKinds.MLDSA87);
        // the creator
        treeSize = 1024;
        IPqChat.PqChatSession memory s;
        (s.creator, s.nonce, s.homeChain, s.homeChatContract) = (X, ++nonceN, homeChain_, address(vchat));
        (s.admins, s.members, s.groupMode, s.sealedInfo) = (_list(X), _members(_l(X, A)), 1, hex"5ea1");
        (s.confirmTag, s.treeLeaves) = (keccak256("epoch 0's tag"), 1024);
        IPqChat.Wrap[] memory w = _wraps(s.members, PqChatTypes.sessionId(s.creator, s.nonce));
        s.wrapHashes = _hashes(w);
        IUARegistry.UASig memory sg = _sig(X, h.session(s));
        vm.expectRevert(e);
        vchat.createSession(s, w, sg);
        s.treeLeaves = 512;
        vchat.createSession(s, w, _sig(X, h.session(s)));
        // the author, the leaver, the remover: X a member and an admin of a session of 1,024 created by A
        M memory m = _openB(_members(_l3(A, B, X)), _l(A, X), 0);
        uint32 xl;
        while (m.ua[xl] != X) ++xl;
        (Step memory x,) = _build(m, xl, _noCh(), _l(A, X));
        _refused(x, e);
        IPqChat.PqChatTreeLeave memory tl = IPqChat.PqChatTreeLeave(m.sid, m.treeId, m.head, X, 5);
        sg = _sig(X, th2.treeLeave(tl));
        vm.expectRevert(e);
        vchat.treeLeave(tl, sg);
        bytes32[] memory gone = _list(B);
        IPqChat.PqChatTreeRemove memory tr = IPqChat.PqChatTreeRemove(m.sid, m.treeId, m.head, 1, gone, X, 6);
        sg = _sig(X, th2.treeRemove(tr));
        vm.expectRevert(e);
        vchat.treeRemove(tr, sg);
        // the controls at 512
        treeSize = 512;
        M memory k = _openB(_members(_l3(A, B, X)), _l(A, X), 0);
        uint32 kl;
        while (k.ua[kl] != X) ++kl;
        (Step memory st, M memory n) = _build(k, kl, _noCh(), _l(A, X));
        k = _land(st, n, k);
        tr = IPqChat.PqChatTreeRemove(k.sid, k.treeId, k.head, 2, gone, X, 7);
        vchat.treeRemove(tr, _sig(X, th2.treeRemove(tr)));
        tl = IPqChat.PqChatTreeLeave(k.sid, k.treeId, k.head, X, 8);
        vchat.treeLeave(tl, _sig(X, th2.treeLeave(tl)));
    }
}
