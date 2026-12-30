// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherSecondAuditor} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {ZetherSecondAuditorFixture} from "./helpers/ZetherSecondAuditorFixture.sol";

/// SAU-0001 to SAU-0006, SAU-0030 to SAU-0038 on the transfer (SAU-0080 rows 2, 5 to 9, 15, 16, 21, 23): the entry with a second
/// auditor C, direct and relayed, on kind 2 here and on kind 3 by the contract below. Every refusal is one change of a payment that
/// lands. UNAUDITED.
contract ZetherSecondAuditorTest is ZetherSecondAuditorFixture {
    uint256 private constant X_L = 0x115ED; // an auditor of the list

    function setUp() public {
        _second();
    }

    // ------------------------------------------------------------------ what lands (rows 8, 9, 15)

    /// SAU-0003: every token mode with and without the token's auditor's copies, both record modes, both disclosure modes.
    function test_everyMode() public {
        for (uint8 m; m < 3; ++m) {
            for (uint8 d; d < 2; ++d) {
                tok = _token(m, d, 0);
                for (uint8 mode; mode < 2; ++mode) {
                    for (uint256 k; k < 2; ++k) {
                        _oneMode(m, d, mode, k == 1);
                    }
                }
            }
        }
    }

    function _oneMode(uint8 m, uint8 d, uint8 mode, bool copy) private {
        uint256 snap = vm.snapshotState();
        (audOut, audForce) = (!copy, copy && m == 0);
        Ask memory q = _ask(2, mode);
        q.payId = mode == 0 ? PAY : bytes32(0);
        Call memory k = _bare(q);
        bytes memory err;
        if (m == 0 && copy) err = abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector);
        if (m == 1 && !copy) err = abi.encodeWithSelector(IZetherToken.AuditorRequired.selector);
        if (d == 1 && mode == 1) {
            err = abi.encodeWithSelector(IZetherSecondAuditor.RecordModeUnsupported.selector, uint8(1));
        }
        if (err.length != 0) {
            _refused(k, err);
        } else {
            k.proof = _prove(q, k);
            vm.roll(block.number + 3);
            _landed(q, k, _send(k), copy, 0);
        }
        vm.revertToState(snap);
    }

    /// The entry `ref` of `q`, the `index`-th of its C: read from state alone, by C, the payees and the built readers.
    function _landed(Ask memory q, Call memory k, bytes32 ref, bool copy, uint64 index) private view {
        uint256 m = q.to.length;
        IZetherSecondAuditor.SecondAuditorRecord memory r = tok.secondAuditorOf(ref);
        assertEq(r.secondAuditorUA, q.c);
        assertEq(r.index, index);
        assertEq(r.stateCopy, copy);
        assertFalse(r.pool);
        assertEq(r.legs, m);
        assertEq(r.form, 1);
        assertEq(r.landedBlock, block.number);
        assertEq(r.payId, q.payId);
        assertEq(tok.secondAuditorEntryCount(q.c), index + 1);
        assertEq(tok.secondAuditorEntryAt(q.c, index), ref);
        assertEq(tok.secondAuditorEntries(q.c, index, 1)[0], ref);
        (bytes32 from, uint64 counter) = tok.entryOrigin(ref);
        assertEq(from, aId);
        assertEq(ref, _ref(tok, alice, counter), "ref from the origin");
        bytes memory e = tok.secondAuditorEntry(ref);
        assertEq(e.length, 17 + 768 * m);
        assertEq(uint8(e[16]), 2, "the form byte");
        for (uint256 j; j < m; ++j) {
            _legRead(q, e, ref, j, copy);
        }
        bytes memory memo = tok.secondAuditorMemo(ref);
        assertEq(memo, q.mode == 0 ? bytes.concat(k.t.salt, k.t.sealedMemo) : bytes(""));
        assertEq(tok.transferEntry(ref).length + tok.transferMemo(ref).length, 0, "no built record");
        assertEq(tok.entryAuditorUA(ref), 0, "the shared auditor: no word (ABS-0008)");
    }

    /// Leg `j` of the record `e`: the payee's, the token's auditor's and C's reading of it, and the payee's credit index.
    function _legRead(Ask memory q, bytes memory e, bytes32 ref, uint256 j, bool copy) private view {
        uint256 o = 17 + 768 * j;
        (User memory u, uint256 v) = (q.to[j], q.v[j]);
        assertEq(_point(e, 0, o), u.y);
        assertTrue(_reads(u.x, _point(e, 1, o), _point(e, 2, o), v), "the payee");
        bytes memory dAud = _point(e, 4, o);
        assertEq(_reads(X_AUD, _point(e, 3, o), dAud, v), copy, "the token's auditor");
        assertTrue(_reads(X_C, _point(e, 5, o), dAud, v), "C");
        assertEq(tok.creditAt(u.ua, tok.accountState(u.ua).pendingSeq), ref, "the credit index");
    }

    /// The relation's own numbers: C's list over three payments, two references of which one is none; the balances.
    function test_listInLandingOrder() public {
        tok = _token(2, 0, 0);
        uint256 bal = BAL;
        for (uint64 i; i < 3; ++i) {
            Ask memory q = _ask(1 + i, 1);
            (q.bal, q.payId, q.ben) = (bal, i == 1 ? PAY : bytes32(0), i == 2 ? cId : bytes32(0));
            Call memory k = _made(q);
            _landed(q, k, _send(k), true, i);
            for (uint256 j; j <= i; ++j) {
                bal -= q.v[j];
            }
        }
        assertTrue(_holds(tok, alice, bal - FEE, true));
        assertTrue(_holds(tok, bob, 30, false));
        assertEq(tok.balanceOfUA(cId), FEE * SCALE, "C may be the fee's beneficiary: no key of the statement");
        assertEq(tok.secondAuditorEntries(cId, 0, 100).length, 3);
    }

    /// Row 9: what an entry with C writes besides the twin's words, and the reference's one word.
    function test_writtenSlots() public {
        tok = _token(2, 0, 0);
        uint256[3] memory w;
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState();
            Ask memory q = _ask(2, 0);
            if (i == 1) q.payId = PAY;
            Call memory k = _made(q);
            vm.record();
            _send(k);
            w[i] = _distinctWrites();
            vm.revertToState(snap);
        }
        assertEq(w[1], w[0] + 1, "a reference is one word, none is none");
        User[] memory to = new User[](2);
        (to[0], to[1]) = (bob, carol);
        uint256[] memory v = new uint256[](2);
        (v[0], v[1]) = (10, 11);
        Tx memory x = _proveMulti(tok, alice, to, v, BAL, _none(), ZetherTypes.TransferMode.HASH);
        IZetherToken.ZetherMulti memory t = _zMulti(x.payload, _none());
        vm.record();
        tok.mtxConfidentialTransferCompact(t, audUA, 0, x.proof);
        w[2] = _distinctWrites();
        // C's two words, its list's entry and its count; the record in a pointer on both
        assertEq(w[0], w[2] + 4, "and nothing else than the twin's");
    }

    function _distinctWrites() private view returns (uint256 c) {
        (, bytes32[] memory s) = vm.accesses(address(tok));
        for (uint256 i; i < s.length; ++i) {
            uint256 j;
            while (j < i && s[j] != s[i]) ++j;
            if (j == i) ++c;
        }
    }

    // ------------------------------------------------------------------ who C may not be, and its key (rows 5, 6)

    function test_cIsAParty_refused() public {
        tok = _token(2, 0, 0);
        Ask memory q = _ask(2, 1);
        Call memory k = _made(q);
        bytes32[4] memory who = [aId, bId, ZetherTypes.UA.unwrap(carol.ua), audUA];
        for (uint256 i; i < 4; ++i) {
            k.a.secondAuditorUA = who[i];
            _refused(k, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorAsParty.selector, who[i]));
        }
        k.a.secondAuditorUA = 0;
        _refused(k, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorRequired.selector));
        k.a.secondAuditorUA = _uaOfKey(X_L);
        _refused(k, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorKeyMissing.selector, _uaOfKey(X_L)));
        k.a.secondAuditorUA = MetaTxLib.pad(payer);
        _refused(k, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorKeyMissing.selector, MetaTxLib.pad(payer)));
        k.a.secondAuditorUA = cId;
        _send(k);
    }

    /// A listed auditor as C: enabled, disabled, waiting, and the shared one, without the token's auditor's copies; the listed one
    /// beside the shared one too. No list word but its key is asked for, and no audit word names it.
    function test_listedAuditorAsC() public {
        notice = 1 days;
        _second();
        vm.warp(block.timestamp + 1 days);
        tok = _token(2, 0, 0);
        bytes32 l = _uaOfKey(X_L);
        tok.enrolAuditorKey(ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), uid);
        for (uint256 i; i < 5; ++i) {
            uint256 snap = vm.snapshotState();
            // 0 waiting, 1 enabled, 2 disabled, 3 enabled beside the shared auditor, 4 the shared auditor itself
            if (i == 1 || i == 3) vm.warp(block.timestamp + 1 days);
            if (i == 2) tok.disableAuditor(l, uid);
            audOut = i != 3;
            Ask memory q = _ask(1, 1);
            (q.c, q.yC) = i == 4 ? (audUA, ZetherKeys.pub(X_AUD, bls)) : (l, ZetherKeys.pub(X_L, bls));
            Call memory k = _made(q);
            bytes32 ref = _send(k);
            assertEq(tok.secondAuditorOf(ref).secondAuditorUA, q.c);
            assertEq(tok.entryAuditorUA(ref), 0, "C in no audit word");
            bytes memory e = tok.secondAuditorEntry(ref);
            assertTrue(_reads(i == 4 ? X_AUD : X_L, _point(e, 5, 17), _point(e, 4, 17), 10));
            vm.revertToState(snap);
        }
        // the flag holds the token's auditor alone against the assignment
        (audOut, audCheck) = (false, 1);
        Ask memory p = _ask(1, 1);
        (p.c, p.yC) = (l, ZetherKeys.pub(X_L, bls));
        _send(_made(p));
    }

    // ------------------------------------------------------------------ the marks, the modes, the bounds (rows 16, 21, 23)

    function test_fields_refused() public {
        tok = _token(2, 0, 0);
        audOut = true;
        Ask memory q = _ask(2, 0);
        Call memory k = _made(q);
        k.a.auditorCheck = 1;
        _refused(k, abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
        (k.a.auditorCheck, k.a.auditorUA) = (0, audUA);
        _refused(k, abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
        (k.a.auditorUA, k.a.recordMode) = (0, 2);
        _refused(k, abi.encodeWithSelector(IZetherSecondAuditor.RecordModeUnsupported.selector, uint8(2)));
        k.a.recordMode = 1; // the memo of the other mode
        _refused(k, abi.encodeWithSelector(IZetherToken.BadPayload.selector, uint256(81)));
        k.a.recordMode = 0;
        IZetherToken.G1[] memory c2 = k.a.cAud2;
        k.a.cAud2 = new IZetherToken.G1[](1);
        _refused(k, abi.encodeWithSelector(IZetherToken.BadPayload.selector, uint256(1)));
        k.a.cAud2 = c2;
        k.t.decoyFee = 1 << 64;
        _refused(k, abi.encodeWithSelector(IZetherToken.DecoyFeeOutOfRange.selector, uint256(1) << 64, 0));
        k.t.decoyFee = (1 << 64) - 1; // each below the bound, not their sum
        _refused(
            k,
            abi.encodeWithSelector(
                IZetherToken.AmountOutOfRange.selector, 2 * ((uint256(1) << 64) - 1), uint256(1) << 64
            )
        );
        k.t.decoyFee = 0;
        IZetherToken.ZetherLeg[] memory legs = k.t.legs;
        k.t.legs = new IZetherToken.ZetherLeg[](0);
        _refused(k, abi.encodeWithSelector(IZetherToken.BadRecipientCount.selector, 0));
        k.t.legs = new IZetherToken.ZetherLeg[](17);
        _refused(k, abi.encodeWithSelector(IZetherToken.BadRecipientCount.selector, 17));
        k.t.legs = legs;
        k.t.validUntilBlock = block.number - 1;
        _refused(k, abi.encodeWithSelector(IZetherToken.TransferExpired.selector, block.number - 1));
        k.t.validUntilBlock = 1 << 64;
        _refused(k, abi.encodeWithSelector(IZetherToken.AmountOutOfRange.selector, uint256(1) << 64, uint256(1) << 64));
        k.t.validUntilBlock = vub;
        assertEq(vub, (1 << 64) - 1, "control: the last block below the bound lands");
        _send(k);
    }

    /// One payee has no decoy: no decoy fee, and the token's floor is not asked for; two payees are under it.
    function test_onePayee_noDecoyFee() public {
        tok = _token(2, 0, 3);
        Call memory k = _made(_ask(1, 1));
        k.t.decoyFee = 3;
        _refused(k, abi.encodeWithSelector(IZetherToken.DecoyFeeOutOfRange.selector, 3, 0));
        k.t.decoyFee = 0;
        uint256 snap = vm.snapshotState();
        _send(k);
        vm.revertToState(snap);
        Ask memory q = _ask(2, 1);
        k = _bare(q);
        _refused(k, abi.encodeWithSelector(IZetherToken.DecoyFeeOutOfRange.selector, 0, 3));
        decoyFee = 3;
        _send(_made(q));
        assertEq(tok.balanceOfUA(bId), 3 * SCALE, "each leg its fee, the payee included");
        assertTrue(_holds(tok, alice, BAL - 21 - 6, true));
    }

    /// The twin's refusals of the parties and the sender's words.
    function test_twinRefusals() public {
        tok = _token(2, 0, 0);
        Ask memory q = _ask(2, 1);
        Call memory k = _made(q);
        IZetherToken.G1 memory y = k.t.legs[1].yTo;
        k.t.legs[1].yTo = k.t.legs[0].yTo;
        _refused(k, abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, bob.ua));
        k.t.legs[1].yTo = k.t.yFrom;
        _refused(k, abi.encodeWithSelector(IZetherToken.SelfTransfer.selector));
        bytes memory un = ZetherKeys.pub(0x404, bls);
        k.t.legs[1].yTo = _zPoint(un, 0);
        _refused(k, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.toUA(un)));
        k.t.legs[1].yTo = _zPoint(_user(X_AUD, address(0xA6)).y, 0);
        k.a.secondAuditorUA = cId;
        _refused(k, abi.encodeWithSelector(IZetherToken.AuditorKeyAsParty.selector));
        k.t.legs[1].yTo = y;
        k.t.accSeq += 1;
        _refused(k, abi.encodeWithSelector(IZetherToken.StaleAccSeq.selector, k.t.accSeq - 1, k.t.accSeq));
        k.t.accSeq -= 1;
        k.t.sendCounter += 1;
        _refused(
            k, abi.encodeWithSelector(IZetherToken.StaleSendCounter.selector, k.t.sendCounter - 1, k.t.sendCounter)
        );
        k.t.sendCounter -= 1;
        IZetherToken.G1 memory c = k.t.legs[1].cAud;
        k.t.legs[1].cAud = IZetherToken.G1(0, 0, 0, 0);
        _refused(k, abi.encodeWithSelector(IZetherToken.AuditorLegsMixed.selector));
        k.t.legs[1].cAud = c;
        k.a.auditorCheck = 3;
        _refused(k, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
        k.a.auditorCheck = 0;
        _send(k);
        _refused(k, abi.encodeWithSelector(IZetherToken.StaleSendCounter.selector, 1, 0)); // no replay
    }

    // ------------------------------------------------------------------ what the proof binds (rows 2, 3, 7, 17)

    /// A copier of a pending direct call changes one word, each a value of its own that the checks before the proof let through.
    function test_direct_changedField_refused() public {
        tok = _token(2, 0, 0);
        User memory other = _user(0xC4A, address(0xC5));
        tok.enrolAuditorKey(ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), uid);
        Call memory k = _made(_ask(2, 1));
        bytes32 c = k.a.secondAuditorUA;
        k.a.secondAuditorUA = ZetherTypes.UA.unwrap(other.ua);
        _notProved(k);
        (k.a.secondAuditorUA, k.a.payId) = (c, PAY);
        _notProved(k);
        k.a.payId = 0;
        k.a.auditorUA = _uaOfKey(X_L);
        _notProved(k);
        k.a.auditorUA = audUA;
        k.a.auditorCheck = 1;
        _notProved(k);
        k.a.auditorCheck = 0;
        k.a.recordMode = 0;
        bytes memory memo = _memo(2);
        k.t.sealedMemo = _slice(memo, 16, memo.length - 16);
        _notProved(k);
        (k.a.recordMode, k.t.sealedMemo) = (1, "");
        (k.a.cAud2[0], k.a.cAud2[1]) = (k.a.cAud2[1], k.a.cAud2[0]);
        _notProved(k);
        (k.a.cAud2[0], k.a.cAud2[1]) = (k.a.cAud2[1], k.a.cAud2[0]);
        k.t.beneficiaryUA = cId;
        _notProved(k);
        k.t.beneficiaryUA = 0;
        bytes16 salt = k.t.salt;
        k.t.salt = ~salt;
        _notProved(k);
        k.t.salt = salt;
        _send(k);
    }

    function _slice(bytes memory b, uint256 at, uint256 n) private pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[at + i];
        }
    }

    /// Another amount in C's copy, and another randomness beside it without the token's auditor's copy: a proof made for the wrong
    /// point, every response honest, is refused.
    function test_wrongCopy_refused() public {
        tok = _token(2, 0, 0);
        audOut = true;
        Ask memory q = _ask(2, 1);
        Call memory k = _bare(q);
        IZetherToken.G1 memory c = k.a.cAud2[1];
        (bytes memory w,) = prover.audCopy(ver, chloe.y, 12, _tAud(k.s, 1));
        k.a.cAud2[1] = _zPoint(w, 0);
        k.proof = _prove(q, k);
        _notProved(k);
        k.a.cAud2[1] = c;
        IZetherToken.G1 memory d = k.t.legs[1].dAud;
        k.t.legs[1].dAud = _zPoint(ver.g1MulBase(77), 0);
        k.proof = _prove(q, k);
        _notProved(k);
        k.t.legs[1].dAud = d;
        k.proof = _prove(q, k);
        _send(k);
    }

    /// The built entry's direct proof here and this entry's there.
    function test_builtProof_refusedBothWays() public {
        tok = _token(2, 0, 0);
        for (uint8 mode; mode < 2; ++mode) {
            Ask memory q = _ask(2, mode);
            Call memory k = _made(q);
            Tx memory x = _proveMulti(tok, alice, q.to, q.v, BAL, _none(), ZetherTypes.TransferMode(mode));
            IZetherToken.ZetherMulti memory t = _zMulti(x.payload, _none());
            bytes memory p = k.proof;
            k.proof = x.proof;
            _notProved(k);
            k.proof = p;
            uint256 snap = vm.snapshotState();
            _send(k);
            vm.revertToState(snap);
            vm.expectRevert(IZetherToken.ProofRejected.selector);
            _twin(mode, t, p);
            _twin(mode, t, x.proof);
            vm.revertToState(snap);
        }
    }

    function _twin(uint8 mode, IZetherToken.ZetherMulti memory t, bytes memory proof) private {
        if (mode == 0) tok.mtxConfidentialTransferCompact(t, audUA, 0, proof);
        else tok.mtxConfidentialTransfer(t, audUA, 0, proof);
    }

    /// SAU-0031: the direct call's binding word, read from the statement: this form's tag, the token's auditor and its flag, C's
    /// call having it without the token's auditor's copies too.
    function test_binding_names() public {
        tok = _token(2, 0, 0);
        bytes32 tag = keccak256("SCAAS-ZETHER-AUDITOR2-V1");
        for (uint256 i; i < 2; ++i) {
            audOut = i == 1;
            Call memory k = _bare(_ask(1, 1));
            bytes memory st = tok.transferSecondAuditorStatement(k.t, k.a, 0);
            bytes32 want = keccak256(abi.encode(tag, i == 0 ? audUA : bytes32(0), uint8(0)));
            assertTrue(_contains(st, want), "the binding in the header");
            assertFalse(_contains(st, keccak256(abi.encode(tag, bytes32(0), uint8(1)))), "control");
        }
    }

    function _contains(bytes memory b, bytes32 w) private pure returns (bool) {
        for (uint256 i; i < 512; i += 32) {
            if (bytes32(_slice(b, i, 32)) == w) return true;
        }
        return false;
    }

    /// ABS-0015: with its flag the token's auditor must be the payer's (1) or a payee's (2).
    function test_assignmentFlag() public {
        tok = _token(2, 0, 0);
        tok.enrolAuditorKey(ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), uid);
        Ask memory q = _ask(1, 1);
        for (uint8 f = 1; f < 3; ++f) {
            Call memory k = _bare(q);
            (k.a.auditorUA, k.a.auditorCheck) = (_uaOfKey(X_L), f);
            // both parties resolve to the shared auditor
            _refused(k, abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, _uaOfKey(X_L), audUA));
        }
        assertEq(tok.entryAuditorUA(_send(_made(q))), 0, "the shared auditor: no word");
        q.bal -= q.v[0];
        _nameAuditor(X_L, 0);
        bytes32 ref = _send(_made(q));
        assertEq(tok.entryAuditorUA(ref), _uaOfKey(X_L), "a listed auditor is recorded beside C (ABS-0008)");
        assertEq(tok.auditorKeyOf(ref), ZetherKeys.pub(X_L, bls));
        assertEq(tok.secondAuditorOf(ref).secondAuditorUA, cId);
    }

    /// ABS-0001, direct and signed: the state's auditor a payment names is the one its copies are under and on the list now; without
    /// the copies it names none. The proof does not hold the name, so a signed payment has no other check of it.
    function test_auditorChoice_refused() public {
        tok = _token(2, 0, 0);
        _public(tok, payer, 100);
        tok.enrolAuditorKey(ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), uid);
        tok.disableAuditor(_uaOfKey(X_L), uid);
        for (uint256 i; i < 2; ++i) {
            audOut = i == 1;
            if (audOut) _choice(audUA, abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
            else _choice(0, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, bytes32(0)));
            for (uint256 x = X_L; x < X_L + 2; ++x) {
                // taken off the list, never on it
                _choice(_uaOfKey(x), abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, _uaOfKey(x)));
            }
        }
    }

    function _choice(bytes32 named, bytes memory err) private {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 5);
        Ask memory q = _ask(2, 0);
        Call memory k = _made(q);
        k.a.auditorUA = named;
        _refused(k, err);
        q.binding = _uaBindingOf(tok, e);
        k = _made(q);
        bytes32 own = k.a.auditorUA;
        k.a.auditorUA = named;
        IUARegistry.UASig memory sig = _eoa(_signedDigest(e, k));
        vm.expectRevert(err);
        tok.mtxConfidentialTransferSecondAuditor(e, k.t, k.a, k.proof, sig);
        k.a.auditorUA = own;
        sig = _eoa(_signedDigest(e, k));
        uint256 snap = vm.snapshotState();
        tok.mtxConfidentialTransferSecondAuditor(e, k.t, k.a, k.proof, sig);
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ relayed (row 7)

    function test_signedEntry_andItsFields() public {
        tok = _token(2, 0, 0);
        _public(tok, payer, 100);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 5);
        (e.relayer, e.feeRecipient) = (address(0x1111), address(0x2222)); // unbound words: no digest reads them
        Ask memory q = _ask(2, 0);
        (q.payId, q.binding) = (PAY, _uaBindingOf(tok, e));
        Call memory k = _made(q);
        IUARegistry.UASig memory sig = _eoa(_signedDigest(e, k));
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 5; ++i) {
            Call memory x = abi.decode(abi.encode(k), (Call));
            if (i == 0) x.a.secondAuditorUA = ZetherTypes.UA.unwrap(_user(0xC4A, address(0xC5)).ua);
            if (i == 1) x.a.payId = 0;
            if (i == 2) x.a.recordMode = 1;
            if (i == 3) x.a.auditorCheck = 1;
            if (i == 4) x.a.auditorUA = 0;
            vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
            tok.mtxConfidentialTransferSecondAuditor(e, x.t, x.a, x.proof, sig);
            vm.revertToState(snap);
        }
        // lifted out of its envelope the proof is no direct call's
        _notProved(k);
        vm.prank(relayer);
        bytes32 ref = tok.mtxConfidentialTransferSecondAuditor(e, k.t, k.a, k.proof, sig);
        _landed(q, k, ref, true, 0);
        assertEq(
            tok.balanceOf(address(0x2222)), 5, "the fee: to the recipient the submitter names, no field binding it"
        );
        assertEq(tok.balanceOf(payer), 95);
    }

    /// Through the generic entry, fee 0, the proof bound to the envelope of the address path.
    function test_executeMetaTransaction_feeZero() public {
        tok = _token(2, 0, 0);
        MetaTxLib.MetaTransaction memory m = MetaTxLib.MetaTransaction({
            from: payer,
            data: "",
            batch: 9,
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_FEE_FIXED,
            relayer: address(0),
            fee: 0,
            feeRecipient: address(0)
        });
        Ask memory q = _ask(1, 1);
        q.binding = _addrBinding(tok, m);
        Call memory k = _made(q);
        m.data = abi.encodeCall(IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, k.proof));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(tok), m));
        vm.prank(relayer);
        assertTrue(tok.executeMetaTransaction(m, abi.encodePacked(r, s, v)));
        _landed(q, k, _ref(tok, alice, 0), true, 0);
    }

    // ------------------------------------------------------------------ helpers

    /// `k` is refused with `err` and the token writes nothing.
    function _refused(Call memory k, bytes memory err) private {
        vm.record();
        vm.expectRevert(err);
        _send(k);
        (, bytes32[] memory w) = vm.accesses(address(tok));
        assertEq(w.length, 0, "no state written");
    }

    /// Only the proof refuses `k`.
    function _notProved(Call memory k) private {
        _refused(k, abi.encodeWithSelector(IZetherToken.ProofRejected.selector));
    }
}

/// Every test of the transfer with C on a kind 3 token (SAU-0080 rows 7, 8, 23): its own allow-list, fee rule and module.
contract ZetherSecondAuditorKind3Test is ZetherSecondAuditorTest {
    function _kind() internal pure override returns (IOpenFactory.TokenKind) {
        return IOpenFactory.TokenKind.WRAPPED_ZETHER;
    }
}
