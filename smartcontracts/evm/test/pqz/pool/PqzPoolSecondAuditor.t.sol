// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {PqzPoolSecondAuditorKit} from "./PqzPoolSecondAuditorKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {nid} from "../../helpers/Ids.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {
    POOL_SINK,
    PoolNotCanonical,
    PqzPoolNullifierRecord,
    PqzPoolOutput,
    PqzPoolSpendRecord,
    PqzPoolStepARecord,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {
    PqzPoolPayWithTaxSecondAuditor,
    PqzPoolSecondAuditorTyped,
    PqzPoolTaxSecondAuditorOutput
} from "../../../src/pqz/pool/PqzPoolSecondAuditorTypes.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";

/// @notice The pool's payouts with a second auditor C (spec 2026-12-27-second-auditor.md, SAU-0004, SAU-0025, SAU-0026, SAU-0033,
///         SAU-0038, SAU-0076) on kinds 4, 5, 12 and 13: the merged one, step A and step B, each shape landing with its statement and its
///         bytes in state, and every refusal beside the same call landing. The taxed step B: `PqzPoolSecondAuditorTax.t.sol`. UNAUDITED.
abstract contract PqzPoolSecondAuditorBase is PqzPoolSecondAuditorKit {
    // ------------------------------------------------------------------ the shapes land

    function _exact(uint8 op, bytes memory st) internal {
        _mockOp(op, 0);
        vm.mockCall(PQZ, abi.encodePacked(op, uint32(st.length), st, PROOF), abi.encode(uint256(1)));
    }

    function test_merged_everyShapeLands() public {
        for (uint256 i; i < 4; ++i) {
            (aMode, creator) = (i & 1 != 0 ? 2 : 0, i & 2 != 0);
            _useMerged(bytes32(0x3E0 + i));
            bytes32 ref = i & 1 != 0 ? aud : bytes32(0);
            for (uint256 k; k < 2; ++k) {
                Merged memory m = _merged(i * 10 + k + 1, k == 0 ? bytes32(0) : PAY_ID);
                bytes memory st = _hiddenRef(m, ref);
                assertEq(_second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a), st, "the statement");
                _exact(21, st);
                (uint256 total, uint256 paid) = (tok.totalShielded(), tok.balanceOf(feeToA()));
                _landMerged(m);
                _checkPayout(m.x, m.w.nullifier, ref, m.a.payId, k);
                PqzPoolNullifierRecord memory n = _pool().poolNullifier(m.w.nullifier);
                assertEq(abi.encode(n.kind, n.fee, n.salt), abi.encode(uint8(5), FEE_A, SALT), "the nullifier record");
                assertEq(n.proofHash, keccak256(PROOF), "CTR-PQZ-0083");
                assertEq(uint256(n.vMemo[0]), creator ? 7 : 0);
                assertEq(uint256(n.vMemo[1]), creator ? 9 : 0);
                assertEq(uint256(_lastSpend().spendEvent), 9);
                assertEq(tok.totalShielded(), total - FEE_A, "the fee alone leaves");
                assertEq(tok.balanceOf(feeToA()), paid + FEE_A * SCALE);
                assertEq(_second().poolStepASecondAuditor(m.w.nullifier).secondAuditorUA, 0, "no step A");
            }
        }
    }

    function _hiddenRef(Merged memory m, bytes32 epochAud) internal view returns (bytes memory st) {
        string memory flags = string.concat(creator ? "A0C1L0U" : "A0C0L0U", epochAud == 0 ? "0" : "1");
        st = bytes.concat(
            _headRef(_tagRef2("WITHDRAW-HIDDEN-AUD2", flags), PqzSet.PQZH_POOL_AUD2_ID_MDS, _ctxHidden(m)),
            abi.encode(m.w.root, m.w.nullifier, m.w.changeLeaf)
        );
        if (creator) st = bytes.concat(st, _memoSaltRef());
        return bytes.concat(st, bytes8(m.w.fee), _tailRef(m.x, bob, epochAud));
    }

    function _memoSaltRef() internal pure returns (bytes memory) {
        (uint64 s0, uint64 s1) = (uint64(uint128(SALT) >> 64), uint64(uint128(SALT)));
        return abi.encodePacked(uint64(7), uint64(9), uint64(s0 % PqzSet.Q), uint64(s1 % PqzSet.Q));
    }

    function test_steps_precompile() public {
        _bothSteps(aud);
    }

    function test_steps_noAuditor() public {
        (aMode, pMatrix, creator) = (0, 1, true);
        _newPool("none");
        _bothSteps(0);
    }

    function test_steps_offchain() public {
        _useOff(false, "off");
        _bothSteps(aud);
    }

    function test_steps_opening() public {
        pMatrix = 1;
        _useOff(true, "open");
        _bothSteps(aud);
        aMode = 0;
        _useOff(true, "open0");
        _bothSteps(0);
    }

    /// Two payouts, without a reference and with one: step A leaves its record and nothing of C's; step B pays.
    function _bothSteps(bytes32 epochAud) internal {
        for (uint256 i; i < 2; ++i) {
            bytes32 payId = i == 0 ? bytes32(0) : PAY_ID;
            uint64 feeB = i == 0 ? FEEB : 0;
            uint256 total = tok.totalShielded();
            _stepAChecked(i + 1, feeB, payId);
            assertEq(tok.totalShielded(), total - FEE_A);
            StepB memory s = _stepBC(i + 1);
            bytes memory st = bytes.concat(
                _headRef(_tagRef2("NOTE-OUT-AUD2", epochAud == 0 ? "A0C0L0U0" : "A0C0L0U1"), _idRef(), _ctxB(s)),
                abi.encode(_c((i + 1) * 3 + 3)),
                _tailRef(s.x, bob, epochAud)
            );
            assertEq(_second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a), st, "step B's statement");
            _exact(20, st);
            vm.expectEmit(address(tok));
            emit IPqzSecondAuditor.SecondAuditorNamed(cAud, _entry(s.b.nullifier), uint64(i), true);
            vm.expectEmit(address(tok));
            emit IPqzPool.PoolStepB(s.b.nullifier, bob, feeB);
            _landB(s);
            _checkPayout(s.x, s.b.nullifier, epochAud, payId, i);
            IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory r = _second().poolStepASecondAuditor(s.b.nullifier);
            assertTrue(r.stepA.consumed);
            assertEq(r.stepA.proofHash, keccak256(PROOF), "step B's, in the record it consumed");
            assertEq(r.payId, payId);
            assertEq(uint256(_lastSpend().spendEvent), 8);
            assertEq(tok.totalShielded(), total - FEE_A - feeB);
        }
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
    }

    function _stepAChecked(uint256 seed, uint64 feeB, bytes32 payId) internal {
        PqzPoolWithdrawStepA memory w = _saC(seed, feeB);
        bytes memory st = _pool().poolStepAStatement(w);
        assertTrue(_wordOf(st, 5) != _ctxA(w, cAud, payId), "control: another struct");
        bytes32 ctx = _ctxA(w, cAud, payId);
        assembly ("memory-safe") { mstore(add(st, 192), ctx) }
        assertEq(_second().poolStepASecondAuditorStatement(w, _argsA(payId)), st, "the built statement, its ctx");
        _exact(9, st);
        uint64 listed = _second().secondAuditorEntryCount(cAud);
        vm.recordLogs();
        _stepAC(seed, feeB, payId);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != IPqzSecondAuditor.SecondAuditorNamed.selector, "no payment for C yet");
        }
        bytes32 ref = _entry(w.nullifier);
        IPqzSecondAuditor.SecondAuditorRecord memory z;
        z.payId = payId;
        assertEq(abi.encode(_second().secondAuditorOf(ref)), abi.encode(z), "the reference alone");
        assertEq(uint256(_second().secondAuditorEntryCount(cAud)), listed, "no list entry");
        PqzPoolNullifierRecord memory n = _pool().poolNullifier(w.nullifier);
        assertEq(abi.encode(n.kind, n.fee), abi.encode(uint8(4), FEE_A), "the nullifier record");
        assertEq(abi.encode(n.recipient, n.feeRecipient), new bytes(64), "no link, no reader of the two");
        assertEq(n.proofHash, keccak256(PROOF), "step A's own hash");
        PqzPoolSpendRecord memory sp = _lastSpend();
        assertEq(uint256(sp.spendEvent), 7);
        PqzPoolStepARecord memory none;
        assertEq(abi.encode(sp.stepA), abi.encode(none), "the built record is not written");
        _checkPage(w, payId);
    }

    /// The page a wallet's recovery reads, at the spend log's positions, and the keyed view.
    function _checkPage(PqzPoolWithdrawStepA memory w, bytes32 payId) internal view {
        (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[] memory p, uint64 n) =
            _second().poolSecondAuditorSpends(0, 100);
        assertEq(p.length, n);
        PqzPoolStepARecord memory a = p[n - 1].stepA;
        assertEq(abi.encode(a.cw, a.recipient, a.wMemo, a.feeB), abi.encode(w.cw, w.recipient, w.wMemo, w.feeB));
        assertFalse(a.consumed);
        assertEq(abi.encode(p[n - 1].secondAuditorUA, p[n - 1].payId), abi.encode(cAud, payId), "C and the reference");
        assertEq(abi.encode(p[n - 1]), abi.encode(_second().poolStepASecondAuditor(w.nullifier)));
    }

    /// The set's committed statements of ops 20 and 21: the tag, the id, the length and the ciphertexts' place.
    function test_statementViews_vectors() public {
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/stmts-aud2.json"));
        uint256 seen;
        for (uint256 i; vm.keyExistsJson(j, string.concat(".rows[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".rows[", vm.toString(i), "]");
            if (vm.parseJsonUint(j, string.concat(r, ".op")) == 22) continue;
            _vecRow(j, r);
            ++seen;
        }
        assertEq(seen, 12, "six tags, two matrices");
    }

    function _vecRow(string memory j, string memory r) private {
        uint256 snap = vm.snapshotState();
        bytes memory flags = bytes(vm.parseJsonString(j, string.concat(r, ".flags")));
        (creator, aMode) = (flags[3] == "1", flags[7] == "1" ? 2 : 0);
        pMatrix = keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".matrix")))) == keccak256("p2") ? 1 : 0;
        bool steps = vm.parseJsonUint(j, string.concat(r, ".op")) == 20;
        // a plain token of the Cauchy matrix has the two steps when it is `OFFCHAIN`
        if (steps && !_regulated() && pMatrix == 0) _useOff(false, "vec");
        else _newPool("vec");
        bytes memory st = vm.parseJsonBytes(j, string.concat(r, ".stmt"));
        bytes memory got;
        if (steps) {
            _stepAC(1, 0, 0);
            StepB memory s = _stepBC(1);
            _raw(s.x, st);
            s.a.vSecondAuditor = s.x.vC;
            got = _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a);
        } else {
            Merged memory m = _merged(1, 0);
            _raw(m.x, st);
            m.a.vSecondAuditor = m.x.vC;
            got = _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a);
        }
        assertEq(got.length, st.length, r);
        assertEq(_slice(got, 0, 64), _slice(st, 0, 64), "tag and id");
        uint256 k = PqzCt.PK + PqzCt.V * (aMode == 0 ? 2 : 3);
        assertEq(_slice(got, st.length - k, k), _slice(st, st.length - k, k), "the ciphertexts");
        vm.revertToState(snap);
    }

    /// `x`'s ciphertexts read from the end of `st`.
    function _raw(Out memory x, bytes memory st) private pure {
        uint256 at = st.length;
        for (uint256 i = 4; i > 0; --i) {
            at -= x.raw[i - 1].length;
            x.raw[i - 1] = _slice(st, at, x.raw[i - 1].length);
        }
        (x.o.u, x.o.vRecipient) = (_packed(x.raw[0]), _packed(x.raw[1]));
        (x.o.vAuditor, x.vC) = (_packed(x.raw[2]), _packed(x.raw[3]));
    }

    // ------------------------------------------------------------------ the words a form writes (SAU-0034)

    /// SAU-0080 row 9, the new slots of each step beside its twin's on the same state, without the link and with it. Step A: C's UA,
    /// with the link the payee in the nullifier record, with a reference its word and the record's `entryRef`. Step B: the two record
    /// words and the list's, a reference or not.
    function test_slots_byStep() public {
        _mockOp(11, 1);
        for (uint256 i; i < 2; ++i) {
            pLink = i == 1;
            _newPool(bytes32(0x510 + i));
            PqzPoolWithdrawStepA memory w = _saC(1, 0);
            uint256 twin = _newSlots(abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (w, PROOF, noVerdict())));
            assertEq(_newSlots(_callA(w, _argsA(0))), twin + 1 + i, "step A");
            assertEq(_newSlots(_callA(w, _argsA(PAY_ID))), twin + 3 + i, "step A with a reference");
            _stepA(1, 0);
            _stepAC(2, 0, 0);
            _stepAC(3, 0, PAY_ID);
            _stepAC(4, 0, 0);
            for (uint256 k = 1; pLink && k < 5; ++k) {
                _landLink(k);
            }
            _landB(_stepBC(4)); // the list's length and the payee's count are words already
            (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(1, true);
            twin = _newSlots(abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, PROOF, noVerdict())));
            assertEq(_newSlots(_callB(_stepBC(2))), twin + 3, "step B");
            assertEq(_newSlots(_callB(_stepBC(3))), twin + 3, "step B with a reference");
        }
    }

    /// The same of the merged payout: the three words, and the reference's when one is given.
    function test_slots_merged() public {
        _useMerged("slots");
        _mockOp(10, 1);
        _landMerged(_merged(1, 0));
        Merged memory m = _merged(2, 0);
        uint256 twin = _newSlots(abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (m.w, m.x.o, PROOF, noVerdict())));
        assertEq(_newSlots(_callMerged(m)), twin + 3, "merged");
        assertEq(_newSlots(_callMerged(_merged(2, PAY_ID))), twin + 4, "merged with a reference");
    }

    // ------------------------------------------------------------------ `ctx` and the proof (SAU-0033)

    /// Each word C adds is in the proof's `ctx`: the call that changes one after the proof is refused, the proven one lands.
    function test_addedWords_boundByTheProof() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a = _argsA(PAY_ID);
        _exact(9, _second().poolStepASecondAuditorStatement(w, a));
        bytes memory no = _err(IPqzToken.ProofRejected.selector);
        a.secondAuditorUA = carol;
        _refusedCall(_callA(w, a), no);
        a = _argsA(PAY_ID);
        a.payId = 0;
        _refusedCall(_callA(w, a), no);
        a.payId = keccak256("another");
        _refusedCall(_callA(w, a), no);
        _second().mtxPoolWithdrawStepASecondAuditor(w, _argsA(PAY_ID), PROOF, noVerdict());
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        _useMerged("bound");
        Merged memory m = _merged(1, PAY_ID);
        _exact(21, _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a));
        m.a.secondAuditorUA = carol;
        _refusedCall(_callMerged(m), no);
        (m.a.secondAuditorUA, m.a.payId) = (cAud, 0);
        _refusedCall(_callMerged(m), no);
        (m.a.payId, m.a.vSecondAuditor) = (PAY_ID, m.x.o.vRecipient);
        _refusedCall(_callMerged(m), no);
        m.a.vSecondAuditor = m.x.vC;
        _landMerged(m);
    }

    /// One byte of C's copy changed after the proof, still a canonical ciphertext: refused at each entry that carries it, the proven
    /// call lands, and no second time.
    function test_changedCopyByte_refused() public {
        bytes memory no = _err(IPqzToken.ProofRejected.selector);
        _stepAC(1, 0, PAY_ID);
        StepB memory s = _stepBC(1);
        _exact(20, _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a));
        s.a.vSecondAuditor[s.a.vSecondAuditor.length - 1] ^= 0x01;
        _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a); // control: the decoder takes it
        _refusedCall(_callB(s), no);
        s.a.vSecondAuditor[s.a.vSecondAuditor.length - 1] ^= 0x01;
        _landB(s);
        _refusedCall(_callB(s), _err(IPqzPool.PoolStepAConsumed.selector));
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        _refusedCall(_callA(w, _argsA(PAY_ID)), _err(IPqzPool.NullifierSpent.selector));
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        _useMerged("byte");
        Merged memory m = _merged(1, 0);
        _exact(21, _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a));
        m.a.vSecondAuditor[m.a.vSecondAuditor.length - 1] ^= 0x01;
        _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a);
        _refusedCall(_callMerged(m), no);
        m.a.vSecondAuditor[m.a.vSecondAuditor.length - 1] ^= 0x01;
        _landMerged(m);
        _refusedCall(_callMerged(m), _err(IPqzPool.NullifierSpent.selector));
    }

    /// A built step A's proof is none of the entry with C, and the reverse; the typehashes are the type strings'.
    function test_proofOfTheTwin_refused() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        _exact(9, _pool().poolStepAStatement(w));
        _refusedCall(_callA(w, _argsA(0)), _err(IPqzToken.ProofRejected.selector));
        uint256 snap = vm.snapshotState();
        _pool().mtxPoolWithdrawStepA(w, PROOF, noVerdict());
        vm.revertToState(snap);
        _exact(9, _second().poolStepASecondAuditorStatement(w, _argsA(0)));
        vm.mockCall(PQZ, _in(9, _pool().poolStepAStatement(w)), abi.encode(uint256(0)));
        IPqzPool p = _pool();
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        p.mtxPoolWithdrawStepA(w, PROOF, noVerdict());
        _stepAC(1, 0, 0);
        assertEq(
            PqzPoolSecondAuditorTyped.WITHDRAW_HIDDEN_TYPEHASH, keccak256(bytes(string.concat(H_TYPE, D_TYPE, G_TYPE)))
        );
        assertEq(
            PqzPoolSecondAuditorTyped.WITHDRAW_STEP_A_TYPEHASH, keccak256(bytes(string.concat(A_TYPE, D_TYPE, G_TYPE)))
        );
        assertEq(PqzPoolSecondAuditorTyped.WITHDRAW_STEP_B_TYPEHASH, keccak256(bytes(string.concat(B_TYPE, G_TYPE))));
    }

    /// Step A's proof is checked by the module and not by the library that writes: a proof with one bit changed, or a statement whose
    /// verdict is over another, is refused by the twin's names with no word written, no spend listed; the proven call lands, and the
    /// record keeps the hash of the proof that was checked.
    function test_stepA_wrongProof_refused() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a = _argsA(PAY_ID);
        bytes memory bad = bytes.concat(PROOF);
        bad[0] ^= 0x01;
        _exact(9, _second().poolStepASecondAuditorStatement(w, a));
        _wrongStepA(w, a, bad, noVerdict(), _err(IPqzToken.ProofRejected.selector));
        _wrongStepA(w, a, "", noVerdict(), _err(IPqzToken.ProofRejected.selector));
        _landedStepA(w, a, noVerdict());
        _useOff(false, "wrong");
        w = _saC(1, 0);
        bytes32 id = _pool().poolPsid();
        IPqzToken.PqzSignedVerdict memory v = _signTax(_second().poolStepASecondAuditorStatement(w, a), id);
        _wrongStepA(w, a, bad, v, abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(4)));
        IPqzToken.PqzSignedVerdict memory twin = _signTax(_pool().poolStepAStatement(w), id);
        _wrongStepA(w, a, PROOF, twin, abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        _landedStepA(w, a, v);
    }

    function _wrongStepA(
        PqzPoolWithdrawStepA memory w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a,
        bytes memory proof,
        IPqzToken.PqzSignedVerdict memory v,
        bytes memory err
    ) internal {
        (, uint64 spends) = _pool().poolSpends(0, 0);
        _refusedCall(abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, a, proof, v)), err);
        (, uint64 after_) = _pool().poolSpends(0, 0);
        assertEq(abi.encode(_pool().poolNullifier(w.nullifier).kind, after_), abi.encode(uint8(0), spends), "unspent");
    }

    function _landedStepA(
        PqzPoolWithdrawStepA memory w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a,
        IPqzToken.PqzSignedVerdict memory v
    ) internal {
        _second().mtxPoolWithdrawStepASecondAuditor(w, a, PROOF, v);
        PqzPoolNullifierRecord memory n = _pool().poolNullifier(w.nullifier);
        assertEq(abi.encode(n.kind, n.proofHash), abi.encode(uint8(4), keccak256(PROOF)), "the checked proof's hash");
    }

    function _in(uint8 op, bytes memory st) internal pure returns (bytes memory) {
        return abi.encodePacked(op, uint32(st.length), st, PROOF);
    }

    /// SAU-0025: step B's verdict names the id of ops 20 and 21, step A's the built one: each other id of the token is refused, the
    /// built pool's at step B among them.
    function test_verdict_idOfTheForm() public {
        _useOff(false, "verdict");
        bytes32 own = _second().poolSecondAuditorPsid();
        bytes32 built = _pool().poolPsid();
        bytes memory no = abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2));
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        bytes memory st = _second().poolStepASecondAuditorStatement(w, _argsA(0));
        IPqzToken.PqzSignedVerdict memory v = _signTax(st, own);
        _refusedCall(abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(0), PROOF, v)), no);
        _stepAC(1, 0, 0); // the control: under `built`
        StepB memory s = _stepBC(1);
        st = _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a);
        bytes32[4] memory ids = [
            built,
            pMatrix == 0 ? PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS : PqzSet.PQZH_POOL_TAX_AUD2_ID_P2,
            tok.proofSystemId(),
            pMatrix == 0 ? PqzSet.PQZH_POOL_AUD2_ID_P2 : PqzSet.PQZH_POOL_AUD2_ID_MDS
        ];
        for (uint256 i; i < 4; ++i) {
            v = _signTax(st, ids[i]);
            _refusedCall(
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, PROOF, v)), no
            );
        }
        _landB(s);
    }

    /// SAU-0076: with a carried proof or without it on a `HASH` token, the hash in state both times; a `PROOF` token refuses none.
    function test_proofHash_carriedOrNot() public {
        for (uint8 carry; carry < 2; ++carry) {
            pCarry = carry;
            _useOff(false, bytes32(uint256(0xCA00) + carry));
            PqzPoolWithdrawStepA memory w = _saC(1, 0);
            IPqzToken.PqzSignedVerdict memory v =
                _signTax(_second().poolStepASecondAuditorStatement(w, _argsA(0)), _pool().poolPsid());
            _carried(
                carry,
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(0), "", v)),
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(0), hex"0bad", v)),
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(0), PROOF, v)),
                "step A"
            );
            assertEq(_pool().poolNullifier(w.nullifier).proofHash, keccak256(PROOF));
            StepB memory s = _stepBC(1);
            v = _verdictB(s);
            _carried(
                carry,
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, "", v)),
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, hex"0bad", v)),
                abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, PROOF, v)),
                "step B"
            );
            assertEq(_second().poolStepASecondAuditor(w.nullifier).stepA.proofHash, keccak256(PROOF));
        }
    }

    /// `empty` lands on a `HASH` token alone, `wrong` on neither, `whole` on both and stays landed. The empty call's bytes are logged
    /// beside the 131,072 a public node takes by default: a figure, no limit of the token's.
    function _carried(uint8 carry, bytes memory empty, bytes memory wrong, bytes memory whole, string memory what)
        internal
    {
        _refusedCall(wrong, abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(4)));
        if (carry == 0) {
            _refusedCall(empty, _err(IPqzToken.PqzProofMissing.selector));
        } else {
            uint256 snap = vm.snapshotState();
            _ok(empty);
            vm.revertToState(snap);
            console2.log(string.concat("CARRY ", PqzSet.NAME, " | ", what, " with C, calldata"), empty.length);
        }
        _ok(whole);
    }

    function _ok(bytes memory data) internal {
        (bool ok, bytes memory r) = address(tok).call(data);
        assertTrue(ok, string(r));
    }

    // ------------------------------------------------------------------ who C may not be, and its key (SAU-0004)

    function test_c_stepA() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a = _argsA(0);
        a.secondAuditorUA = 0;
        _refusedCall(_callA(w, a), _err(IPqzSecondAuditor.SecondAuditorRequired.selector));
        a.secondAuditorUA = _mldsaUA(77); // a UA without a PQZ key
        _refusedCall(_callA(w, a), _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, a.secondAuditorUA));
        bytes32[2] memory party = [bob, aud];
        for (uint256 i; i < 2; ++i) {
            a.secondAuditorUA = party[i];
            _refusedCall(_callA(w, a), _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, party[i]));
        }
        // C's refusal before the built ones of the payee and the auditor, after every cheaper check
        (a.secondAuditorUA, w.recipient) = (0, aud);
        _refusedCall(_callA(w, a), _err(IPqzSecondAuditor.SecondAuditorRequired.selector));
        a.secondAuditorUA = cAud;
        _refusedCall(_callA(w, a), _err(IPqzToken.AuditorAsParty.selector, aud));
        (a.secondAuditorUA, w.root) = (0, _c(99));
        _refusedCall(_callA(w, a), _err(IPqzPool.UnknownRoot.selector));
        w = _saC(1, 0);
        a.secondAuditorUA = feeTo; // the fee recipient takes a public fee and is no party, but has no key here
        _refusedCall(_callA(w, a), _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, feeTo));
        w.feeRecipient = cAud;
        a.secondAuditorUA = cAud;
        _ok(_callA(w, a));
    }

    function test_c_stepB() public {
        _useOff(false, "keys");
        _stepAC(1, 0, 0);
        StepB memory s = _stepBC(1);
        _sameKeys(_callB(s), true);
        s.a.secondAuditorKeyVersion = 1;
        _refusedCall(
            _callB(s),
            abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, uint64(1), uint64(0))
        );
        s.a.secondAuditorKeyVersion = 0;
        _landB(s);
    }

    function test_c_merged() public {
        _useMerged("c");
        Merged memory m = _merged(1, 0);
        bytes32[2] memory party = [bob, aud];
        for (uint256 i; i < 2; ++i) {
            m.a.secondAuditorUA = party[i];
            _refusedCall(_callMerged(m), _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, party[i]));
        }
        m.a.secondAuditorUA = 0;
        _refusedCall(_callMerged(m), _err(IPqzSecondAuditor.SecondAuditorRequired.selector));
        m.a.secondAuditorUA = _mldsaUA(77);
        _refusedCall(_callMerged(m), _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, m.a.secondAuditorUA));
        (m.a.secondAuditorUA, m.a.secondAuditorKeyVersion) = (cAud, 3);
        _refusedCall(
            _callMerged(m),
            abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, uint64(3), uint64(0))
        );
        m.a.secondAuditorKeyVersion = 0;
        _sameKeys(_callMerged(m), false);
        _landMerged(m);
    }

    address internal constant COPY = address(0xC0B1); // another pointer to the same key bytes

    /// Two of the payee's, the auditor's and C's keys equal by their bytes: `KeyReused` of the later one, C the last.
    function _sameKeys(bytes memory data, bool scoped) internal {
        bytes32[3] memory who = [bob, aud, cAud];
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                bytes memory q = scoped
                    ? abi.encodeCall(IUARegistry.pqzScopedKeyOf, (who[j], address(tok)))
                    : abi.encodeCall(IUARegistry.pqzKeyOf, (who[j]));
                (, bytes memory own) = address(reg).staticcall(q);
                address k;
                if (scoped) (, k,,) = reg.pqzScopedKeyOf(who[i], address(tok));
                else (, k,,) = reg.pqzKeyOf(who[i]);
                vm.etch(COPY, k.code);
                vm.mockCall(address(reg), q, abi.encode(uint64(0), COPY, bytes32(0), true));
                _refusedCall(data, _err(IPqzToken.KeyReused.selector, who[j]));
                vm.mockCall(address(reg), q, own);
            }
        }
    }

    /// The UA other tokens take as their auditor is C like any other where the payout has no auditor's copy.
    function test_c_anAuditorOfOtherTokens() public {
        aMode = 0;
        _newPool("roles");
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a = _argsA(0);
        a.secondAuditorUA = aud; // no auditor on this token: a UA like any other
        _ok(_callA(w, a));
        assertEq(_second().poolStepASecondAuditor(w.nullifier).secondAuditorUA, aud);
    }

    // ------------------------------------------------------------------ the two steps (SAU-0033)

    /// A key that moved, or that equals another's bytes, consumes nothing: step B lands when made again for the current versions.
    function test_between_keysMoved() public {
        _useOff(false, "moved");
        _stepAC(1, FEEB, PAY_ID);
        StepB memory old = _stepBC(1);
        _scoped(cAud, address(tok), _spk(++keySeed), false);
        _refusedCall(
            _callB(old),
            abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, uint64(0), uint64(1))
        );
        _scoped(bob, address(tok), _spk(++keySeed), false);
        old.a.secondAuditorKeyVersion = 1;
        _refusedCall(_callB(old), abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(0), uint64(1)));
        assertFalse(_second().poolStepASecondAuditor(_nf(1)).stepA.consumed);
        StepB memory s = _stepBC(1);
        _landB(s);
        _checkPayout(s.x, s.b.nullifier, aud, PAY_ID, 0);
    }

    /// The steps A of the two kinds are no input of each other's steps B; one nullifier set holds both.
    function test_kindsApart() public {
        _stepA(1, 0);
        _stepAC(2, 0, 0);
        bytes memory no = _err(IPqzPool.PoolStepAUnknown.selector);
        _mockOp(11, 1);
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(2, true);
        _refusedCall(abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, PROOF, noVerdict())), no);
        if (_regulated()) {
            Pay memory p = _pp(false, false, true, 2);
            _refusedCall(abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, PROOF, noVerdict())), no);
        }
        StepB memory s = _stepBC(1);
        _refusedCall(_callB(s), no);
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        _refusedCall(_callA(w, _argsA(0)), _err(IPqzPool.NullifierSpent.selector));
        w = _sa(2, 0);
        _refusedCall(
            abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (w, PROOF, noVerdict())),
            _err(IPqzPool.NullifierSpent.selector)
        );
        (b, o) = _untaxed(1, true);
        _ok(abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, PROOF, noVerdict())));
        s = _stepBC(2);
        _landB(s);
        _refusedCall(_callB(s), _err(IPqzPool.PoolStepAConsumed.selector));
    }

    /// The built link serves a step A with C: step B waits for it; it pays the fee to the fee recipient step A named, or, that one
    /// refused (kinds 12 and 13), to the payout's payee, both read from the nullifier record.
    function test_link() public {
        pLink = true;
        _newPool("link");
        for (uint256 i; i < 2; ++i) {
            _stepAC(i + 1, 0, 0);
            StepB memory s = _stepBC(i + 1);
            _refusedCall(_callB(s), _err(IPqzPool.PoolLinkPending.selector));
            PqzPoolNullifierRecord memory n = _pool().poolNullifier(s.b.nullifier);
            assertEq(abi.encode(n.recipient, n.feeRecipient), abi.encode(bob, feeTo));
            (uint256 had, uint256 bobs) = (tok.balanceOf(feeToA()), IUALedger(address(tok)).balanceOfUA(bob));
            bool refused = i == 1 && _regulated();
            if (refused) _freeze(feeTo);
            _landLink(i + 1);
            assertEq(tok.balanceOf(feeToA()), had + (refused ? 0 : FEE_A * SCALE));
            assertEq(IUALedger(address(tok)).balanceOfUA(bob), bobs + (refused ? FEE_A * SCALE : 0), "redirected");
            _landB(s);
        }
    }

    /// The auditor replaced between the steps: the copy is the recorded epoch's, and the new auditor may be no party of it.
    function test_between_auditorReplaced() public {
        audBit = true;
        _newPool("aud");
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        _stepAC(1, 0, 0);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(cAud, 1, _pqAuth(), uid); // C is the token's auditor from here on
        assertEq(tok.auditorUA(), cAud);
        PqzPoolWithdrawStepA memory w = _saC(2, 0);
        _refusedCall(_callA(w, _argsA(0)), _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, cAud));
        StepB memory s = _stepBC(1);
        _landB(s); // not of the epoch this payout recorded
        _checkPayout(s.x, s.b.nullifier, aud, 0, 0);
        assertEq(uint256(_pool().poolNullifier(s.b.nullifier).auditorEpoch), 0);
    }

    // ------------------------------------------------------------------ the fields and the openings

    function test_fields_refused() public {
        _stepAC(1, 0, 0);
        StepB memory s = _stepBC(1);
        bytes memory vC = s.a.vSecondAuditor;
        s.a.vSecondAuditor = "";
        _refusedCall(_callB(s), _bad(0));
        s.a.vSecondAuditor = bytes.concat(vC, hex"00");
        _refusedCall(_callB(s), _bad(vC.length + 1));
        s.a.vSecondAuditor = _ones(vC.length);
        _refusedCall(_callB(s), _err(PoolNotCanonical.selector));
        s.a.vSecondAuditor = vC;
        s.a.openingSecondAuditor = _opening(5);
        _refusedCall(_callB(s), _bad(1_568)); // no opening on this token
        s = _stepBC(1);
        s.b.openingsHash = bytes32(uint256(1));
        _refusedCall(_callB(s), _err(IPqzPool.PoolFieldForMode.selector));
        s = _stepBC(1);
        s.x.o.vAuditor = "";
        _refusedCall(_callB(s), _bad(0));
        s = _stepBC(1);
        s.x.o.u = new bytes(PqzCt.PKP);
        _refusedCall(_callB(s), _err(IPqzToken.ZeroU.selector));
        _landB(_stepBC(1));
    }

    function _ones(uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = 0xff;
        }
    }

    /// SAU-0033: `openingsHash` is over the three openings: C's, swapped or left out, is refused with the hash the proof is for.
    function test_openings() public {
        _useOff(true, "openings");
        _stepAC(1, 0, 0);
        StepB memory s = _stepBC(1);
        bytes memory no = _err(IPqzPool.PoolFieldForMode.selector);
        s.a.openingSecondAuditor = _opening(999);
        _refusedCall(_callB(s), no);
        s.a.openingSecondAuditor = s.x.oC;
        s.b.openingsHash = keccak256(abi.encode(s.x.o.openingTo, s.x.o.openingAuditor));
        _refusedCall(_callB(s), no); // the twin's two
        IPqzToken.PqzOpening memory none;
        s.a.openingSecondAuditor = none;
        _refusedCall(_callB(s), _bad(0));
        _landB(_stepBC(1));
    }

    // ------------------------------------------------------------------ the twin's refusals (SAU-0032, SAU-0036)

    /// Each check of the twin at the merged entry and at step A, one field changed at a time; the same call lands unchanged.
    function test_commonChecks() public {
        PqzPoolWithdrawStepA memory w;
        bytes[15] memory err = [
            _err(IPqzPool.PoolTokenMismatch.selector),
            abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, PQZ_UID, bytes32(uint256(1))),
            _err(IPqzPool.PoolExpired.selector),
            _err(PoolNotCanonical.selector),
            _err(IPqzPool.PoolNotRelayer.selector),
            _err(IPqzPool.PoolFeeTooHigh.selector),
            _err(IPqzPool.PoolFeeRecipient.selector),
            _err(IPqzPool.PoolFieldForMode.selector),
            _err(IPqzPool.PoolSinkReserved.selector),
            _err(IPqzPool.UnknownRoot.selector),
            _err(IPqzPool.DeliveryMalformed.selector),
            _err(IPqzPool.PoolFeeTooHigh.selector),
            _err(PoolNotCanonical.selector),
            _err(IPqzPool.PoolFieldForMode.selector),
            _err(PoolNotCanonical.selector)
        ];
        for (uint256 i; i < 15; ++i) {
            w = _saC(1, 0);
            if (i == 0) w.token = address(1);
            if (i == 1) w.chainUid = bytes32(uint256(1));
            if (i == 2) w.validUntilBlock = uint64(block.number - 1);
            if (i == 3) w.nullifier.w1 = type(uint256).max;
            if (i == 4) w.relayer = address(0xBEEF);
            if (i == 5) w.fee = 101;
            if (i == 6) w.feeRecipient = 0;
            if (i == 7) w.vMemo.w0 = 1 << 192;
            if (i == 8) w.recipient = POOL_SINK;
            if (i == 9) w.root = _c(77);
            if (i == 10) w.delivery.kemCt = hex"01";
            if (i == 11) w.feeB = 101;
            if (i == 12) w.cw.w0 = type(uint256).max;
            if (i == 13) w.linkCommit = _c(5);
            if (i == 14) w.aspRoot = _c(6);
            _refusedCall(_callA(w, _argsA(0)), err[i]);
        }
        _stepAC(1, 0, 0);
        _refusedCall(_callMerged(_merged(2, 0)), abi.encodeWithSelector(IPqzPool.PoolWithdrawForm.selector, uint8(2)));
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        _useMerged("common");
        for (uint256 i; i < 11; ++i) {
            Merged memory m = _merged(1, 0);
            if (i == 0) m.w.token = address(1);
            if (i == 1) m.w.chainUid = bytes32(uint256(1));
            if (i == 2) m.w.validUntilBlock = uint64(block.number - 1);
            if (i == 3) m.w.nullifier.w1 = type(uint256).max;
            if (i == 4) m.w.relayer = address(0xBEEF);
            if (i == 5) m.w.fee = 101;
            if (i == 6) m.w.feeRecipient = 0;
            if (i == 7) m.w.vMemo.w0 = 1 << 192;
            if (i == 8) m.w.recipient = POOL_SINK;
            if (i == 9) m.w.root = _c(77);
            if (i == 10) m.w.delivery.kemCt = hex"01";
            _refusedCall(_callMerged(m), err[i]);
        }
        _refusedCall(
            _callA(_saC(2, 0), _argsA(0)), abi.encodeWithSelector(IPqzPool.PoolWithdrawForm.selector, uint8(1))
        );
        _landMerged(_merged(1, 0));
        Merged memory again = _merged(1, 0);
        again.w.root = _rootNow();
        _refusedCall(_callMerged(again), _err(IPqzPool.NullifierSpent.selector));
    }

    function test_stepB_relayerAndFee() public {
        _stepAC(1, FEEB, 0);
        StepB memory s = _stepBC(1);
        s.b.relayer = address(0xBEEF);
        _refusedCall(_callB(s), _err(IPqzPool.PoolNotRelayer.selector));
        s.b.relayer = address(this);
        s.b.feeRecipient = 0;
        _refusedCall(_callB(s), _err(IPqzPool.PoolFeeRecipient.selector));
        s.b.feeRecipient = feeTo;
        uint256 had = tok.balanceOf(feeToA());
        _landB(s);
        assertEq(tok.balanceOf(feeToA()), had + FEEB * SCALE);
    }

    /// PQP-0124: no entry of the pool is batchable, these neither.
    function test_batch_refused() public {
        bytes4[3] memory sel = [
            IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor.selector,
            IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor.selector,
            IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor.selector
        ];
        for (uint256 i; i < 3; ++i) {
            MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
            ms[0].data = abi.encodePacked(sel[i]);
            IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
            vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, sel[i]));
            tok.mtxBatch(ms, sigs);
        }
    }

    /// A token without a pool has the entries and refuses each by the pool's name; its views too.
    function test_noPool_refused() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        IFactoryToken.TokenConfig memory c = _regulated() ? _regCfg() : _plainCfg();
        delete c.conf.pqzPool;
        c.conf.pqzPool.mode = 2; // off by name: the default is a pool on a plain `PRECOMPILE` token
        address off = factory.createToken(_kindOf(), 1, abi.encode(c), "nopool");
        bytes memory no = _err(IPqzPool.PoolDisabled.selector);
        vm.expectRevert(no);
        IPqzSecondAuditor(off).mtxPoolWithdrawStepASecondAuditor(w, _argsA(0), PROOF, noVerdict());
        vm.expectRevert(no);
        IPqzSecondAuditor(off).poolStepASecondAuditorStatement(w, _argsA(0));
        assertEq(IPqzSecondAuditor(off).poolSecondAuditorPsid(), 0);
        _stepAC(1, 0, 0);
    }
}

/// @notice What the regulated layer adds to them on kinds 12 and 13. UNAUDITED.
abstract contract PqzPoolSecondAuditorRegulated is PqzPoolSecondAuditorBase {
    /// The hooks of the twins, C under none of them: `PAUSE` closes the merged payout and step A and leaves step B open; the payee
    /// takes the receiver check, a frozen one receiving; the fee recipient its own.
    function test_hooks() public {
        PqzPoolWithdrawStepA memory w = _saC(1, 0);
        _hookRows(_callA(w, _argsA(0)));
        _freeze(cAud);
        _freeze(bob);
        _attestDenied(cAud);
        _stepAC(1, 0, 0);
        _pause();
        _landB(_stepBC(1));
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        _useMerged("hooks");
        _hookRows(_callMerged(_merged(1, 0)));
        _freeze(cAud);
        _landMerged(_merged(1, 0));
    }

    function _hookRows(bytes memory data) private {
        uint256 snap = vm.snapshotState();
        uint64 until = _pause();
        _refusedCall(data, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        vm.revertToState(snap);
        _attestDenied(bob);
        _refusedCall(data, _deniedErr(bob));
        vm.revertToState(snap);
        _freeze(feeTo);
        _refusedCall(data, _err(IRegulatedToken.FeeRecipientFrozen.selector, feeTo));
        vm.revertToState(snap);
    }

    /// Step B's payee refused by the receiver check keeps the record; `feeB` of a refused recipient goes to the payee.
    function test_stepB_deferred() public {
        _stepAC(1, FEEB, 0);
        StepB memory s = _stepBC(1);
        uint256 snap = vm.snapshotState();
        _attestDenied(bob);
        _refusedCall(_callB(s), _err(IPqzPool.PoolRecipientRefused.selector, bob));
        vm.revertToState(snap);
        _freeze(feeTo);
        uint256 had = IUALedger(address(tok)).balanceOfUA(bob);
        vm.expectEmit(address(tok));
        emit IPqzPool.PoolFeeRedirected(s.b.nullifier, feeTo, bob, FEEB);
        _landB(s);
        assertEq(IUALedger(address(tok)).balanceOfUA(bob), had + FEEB * SCALE);
    }
}

/// @notice Kinds 4 and 5, which have neither that layer nor the tax: the base's tests on their own faces and modules. UNAUDITED.
abstract contract PqzPoolSecondAuditorPlain is PqzPoolSecondAuditorBase {
    function _regulated() internal pure override returns (bool) {
        return false;
    }

    /// No taxed step B: the face has no such entry, a step A with C is paid by step B alone.
    function test_taxedEntry_absent() public {
        _stepAC(1, 0, 0);
        PqzPoolPayWithTaxSecondAuditor memory b;
        PqzPoolTaxSecondAuditorOutput memory o;
        (b.chainUid, b.token, b.nullifier) = (_uid(), address(tok), _nf(1));
        _refusedCall(
            abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (b, o, PROOF, noVerdict())), ""
        );
        _landB(_stepBC(1));
    }
}

contract PqzPoolSecondAuditorKind4Test is PqzPoolSecondAuditorPlain {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzPoolSecondAuditorKind5Test is PqzPoolSecondAuditorPlain {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

contract PqzPoolSecondAuditorKind12Test is PqzPoolSecondAuditorRegulated {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}

contract PqzPoolSecondAuditorKind13Test is PqzPoolSecondAuditorRegulated {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}
