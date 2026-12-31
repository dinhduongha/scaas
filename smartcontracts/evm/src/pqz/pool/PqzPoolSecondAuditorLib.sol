// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IPqzSecondAuditor} from "../IPqzSecondAuditor.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {PqzSecondAuditorLib} from "../PqzSecondAuditorLib.sol";
import {PqzSecondAuditorStore} from "../PqzSecondAuditorStore.sol";
import {PqzSet} from "../PqzSet.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {PqzPoolSecondAuditorTyped} from "./PqzPoolSecondAuditorTypes.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolTree} from "./PqzPoolTree.sol";
import {
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolOutput,
    PqzPoolTyped,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";

/// @title The pool's hidden payouts with a second auditor C (spec 2026-12-27-second-auditor.md, SAU-0026, SAU-0033, SAU-0038): the
///        merged one (op 21), step A (op 9, the built relation) and step B (op 20).
/// @notice **UNAUDITED.** Linked library over the token's `scaas.pqz` and `scaas.pqz.pool`, `address(this)` the token. Module O forwards
///         an entry's own calldata, first to its `check…`, and after the token's hooks to its `finish…`, behind which two words follow
///         (`_tailWords`). The proof is checked here and not by the layer's `_poolVerify`, whose verdict names a built id.
library PqzPoolSecondAuditorLib {
    uint8 private constant OP_NOTE_OUT = 20;
    uint8 private constant OP_WITHDRAW_HIDDEN = 21;

    // SAU-0025's six tags of the two ops: `U` the state's auditor's copy, `C` the `CREATOR` mode
    bytes32 private constant NOTE_OUT_U0 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-AUD2-A0C0L0U0-V1");
    bytes32 private constant NOTE_OUT_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-AUD2-A0C0L0U1-V1");
    bytes32 private constant WITHDRAW_HIDDEN_C0U0 = keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C0L0U0-V1");
    bytes32 private constant WITHDRAW_HIDDEN_C0U1 = keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C0L0U1-V1");
    bytes32 private constant WITHDRAW_HIDDEN_C1U0 = keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C1L0U0-V1");
    bytes32 private constant WITHDRAW_HIDDEN_C1U1 = keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C1L0U1-V1");

    /// @dev The nullifier record's kinds: the built steps B take kind 3 alone, so a record made with C is none of theirs.
    uint8 private constant KIND_STEP_A = 4;
    uint8 private constant KIND_WITHDRAW_HIDDEN = 5;
    uint8 private constant EVENT_STEP_A = 7;
    uint8 private constant EVENT_STEP_B = 8;
    uint8 private constant EVENT_WITHDRAW_HIDDEN = 9;

    /// @dev Who reads a payout: the payee and C at the key versions the proof names, and with its copy (`aud`) the shared auditor of
    ///      `epoch`, the current one or the step-A record's.
    struct Payout {
        bytes32 to;
        uint64 kv;
        bool aud;
        bytes32 auditorUA;
        uint32 epoch;
        bytes32 secondAuditorUA;
        uint64 secondAuditorKeyVersion;
    }

    // ------------------------------------------------------------------ the merged payout (op 21)

    /// @notice `PqzPoolWithdrawLib.checkHidden` with C's checks before the payee's and the auditor's (SAU-0032).
    function checkHidden(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) public view {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.withdrawForm != 1) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);
        PqzPoolTyped.canonical(w.root);
        PqzPoolTyped.canonical(w.nullifier);
        PqzPoolTyped.canonical(w.changeLeaf);
        PqzPoolTyped.canonical(w.vMemo);
        _relayer(w.relayer);
        PqzPoolWithdrawLib._feeAmounts(w.fee, 0, 0);
        PqzPoolWithdrawLib._feeRecipient(w.feeRecipient, w.fee);
        PqzPoolWithdrawLib._modeFields(l, w.vMemo, w.delivery.kemScheme);
        PqzPoolWithdrawLib._payoutDestination(w.recipient, 1);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        _checkReaders(_ofHidden(w, a));
        _checkOutput(out, a.openingSecondAuditor, w.openingsHash);
    }

    /// @notice The delivery's lengths, op 21's proof, then `PqzPoolWithdrawLib.spendHidden`'s effects with C's (nullifier kind 5,
    ///         spend event 9). The token pays `fee`.
    function finishHidden(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public {
        PqzPoolDepositLib.requireDelivery(w.delivery);
        bytes32 ph = _verify(OP_WITHDRAW_HIDDEN, psid(), _hiddenStatement(w, out, a), proof, pqzVerdict);
        _spendHidden(w, out, a, ph);
    }

    /// @notice The statement `mtxPoolWithdrawHiddenSecondAuditor` verifies; `out` and C's copy through the entry's decoder, no other
    ///         check.
    function poolWithdrawHiddenSecondAuditorStatement(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        return _hiddenStatement(w, out, a);
    }

    function _ofHidden(
        PqzPoolWithdrawHidden calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) private view returns (Payout memory p) {
        (p.to, p.kv) = (w.recipient, w.recipientKeyVersion);
        (p.secondAuditorUA, p.secondAuditorKeyVersion) = (a.secondAuditorUA, a.secondAuditorKeyVersion);
        _auditor(p, PqzCore.$().auditorEpoch);
    }

    function _hiddenStatement(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) private view returns (bytes memory s) {
        Payout memory p = _ofHidden(w, a);
        bool creator = PqzPoolStore.layout().config.ragequitMode == 1;
        s = bytes.concat(
            _head(
                creator
                    ? (p.aud ? WITHDRAW_HIDDEN_C1U1 : WITHDRAW_HIDDEN_C1U0)
                    : (p.aud ? WITHDRAW_HIDDEN_C0U1 : WITHDRAW_HIDDEN_C0U0),
                psid(),
                PqzPoolSecondAuditorTyped.ctxOfWithdrawHidden(
                    w, a.secondAuditorUA, a.secondAuditorKeyVersion, a.payId
                )
            ),
            abi.encode(w.root, w.nullifier, w.changeLeaf)
        );
        if (creator) s = bytes.concat(s, _memoSalt(w.vMemo.w0, w.salt));
        return bytes.concat(s, abi.encodePacked(w.fee), _readersAndOutput(p, out, a.vSecondAuditor));
    }

    /// @dev `C1`'s words, as `PqzPoolStmtLib` builds them for the twin.
    function _memoSalt(uint256 vMemo0, bytes16 salt) private pure returns (bytes memory) {
        uint64 q = uint64(PqzSet.Q);
        return abi.encodePacked(
            bytes16(bytes32(vMemo0)), uint64(bytes8(salt)) % q, uint64(bytes8(salt << 64)) % q
        );
    }

    function _spendHidden(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a,
        bytes32 proofHash
    ) private {
        uint32 ci = _insert(w.changeLeaf);
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Spend storage s = PqzPoolStore.layout().spends[k];
        (s.kind, s.changeIndex, s.fee, s.salt) = (KIND_WITHDRAW_HIDDEN, ci, w.fee, w.salt);
        s.proofHash = proofHash;
        _memo(s, w.vMemo);
        bytes32 ref = _creditPayout(_ofHidden(w, a), s, out, a.vSecondAuditor, a.openingSecondAuditor, w.nullifier);
        PqzSecondAuditorStore.storePayId(ref, a.payId);
        _log(k, EVENT_WITHDRAW_HIDDEN);
        PqzCore.$().totalShielded -= w.fee;
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolWithdrawHidden(w.nullifier, ci, w.recipient, w.fee);
    }

    // ------------------------------------------------------------------ step A (op 9)

    /// @notice `PqzPoolWithdrawLib.checkStepA` with C's checks before the payee's and the auditor's: C named, with a key of the
    ///         token's class, neither the payee nor the auditor. No version of C's key is named yet: step B names it.
    function checkStepA(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a
    ) public view {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.withdrawForm != 2) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);
        PqzPoolTyped.canonical(w.root);
        PqzPoolTyped.canonical(w.aspRoot);
        PqzPoolTyped.canonical(w.nullifier);
        PqzPoolTyped.canonical(w.changeLeaf);
        PqzPoolTyped.canonical(w.vMemo);
        PqzPoolTyped.canonical(w.cw);
        PqzPoolTyped.canonical(w.linkCommit);
        _relayer(w.relayer);
        PqzPoolWithdrawLib._feeAmounts(w.fee, w.feeB, w.feeL);
        PqzPoolWithdrawLib._feeRecipient(w.feeRecipient, w.fee);
        if (uint256(w.fee) + w.feeB + w.feeL >= 1 << 64) revert IPqzPool.PoolAmountRange();
        PqzPoolWithdrawLib._linkFields(l, w.linkCommit, w.feeL);
        PqzPoolWithdrawLib._modeFields(l, w.vMemo, w.delivery.kemScheme);
        PqzPoolWithdrawLib._payoutDestination(w.recipient, 1);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        PqzPoolWithdrawLib._aspRoot(l, w.aspRoot);
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        _checkNames(w.recipient, a.secondAuditorUA);
    }

    function _checkNames(bytes32 to, bytes32 secondAuditorUA) private view {
        address reg = ChainEnvCode.registry();
        if (secondAuditorUA == 0) revert IPqzSecondAuditor.SecondAuditorRequired();
        (, address key, bool proven) = PqzCore._keyOf(reg, secondAuditorUA);
        if (!PqzCore._usable(proven, key)) revert IPqzSecondAuditor.SecondAuditorKeyMissing(secondAuditorUA);
        PqzSecondAuditorLib.notParty(secondAuditorUA, to);
        Payout memory p;
        _auditor(p, PqzCore.$().auditorEpoch);
        if (p.aud) PqzSecondAuditorLib.notParty(secondAuditorUA, p.auditorUA);
        PqzCore._creditKey(reg, to);
        if (!p.aud) return;
        PqzCore._keyPtrV(reg, p.auditorUA); // step B and the link encrypt to it once the nullifier is gone
        if (to == p.auditorUA) revert IPqzToken.AuditorAsParty(to);
    }

    /// @notice The delivery's lengths, op 9's proof under the built id over this entry's `ctx`, then `PqzPoolWithdrawLib.spendStepA`'s
    ///         effects with the record of its own (nullifier kind 4, spend event 7). C gets no record word and no list entry before
    ///         step B. The token pays `fee`, or with the link `mtxPoolLink`.
    function finishStepA(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public {
        PqzPoolDepositLib.requireDelivery(w.delivery);
        bytes32 id = PqzPoolStore.layout().psid;
        bytes32 ph = _verify(PqzPoolStmtLib.OP_WITHDRAW, id, _stepAStatement(w, a), proof, pqzVerdict);
        _spendStepA(w, a, ph);
    }

    /// @notice The statement `mtxPoolWithdrawStepASecondAuditor` verifies; no state check.
    function poolStepASecondAuditorStatement(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        return _stepAStatement(w, a);
    }

    /// @dev The built step A's statement with this entry's `ctx`, the header's sixth word: nothing else tells the two apart.
    function _stepAStatement(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a
    ) private view returns (bytes memory s) {
        s = PqzPoolStmtLib.stepA(w);
        bytes32 ctx = PqzPoolSecondAuditorTyped.ctxOfWithdrawStepA(w, a.secondAuditorUA, a.payId);
        assembly ("memory-safe") {
            mstore(add(s, 192), ctx)
        }
    }

    function _spendStepA(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a,
        bytes32 proofHash
    ) private {
        uint32 ci = _insert(w.changeLeaf);
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.changeIndex, s.fee, s.salt) = (KIND_STEP_A, ci, w.fee, w.salt);
        s.proofHash = proofHash;
        _memo(s, w.vMemo);
        uint32 epoch = PqzCore.$().auditorEpoch;
        _keepStepA(l.stepASecondAuditor[k], w, a, epoch);
        _log(k, EVENT_STEP_A);
        if (l.config.auditorLink) {
            // the link alone reads the two; it takes the payee from here for every kind but the built step A's
            (s.recipient, s.feeRecipient) = (w.recipient, w.feeRecipient);
            PqzPoolStore.Link storage r = l.links[k];
            r.linkCommit = w.linkCommit;
            (r.feeL, r.auditorEpoch) = (w.feeL, epoch);
        } else {
            PqzCore.$().totalShielded -= w.fee;
        }
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolStepA(w.nullifier, ci, w.recipient, w.fee, w.feeB);
    }

    /// @dev The record of its own. The reference is written once, here, under the payout's `ref`; `entryRef` beside it, since the
    ///      spend log's page has a hash of the nullifier and no way to `ref`.
    function _keepStepA(
        PqzPoolStore.StepASecondAuditor storage r,
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a,
        uint32 epoch
    ) private {
        r.a.cw = w.cw;
        (r.a.recipient, r.a.wMemo, r.a.feeB, r.a.auditorEpoch) = (w.recipient, w.wMemo, w.feeB, epoch);
        r.secondAuditorUA = a.secondAuditorUA;
        if (a.payId == 0) return;
        bytes32 ref = _refOf(w.nullifier);
        r.entryRef = ref;
        PqzSecondAuditorStore.storePayId(ref, a.payId);
    }

    // ------------------------------------------------------------------ step B (op 20)

    /// @notice `PqzPoolWithdrawLib.checkStepB` on a record made with C; its payee and `feeB`.
    function checkStepB(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) public view returns (bytes32 to, uint64 feeB) {
        PqzPoolTyped.canonical(b.nullifier);
        PqzPoolStore.StepA storage r = _obligation(b.nullifier, b.relayer).a;
        (to, feeB) = (r.recipient, r.feeB);
        PqzPoolWithdrawLib._feeAmounts(0, feeB, 0);
        PqzPoolWithdrawLib._feeRecipient(b.feeRecipient, feeB);
        _checkReaders(_ofStepB(b, a));
        _checkOutput(out, a.openingSecondAuditor, b.openingsHash);
    }

    /// @notice Op 20's proof, then `PqzPoolWithdrawLib.spendStepB`'s effects with C's record words, list entry and event (spend event
    ///         8). The token pays `feeB`.
    function finishStepB(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public {
        bytes32 ph = _verify(OP_NOTE_OUT, psid(), _stepBStatement(b, out, a), proof, pqzVerdict);
        _spendStepB(b, out, a, ph);
    }

    /// @notice The statement `mtxPoolWithdrawStepBSecondAuditor` verifies, over the record of `b.nullifier`; `out` and C's copy through
    ///         the entry's decoder, no other check.
    function poolStepBSecondAuditorStatement(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        return _stepBStatement(b, out, a);
    }

    /// @dev C is the record's: this entry names the version of its key alone.
    function _ofStepB(
        PqzPoolWithdrawStepB calldata b,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) private view returns (Payout memory p) {
        PqzPoolStore.StepASecondAuditor storage r =
            PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(b.nullifier)];
        (p.to, p.kv) = (r.a.recipient, b.recipientKeyVersion);
        (p.secondAuditorUA, p.secondAuditorKeyVersion) = (r.secondAuditorUA, a.secondAuditorKeyVersion);
        _auditor(p, r.a.auditorEpoch);
    }

    function _stepBStatement(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) private view returns (bytes memory) {
        Payout memory p = _ofStepB(b, a);
        bytes memory head = _head(
            p.aud ? NOTE_OUT_U1 : NOTE_OUT_U0,
            psid(),
            PqzPoolSecondAuditorTyped.ctxOfWithdrawStepB(b, a.secondAuditorKeyVersion)
        );
        PqzPoolDigest memory cw = PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(b.nullifier)].a.cw;
        return bytes.concat(head, abi.encode(cw), _readersAndOutput(p, out, a.vSecondAuditor));
    }

    function _spendStepB(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a,
        bytes32 proofHash
    ) private {
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        Payout memory p = _ofStepB(b, a);
        _creditPayout(
            p, PqzPoolStore.layout().spends[k], out, a.vSecondAuditor, a.openingSecondAuditor, b.nullifier
        );
        uint64 feeB = _consume(k, proofHash, EVENT_STEP_B);
        emit IPqzPool.PoolStepB(b.nullifier, p.to, feeB);
    }

    // ------------------------------------------------------------------ what both steps B share (`internal`: the taxed one's too)

    /// @notice The step-A record made with C of `nf`, open: a built step A's nullifier is `PoolStepAUnknown` here as this one's is
    ///         there; not consumed; its link landed; the relayer.
    function _obligation(PqzPoolDigest calldata nf, address relayer)
        internal
        view
        returns (PqzPoolStore.StepASecondAuditor storage r)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(nf);
        if (l.spends[k].kind != KIND_STEP_A) revert IPqzPool.PoolStepAUnknown();
        r = l.stepASecondAuditor[k];
        if (r.a.consumed) revert IPqzPool.PoolStepAConsumed();
        if (l.config.auditorLink && !l.links[k].linked) revert IPqzPool.PoolLinkPending();
        _relayer(relayer);
    }

    /// @notice The record under `k` consumed by the proof `proofHash`, the spend log's entry `ev`, the record's `feeB` out of the
    ///         shielded total.
    function _consume(bytes32 k, bytes32 proofHash, uint8 ev) internal returns (uint64 feeB) {
        PqzPoolStore.StepA storage r = PqzPoolStore.layout().stepASecondAuditor[k].a;
        (r.consumed, r.proofHash) = (true, proofHash);
        feeB = r.feeB;
        _log(k, ev);
        PqzCore.$().totalShielded -= feeB;
    }

    /// @notice A pool payout's entry reference, and the origin its blobs end with.
    function _refOf(PqzPoolDigest calldata nf) internal view returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", ChainEnvCode.chainUid(), address(this), nf));
    }

    function _origin(PqzPoolDigest calldata nf) internal pure returns (bytes memory) {
        return abi.encodePacked(nf.w0, nf.w1, PqzCore.ORIGIN_POOL);
    }

    /// @notice The pool statements' header under `id`, then `π`.
    function _head(bytes32 tag, bytes32 id, bytes32 ctx) internal view returns (bytes memory) {
        return bytes.concat(
            abi.encode(tag, id, block.chainid, address(this), ChainEnvCode.chainUid(), ctx),
            PqzPoolStmtLib._pi(PqzPoolStore.layout())
        );
    }

    /// @notice A proof of `op` over `statement`: the precompile's word, or on an `OFFCHAIN` token its verifier's verdict, which must
    ///         name `id`. Returns the proof's hash, which every landing keeps (CTR-PQZ-0083).
    function _verify(
        uint8 op,
        bytes32 id,
        bytes memory statement,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32 ph) {
        if (PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN) {
            ph = PqzCore.offchainProofHash(proof, pqzVerdict);
            (bytes32 separator,) = _tailWords();
            PqzPoolStmtLib.requireVerdict(
                keccak256(statement), ph, pqzVerdict, id, ChainEnvCode.registry(), separator
            );
            return ph;
        }
        bytes memory buf = bytes.concat(bytes1(op), bytes4(uint32(statement.length)), statement, proof);
        if (!PqzCore.verdict(PqzCore.$().pqz, buf)) revert IPqzToken.ProofRejected();
        return keccak256(proof);
    }

    // ------------------------------------------------------------------ what the forms of ops 20 and 21 share

    /// @notice SAU-0025: the id of ops 20 and 21 by the pool's `hashMatrix`.
    function psid() internal view returns (bytes32) {
        return PqzPoolStore.layout().config.hashMatrix == 0
            ? PqzSet.PQZH_POOL_AUD2_ID_MDS
            : PqzSet.PQZH_POOL_AUD2_ID_P2;
    }

    /// @dev What `PqzPoolLayer._poolFinish` put behind the call's own arguments: the token's domain separator, which a verdict is
    ///      signed under, and the address of the pool's hash library, which no source a face imports may name.
    function _tailWords() private pure returns (bytes32 separator, address hash) {
        assembly ("memory-safe") {
            separator := calldataload(sub(calldatasize(), 64))
            hash := calldataload(sub(calldatasize(), 32))
        }
    }

    function _relayer(address relayer) private view {
        if (relayer != address(0) && msg.sender != relayer) revert IPqzPool.PoolNotRelayer();
    }

    /// @dev PQP-0035: the auditor's copy is there on every token whose mode is not `NONE`; its auditor is `epoch`'s.
    function _auditor(Payout memory p, uint32 epoch) private view {
        p.epoch = epoch;
        p.aud = PqzCore.$().auditorMode != ZetherTypes.AuditorMode.NONE;
        if (p.aud) p.auditorUA = PqzCore.auditorAt(epoch);
    }

    /// @dev SAU-0004 on C, then the built credit checks of the payee and the auditor, then the three keys pairwise distinct by their
    ///      bytes: one `u` under two equal keys cancels the masks.
    function _checkReaders(Payout memory p) private view {
        address reg = ChainEnvCode.registry();
        (address kc,) = PqzSecondAuditorLib.secondKey(reg, p.secondAuditorUA, p.secondAuditorKeyVersion);
        PqzSecondAuditorLib.notParty(p.secondAuditorUA, p.to);
        if (p.aud) PqzSecondAuditorLib.notParty(p.secondAuditorUA, p.auditorUA);
        (address kr, uint64 v) = PqzCore._creditKey(reg, p.to);
        if (v != p.kv) revert IPqzToken.StaleKeyVersion(p.to, p.kv, v);
        if (p.aud) {
            if (p.to == p.auditorUA) revert IPqzToken.AuditorAsParty(p.to);
            (address ka,) = PqzCore._keyPtrV(reg, p.auditorUA);
            if (kr.codehash == ka.codehash) revert IPqzToken.KeyReused(p.auditorUA);
            if (kc.codehash == ka.codehash) revert IPqzToken.KeyReused(p.secondAuditorUA);
        }
        if (kc.codehash == kr.codehash) revert IPqzToken.KeyReused(p.secondAuditorUA);
    }

    /// @dev `PqzPoolWithdrawLib._creditChecks`' part over the output, with `openingsHash` over the three openings in blob order.
    function _checkOutput(
        PqzPoolOutput calldata out,
        IPqzToken.PqzOpening calldata openingSecondAuditor,
        bytes32 openingsHash
    ) private view {
        if (out.u.length != PqzCt.PKP) revert IPqzToken.BadPayload(out.u.length); // an empty `u` is no zero `u`
        if (PqzCt.isZero(out.u)) revert IPqzToken.ZeroU();
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool open = s.pqzOpening;
        PqzCore._opening(out.openingTo, open);
        PqzCore._opening(out.openingAuditor, open && s.auditorMode != ZetherTypes.AuditorMode.NONE);
        PqzCore._opening(openingSecondAuditor, open);
        bytes32 h = open
            ? keccak256(abi.encode(out.openingTo, out.openingAuditor, openingSecondAuditor))
            : bytes32(0);
        if (openingsHash != h) revert IPqzPool.PoolFieldForMode();
    }

    /// @dev SAU-0026: `pk_R ‖ [pk_a] ‖ pk_c ‖ u ‖ v_R ‖ [v_a] ‖ v_c`, the keys at the versions named (the auditor's current one), the
    ///      ciphertexts by PQP-0027's decoder.
    function _readersAndOutput(Payout memory p, PqzPoolOutput calldata out, bytes calldata vSecondAuditor)
        private
        view
        returns (bytes memory s)
    {
        address reg = ChainEnvCode.registry();
        (address k,) = PqzCore._keyAtOf(reg, p.to, p.kv);
        s = PqzPoolStmtLib._sinkKey(k);
        if (p.aud) {
            (, k,) = PqzCore._keyOf(reg, p.auditorUA);
            s = bytes.concat(s, PqzPoolStmtLib._sinkKey(k));
        }
        (k,) = PqzCore._keyAtOf(reg, p.secondAuditorUA, p.secondAuditorKeyVersion);
        s = bytes.concat(s, PqzPoolStmtLib._sinkKey(k), PqzPoolStmtLib.unpack(out.u, PqzCt.PK / 32));
        uint256 vk = PqzCt.V / 32;
        return bytes.concat(
            s,
            PqzPoolStmtLib.unpack(out.vRecipient, vk),
            PqzPoolStmtLib.unpack(out.vAuditor, p.aud ? vk : 0),
            PqzPoolStmtLib.unpack(vSecondAuditor, vk)
        );
    }

    /// @dev The payout's credit: its blob, the payee's pending slot, the entry's pointer in C's mapping (no built reader knows the
    ///      layout), the auditor's record as built, the nullifier record's `outBlob`, then C's words, its list entry and event.
    function _creditPayout(
        Payout memory p,
        PqzPoolStore.Spend storage s,
        PqzPoolOutput calldata out,
        bytes calldata vSecondAuditor,
        IPqzToken.PqzOpening calldata openingSecondAuditor,
        PqzPoolDigest calldata nf
    ) private returns (bytes32 ref) {
        address ptr = SSTORE2.write(
            bytes.concat(_body(p, s.salt, out, vSecondAuditor, openingSecondAuditor), _tail(p, nf))
        );
        ref = _refOf(nf);
        PqzCore._credit(p.to, p.kv, ptr, 16, 16 + PqzCt.PKP, ref);
        PqzCore.PqzStorage storage c = PqzCore.$();
        c.secondAuditorPtrs[ref].blob = ptr;
        if (p.aud) PqzCore._recordShared(ref, p.epoch, 0);
        (s.outBlob, s.auditorEpoch) = (ptr, c.entryAuditorMeta[ref].epoch);
        PqzSecondAuditorStore.land(ref, p.secondAuditorUA, p.aud, 1, PqzSecondAuditorStore.POOL, address(0));
    }

    /// @dev SAU-0038, form 4, up to the versions: `salt ‖ P(u) ‖ P(v_R) ‖ [P(v_a)] ‖ P(v_c) ‖ to`, the sender's parts zero at full
    ///      width as the built payout's, the openings in blob order, `ownTag` zero. Every part as received.
    function _body(
        Payout memory p,
        bytes16 salt,
        PqzPoolOutput calldata out,
        bytes calldata vSecondAuditor,
        IPqzToken.PqzOpening calldata openingSecondAuditor
    ) private view returns (bytes memory b) {
        b = bytes.concat(salt, out.u, out.vRecipient);
        b = bytes.concat(b, out.vAuditor, vSecondAuditor, p.to);
        if (!PqzCore.$().pqzOpening) return bytes.concat(b, new bytes(PqzCt.VP + 32));
        return bytes.concat(
            b,
            new bytes(PqzCt.PKP + PqzCt.VP),
            PqzCore._opening(out.openingTo, true),
            PqzCore._opening(out.openingAuditor, p.aud),
            PqzCore._opening(openingSecondAuditor, true),
            bytes32(0)
        );
    }

    /// @dev The key versions, the payee's, the auditor's current one with its copy, C's last; then the origin and the marked count.
    function _tail(Payout memory p, PqzPoolDigest calldata nf) private view returns (bytes memory) {
        uint64[] memory kv = new uint64[](p.aud ? 3 : 2);
        kv[0] = p.kv;
        if (p.aud) (, kv[1]) = PqzCore._keyPtrV(ChainEnvCode.registry(), p.auditorUA);
        kv[kv.length - 1] = p.secondAuditorKeyVersion;
        return PqzSecondAuditorStore.tail(kv, _origin(nf));
    }

    function _insert(PqzPoolDigest calldata leaf) private returns (uint32) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        (, address hash) = _tailWords();
        bool op = PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN;
        return uint32(PqzPoolTree.insert(l.notes, leaf, l.config.hashMatrix, op, hash));
    }

    function _memo(PqzPoolStore.Spend storage s, PqzPoolDigest calldata vMemo) private {
        if (PqzPoolStore.layout().config.ragequitMode != 1) return;
        s.vMemo = [uint64(vMemo.w0 >> 192), uint64(vMemo.w0 >> 128)];
    }

    function _log(bytes32 k, uint8 ev) private {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.spendKey.push(k);
        l.spendEvent.push(ev);
    }
}
