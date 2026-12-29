// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IUALedger} from "../../metatx/IUALedger.sol";
import {IERC20MetaTx} from "../../metatx/IERC20MetaTx.sol";
import {MtxPipelineLib} from "../../metatx/MtxPipelineLib.sol";
import {UAKinds} from "../../ua/UAKinds.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolTree} from "./PqzPoolTree.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {
    POOL_SINK,
    PoolNotCanonical,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";

/// @title The pool's spends (PQP-0026 … PQP-0029; Task 17 joins it): a linked external library (PQP-0004), reached by `DELEGATECALL`,
///        so `address(this)` is the token, `msg.sender` the entry's sender and the state its `scaas.pqz` and
///        `scaas.pqz.pool` namespaces. The token keeps its hooks, the proof and the payments. **UNAUDITED.**
library PqzPoolWithdrawLib {
    uint256 internal constant CAPACITY = 1 << 32;

    /// @notice PQP-0026's checks before the token's receiver hook, in order: every digest canonical (§6, `PoolNotCanonical`);
    ///         `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer`); the fee rules (`fee`, `feeL` `≤ maxFee`, the fee
    ///         recipient); `amount + fee + feeL < 2^64` (`PoolAmountRange`); the link fields (`_linkFields`), `vMemo` and
    ///         `delivery` by the mode (`PoolFieldForMode`; `CREATOR`'s lanes 2–7 `PoolNotCanonical`); the payout's destination
    ///         (with the link never zero: the recipient takes every fee a refused fee recipient forfeits, §6, S-1); with the
    ///         link the key its ciphertext will be under (`_auditorKey`); a free slot (`TreeFull`); `root` known (`UnknownRoot`); `aspRoot` (`UnknownAspRoot`, zero
    ///         under `ALL`, else `PoolNotCanonical`); the nullifier unspent (`NullifierSpent`).
    function check(PqzPoolWithdraw calldata w) public view {
        PqzPoolTyped.canonical(w.root);
        PqzPoolTyped.canonical(w.aspRoot);
        PqzPoolTyped.canonical(w.nullifier);
        PqzPoolTyped.canonical(w.changeLeaf);
        PqzPoolTyped.canonical(w.vMemo);
        PqzPoolTyped.canonical(w.linkCommit);
        if (w.relayer != address(0) && msg.sender != w.relayer) revert IPqzPool.PoolNotRelayer();
        _feeAmounts(w.fee, 0, w.feeL);
        _feeRecipient(w.feeRecipient, w.fee);
        if (uint256(w.amount) + w.fee + w.feeL >= 1 << 64) revert IPqzPool.PoolAmountRange();
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        _linkFields(l, w.linkCommit, w.feeL);
        _modeFields(l, w.vMemo, w.delivery.kemScheme);
        _payoutDestination(w.recipient, l.config.auditorLink ? 1 : w.amount);
        if (l.config.auditorLink) _auditorKey();
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        _aspRoot(l, w.aspRoot);
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
    }

    /// @notice PQP-0026's effects after the proof: the change leaf at the note tree's next index (a zero one too; op 13's
    ///         `APPEND` where `op`, else the hash at `hash`), the nullifier record (kind 1, `changeIndex`, `w = amount`, `fee`,
    ///         `salt`, `vMemo`'s lanes 0 and 1 under `CREATOR`), the spend log entry (event 1), the delivery record
    ///         (`depositNo = 2^64 − 1`) if one is given, `PoolWithdrawn`. Without the link `totalShielded −= amount + fee` and the
    ///         token pays both out of `SHIELD_POOL`; with it (PQP-0036) nothing moves: the record keeps `recipient` and
    ///         `feeRecipient`, the link record `linkCommit`, `feeL` and the epoch, and `mtxPoolLink` pays.
    function spend(PqzPoolWithdraw calldata w, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint32 ci = uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.changeIndex, s.w, s.fee, s.salt) = (1, ci, w.amount, w.fee, w.salt);
        if (l.config.ragequitMode == 1) s.vMemo = [uint64(w.vMemo.w0 >> 192), uint64(w.vMemo.w0 >> 128)];
        l.spendKey.push(k);
        l.spendEvent.push(1);
        if (l.config.auditorLink) {
            (s.recipient, s.feeRecipient) = (w.recipient, w.feeRecipient);
            _linkRecord(l, k, w.linkCommit, w.feeL);
        } else {
            PqzCore.$().totalShielded -= uint256(w.amount) + w.fee;
        }
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolWithdrawn(w.nullifier, ci, w.recipient, w.amount, w.fee);
    }

    /// @notice PQP-0027's checks before the token's hooks, in order: the merged form (`PoolWithdrawForm`); every digest
    ///         canonical; the relayer bound; the fee rules on `fee`; the mode fields; the recipient's destination table (as a
    ///         payout of value); a free slot; `root` known; the nullifier unspent; then `_creditChecks` (op 1's credit checks
    ///         for the recipient, the openings). `out`'s lengths and coefficients are the statement's decoder's
    ///         (`PqzPoolStmtLib.withdrawHidden`, before the proof).
    function checkHidden(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out) public view {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.withdrawForm != 1) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);
        PqzPoolTyped.canonical(w.root);
        PqzPoolTyped.canonical(w.nullifier);
        PqzPoolTyped.canonical(w.changeLeaf);
        PqzPoolTyped.canonical(w.vMemo);
        if (w.relayer != address(0) && msg.sender != w.relayer) revert IPqzPool.PoolNotRelayer();
        _feeAmounts(w.fee, 0, 0);
        _feeRecipient(w.feeRecipient, w.fee);
        _modeFields(l, w.vMemo, w.delivery.kemScheme);
        _payoutDestination(w.recipient, 1);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        _creditChecks(w.recipient, w.recipientKeyVersion, PqzCore.$().auditorUA, out, w.openingsHash);
    }

    /// @notice PQP-0027's effects after the proof: the change leaf (as `spend`), the nullifier record (kind 1, `changeIndex`,
    ///         `w` 0, `fee`, `salt`, `CREATOR`'s `vMemo` lanes, `outBlob` and its `auditorEpoch`), the payout credit
    ///         (`_creditPayout`), the spend log entry (event 1), `totalShielded −= fee`, the delivery record, `PoolWithdrawHidden`.
    ///         The token pays `fee` out of `SHIELD_POOL`; nothing else leaves it.
    function spendHidden(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint32 ci = uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.changeIndex, s.fee, s.salt) = (1, ci, w.fee, w.salt);
        if (l.config.ragequitMode == 1) s.vMemo = [uint64(w.vMemo.w0 >> 192), uint64(w.vMemo.w0 >> 128)];
        PqzCore.PqzStorage storage c = PqzCore.$();
        bytes32 ref = _creditPayout(w.recipient, w.recipientKeyVersion, w.salt, out, w.nullifier, c.auditorEpoch);
        (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref].blob, c.entryAuditorMeta[ref].epoch);
        l.spendKey.push(k);
        l.spendEvent.push(1);
        c.totalShielded -= w.fee;
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolWithdrawHidden(w.nullifier, ci, w.recipient, w.fee);
    }

    /// @notice PQP-0028's step A checks before the token's hooks, PQP-0026's with `cw` in place of `amount`, in order: the
    ///         two-step form (`PoolWithdrawForm`); every digest canonical; the relayer bound; the fee rules on `fee`, `feeB`
    ///         and `feeL`; `fee + feeB + feeL < 2^64` (`PoolAmountRange`); the link and mode fields; the recipient's
    ///         destination table (as a payout of value); a free slot; `root`; `aspRoot`; the nullifier unspent; then the
    ///         credit checks that do not depend on step B's ciphertext: the recipient's registered key of the token's class
    ///         (`AccountNotRegistered`, `PqzhHolderKind`) and, with the auditor copy, the recipient not the auditor of the
    ///         epoch step A fixes (`PqzCore.auditorAt`, `AuditorAsParty`) and that auditor's key usable (`_auditorKey`:
    ///         step B and the link encrypt to it, after the nullifier is gone).
    function checkStepA(PqzPoolWithdrawStepA calldata w) public view {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.withdrawForm != 2) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);
        PqzPoolTyped.canonical(w.root);
        PqzPoolTyped.canonical(w.aspRoot);
        PqzPoolTyped.canonical(w.nullifier);
        PqzPoolTyped.canonical(w.changeLeaf);
        PqzPoolTyped.canonical(w.vMemo);
        PqzPoolTyped.canonical(w.cw);
        PqzPoolTyped.canonical(w.linkCommit);
        if (w.relayer != address(0) && msg.sender != w.relayer) revert IPqzPool.PoolNotRelayer();
        _feeAmounts(w.fee, w.feeB, w.feeL);
        _feeRecipient(w.feeRecipient, w.fee);
        if (uint256(w.fee) + w.feeB + w.feeL >= 1 << 64) revert IPqzPool.PoolAmountRange();
        _linkFields(l, w.linkCommit, w.feeL);
        _modeFields(l, w.vMemo, w.delivery.kemScheme);
        _payoutDestination(w.recipient, 1);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        _aspRoot(l, w.aspRoot);
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        PqzCore._creditKey(ChainEnvCode.registry(), w.recipient);
        PqzCore.PqzStorage storage c = PqzCore.$();
        if (c.auditorMode != ZetherTypes.AuditorMode.NONE && w.recipient == _auditorKey()) {
            revert IPqzToken.AuditorAsParty(w.recipient);
        }
    }

    /// @dev PQP-0026, PQP-0028: the auditor of the epoch a withdraw with the link or a step A records, its current key of the
    ///      token's exact length read before the nullifier is spent (`AccountNotRegistered`, the step's own checks' error): an
    ///      own-key token's first auditor is unchecked at init, and its first scoped key fixes its length for good.
    function _auditorKey() private view returns (bytes32 aud) {
        aud = PqzCore.auditorAt(PqzCore.$().auditorEpoch);
        PqzCore._keyPtrV(ChainEnvCode.registry(), aud);
    }

    /// @notice PQP-0028's step A effects after the proof: the change leaf (as `spend`), the nullifier record (kind 3,
    ///         `changeIndex`, `fee`, `salt`, `CREATOR`'s `vMemo` lanes), the step-A record (`cw`, `recipient`, `wMemo`, `feeB`,
    ///         the current `auditorEpoch`), the spend log entry (event 3), `totalShielded −= fee`, the delivery record,
    ///         `PoolStepA`. Without the link `totalShielded −= fee` and the token pays `fee` out of `SHIELD_POOL`; with it
    ///         (PQP-0036) the nullifier record keeps `feeRecipient`, the link record `linkCommit`, `feeL` and the epoch, and
    ///         `mtxPoolLink` pays `fee` and `feeL`. `feeB` stays in `SHIELD_POOL` for step B.
    function spendStepA(PqzPoolWithdrawStepA calldata w, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint32 ci = uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.changeIndex, s.fee, s.salt) = (3, ci, w.fee, w.salt);
        if (l.config.ragequitMode == 1) s.vMemo = [uint64(w.vMemo.w0 >> 192), uint64(w.vMemo.w0 >> 128)];
        PqzCore.PqzStorage storage c = PqzCore.$();
        PqzPoolStore.StepA storage a = l.stepA[k];
        (a.cw, a.recipient, a.wMemo, a.feeB, a.auditorEpoch) = (w.cw, w.recipient, w.wMemo, w.feeB, c.auditorEpoch);
        l.spendKey.push(k);
        l.spendEvent.push(3);
        if (l.config.auditorLink) {
            s.feeRecipient = w.feeRecipient;
            _linkRecord(l, k, w.linkCommit, w.feeL);
        } else {
            c.totalShielded -= w.fee;
        }
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolStepA(w.nullifier, ci, w.recipient, w.fee, w.feeB);
    }

    /// @notice PQP-0028's step B checks before the token's hooks, in order: `nullifier` canonical; the step-A record known and
    ///         not consumed (`PoolStepAUnknown`, `PoolStepAConsumed`); with the link, its link landed (`PoolLinkPending`,
    ///         PQP-0036); the relayer bound; the fee rules on the record's `feeB`
    ///         with `b.feeRecipient`; then of op 1's credit checks those over the keys and the ciphertext (`_creditChecks`
    ///         with the record's epoch auditor, `PqzCore.auditorAt`: `StaleKeyVersion` at the recipient's current version,
    ///         `KeyReused`, `ZeroU`, the openings). Returns `feeB` and the record's recipient.
    function checkStepB(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out)
        public
        view
        returns (uint64 feeB, bytes32 to)
    {
        PqzPoolTyped.canonical(b.nullifier);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        if (l.spends[k].kind != 3) revert IPqzPool.PoolStepAUnknown();
        PqzPoolStore.StepA storage r = l.stepA[k];
        if (r.consumed) revert IPqzPool.PoolStepAConsumed();
        if (l.config.auditorLink && !l.links[k].linked) revert IPqzPool.PoolLinkPending();
        if (b.relayer != address(0) && msg.sender != b.relayer) revert IPqzPool.PoolNotRelayer();
        feeB = r.feeB;
        _feeAmounts(0, feeB, 0);
        _feeRecipient(b.feeRecipient, feeB);
        to = r.recipient;
        bytes32 aud = PqzCore.auditorAt(r.auditorEpoch);
        _creditChecks(to, b.recipientKeyVersion, aud, out, b.openingsHash);
    }

    /// @notice PQP-0028's step B effects after the proof: the payout credit (`_creditPayout` with the record's recipient, the
    ///         nullifier record's `salt`, the record's epoch), the nullifier record's `outBlob` and its `auditorEpoch`, the
    ///         record `consumed`, the spend log entry (event 5), `totalShielded −= feeB`, `PoolStepB`. The token pays `feeB`
    ///         out of `SHIELD_POOL`.
    function spendStepB(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        PqzPoolStore.StepA storage r = l.stepA[k];
        PqzPoolStore.Spend storage s = l.spends[k];
        bytes32 ref = _creditPayout(r.recipient, b.recipientKeyVersion, s.salt, out, b.nullifier, r.auditorEpoch);
        PqzCore.PqzStorage storage c = PqzCore.$();
        (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref].blob, c.entryAuditorMeta[ref].epoch);
        r.consumed = true;
        l.spendKey.push(k);
        l.spendEvent.push(5);
        c.totalShielded -= r.feeB;
        emit IPqzPool.PoolStepB(b.nullifier, r.recipient, r.feeB);
    }

    /// @notice PQP-0029's checks before the token's hooks, in order: `nullifier` canonical; the link record known and not landed
    ///         (`PoolLinkUnknown`, `PoolLinkDone`); the relayer bound; the fee rules on the record's `feeL` with
    ///         `l.feeRecipient`. Returns what the link pays: the payout's recipient (a step A's from its step-A record) and
    ///         `amount` (a public withdraw's; zero for step A), the recorded fee recipient and `fee`, and `feeL`. The
    ///         ciphertext's lengths and coefficients are the statement's decoder's (`PqzPoolStmtLib.link`), `linkHash` the
    ///         token's.
    function checkLink(PqzPoolLinkOpen calldata o)
        public
        view
        returns (bytes32 to, uint64 amount, bytes32 feeTo, uint64 fee, uint64 feeL)
    {
        PqzPoolTyped.canonical(o.nullifier);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(o.nullifier);
        PqzPoolStore.Link storage r = l.links[k];
        if (r.linkCommit.w0 == 0 && r.linkCommit.w1 == 0) revert IPqzPool.PoolLinkUnknown();
        if (r.linked) revert IPqzPool.PoolLinkDone();
        if (o.relayer != address(0) && msg.sender != o.relayer) revert IPqzPool.PoolNotRelayer();
        feeL = r.feeL;
        _feeAmounts(0, 0, feeL);
        _feeRecipient(o.feeRecipient, feeL);
        PqzPoolStore.Spend storage s = l.spends[k];
        // a step A's payout recipient is its step-A record's (a redirected fee goes there, §6)
        to = s.kind == 3 ? l.stepA[k].recipient : s.recipient;
        (amount, feeTo, fee) = (s.w, s.feeRecipient, s.fee);
    }

    /// @notice PQP-0029's effects after the proof: `link`'s two fields by SSTORE2 as received (`u ‖ v`, the stored form), the
    ///         key version of the record's epoch auditor it is encrypted to, `linked`, the spend log entry (event 4),
    ///         `totalShielded −= amount + fee + feeL` (a public withdraw's; step A's `w` is 0), `PoolLinked`. The token pays.
    ///         PFS-0031: an `OFFCHAIN` token keeps `proofHash`, which its verdict named and `_poolVerify` found to be the proof's,
    ///         and the verifier's epoch; a `PRECOMPILE` token has read no verdict and ignores the word.
    function spendLink(PqzPoolLinkOpen calldata o, PqzPoolLink calldata link, bytes32 proofHash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(o.nullifier);
        PqzPoolStore.Link storage r = l.links[k];
        PqzPoolStore.Spend storage s = l.spends[k];
        (, uint64 kv) = PqzCore._keyPtrV(ChainEnvCode.registry(), PqzCore.auditorAt(r.auditorEpoch));
        (r.blob, r.keyVersion, r.linked) = (SSTORE2.write(bytes.concat(link.u, link.v)), kv, true);
        PqzCore.PqzStorage storage c = PqzCore.$();
        if (c.pqzVerifyMode == PqzCore.OFFCHAIN) (r.proofHash, r.pqzVerifierEpoch) = (proofHash, c.pqzVerifierEpoch);
        l.spendKey.push(k);
        l.spendEvent.push(4);
        c.totalShielded -= uint256(s.w) + s.fee + r.feeL;
        emit IPqzPool.PoolLinked(o.nullifier);
    }

    /// @dev PQP-0036's link record at a withdraw or step A with the link: `linkCommit`, `feeL`, the current auditor epoch.
    function _linkRecord(PqzPoolStore.Layout storage l, bytes32 k, PqzPoolDigest calldata linkCommit, uint64 feeL)
        private
    {
        PqzPoolStore.Link storage r = l.links[k];
        r.linkCommit = linkCommit;
        (r.feeL, r.auditorEpoch) = (feeL, PqzCore.$().auditorEpoch);
    }

    /// @dev PQP-0026, PQP-0036's link fields: with the link `linkCommit` not zero; without it `linkCommit` and `feeL` zero
    ///      (`PoolFieldForMode`).
    function _linkFields(PqzPoolStore.Layout storage l, PqzPoolDigest calldata linkCommit, uint64 feeL) internal view {
        bool zero = linkCommit.w0 == 0 && linkCommit.w1 == 0;
        if (l.config.auditorLink ? zero : (!zero || feeL != 0)) revert IPqzPool.PoolFieldForMode();
    }

    /// @dev Op 1's credit checks for a hidden payout's recipient `to` (PQP-0027; step B and the hidden ragequit too): its
    ///      registered key of the token's class (`AccountNotRegistered`, `PqzhHolderKind`), current at `kv`
    ///      (`StaleKeyVersion`); with the auditor copy (`auditorMode ≠ NONE`, PQP-0035) `to` not the auditor `aud` (the
    ///      current one; step B's the record's epoch's, PQP-0028: `AuditorAsParty`), `aud`'s key usable and not `to`'s own bytes
    ///      (`KeyReused(aud)`, op 1's `_distinct`: one `u` under two equal keys cancels the masks); `u` of its exact length
    ///      (`BadPayload`) and not all zero (`ZeroU`); the openings present iff the token is an opening token
    ///      (`O_a` with the auditor copy; lengths, `BadPayload`) and `openingsHash` theirs, else 0 (`PoolFieldForMode`).
    function _creditChecks(bytes32 to, uint64 kv, bytes32 aud, PqzPoolOutput calldata out, bytes32 openingsHash)
        internal
        view
    {
        address reg = ChainEnvCode.registry();
        (address kr, uint64 v) = PqzCore._creditKey(reg, to);
        if (v != kv) revert IPqzToken.StaleKeyVersion(to, kv, v);
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;
        if (a) {
            if (to == aud) revert IPqzToken.AuditorAsParty(to);
            (address ka,) = PqzCore._keyPtrV(reg, aud);
            if (kr.codehash == ka.codehash) revert IPqzToken.KeyReused(aud);
        }
        if (out.u.length != PqzCt.PKP) revert IPqzToken.BadPayload(out.u.length); // an empty `u` is no zero `u`
        if (PqzCt.isZero(out.u)) revert IPqzToken.ZeroU();
        bool open = s.pqzOpening;
        PqzCore._opening(out.openingTo, open);
        PqzCore._opening(out.openingAuditor, open && a);
        if (openingsHash != (open ? keccak256(abi.encode(out.openingTo, out.openingAuditor)) : bytes32(0))) {
            revert IPqzPool.PoolFieldForMode();
        }
    }

    /// @dev PQP-0027's payout credit (step B and the hidden ragequit too): one op blob in op 1's layout by SSTORE2, `out`'s
    ///      fields as received (the stored form): `R ‖ P(v_f) ‖ tail`, on an opening token `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖
    ///      tail`, `R = salt ‖ P(u ‖ vRecipient) ‖ [P(vAuditor)] ‖ to`, the sender-only `P(u_f)`, `P(v_f)` and `ownTag` zero at
    ///      full width, `tail = ownTag ‖ be64(kv) ‖ [be64(auditor's version)] ‖ origin ‖ u8(1 + a)` (`_tailOf`); `entryRef =
    ///      keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`, `entryPtr[entryRef]` the blob, the shared
    ///      auditor and its epoch as op 1 records them (ABS-0008, ABS-0009); one pending slot of `(to, kv)` and `Credited`, as op 1's. `epoch`: the auditor copy's
    ///      epoch (the current one; step B's the step-A record's, PQP-0028), its auditor `PqzCore.auditorAt(epoch)`.
    function _creditPayout(
        bytes32 to,
        uint64 kv,
        bytes16 salt,
        PqzPoolOutput calldata out,
        PqzPoolDigest calldata nf,
        uint32 epoch
    ) internal returns (bytes32 ref) {
        address ptr = _payoutBlob(to, salt, out, _tailOf(_versions(kv, epoch), nf));
        ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", ChainEnvCode.chainUid(), address(this), nf));
        PqzCore._credit(to, kv, ptr, 16, 16 + PqzCt.PKP, ref);
        PqzCore.PqzStorage storage s = PqzCore.$();
        s.entryPtr[ref].blob = ptr;
        if (s.auditorMode != ZetherTypes.AuditorMode.NONE) PqzCore._recordShared(ref, epoch, 0);
    }

    /// @dev A payout's key versions, 8 bytes each: the recipient's `kv` and, with the auditor copy, that of `epoch`'s auditor.
    function _versions(uint64 kv, uint32 epoch) private view returns (bytes memory) {
        if (PqzCore.$().auditorMode == ZetherTypes.AuditorMode.NONE) return abi.encodePacked(kv);
        (, uint64 va) = PqzCore._keyPtrV(ChainEnvCode.registry(), PqzCore.auditorAt(epoch));
        return abi.encodePacked(kv, va);
    }

    /// @dev `_creditPayout`'s op blob with the end `tail` (`_tailOf`), written by SSTORE2.
    function _payoutBlob(bytes32 to, bytes16 salt, PqzPoolOutput calldata out, bytes memory tail)
        private
        returns (address)
    {
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;
        bytes memory b = bytes.concat(salt, out.u, out.vRecipient, out.vAuditor, to);
        if (s.pqzOpening) {
            b = bytes.concat(
                b,
                new bytes(PqzCt.PKP + PqzCt.VP),
                PqzCore._opening(out.openingTo, true),
                PqzCore._opening(out.openingAuditor, a)
            );
        } else {
            b = bytes.concat(b, new bytes(PqzCt.VP));
        }
        return SSTORE2.write(bytes.concat(b, bytes32(0), tail));
    }

    /// @dev PFS-0003: the end of a payout's blob, `vs ‖ origin ‖ u8(n)`: `vs` its `n` key versions, 8 bytes each, the origin the
    ///      nullifier's two words with their kind.
    function _tailOf(bytes memory vs, PqzPoolDigest calldata nf) internal pure returns (bytes memory) {
        return abi.encodePacked(vs, nf.w0, nf.w1, PqzCore.ORIGIN_POOL, uint8(vs.length / 8));
    }

    /// @dev §6's fee amounts, at the first spend and again where a committed `feeB` or `feeL` is paid (step B, the link): each
    ///      `≤ maxFee` when `maxFee ≠ 0` (`PoolFeeTooHigh`).
    function _feeAmounts(uint64 fee, uint64 feeB, uint64 feeL) internal view {
        uint64 m = PqzPoolStore.layout().config.maxFee;
        if (m != 0 && (fee > m || feeB > m || feeL > m)) revert IPqzPool.PoolFeeTooHigh();
    }

    /// @dev §6's fee beneficiary where it is named: a positive fee needs a recipient `≠ 0` (`PoolFeeRecipient`); every fee
    ///      recipient passes the payout's destination checks.
    function _feeRecipient(bytes32 to, uint64 fee) internal view {
        if (fee != 0 && to == 0) revert IPqzPool.PoolFeeRecipient();
        _payoutDestination(to, fee);
    }

    /// @dev §6's public payout destination (Codex ALL-6) and PQP-0005's reserved ids: `POOL_SINK` (`PoolSinkReserved`),
    ///      `SHIELD_POOL` / `UA_POOL` (the ledger's errors), a positive amount to zero (`ZeroRecipient`), the token's own
    ///      address (`TransferToSelf`); a derived id exists and signs (`MtxPipelineLib._checkTo`, the one receiver rule of
    ///      CTR-UA-0027: `UALedgerOff`, `UANotRegistered`, `UAKindNotAccepted`).
    function _payoutDestination(bytes32 to, uint64 amount) internal view {
        if (to == POOL_SINK) revert IPqzPool.PoolSinkReserved();
        if (to == MetaTxLib.pad(MetaTxLib.SHIELD_POOL)) revert IUALedger.ShieldPoolNotPayable();
        if (to == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();
        if (to == 0 && amount != 0) revert IPqzToken.ZeroRecipient();
        if (to == MetaTxLib.pad(address(this))) revert IERC20MetaTx.TransferToSelf();
        if (!UAKinds.inNativeSpace(to)) MtxPipelineLib._checkTo(ChainEnvCode.registry(), to);
    }

    /// @dev PQP-0032 / PQP-0033's mode fields: under `LINEAGE` a non-zero `vMemo` or a delivery (`kemScheme ≠ 0`; the
    ///      lengths are `requireDelivery`'s) is `PoolFieldForMode`; under `CREATOR` `vMemo`'s lanes 2–7 zero (`PoolNotCanonical`).
    function _modeFields(PqzPoolStore.Layout storage l, PqzPoolDigest calldata vMemo, uint8 kemScheme) internal view {
        if (l.config.ragequitMode == 0) {
            if (vMemo.w0 != 0 || vMemo.w1 != 0 || kemScheme != 0) revert IPqzPool.PoolFieldForMode();
        } else if (uint128(vMemo.w0) != 0 || vMemo.w1 != 0) {
            revert PoolNotCanonical();
        }
    }

    /// @dev PQP-0026's `aspRoot`: zero under `ALL` (`PoolNotCanonical`); under `CHAIN_DERIVED` one of the association tree's
    ///      last roots of the current epoch (an exclusion restarts the ring, PQP-0037), under `NAMED_ASP` one of `aspRoots`
    ///      (`UnknownAspRoot`).
    function _aspRoot(PqzPoolStore.Layout storage l, PqzPoolDigest calldata a) internal view {
        uint8 m = l.config.associationMode;
        if (m == 0) {
            if (a.w0 != 0 || a.w1 != 0) revert PoolNotCanonical();
            return;
        }
        bool known;
        if (m == 1) {
            known = PqzPoolTree.isKnownRoot(l.assoc, a);
        } else {
            uint256 c = l.aspSeq < 30 ? l.aspSeq : 30;
            for (uint256 i; i < c && !known; ++i) {
                known = l.aspRoots[i].w0 == a.w0 && l.aspRoots[i].w1 == a.w1;
            }
        }
        if (!known) revert IPqzPool.UnknownAspRoot();
    }
}
