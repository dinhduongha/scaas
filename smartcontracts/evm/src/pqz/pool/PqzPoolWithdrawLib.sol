// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IUALedger} from "../../metatx/IUALedger.sol";
import {IERC20MetaTx} from "../../metatx/IERC20MetaTx.sol";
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
    PqzPoolOutput,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";

/// @title The pool's spends (PQP-0026, PQP-0027; Tasks 15–17 join it): a linked external library (PQP-0004), reached by `DELEGATECALL`,
///        so `address(this)` is the token, `msg.sender` the entry's sender and the state its `scaas.pqz` and
///        `scaas.pqz.pool` namespaces. The token keeps its hooks, the proof and the payments. **UNAUDITED.**
library PqzPoolWithdrawLib {
    uint256 internal constant CAPACITY = 1 << 32;

    /// @notice PQP-0026's checks before the token's receiver hook, in order: every digest canonical (§6, `PoolNotCanonical`);
    ///         `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer`); the fee rules (`fee`, `feeL` `≤ maxFee`, the fee
    ///         recipient); `amount + fee + feeL < 2^64` (`PoolAmountRange`); `linkCommit` and `feeL` zero iff the token has
    ///         no link, `vMemo` and `delivery` by the mode (`PoolFieldForMode`; `CREATOR`'s lanes 2–7 `PoolNotCanonical`); the
    ///         payout's destination; a free slot (`TreeFull`); `root` known (`UnknownRoot`); `aspRoot` (`UnknownAspRoot`, zero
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
        bool linkZero = w.linkCommit.w0 == 0 && w.linkCommit.w1 == 0 && w.feeL == 0;
        if (linkZero == l.config.auditorLink) revert IPqzPool.PoolFieldForMode();
        _modeFields(l, w.vMemo, w.delivery.kemScheme);
        _payoutDestination(w.recipient, w.amount);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        _aspRoot(l, w.aspRoot);
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
    }

    /// @notice PQP-0026's effects without the link, after the proof: the change leaf at the note tree's next index (a zero
    ///         one too; op 13's `APPEND` where `op`, else the hash at `hash`), the nullifier record (kind 1, `changeIndex`,
    ///         `w = amount`, `fee`, `salt`, `vMemo`'s lanes 0 and 1 under `CREATOR`), the spend log entry (event 1),
    ///         `totalShielded −= amount + fee`, the delivery record (`depositNo = 2^64 − 1`) if one is given, `PoolWithdrawn`.
    ///         The token pays `amount` and `fee` out of `SHIELD_POOL`.
    function spend(PqzPoolWithdraw calldata w, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint32 ci = uint32(PqzPoolTree.insert(l.notes, w.changeLeaf, l.config.hashMatrix, op, hash));
        bytes32 k = PqzPoolDigestLib.nfKey(w.nullifier);
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.changeIndex, s.w, s.fee, s.salt) = (1, ci, w.amount, w.fee, w.salt);
        if (l.config.ragequitMode == 1) s.vMemo = [uint64(w.vMemo.w0 >> 192), uint64(w.vMemo.w0 >> 128)];
        l.spendKey.push(k);
        l.spendEvent.push(1);
        PqzCore.$().totalShielded -= uint256(w.amount) + w.fee;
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
        (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref], c.entryAuditorEpoch[ref]);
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
    ///         epoch step A fixes (`PqzCore.auditorAt`, `AuditorAsParty`).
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
        bool linkZero = w.linkCommit.w0 == 0 && w.linkCommit.w1 == 0 && w.feeL == 0;
        if (linkZero == l.config.auditorLink) revert IPqzPool.PoolFieldForMode();
        _modeFields(l, w.vMemo, w.delivery.kemScheme);
        _payoutDestination(w.recipient, 1);
        PqzPoolTree.requireFree(l.notes);
        if (!PqzPoolTree.isKnownRoot(l.notes, w.root)) revert IPqzPool.UnknownRoot();
        _aspRoot(l, w.aspRoot);
        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        PqzCore._creditKey(ChainEnvCode.registry(), w.recipient);
        PqzCore.PqzStorage storage c = PqzCore.$();
        if (c.auditorMode != ZetherTypes.AuditorMode.NONE && w.recipient == PqzCore.auditorAt(c.auditorEpoch)) {
            revert IPqzToken.AuditorAsParty(w.recipient);
        }
    }

    /// @notice PQP-0028's step A effects after the proof: the change leaf (as `spend`), the nullifier record (kind 3,
    ///         `changeIndex`, `fee`, `salt`, `CREATOR`'s `vMemo` lanes), the step-A record (`cw`, `recipient`, `wMemo`, `feeB`,
    ///         the current `auditorEpoch`), the spend log entry (event 3), `totalShielded −= fee`, the delivery record,
    ///         `PoolStepA`. The token pays `fee` out of `SHIELD_POOL`; `feeB` stays there for step B.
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
        c.totalShielded -= w.fee;
        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);
        emit IPqzPool.PoolStepA(w.nullifier, ci, w.recipient, w.fee, w.feeB);
    }

    /// @notice PQP-0028's step B checks before the token's hooks, in order: `nullifier` canonical; the step-A record known and
    ///         not consumed (`PoolStepAUnknown`, `PoolStepAConsumed`); the relayer bound; the fee rules on the record's `feeB`
    ///         with `b.feeRecipient`; then of op 1's credit checks those over the keys and the ciphertext (`_creditChecks`
    ///         with the record's epoch auditor, `PqzCore.auditorAt`: `StaleKeyVersion` at the recipient's current version,
    ///         `ZeroU`, the openings) and `KeyReused` when `pk_R` and `pk_a` are the same bytes. Returns `feeB`.
    function checkStepB(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out) public view returns (uint64 feeB) {
        PqzPoolTyped.canonical(b.nullifier);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        if (l.spends[k].kind != 3) revert IPqzPool.PoolStepAUnknown();
        PqzPoolStore.StepA storage r = l.stepA[k];
        if (r.consumed) revert IPqzPool.PoolStepAConsumed();
        if (b.relayer != address(0) && msg.sender != b.relayer) revert IPqzPool.PoolNotRelayer();
        feeB = r.feeB;
        _feeRecipient(b.feeRecipient, feeB);
        bytes32 to = r.recipient;
        bytes32 aud = PqzCore.auditorAt(r.auditorEpoch);
        _creditChecks(to, b.recipientKeyVersion, aud, out, b.openingsHash);
        if (PqzCore.$().auditorMode != ZetherTypes.AuditorMode.NONE) {
            address reg = ChainEnvCode.registry();
            (, address kr,) = PqzCore._keyOf(reg, to);
            (, address ka,) = PqzCore._keyOf(reg, aud);
            if (kr.codehash == ka.codehash) revert IPqzToken.KeyReused(aud);
        }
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
        (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref], c.entryAuditorEpoch[ref]);
        r.consumed = true;
        l.spendKey.push(k);
        l.spendEvent.push(5);
        c.totalShielded -= r.feeB;
        emit IPqzPool.PoolStepB(b.nullifier, r.recipient, r.feeB);
    }

    /// @dev Op 1's credit checks for a hidden payout's recipient `to` (PQP-0027; step B and the hidden ragequit too): its
    ///      registered key of the token's class (`AccountNotRegistered`, `PqzhHolderKind`), current at `kv`
    ///      (`StaleKeyVersion`); with the auditor copy (`auditorMode ≠ NONE`, PQP-0035) `to` not the auditor `aud` (the
    ///      current one; step B's the record's epoch's, PQP-0028: `AuditorAsParty`) and `aud`'s key usable; `u` not all zero (`ZeroU`); the openings present iff the token is an opening token
    ///      (`O_a` with the auditor copy; lengths, `BadPayload`) and `openingsHash` theirs, else 0 (`PoolFieldForMode`).
    function _creditChecks(bytes32 to, uint64 kv, bytes32 aud, PqzPoolOutput calldata out, bytes32 openingsHash)
        internal
        view
    {
        address reg = ChainEnvCode.registry();
        (, uint64 v) = PqzCore._creditKey(reg, to);
        if (v != kv) revert IPqzToken.StaleKeyVersion(to, kv, v);
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;
        if (a) {
            if (to == aud) revert IPqzToken.AuditorAsParty(to);
            PqzCore._keyPtrV(reg, aud);
        }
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
    ///      full width, `tail = ownTag ‖ be64(kv) ‖ [be64(auditor's version)] ‖ u8(1 + a)`; `entryRef =
    ///      keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`, `entryPtr[entryRef]` the blob, the auditor
    ///      epoch as op 1 records it; one pending slot of `(to, kv)` and `Credited`, as op 1's. `epoch`: the auditor copy's
    ///      epoch (the current one; step B's the step-A record's, PQP-0028), its auditor `PqzCore.auditorAt(epoch)`.
    function _creditPayout(
        bytes32 to,
        uint64 kv,
        bytes16 salt,
        PqzPoolOutput calldata out,
        PqzPoolDigest calldata nf,
        uint32 epoch
    ) internal returns (bytes32 ref) {
        address ptr = _payoutBlob(to, kv, salt, out, epoch);
        ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", ChainEnvCode.chainUid(), address(this), nf));
        PqzCore._credit(to, kv, ptr, 16, 16 + PqzCt.PKP, ref);
        PqzCore.PqzStorage storage s = PqzCore.$();
        s.entryPtr[ref] = ptr;
        if (s.auditorMode != ZetherTypes.AuditorMode.NONE && epoch != 0) s.entryAuditorEpoch[ref] = epoch;
    }

    /// @dev `_creditPayout`'s op blob, written by SSTORE2.
    function _payoutBlob(bytes32 to, uint64 kv, bytes16 salt, PqzPoolOutput calldata out, uint32 epoch)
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
        b = bytes.concat(b, bytes32(0), bytes8(kv));
        if (a) {
            (, uint64 va) = PqzCore._keyPtrV(ChainEnvCode.registry(), PqzCore.auditorAt(epoch));
            b = bytes.concat(b, bytes8(va));
        }
        return SSTORE2.write(bytes.concat(b, bytes1(a ? 2 : 1)));
    }

    /// @dev §6's fee amounts at the first spend: each committed fee `≤ maxFee` when `maxFee ≠ 0` (`PoolFeeTooHigh`).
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
    ///      address (`TransferToSelf`).
    function _payoutDestination(bytes32 to, uint64 amount) internal view {
        if (to == POOL_SINK) revert IPqzPool.PoolSinkReserved();
        if (to == MetaTxLib.pad(MetaTxLib.SHIELD_POOL)) revert IUALedger.ShieldPoolNotPayable();
        if (to == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();
        if (to == 0 && amount != 0) revert IPqzToken.ZeroRecipient();
        if (to == MetaTxLib.pad(address(this))) revert IERC20MetaTx.TransferToSelf();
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
    ///      last roots, under `NAMED_ASP` one of `aspRoots` (`UnknownAspRoot`). The epoch's restart is Task 18's.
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
