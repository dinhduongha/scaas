// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {IUALedger} from "../../metatx/IUALedger.sol";
import {IERC20MetaTx} from "../../metatx/IERC20MetaTx.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolTree} from "./PqzPoolTree.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {
    POOL_SINK,
    PoolNotCanonical,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolTyped,
    PqzPoolWithdraw
} from "./PqzPoolTypes.sol";

/// @title The pool's spends (PQP-0026; Tasks 14–17 join it): a linked external library (PQP-0004), reached by `DELEGATECALL`,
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
