// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../ua/IUARegistry.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {IConfidentialToken} from "../../confidential/IConfidentialToken.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCt} from "../PqzCt.sol";
import {PqzCore} from "../PqzCore.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolTree} from "./PqzPoolTree.sol";
import {POOL_SINK, PqzPoolDigest, PqzPoolDelivery, PqzPoolNoteIn, PqzPoolTyped} from "./PqzPoolTypes.sol";

/// @title The pool's deposits (PQP-0020, PQP-0021): a linked external library (PQP-0004), reached by `DELEGATECALL`, so
///        `address(this)` is the token and the state is its `scaas.pqz` and `scaas.pqz.pool` namespaces. Step 1 runs the
///        token's own op-1 path (`PqzCore`, the class's relation) with the receiver replaced by the sink. **UNAUDITED.**
library PqzPoolDepositLib {
    uint256 internal constant CAPACITY = 1 << 32;

    /// @notice PQP-0061: step 1's statement after every cheap check (no proof, no state written).
    function statement(
        PqzCore.Env memory e,
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery
    ) public view returns (bytes memory) {
        (, bytes memory buf) = _prepare(e, t, commitment, delivery, msg.data[0:0], 0);
        return PqzCore._stmtOf(buf);
    }

    /// @notice PQP-0020, step 1: op 1's checks and statement with `to = POOL_SINK`, `pk_t = pk_pool` and the folded
    ///         `memoHash`; then `PoolDepositsFull`, `TreeFull`, `DeliveryMalformed` (before the signature and the proof,
    ///         controller call of Task 10); op 1's `pqzAuth` and proof (or verdict); then the debit as op 1's, the credit as
    ///         the sink record `sinkCredit[n]` (no pending slot, no `Credited`), a reserved leaf, the deposit record and the
    ///         per-UA list. Returns the transfer's `entryRef` and what the token pays (`_payFees`), as op 1's.
    function depositHidden(
        PqzCore.Env memory e,
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata hint,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public returns (bytes32 ref, PqzCore.Paid memory paid) {
        (PqzCore.Op memory o, bytes memory buf) = _prepare(e, t, commitment, delivery, hint, proof.length);
        _room();
        requireDelivery(delivery);
        PqzCore._check(o, buf, proof, authSig, pqzVerdict);
        ref = _settle(o, t, commitment);
        PqzCore._logProof(o, buf, proof);
        paid = PqzCore._paid(o);
    }

    /// @notice PQP-0021's checks after §6's common ones, then the statement: the leaf canonical (`PoolNotCanonical`, as `ctx`
    ///         is built), the record a hidden deposit (`source = 1`, else `PoolCreditUnknown`), its sink credit not consumed
    ///         (`PoolCreditConsumed`); no `TreeFull`: step 1 reserved the slot (PQP-0007).
    function noteInStatement(PqzPoolNoteIn calldata n, address hash) public view returns (bytes memory) {
        PqzPoolTyped.canonical(n.leaf);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.deposits[n.depositNo].source != 1) revert IPqzPool.PoolCreditUnknown(n.depositNo);
        if (l.sinkCredit[n.depositNo].consumed) revert IPqzPool.PoolCreditConsumed(n.depositNo);
        return PqzPoolStmtLib.noteIn(n, hash);
    }

    /// @notice PQP-0021's effects, after the proof: the credit consumed, the leaf into the slot step 1 reserved
    ///         (`reservedLeaves − 1`; op 13's `APPEND` where `op`, else the hash at `hash`), the record's `leafIndex` and
    ///         `status = 2`, the completion log's next entry `depositNo` (PQP-0009), `PoolDeposited`.
    function complete(uint64 depositNo, PqzPoolDigest calldata leaf, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.sinkCredit[depositNo].consumed = true;
        uint32 i = uint32(PqzPoolTree.insertReserved(l.notes, leaf, l.config.hashMatrix, op, hash));
        PqzPoolStore.Deposit storage d = l.deposits[depositNo];
        (d.leafIndex, d.status) = (i, 2);
        l.completedDeposit.push(uint32(depositNo));
        emit IPqzPool.PoolDeposited(depositNo, i, leaf);
    }

    /// @notice PQP-0081's lengths: all empty, or `kemScheme` 1 with `|kemCt| = 1,600`, `|sealedNote| = 133`,
    ///         `|creatorMemo| = 81`; else `DeliveryMalformed()`.
    function requireDelivery(PqzPoolDelivery calldata d) internal pure {
        bool empty = d.kemScheme == 0 && d.kemCt.length == 0 && d.sealedNote.length == 0 && d.creatorMemo.length == 0;
        bool full =
            d.kemScheme == 1 && d.kemCt.length == 1600 && d.sealedNote.length == 133 && d.creatorMemo.length == 81;
        if (!empty && !full) revert IPqzPool.DeliveryMalformed();
    }

    /// @dev PQP-0009 / PQP-0007: a deposit number and a free leaf slot left.
    function _room() private view {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.depositCount >= CAPACITY) revert IPqzPool.PoolDepositsFull();
        if (uint256(l.notes.nextIndex) + l.notes.reservedLeaves >= CAPACITY) revert IPqzPool.TreeFull();
    }

    /// @dev Op 1's `prepareTransfer` with the sink: `PoolSinkRequired`, the commitment canonical (`PoolNotCanonical`), the
    ///      class's parse (its relation and lengths) before the fold, then op 1's common checks and the sink's key.
    function _prepare(
        PqzCore.Env memory e,
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (PqzCore.Op memory o, bytes memory buf) {
        if (t.toUA != POOL_SINK) revert IPqzPool.PoolSinkRequired();
        PqzPoolTyped.canonical(commitment);
        PqzCore._bindMode(e);
        o = PqzCore._parseTransfer(t, e.mode);
        o.memoHash = PqzPoolStmtLib.foldMemoHash(o.memoHash, commitment, delivery);
        PqzCore._common(o, e);
        _sink(o, e);
        buf = PqzCore._transferBuffer(o, e, t, hint, proofLen);
    }

    /// @dev `_receiver` with the sink (review A-13): no registration, kind or version of the receiver; `pk_t` the shared
    ///      `pk_pool` pointer, read here only (PQP-0005), its version 0; the sender's version current (KV-8); the auditor's
    ///      key when the leg carries `v_a`, neither party the auditor (F-4); the keys distinct (KV-9).
    function _sink(PqzCore.Op memory o, PqzCore.Env memory e) private view {
        if (o.kv != o.cur) revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        PqzCore._noAuditorParty(o, o.from);
        o.keyT = PqzPoolStore.layout().sinkPointer;
        if (o.auditorOn == 1) (o.keyA, o.verA) = PqzCore._keyPtrV(e.registry, PqzCore.$().auditorUA);
        PqzCore._distinct(o);
    }

    /// @dev Op 1's settlement with the sink record in place of the pending slot (PQP-0005): the op blob, the debit, the
    ///      counter, then `sinkCredit[n]` at op 1's offsets of `u`, `v_t`, `reservedLeaves + 1`, `depositCount = n + 1`,
    ///      the deposit record (`source` 1, `status` 1) and the per-UA list, op 1's entry and event, `PoolDepositPending`.
    function _settle(PqzCore.Op memory o, IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment)
        private
        returns (bytes32 ref)
    {
        (bytes memory blob, uint256 uf, uint256 vf) = PqzCore._transferBlob(o, t);
        address ptr = SSTORE2.write(blob);
        PqzCore._debit(o, ptr, uf, vf);
        ref = PqzCore._sent(o);
        _record(o, ref, ptr, commitment);
        PqzCore._entry(o, ref, ptr, t.sealedMemo);
        emit IConfidentialToken.ConfidentialTransfer(ref, o.from, o.to, o.ben, o.fee, o.sendCounter, ptr);
    }

    /// @dev The pool's step-1 state: `sinkCredit[n]`, the reserved leaf, `depositCount`, the record and the list.
    function _record(PqzCore.Op memory o, bytes32 ref, address ptr, PqzPoolDigest calldata commitment) private {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint64 n = l.depositCount;
        l.sinkCredit[n] = PqzPoolStore.SinkCredit(ptr, 16, uint16(16 + PqzCt.PKP), false);
        l.notes.reservedLeaves += 1;
        l.depositCount = n + 1;
        PqzPoolStore.Deposit storage d = l.deposits[n];
        (d.depositor, d.entryRef, d.commitment, d.salt) = (o.from, ref, commitment, o.salt);
        (d.sendCounter, d.keyVersion, d.source, d.status) = (o.sendCounter, o.kv, 1, 1);
        l.depositsOf[o.from].push(uint32(n));
        emit IPqzPool.PoolDepositPending(n, o.from, ref);
    }
}
