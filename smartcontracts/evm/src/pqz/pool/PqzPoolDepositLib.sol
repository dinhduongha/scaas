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
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {
    POOL_SINK,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolDelivery,
    PqzPoolNoteIn,
    PqzPoolPublicDeposit,
    PqzPoolTyped,
    IPqzPoolHash
} from "./PqzPoolTypes.sol";

/// @title The pool's deposits (PQP-0020, PQP-0021, PQP-0024) and the delivery record (PQP-0081): a linked external library (PQP-0004), reached by `DELEGATECALL`, so
///        `address(this)` is the token and the state is its `scaas.pqz` and `scaas.pqz.pool` namespaces. Step 1 runs the
///        token's own op-1 path (`PqzCore`, the class's relation) with the receiver replaced by the sink. **UNAUDITED.**
library PqzPoolDepositLib {
    uint256 internal constant CAPACITY = 1 << 32;
    /// PQP-0011's tag of the leaf `H_1(v_lo, v_hi, β, label, p)`
    uint8 internal constant TAG_LEAF = 1;

    /// @notice PQP-0061: step 1's statement after every cheap check, no proof, no state written (`binding` as
    ///         `transferSingleStatement`'s). The face's declared forwarder calls it (`entries.json`, key `lib`).
    function poolDepositHiddenStatement(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes32 binding
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        PqzCore.Env memory e = PqzCore.viewEnv(binding);
        e.mode = PqzCore._defaultMode();
        (, bytes memory buf) = _prepare(e, t, commitment, delivery, msg.data[0:0], 0);
        return PqzCore._stmtOf(buf);
    }

    /// @notice PQP-0020, step 1: op 1's checks and statement with `to = POOL_SINK`, `pk_t = pk_pool` and the folded
    ///         `memoHash`; then `PoolDepositsFull`, `TreeFull`, `DeliveryMalformed` (before the signature and the proof,
    ///         controller call of Task 10); op 1's `pqzAuth` and proof (or verdict); then the debit as op 1's, the credit as
    ///         the sink record `sinkCredit[n]` (no pending slot, no `Credited`), a reserved leaf, the deposit record and the
    ///         per-UA list, the delivery record (`leafIndex = 2^32 − 1`, PQP-0009) if one is given. Returns the transfer's `entryRef` and what the token pays (`_payFees`), as op 1's.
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
        _deliver(delivery, type(uint32).max, PqzPoolStore.layout().depositCount - 1);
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

    /// @notice PQP-0024's checks between §6's common checks and the signature: the precommitment canonical; the denomination
    ///         listed (`PoolDenomination`; none listed: denominations off); `passed ≤ 1`, 0 under `LINEAGE`
    ///         (`PoolFieldForMode`); the delivery's lengths. Returns the digest `poolAuth` signs: EIP-712 under `domain` of
    ///         `PqzPoolPublicDeposit`.
    function checkPublic(PqzPoolPublicDeposit calldata d, bytes32 domain) public view returns (bytes32) {
        PqzPoolTyped.canonical(d.precommitment);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint64[] storage ds = l.config.denominations;
        uint256 k;
        while (k < ds.length && ds[k] != d.denomination) {
            ++k;
        }
        if (k == ds.length) revert IPqzPool.PoolDenomination(d.denomination);
        if (d.passed > 1 || (d.passed == 1 && l.config.ragequitMode == 0)) revert IPqzPool.PoolFieldForMode();
        requireDelivery(d.delivery);
        return MessageHashUtils.toTypedDataHash(domain, PqzPoolTyped.ctxOfPublicDeposit(d));
    }

    /// @notice PQP-0024's effects, after the entry's checks and the token's move of `denomination · shieldScale` public units
    ///         into `SHIELD_POOL`: `totalShielded += denomination`, `n = depositCount++`, the leaf `H_1(d_lo, d_hi, passed,
    ///         H_6(π; n), precommitment)` into the note tree at its next index (op 13's `APPEND` where `op`, else the hash at
    ///         `hash`; PQP-0007), the deposit record (`source = 2`, `status = 2`, `commitment = precommitment`), the per-UA list,
    ///         the delivery record (`depositNo = n`, the leaf's index) if one is given, `PoolDeposited`. The association leaf
    ///         under `CHAIN_DERIVED` follows (the token, `PqzPoolExitLib.assocInsert`).
    function depositPublic(PqzPoolPublicDeposit calldata d, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzCore.$().totalShielded += d.denomination;
        uint64 n = l.depositCount;
        l.depositCount = n + 1;
        uint256[6] memory pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = l.pi[i];
        }
        PqzPoolDigest memory leaf = leafOf(pi, n, d.denomination, d.passed, d.precommitment, hash);
        uint32 x = uint32(PqzPoolTree.insert(l.notes, leaf, l.config.hashMatrix, op, hash));
        PqzPoolStore.Deposit storage r = l.deposits[n];
        (r.depositor, r.commitment, r.salt, r.denomination) = (d.depositor, d.precommitment, d.salt, d.denomination);
        (r.leafIndex, r.source, r.status) = (x, 2, 2);
        l.depositsOf[d.depositor].push(uint32(n));
        _deliver(d.delivery, x, n);
        emit IPqzPool.PoolDeposited(n, x, leaf);
    }

    /// @notice PQP-0011's leaf of a note of value `v` (`v_lo`, `v_hi` its 32-bit halves), `β`, the label `H_6(π; n)` of deposit
    ///         `n` and `p`: `H_1(v_lo, v_hi, β, label, p; π)`, by the pool hash at `hash` (`IPqzPoolHash`).
    function leafOf(uint256[6] memory pi, uint64 n, uint64 v, uint8 beta, PqzPoolDigest memory p, address hash)
        internal
        view
        returns (PqzPoolDigest memory)
    {
        uint256[] memory m = new uint256[](1);
        m[0] = n;
        uint256[8] memory label = IPqzPoolHash(hash).sponge(PqzPoolStmtLib.TAG_LABEL, pi, m);
        uint256[8] memory pe = PqzPoolDigestLib.unpack(p);
        m = new uint256[](19);
        (m[0], m[1], m[2]) = (v & 0xffffffff, v >> 32, beta);
        for (uint256 i; i < 8; ++i) {
            (m[3 + i], m[11 + i]) = (label[i], pe[i]);
        }
        return PqzPoolDigestLib.pack(IPqzPoolHash(hash).sponge(TAG_LEAF, pi, m));
    }

    /// @dev PQP-0009, PQP-0081: one record per non-empty delivery (`requireDelivery` passed, so `kemScheme` 0 is the empty
    ///      form, which writes nothing): the delivery's bytes as sent by SSTORE2, the record at `deliveryCount++`,
    ///      `PoolDelivery`. Internal: a withdraw's change record too (`PqzPoolWithdrawLib`, `depositNo = 2^64 − 1`).
    function _deliver(PqzPoolDelivery calldata d, uint32 leafIndex, uint64 depositNo) internal {
        if (d.kemScheme == 0) return;
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint64 i = l.deliveryCount;
        address ptr = SSTORE2.write(abi.encodePacked(d.kemScheme, d.kemCt, d.sealedNote, d.creatorMemo));
        l.deliveries[i] = PqzPoolStore.Delivery(leafIndex, depositNo, ptr);
        l.deliveryCount = i + 1;
        emit IPqzPool.PoolDelivery(i, leafIndex);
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
    function _room() internal view {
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
    ///      `pk_pool` pointer, read here only (PQP-0005), its version 0; the sender's version current (KV-8); the shared
    ///      auditor's key when the leg carries `v_a`, neither party the auditor (F-4); the keys distinct (KV-9).
    function _sink(PqzCore.Op memory o, PqzCore.Env memory e) private view {
        if (o.kv != o.cur) revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        if (o.auditorOn == 1) o.auditorUA = PqzCore.$().auditorUA; // ABS-0009: a pool names none, the signed words stay 0
        PqzCore._noAuditorParty(o, o.from);
        o.keyT = PqzPoolStore.layout().sinkPointer;
        if (o.auditorOn == 1) (o.keyA, o.verA) = PqzCore._keyPtrV(e.registry, o.auditorUA);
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
