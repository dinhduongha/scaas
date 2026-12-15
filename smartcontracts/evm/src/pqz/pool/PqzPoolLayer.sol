// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {POOL_SINK} from "./PqzPoolTypes.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {GovernanceUse} from "../../governance/GovernanceBase.sol";
import {GovernanceBits} from "../../governance/GovernanceBits.sol";
import {PqzLayer} from "../PqzLayer.sol";
import {PqzCore} from "../PqzCore.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {PqzViewLib} from "../PqzViewLib.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "./PqzPoolExitLib.sol";
import {PqzPoolViewLib} from "./PqzPoolViewLib.sol";
import {IMetaTx} from "../../metatx/IMetaTx.sol";
import {UAKinds} from "../../ua/UAKinds.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolDelivery,
    PqzPoolDeliveryRecord,
    PqzPoolDepositRecord,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolLinkRecord,
    PqzPoolNullifierRecord,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolSpendRecord,
    PqzPoolStepARecord,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";

/// @title The PQZ pool's layer of the four PQZ kinds' cores (PQP-0001, PQP-0042), between `PqzLayer` and the cores: the
///        bodies the generated module `O` entries call (`script/modules/gen_faces.py`, group `O`). **UNAUDITED.**
abstract contract PqzPoolLayer is PqzLayer {
    function _poolOnBody() internal view returns (bool) {
        return PqzPoolStore.layout().on;
    }

    function _poolConfigBody() internal view returns (IFactoryToken.PqzPoolConfig memory) {
        return PqzPoolStore.layout().config;
    }

    function _poolConstantBody() internal view returns (uint256[6] memory pi) {
        uint64[6] storage s = PqzPoolStore.layout().pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = s[i];
        }
    }

    function _poolSinkBody() internal view returns (bytes32, address, bytes32) {
        return (POOL_SINK, PqzPoolStore.layout().sinkPointer, PqzPoolStore.sinkSeed(ChainEnvCode.chainUid()));
    }

    function _poolPsidBody() internal view returns (bytes32) {
        return PqzPoolStore.layout().psid;
    }

    function _poolWithdrawFormBody() internal view returns (uint8) {
        return PqzPoolStore.layout().withdrawForm;
    }

    function _poolAssocStepBody() internal view returns (uint8) {
        return PqzPoolStore.layout().assocStep;
    }

    // ------------------------------------------------------------------ PQP-0042's views and pages (PqzPoolViewLib)

    function _poolRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64) {
        return PqzPoolViewLib.poolRoots();
    }

    function _poolLeavesBody(uint64 from, uint64 count) internal view returns (PqzPoolDigest[] memory) {
        return PqzPoolViewLib.poolLeaves(from, count);
    }

    function _poolNextIndexBody() internal view returns (uint64) {
        return PqzPoolViewLib.poolNextIndex();
    }

    function _poolReservedLeavesBody() internal view returns (uint64) {
        return PqzPoolViewLib.poolReservedLeaves();
    }

    function _poolNullifierBody(PqzPoolDigest calldata nf) internal view returns (PqzPoolNullifierRecord memory) {
        return PqzPoolViewLib.poolNullifier(nf);
    }

    function _poolStepABody(PqzPoolDigest calldata nf) internal view returns (PqzPoolStepARecord memory) {
        return PqzPoolViewLib.poolStepA(nf);
    }

    function _poolLinkBody(PqzPoolDigest calldata nf) internal view returns (PqzPoolLinkRecord memory) {
        return PqzPoolViewLib.poolLink(nf);
    }

    function _poolDepositBody(uint64 n) internal view returns (PqzPoolDepositRecord memory) {
        return PqzPoolViewLib.poolDeposit(n);
    }

    function _poolDepositCountBody() internal view returns (uint64) {
        return PqzPoolViewLib.poolDepositCount();
    }

    function _poolDepositCountBody(bytes32 ua) internal view returns (uint64) {
        return PqzPoolViewLib.poolDepositCount(ua);
    }

    function _poolDepositAtBody(bytes32 ua, uint64 i) internal view returns (uint64) {
        return PqzPoolViewLib.poolDepositAt(ua, i);
    }

    function _poolDeliveriesBody(uint64 from, uint64 count) internal view returns (PqzPoolDeliveryRecord[] memory) {
        return PqzPoolViewLib.poolDeliveries(from, count);
    }

    function _poolDeliveryCountBody() internal view returns (uint64) {
        return PqzPoolViewLib.poolDeliveryCount();
    }

    function _poolAssocRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64, uint64) {
        return PqzPoolViewLib.poolAssocRoots();
    }

    function _poolAspRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64) {
        return PqzPoolViewLib.poolAspRoots();
    }

    function _poolDepositsBody(uint64 from, uint64 count) internal view returns (PqzPoolDepositRecord[] memory) {
        return PqzPoolViewLib.poolDeposits(from, count);
    }

    function _poolCompletionsBody(uint64 from, uint64 count) internal view returns (uint64[] memory, uint64) {
        return PqzPoolViewLib.poolCompletions(from, count);
    }

    function _poolSpendsBody(uint64 from, uint64 count) internal view returns (PqzPoolSpendRecord[] memory, uint64) {
        return PqzPoolViewLib.poolSpends(from, count);
    }

    // ------------------------------------------------------------------ hidden deposit, step 1 (PQP-0020)

    /// @notice Step 1: `PoolDisabled` first, then op 1's own path as `_single` runs it (the sender's regulated rows, the
    ///         payer of `shieldIn`, the beneficiary and the verifier payee, the top-up), `PqzPoolDepositLib.depositHidden`,
    ///         and op 1's fees. On kinds 12 / 13 the depositor's admission (PQP-0070, `_poolAdmit`) follows its sender rows.
    function _mtxPoolDepositHiddenBody(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32 r) {
        _poolOn();
        _regSender(t.fromUA);
        _poolAdmit(t.fromUA);
        if (t.shieldIn != 0) _regPayer();
        _regName(t.beneficiaryUA);
        _regName(PqzCore.verifierPayee());
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = PqzPoolDepositLib.depositHidden(
            _envTransfer(_defaultMode()), t, commitment, delivery, accHint, proof, pqzAuth, pqzVerdict
        );
        _assoc(1);
        _payFees(f, f.fee - f.verifierFee);
    }

    /// @notice Step 1's signed twin (controller call 60): `auth` over `UAPqzPoolDepositHidden`, op 1's `UAPqzTransferSingle`
    ///         with the commitment and the delivery by their `hashStruct`; the call runs through the ticket self-call.
    function _mtxPoolDepositHiddenBody(
        MetaTxLib.UAEnvelope calldata e,
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32) {
        return _signed(e, auth, _depositHiddenCall(t, commitment, delivery, proof, pqzAuth, accHint, pqzVerdict));
    }

    /// @dev A pool twin's signed words and its direct call, one stack slot (nine arguments leave no room for two).
    struct NamedCall {
        bytes words;
        bytes data;
    }

    function _signed(MetaTxLib.UAEnvelope calldata e, IUARegistry.UASig calldata auth, NamedCall memory c)
        private
        returns (bytes32)
    {
        return _ref(_namedCallUA(PqzPoolTyped.DEPOSIT_HIDDEN_TYPEHASH, e, c.words, c.data, auth));
    }

    /// @dev What the twin's `auth` hashes (the args', the commitment's and the delivery's `hashStruct`, the proof's and
    ///      the hint's hashes) and the direct call it makes.
    function _depositHiddenCall(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private pure returns (NamedCall memory c) {
        c.words = abi.encode(
            PqzViewLib.hashTransfer(t),
            PqzPoolTyped.hashDigest(commitment),
            PqzPoolTyped.hashDelivery(delivery),
            keccak256(proof),
            keccak256(accHint)
        );
        c.data = abi.encodeCall(
            IPqzPool.mtxPoolDepositHidden, (t, commitment, delivery, proof, pqzAuth, accHint, pqzVerdict)
        );
    }

    /// @notice PQP-0061: step 1's statement (`binding` as `transferSingleStatement`'s).
    function _poolDepositHiddenStatementBody(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes32 binding
    ) internal view returns (bytes memory) {
        _poolOn();
        PqzCore.Env memory e = _envOf(binding);
        e.mode = _defaultMode();
        return PqzPoolDepositLib.statement(e, t, commitment, delivery);
    }

    // ------------------------------------------------------------------ hidden deposit, step 2 (PQP-0021)

    /// @notice Step 2, unsigned: §6's common checks, then `PqzPoolDepositLib.noteInStatement` (the leaf canonical, the
    ///         record, the credit), op 8's proof or verdict, then `PqzPoolDepositLib.complete` (the leaf by op 13 on a
    ///         `PRECOMPILE` token, by the hash library otherwise, PQP-0007). No hook, no compliance read: the depositor's
    ///         admission was step 1's (PQP-0070); open under `PAUSE` and `FREEZE`.
    function _mtxPoolDepositCompleteBody(
        PqzPoolNoteIn calldata n,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(n.chainUid, n.token, n.validUntilBlock);
        address h = _poolHash(PqzPoolStore.layout().config.hashMatrix);
        _poolVerify(PqzPoolStmtLib.OP_NOTE_IN, PqzPoolDepositLib.noteInStatement(n, h), proof, pqzVerdict);
        PqzPoolDepositLib.complete(n.depositNo, n.leaf, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, h);
        if (PqzPoolStore.layout().assocStep == 2) {
            PqzPoolExitLib.assocInsert(n.depositNo, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, h);
        }
    }

    /// @notice PQP-0061: step 2's statement (no state check: a view does not repeat the entry's).
    function _poolNoteInStatementBody(PqzPoolNoteIn calldata n) internal view returns (bytes memory) {
        _poolOn();
        PqzPoolTyped.canonical(n.leaf);
        return PqzPoolStmtLib.noteIn(n, _poolHash(PqzPoolStore.layout().config.hashMatrix));
    }

    // ------------------------------------------------------------------ public deposit (PQP-0024)

    /// @notice The public deposit, in PQP-0024's order: §6's common checks and the precommitment canonical; the denomination
    ///         listed (`PoolDenomination`); `passed ≤ 1`, 0 under `LINEAGE` (`PoolFieldForMode`); the delivery's lengths; the
    ///         depositor a PQZ holder and its `poolAuth` over the struct (`_poolAuth`); `(batch, nonce)` consumed from the UA
    ///         ledger's nonce map (`MetaTxBadNonce`); `PAUSE`, `FREEZE` and the lists on kinds 12 / 13 (`_regSender`), then
    ///         the admission (PQP-0070, `_poolAdmit`); `maxShielded` as `mtxShield` (`AmountOutOfRange`); `PoolDepositsFull`,
    ///         `TreeFull`; then the move of `denomination · shieldScale` public units into `SHIELD_POOL` (the ledger's balance
    ///         error, controller call T12-2) and `PqzPoolDepositLib.depositPublic`'s effects.
    function _mtxPoolDepositPublicBody(PqzPoolPublicDeposit calldata d, IUARegistry.UASig calldata poolAuth) internal {
        _poolCommon(d.chainUid, d.token, d.validUntilBlock);
        PqzCore.Env memory e = _envOf(0);
        _poolAuth(e.registry, d.depositor, PqzPoolDepositLib.checkPublic(d, e.domainSeparator), poolAuth);
        uint256 x = _nonce(d.depositor, d.batch);
        if (x != d.nonce) revert IMetaTx.MetaTxBadNonce(x, d.nonce);
        _useNonce(d.depositor, d.batch);
        _regSender(d.depositor);
        _poolAdmit(d.depositor);
        PqzCore.PqzStorage storage s = PqzCore.$();
        uint256 room = s.maxShielded - s.totalShielded;
        if (d.denomination > room) revert IPqzToken.AmountOutOfRange(d.denomination, room);
        PqzPoolDepositLib._room();
        _poolMove(d.depositor, MetaTxLib.pad(MetaTxLib.SHIELD_POOL), d.denomination * s.shieldScale);
        PqzPoolDepositLib.depositPublic(
            d, s.pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        _assoc(0);
    }

    /// @dev The association leaf of the deposit just numbered (`depositCount − 1`) where `poolAssocStep()` is `step` (0:
    ///      the public deposit, either step); nothing on a token without `CHAIN_DERIVED` (PQP-0037, PQP-0009).
    function _assoc(uint8 step) private {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint8 a = l.assocStep;
        if (a == 0 || (step != 0 && step != a)) return;
        PqzPoolExitLib.assocInsert(
            l.depositCount - 1, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(l.config.hashMatrix)
        );
    }

    // ------------------------------------------------------------------ the exclusion (PQP-0037, PQP-0110)

    /// @notice `freeze`'s pair in its order (`RegulatedBase._freezeBody`): the holder of bit 5 on this chain's word
    ///         (`_holderOnChain`), then `GovernanceUse.use` (bit 5 set, held, a limited grant's expiry and budget, one use);
    ///         then `PqzPoolExitLib.exclude`. Neither `PAUSE` nor `FREEZE`'s state is read. The faces of kinds 12 / 13 only.
    function _poolExcludeBody(uint64 depositNo, bytes32 ref, PqzPoolDigest[] calldata path, bytes32 chainUid_)
        internal
    {
        GovernanceUse.use(GovernanceBits.FREEZE, _holderOnChain(GovernanceBits.FREEZE, chainUid_), 0);
        PqzPoolExitLib.exclude(
            depositNo,
            ref,
            path,
            PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN,
            _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
    }

    // ------------------------------------------------------------------ the ASP roots (PQP-0038)

    /// @notice `NAMED_ASP`'s post, in PQP-0038's order: §6's common checks; `PqzPoolExitLib.aspRoot` (`NAMED_ASP`, the root
    ///         canonical, the digest); the pool's `aspUA` a PQZ holder and its `auth` over the struct (`_poolAuth`); `(batch,
    ///         nonce)` consumed from the UA ledger's nonce map (`MetaTxBadNonce`); then `root` into ring slot `aspSeq mod 30`,
    ///         `aspSeq + 1`, `PoolAspRoot`. No leaf list; no `PAUSE` or `FREEZE` read.
    function _mtxPoolPostAspRootBody(PqzPoolAspRoot calldata a, IUARegistry.UASig calldata auth) internal {
        _poolCommon(a.chainUid, a.token, a.validUntilBlock);
        PqzCore.Env memory e = _envOf(0);
        (bytes32 asp, bytes32 digest) = PqzPoolExitLib.aspRoot(a, e.domainSeparator);
        _poolAuth(e.registry, asp, digest, auth);
        uint256 x = _nonce(asp, a.batch);
        if (x != a.nonce) revert IMetaTx.MetaTxBadNonce(x, a.nonce);
        _useNonce(asp, a.batch);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        uint64 seq = l.aspSeq;
        l.aspRoots[seq % 30] = a.root;
        l.aspSeq = seq + 1;
        emit IPqzPool.PoolAspRoot(a.root, seq + 1);
    }

    // ------------------------------------------------------------------ public withdraw (PQP-0026)

    /// @notice The public withdraw without the link, in PQP-0026's order: §6's common checks, `PAUSE` (kinds 12 / 13,
    ///         `_poolPaused`), `PqzPoolWithdrawLib.check` (the digests canonical, the relayer, the fee rules, the range, the link
    ///         and mode fields, the destination, a free slot, the root, `aspRoot`, the nullifier), the recipient's
    ///         `_regReceiver` when `amount ≠ 0` and, without the link, the fee recipient's `_regFeeTo` (kinds 12 / 13; with
    ///         the link the fee is deferred and the hook runs at its payment, `mtxPoolLink`),
    ///         the delivery's lengths, then op 9's proof or verdict over the token's statement, `PqzPoolWithdrawLib.spend`'s
    ///         effects, and `amount`, `fee` paid out of `SHIELD_POOL`; with the link (PQP-0036) nothing is paid here:
    ///         `mtxPoolLink` pays.
    function _mtxPoolWithdrawBody(
        PqzPoolWithdraw calldata w,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        PqzPoolWithdrawLib.check(w);
        if (w.amount != 0) _regReceiver(w.recipient);
        if (!PqzPoolStore.layout().config.auditorLink) _regFeeTo(w.feeRecipient, w.fee);
        PqzPoolDepositLib.requireDelivery(w.delivery);
        _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.withdraw(w), proof, pqzVerdict);
        PqzPoolWithdrawLib.spend(
            w, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        if (PqzPoolStore.layout().config.auditorLink) return;
        _fromPool(w.recipient, w.amount);
        _fromPool(w.feeRecipient, w.fee);
    }

    /// @notice PQP-0061: the public withdraw's statement (no state check: a view does not repeat the entry's).
    function _poolWithdrawStatementBody(PqzPoolWithdraw calldata w) internal view returns (bytes memory) {
        _poolOn();
        return PqzPoolStmtLib.withdraw(w);
    }

    // ------------------------------------------------------------------ merged hidden withdraw (PQP-0027, PQP-0035)

    /// @notice The merged hidden withdraw, in PQP-0027's order: §6's common checks, `PAUSE` (kinds 12 / 13),
    ///         `PqzPoolWithdrawLib.checkHidden` (the form, the digests, the relayer, the fee rules, the mode fields, the
    ///         recipient's table, a free slot, the root, the nullifier, op 1's credit checks for the recipient, the openings),
    ///         the recipient's `_regReceiver` and the fee recipient's `_regFeeTo` (kinds 12 / 13), the delivery's lengths, then
    ///         op 10's proof or verdict over the statement (`out` decoded there: `BadPayload`, `PoolNotCanonical`),
    ///         `PqzPoolWithdrawLib.spendHidden`'s effects (the payout a PQZ credit) and `fee` out of `SHIELD_POOL`.
    function _mtxPoolWithdrawHiddenBody(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        PqzPoolWithdrawLib.checkHidden(w, out);
        _regReceiver(w.recipient);
        _regFeeTo(w.feeRecipient, w.fee);
        PqzPoolDepositLib.requireDelivery(w.delivery);
        _poolVerify(PqzPoolStmtLib.OP_WITHDRAW_HIDDEN, PqzPoolStmtLib.withdrawHidden(w, out), proof, pqzVerdict);
        PqzPoolWithdrawLib.spendHidden(
            w, out, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        _fromPool(w.feeRecipient, w.fee);
    }

    /// @notice PQP-0061: the merged hidden withdraw's statement, `out` through the entry's decoder; no other check.
    function _poolWithdrawHiddenStatementBody(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out)
        internal
        view
        returns (bytes memory)
    {
        _poolOn();
        return PqzPoolStmtLib.withdrawHidden(w, out);
    }

    // ------------------------------------------------------------------ two-step hidden withdraw (PQP-0028)

    /// @notice Step A, in PQP-0028's order: §6's common checks, `PAUSE` (kinds 12 / 13), `PqzPoolWithdrawLib.checkStepA` (the
    ///         form, the digests, the relayer, the fee rules on `fee`, `feeB`, `feeL`, the range, the link and mode fields, the
    ///         recipient's table, a free slot, the root, `aspRoot`, the nullifier, the recipient's registration and
    ///         `AuditorAsParty`), the recipient's `_regReceiver` and, without the link, the fee recipient's `_regFeeTo`
    ///         (kinds 12 / 13; with the link the fee is deferred to `mtxPoolLink`), the delivery's lengths, op 9's proof or
    ///         verdict over `WITHDRAW-COMMIT`'s statement, `spendStepA`'s effects and `fee` out of `SHIELD_POOL` (with the
    ///         link, PQP-0036, `mtxPoolLink` pays it).
    function _mtxPoolWithdrawStepABody(
        PqzPoolWithdrawStepA calldata w,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        PqzPoolWithdrawLib.checkStepA(w);
        _regReceiver(w.recipient);
        if (!PqzPoolStore.layout().config.auditorLink) _regFeeTo(w.feeRecipient, w.fee);
        PqzPoolDepositLib.requireDelivery(w.delivery);
        _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.stepA(w), proof, pqzVerdict);
        PqzPoolWithdrawLib.spendStepA(
            w, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        if (!PqzPoolStore.layout().config.auditorLink) _fromPool(w.feeRecipient, w.fee);
    }

    /// @notice PQP-0061: step A's statement (no state check).
    function _poolStepAStatementBody(PqzPoolWithdrawStepA calldata w) internal view returns (bytes memory) {
        _poolOn();
        return PqzPoolStmtLib.stepA(w);
    }

    /// @notice Step B, in PQP-0028's order, open under `PAUSE`: §6's common checks, `PqzPoolWithdrawLib.checkStepB` (the
    ///         record, the link landed (PQP-0036), the relayer, the fee rules on `feeB`, the credit checks over the keys and
    ///         `out`); on kinds 12 / 13 the recipient's receiver check again (ruling 16: `PoolRecipientRefused` unless it
    ///         passes or is frozen) and `feeB`'s fee-recipient hook as a decision (§6's deferred fee); op 11's proof or
    ///         verdict over `NOTE-OUT`'s statement (`out` decoded there), `spendStepB`'s effects and `feeB` out of
    ///         `SHIELD_POOL`, to the recipient's public balance where the hook refused its recipient (`PoolFeeRedirected`).
    function _mtxPoolWithdrawStepBBody(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        (uint64 feeB, bytes32 to) = PqzPoolWithdrawLib.checkStepB(b, out);
        bool r = _deferred(to, true, b.feeRecipient, feeB);
        _poolVerify(PqzPoolStmtLib.OP_NOTE_OUT, PqzPoolStmtLib.stepB(b, out), proof, pqzVerdict);
        PqzPoolWithdrawLib.spendStepB(b, out);
        _payFee(b.nullifier, b.feeRecipient, feeB, to, r);
    }

    /// @notice PQP-0061: step B's statement, `out` through the entry's decoder; no other check.
    function _poolStepBStatementBody(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out)
        internal
        view
        returns (bytes memory)
    {
        _poolOn();
        return PqzPoolStmtLib.stepB(b, out);
    }

    // ------------------------------------------------------------------ the auditor link (PQP-0029, PQP-0036)

    /// @notice The link, in PQP-0029's order, open under `PAUSE`: §6's common checks, `PqzPoolWithdrawLib.checkLink` (the
    ///         record, the relayer, the fee rules on `feeL`); on kinds 12 / 13 the two deferred fees' hooks as decisions and
    ///         the payout's recipient's receiver check (ruling 16, `PoolRecipientRefused` unless it passes or is frozen) when
    ///         `amount ≠ 0` or a fee is redirected to it (§6); `linkHash` the hash of `link` (`BadPayload(0)`), op 14's
    ///         proof or verdict over `LINK`'s statement (`link` decoded there: `BadPayload`, `PoolNotCanonical`),
    ///         `spendLink`'s effects, then `amount`, `fee` and `feeL` out of `SHIELD_POOL` (a refused fee recipient's fee to
    ///         the payout's recipient, `PoolFeeRedirected`).
    function _mtxPoolLinkBody(
        PqzPoolLinkOpen calldata o,
        PqzPoolLink calldata link,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(o.chainUid, o.token, o.validUntilBlock);
        (bytes32 to, uint64 amount, bytes32 feeTo, uint64 fee, uint64 feeL) = PqzPoolWithdrawLib.checkLink(o);
        bool r = _refused(feeTo, fee);
        bool rL = _deferred(to, amount != 0 || r, o.feeRecipient, feeL);
        if (keccak256(abi.encode(link)) != o.linkHash) revert IPqzToken.BadPayload(0);
        _poolVerify(PqzPoolStmtLib.OP_LINK, PqzPoolStmtLib.link(o, link), proof, pqzVerdict);
        PqzPoolWithdrawLib.spendLink(o, link);
        _fromPool(to, amount);
        _payFee(o.nullifier, feeTo, fee, to, r);
        _payFee(o.nullifier, o.feeRecipient, feeL, to, rL);
    }

    /// @notice PQP-0061: the link's statement, `link` through the entry's decoder; no other check.
    function _poolLinkStatementBody(PqzPoolLinkOpen calldata o, PqzPoolLink calldata link)
        internal
        view
        returns (bytes memory)
    {
        _poolOn();
        return PqzPoolStmtLib.link(o, link);
    }

    // ------------------------------------------------------------------ the ragequit (PQP-0030, PQP-0032, PQP-0033)

    /// @notice The ragequit, in PQP-0030's order, open under `PAUSE` and `FREEZE` and without an association check: §6's
    ///         common checks; `PqzPoolExitLib.check` (the payout's kind and fields, `out`'s lengths and openings, the deposit
    ///         record and its depositor, the leaf index, the nullifier, payout 2's credit checks for the depositor); payout 2:
    ///         the depositor's `_regReceiver` (kinds 12 / 13); the depositor's `poolAuth` over `PqzPoolRagequitAuth(r,
    ///         keccak256(proof))` (`_poolAuth`: `UAPqzHolder`, `AuthRejected`); op 12's proof or verdict over the statement
    ///         with the stored leaf (`out` decoded there); `PqzPoolExitLib.exit`'s effects; payout 1: `amount` out of
    ///         `SHIELD_POOL` to the depositor's UA-ledger balance (no receiver check: the value returns to its source).
    function _mtxPoolRagequitBody(
        PqzPoolRagequit calldata r,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IUARegistry.UASig calldata poolAuth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(r.chainUid, r.token, r.validUntilBlock);
        PqzCore.Env memory e = _envOf(0);
        bytes32 digest = PqzPoolExitLib.check(r, out, e.domainSeparator, keccak256(proof));
        if (r.payout == 2) _regReceiver(r.depositor);
        _poolAuth(e.registry, r.depositor, digest, poolAuth);
        _poolVerify(
            PqzPoolStmtLib.OP_RAGEQUIT,
            PqzPoolStmtLib.ragequit(r, out, _poolHash(PqzPoolStore.layout().config.hashMatrix)),
            proof,
            pqzVerdict
        );
        PqzPoolExitLib.exit(r, out);
        if (r.payout == 1) _fromPool(r.depositor, r.amount);
    }

    /// @notice PQP-0061: the ragequit's statement, `out` through the entry's decoder on payout 2; no other check.
    function _poolRagequitStatementBody(PqzPoolRagequit calldata r, PqzPoolOutput calldata out)
        internal
        view
        returns (bytes memory)
    {
        _poolOn();
        return PqzPoolStmtLib.ragequit(r, out, _poolHash(PqzPoolStore.layout().config.hashMatrix));
    }

    /// @notice §6's `PAUSE` of the withdraws (bit 7): a regulated kind (12 / 13) overrides it with its pause check; the
    ///         other kinds have no `PAUSE`. (The deposits read it through `_regSender`.)
    function _poolPaused() internal view virtual {}

    /// @notice PQP-0070: on kinds 12 / 13 the depositor's admission, the receiver check applied to itself (`PoolNotAdmitted`);
    ///         its sender rows are `_regSender`'s, run just before with their own errors (PQP-0024's freeze error).
    function _poolAdmit(bytes32 ua) private view {
        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);
    }

    /// @notice §6's deferred fee and ruling 16's deferred payout, before the proof: whether `fee`'s recipient `feeTo` is
    ///         refused by a decision (`_feeToDecision`); then, where `pays` or that fee goes to it, the payout's recipient `to`
    ///         passes the receiver check or is frozen, else `PoolRecipientRefused(to)` with nothing consumed.
    function _deferred(bytes32 to, bool pays, bytes32 feeTo, uint64 fee) private view returns (bool r) {
        r = _refused(feeTo, fee);
        if ((pays || r) && !_regReceives(to, true)) revert IPqzPool.PoolRecipientRefused(to);
    }

    function _refused(bytes32 feeTo, uint64 fee) private view returns (bool) {
        (bool decided, bool allowed) = _feeToDecision(feeTo, fee);
        return decided && !allowed;
    }

    /// @notice A deferred fee out of `SHIELD_POOL`: to `feeTo`, or, refused (`r`), to the payout's recipient `to`'s public
    ///         balance with `PoolFeeRedirected(nf, feeTo, to, fee)`; nothing is burned.
    function _payFee(PqzPoolDigest calldata nf, bytes32 feeTo, uint64 fee, bytes32 to, bool r) private {
        if (!r) {
            _fromPool(feeTo, fee);
            return;
        }
        _fromPool(to, fee);
        emit IPqzPool.PoolFeeRedirected(nf, feeTo, to, fee);
    }

    /// @notice Kinds 12 / 13 (the regulated cores): `_regReceiver`'s reads as a decision, a frozen account passing where
    ///         `frozenReceives`; an outage reverts. Here every account passes.
    function _regReceives(bytes32, bool) internal view virtual returns (bool) {
        return true;
    }

    /// @notice Kinds 12 / 13: the fee-recipient hook (`_regFeeTo`) as a decision, an outage reverting. Here no hook decides.
    function _feeToDecision(bytes32, uint256) internal view virtual returns (bool decided, bool allowed) {
        return (false, true);
    }

    /// @notice §6: a pool signature (every one but step 1's): the signer a CTR-PQZ-0012 holder, read as a PQZ key of the
    ///         token's class (`PqzCore._keyOf`; the registry keeps one only for a holder), else `UAPqzHolder`; then
    ///         `registry.requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, auth)`, a refusal `AuthRejected`, a starved check
    ///         `UAVerifyGas` (`PqzCore.requireHolder`'s rule; controller call T12-1).
    function _poolAuth(address registry, bytes32 ua, bytes32 digest, IUARegistry.UASig calldata auth) internal view {
        (, address ptr, bool proven) = PqzCore._keyOf(registry, ua);
        if (!PqzCore._usable(proven, ptr)) revert IUARegistry.UAPqzHolder(ua);
        uint256 g = gasleft();
        try IUARegistry(registry).requireAuthorized(ua, PqzPoolTyped.PURPOSE_PQZ_POOL, digest, auth) {}
        catch (bytes memory err) {
            if (
                (err.length == 4 && bytes4(err) == UAKinds.UAVerifyGas.selector)
                    || (err.length == 0 && gasleft() < g / 63)
            ) {
                revert UAKinds.UAVerifyGas();
            }
            revert IPqzToken.AuthRejected();
        }
    }

    /// @notice The pool hash library of `matrix` (0 Cauchy MDS, 1 Poseidon2), reached by `IPqzPoolHash`. Module `O` alone
    ///         overrides it with the linked library's address (`gen_faces.py`); the face and the other modules never reach a
    ///         pool hash, and no source they import names a hash library (controller call T11-1). Here the zero address.
    function _poolHash(uint8 matrix) internal view virtual returns (address) {}

    function _poolOn() internal view {
        if (!PqzPoolStore.layout().on) revert IPqzPool.PoolDisabled();
    }

    /// @notice §6's common checks of every pool entry, in order: `PoolDisabled`, `PoolTokenMismatch`,
    ///         `ChainUidMismatch(expected, got)`, `PoolExpired`; the fifth, every digest field canonical
    ///         (`PoolNotCanonical`), runs as the entry's `ctx` is built (`PqzPoolTyped`).
    function _poolCommon(bytes32 chainUid, address token, uint64 validUntilBlock) internal view {
        _poolOn();
        if (token != address(this)) revert IPqzPool.PoolTokenMismatch();
        bytes32 u = ChainEnvCode.chainUid();
        if (chainUid != u) revert IAdmin.ChainUidMismatch(u, chainUid);
        if (block.number > validUntilBlock) revert IPqzPool.PoolExpired();
    }

    /// @notice PQP-0060: a pool proof of `op` (8–12, 14) over `statement` (built by the token) and the calldata `proof`. A
    ///         `PRECOMPILE` token calls the precompile with `op ‖ len(statement) ‖ statement ‖ proof` and never reads
    ///         `pqzVerdict`: the word 1 accepts, any other word is `ProofRejected()`, a failed call or an answer that is no
    ///         word `UAVerifyGas` (op 1's rule, `PqzCore.verdict`). An `OFFCHAIN` token never calls it: the verdict of its
    ///         verifier over the statement's and the proof's hashes, field 2 compared with `poolPsid` (PQP-0061).
    function _poolVerify(
        uint8 op,
        bytes memory statement,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.pqzVerifyMode == PqzCore.OFFCHAIN) {
            PqzCore.Env memory e = _envOf(0);
            PqzCore.requireVerdict(
                keccak256(statement),
                keccak256(proof),
                pqzVerdict,
                PqzPoolStore.layout().psid,
                e.registry,
                e.domainSeparator
            );
            return;
        }
        bytes memory buf = bytes.concat(bytes1(op), bytes4(uint32(statement.length)), statement, proof);
        if (!PqzCore.verdict(s.pqz, buf)) revert IPqzToken.ProofRejected();
    }
}
