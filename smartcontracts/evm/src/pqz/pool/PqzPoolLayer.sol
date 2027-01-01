// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {GovernanceUse} from "../../governance/GovernanceBase.sol";
import {GovernanceBits} from "../../governance/GovernanceBits.sol";
import {PqzLayer} from "../PqzLayer.sol";
import {PqzCore} from "../PqzCore.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IPqzSecondAuditor} from "../IPqzSecondAuditor.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {PqzViewLib} from "../PqzViewLib.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "./PqzPoolExitLib.sol";
import {PqzPoolSecondAuditorLib} from "./PqzPoolSecondAuditorLib.sol";
import {PqzPoolViewLib} from "./PqzPoolViewLib.sol";
import {IMetaTx} from "../../metatx/IMetaTx.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolDigestLib,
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
    // ------------------------------------------------------------------ the pool's settings views (PqzPoolViewLib)

    function _poolOnBody() internal view returns (bool) {
        _view(PqzPoolViewLib.poolOn.selector);
    }

    function _poolConfigBody() internal view returns (IFactoryToken.PqzPoolConfig memory) {
        _view(PqzPoolViewLib.poolConfig.selector);
    }

    function _poolConstantBody() internal view returns (uint256[6] memory) {
        _view(PqzPoolViewLib.poolConstant.selector);
    }

    function _poolSinkBody() internal view returns (bytes32, address, bytes32) {
        _view(PqzPoolViewLib.poolSink.selector);
    }

    function _poolPsidBody() internal view returns (bytes32) {
        _view(PqzPoolViewLib.poolPsid.selector);
    }

    function _poolWithdrawFormBody() internal view returns (uint8) {
        _view(PqzPoolViewLib.poolWithdrawForm.selector);
    }

    function _poolAssocStepBody() internal view returns (uint8) {
        _view(PqzPoolViewLib.poolAssocStep.selector);
    }

    // ------------------------------------------------------------------ PQP-0042's views and pages (PqzPoolViewLib)

    function _poolRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64) {
        _view(PqzPoolViewLib.poolRoots.selector);
    }

    function _poolLeavesBody(uint64, uint64) internal view returns (PqzPoolDigest[] memory) {
        _view(PqzPoolViewLib.poolLeaves.selector);
    }

    function _poolNextIndexBody() internal view returns (uint64) {
        _view(PqzPoolViewLib.poolNextIndex.selector);
    }

    function _poolReservedLeavesBody() internal view returns (uint64) {
        _view(PqzPoolViewLib.poolReservedLeaves.selector);
    }

    function _poolNullifierBody(PqzPoolDigest calldata) internal view returns (PqzPoolNullifierRecord memory) {
        _view(PqzPoolViewLib.poolNullifier.selector);
    }

    function _poolStepABody(PqzPoolDigest calldata) internal view returns (PqzPoolStepARecord memory) {
        _view(PqzPoolViewLib.poolStepA.selector);
    }

    function _poolLinkBody(PqzPoolDigest calldata) internal view returns (PqzPoolLinkRecord memory) {
        _view(PqzPoolViewLib.poolLink.selector);
    }

    function _poolDepositBody(uint64) internal view returns (PqzPoolDepositRecord memory) {
        _view(PqzPoolViewLib.poolDeposit.selector);
    }

    function _poolDepositCountBody() internal view returns (uint64) {
        _view(PqzPoolViewLib.poolDepositCount.selector);
    }

    function _poolDepositCountBody(bytes32) internal view returns (uint64) {
        _view(PqzPoolViewLib.poolDepositCountOf.selector);
    }

    function _poolDepositAtBody(bytes32, uint64) internal view returns (uint64) {
        _view(PqzPoolViewLib.poolDepositAt.selector);
    }

    function _poolDeliveriesBody(uint64, uint64) internal view returns (PqzPoolDeliveryRecord[] memory) {
        _view(PqzPoolViewLib.poolDeliveries.selector);
    }

    function _poolDeliveryCountBody() internal view returns (uint64) {
        _view(PqzPoolViewLib.poolDeliveryCount.selector);
    }

    function _poolAssocRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64, uint64) {
        _view(PqzPoolViewLib.poolAssocRoots.selector);
    }

    function _poolAspRootsBody() internal view returns (PqzPoolDigest[30] memory, uint64) {
        _view(PqzPoolViewLib.poolAspRoots.selector);
    }

    function _poolDepositsBody(uint64, uint64) internal view returns (PqzPoolDepositRecord[] memory) {
        _view(PqzPoolViewLib.poolDeposits.selector);
    }

    function _poolCompletionsBody(uint64, uint64) internal view returns (uint64[] memory, uint64) {
        _view(PqzPoolViewLib.poolCompletions.selector);
    }

    function _poolSpendsBody(uint64, uint64) internal view returns (PqzPoolSpendRecord[] memory, uint64) {
        _view(PqzPoolViewLib.poolSpends.selector);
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
        PqzPoolStore.layout().deposits[n.depositNo].proofHash =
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
    ///         ledger's nonce map (`MetaTxBadNonce`); the admission on kinds 12 / 13 (PQP-0070, `_poolAdmit`: the lists and
    ///         the eligibility `PoolNotAdmitted`, then `PAUSE`, `FREEZE`); `maxShielded` as `mtxShield`
    ///         (`AmountOutOfRange`); `PoolDepositsFull`,
    ///         `TreeFull`; then the move of `denomination · shieldScale` public units into `SHIELD_POOL` (the ledger's balance
    ///         error, controller call T12-2) and `PqzPoolDepositLib.depositPublic`'s effects.
    function _mtxPoolDepositPublicBody(PqzPoolPublicDeposit calldata d, IUARegistry.UASig calldata poolAuth) internal {
        _poolCommon(d.chainUid, d.token, d.validUntilBlock);
        PqzCore.Env memory e = _envOf(0);
        _poolAuth(e.registry, d.depositor, PqzPoolDepositLib.checkPublic(d, e.domainSeparator), poolAuth);
        uint256 x = _nonce(d.depositor, d.batch);
        if (x != d.nonce) revert IMetaTx.MetaTxBadNonce(x, d.nonce);
        _useNonce(d.depositor, d.batch);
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
    ///         `_regReceiver` when `amount ≠ 0` or with the link (a refused fee falls to it) and, without the link, the fee
    ///         recipient's `_regFeeTo` (kinds 12 / 13; with the link the fee is deferred and the hook runs at its payment,
    ///         `mtxPoolLink`),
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
        bool link = PqzPoolStore.layout().config.auditorLink;
        if (w.amount != 0 || link) _regReceiver(w.recipient);
        if (!link) _regFeeTo(w.feeRecipient, w.fee);
        PqzPoolDepositLib.requireDelivery(w.delivery);
        _keepSpendProof(
            w.nullifier, _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.withdraw(w), proof, pqzVerdict)
        );
        PqzPoolWithdrawLib.spend(
            w, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        if (link) return;
        _fromPool(w.recipient, w.amount);
        _fromPool(w.feeRecipient, w.fee);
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
        _keepSpendProof(
            w.nullifier,
            _poolVerify(PqzPoolStmtLib.OP_WITHDRAW_HIDDEN, PqzPoolStmtLib.withdrawHidden(w, out), proof, pqzVerdict)
        );
        PqzPoolWithdrawLib.spendHidden(
            w, out, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        _fromPool(w.feeRecipient, w.fee);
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
        _keepSpendProof(
            w.nullifier, _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, PqzPoolStmtLib.stepA(w), proof, pqzVerdict)
        );
        PqzPoolWithdrawLib.spendStepA(
            w, PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN, _poolHash(PqzPoolStore.layout().config.hashMatrix)
        );
        if (!PqzPoolStore.layout().config.auditorLink) _fromPool(w.feeRecipient, w.fee);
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
        _keepStepAProof(
            b.nullifier, _poolVerify(PqzPoolStmtLib.OP_NOTE_OUT, PqzPoolStmtLib.stepB(b, out), proof, pqzVerdict)
        );
        PqzPoolWithdrawLib.spendStepB(b, out);
        _payFee(b.nullifier, b.feeRecipient, feeB, to, r);
    }

    // ------------------------------------------------------------------ the payouts with a second auditor C (SAU-0033)

    /// @notice The merged payout with C, in the twin's order: §6's common checks, `PAUSE`, the library's checks, the payee's and the
    ///         fee recipient's hooks, the library's proof and effects, `fee`. C is checked against no hook (SAU-0036).
    function _mtxPoolWithdrawHiddenSecondAuditorBody(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata,
        bytes calldata,
        IPqzToken.PqzSignedVerdict calldata
    ) internal {
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        _libAnswer(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.checkHidden.selector);
        _regReceiver(w.recipient);
        _regFeeTo(w.feeRecipient, w.fee);
        _poolFinish(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.finishHidden.selector);
        _fromPool(w.feeRecipient, w.fee);
    }

    /// @notice Step A with C, in the twin's order; with the link the fee and its hook are `mtxPoolLink`'s. The proof is checked here,
    ///         as the twin's: it is the built relation under the built id, and the library never gets a copy of it.
    function _mtxPoolWithdrawStepASecondAuditorBody(
        PqzPoolWithdrawStepA calldata w,
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        PqzPoolSecondAuditorLib.checkStepA(w, a);
        _regReceiver(w.recipient);
        bool link = PqzPoolStore.layout().config.auditorLink;
        if (!link) _regFeeTo(w.feeRecipient, w.fee);
        PqzPoolDepositLib.requireDelivery(w.delivery);
        bytes memory st = PqzPoolSecondAuditorLib.poolStepASecondAuditorStatement(w, a);
        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, st, proof, pqzVerdict);
        PqzPoolSecondAuditorLib.spendStepA(w, a, ph, _poolHash(PqzPoolStore.layout().config.hashMatrix));
        if (!link) _fromPool(w.feeRecipient, w.fee);
    }

    /// @notice Step B with C, in the twin's order, open under `PAUSE` as it is.
    function _mtxPoolWithdrawStepBSecondAuditorBody(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata,
        bytes calldata,
        IPqzToken.PqzSignedVerdict calldata
    ) internal {
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        (bytes32 to, uint64 feeB) =
            _poolObligation(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.checkStepB.selector);
        bool r = _deferred(to, true, b.feeRecipient, feeB);
        _poolFinish(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.finishStepB.selector);
        _payFee(b.nullifier, b.feeRecipient, feeB, to, r);
    }

    /// @dev A step B's checks in `lib`: the payee and `feeB` of the step-A record.
    function _poolObligation(address lib, bytes4 sel) internal returns (bytes32, uint64) {
        return abi.decode(_libAnswer(lib, sel), (bytes32, uint64));
    }

    /// @dev This call's arguments under `lib`'s entry `sel`, as `_libAnswer`, then the two words a library cannot find by itself: the
    ///      domain separator, which a verdict is signed under (0 on a `PRECOMPILE` token, which reads none), and the pool hash's
    ///      address. They are values its sender could have written: an argument whose offset reached them would gain nothing.
    function _poolFinish(address lib, bytes4 sel) internal {
        bytes32 separator = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN ? _envOf(0).domainSeparator : bytes32(0);
        address hash = _poolHash(PqzPoolStore.layout().config.hashMatrix);
        assembly ("memory-safe") {
            let p := mload(0x40)
            let n := calldatasize()
            mstore(p, sel)
            calldatacopy(add(p, 4), 4, sub(n, 4))
            mstore(add(p, n), separator)
            mstore(add(add(p, n), 0x20), hash)
            if iszero(delegatecall(gas(), lib, p, add(n, 0x40), 0, 0)) {
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
        }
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
        _landLink(o, link, proof, pqzVerdict);
        _fromPool(to, amount);
        _payFee(o.nullifier, feeTo, fee, to, r);
        _payFee(o.nullifier, o.feeRecipient, feeL, to, rL);
    }

    /// @dev The link's proof and `spendLink`, out of the body's stack.
    function _landLink(
        PqzPoolLinkOpen calldata o,
        PqzPoolLink calldata link,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private {
        if (keccak256(abi.encode(link)) != o.linkHash) revert IPqzToken.BadPayload(0);
        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_LINK, PqzPoolStmtLib.link(o, link), proof, pqzVerdict);
        PqzPoolWithdrawLib.spendLink(o, link, ph);
    }

    // ------------------------------------------------------------------ the ragequit (PQP-0030, PQP-0032, PQP-0033)

    /// @notice The ragequit, in PQP-0030's order, open under `PAUSE` and `FREEZE` and without an association check: §6's
    ///         common checks; the proof's hash, which the depositor signs (`PqzCore.offchainProofHash` on an `OFFCHAIN` token,
    ///         its refusals of an empty proof before the record's);
    ///         `PqzPoolExitLib.check` (the payout's kind and fields, `out`'s lengths and openings, the deposit
    ///         record and its depositor, the leaf index, the nullifier, payout 2's credit checks for the depositor); payout 2:
    ///         the depositor's `_regReceiver` (kinds 12 / 13); the depositor's `poolAuth` over `PqzPoolRagequitAuth(r,
    ///         proofHash)` (`_poolAuth`: `UAPqzHolder`, `AuthRejected`); op 12's proof or verdict over the statement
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
        bool offchain = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN;
        bytes32 ph = offchain ? PqzCore.offchainProofHash(proof, pqzVerdict) : keccak256(proof);
        bytes32 digest = PqzPoolExitLib.check(r, out, e.domainSeparator, ph);
        if (r.payout == 2) _regReceiver(r.depositor);
        _poolAuth(e.registry, r.depositor, digest, poolAuth);
        bytes memory st = PqzPoolStmtLib.ragequit(r, out, _poolHash(PqzPoolStore.layout().config.hashMatrix));
        if (offchain) _poolVerdict(PqzPoolStmtLib.OP_RAGEQUIT, st, ph, pqzVerdict);
        else _poolPrecompile(PqzPoolStmtLib.OP_RAGEQUIT, st, proof);
        _keepSpendProof(r.nullifier, ph);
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

    /// @notice PQP-0070: on kinds 12 / 13 the depositor's admission: the receiver check applied to itself, whose lists are
    ///         the sender's too (`PoolNotAdmitted`: the lists, the eligibility), then the sender rows, of which `PAUSE` and
    ///         `FREEZE` alone are left to refuse, with their own errors (PQP-0024).
    function _poolAdmit(bytes32 ua) private view {
        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);
        _regSender(ua);
    }

    /// @notice §6's deferred fee and ruling 16's deferred payout, before the proof: whether `fee`'s recipient `feeTo` is
    ///         refused by a decision (`_feeToDecision`); then, where `pays` or that fee goes to it, the payout's recipient `to`
    ///         passes the receiver check or is frozen, else `PoolRecipientRefused(to)` with nothing consumed.
    function _deferred(bytes32 to, bool pays, bytes32 feeTo, uint64 fee) internal view returns (bool r) {
        r = _refused(feeTo, fee);
        if ((pays || r) && !_regReceives(to, true)) revert IPqzPool.PoolRecipientRefused(to);
    }

    function _refused(bytes32 feeTo, uint64 fee) private view returns (bool) {
        (bool decided, bool allowed) = _feeToDecision(feeTo, fee);
        return decided && !allowed;
    }

    /// @notice A deferred fee out of `SHIELD_POOL`: to `feeTo`, or, refused (`r`), to the payout's recipient `to`'s public
    ///         balance with `PoolFeeRedirected(nf, feeTo, to, fee)`; nothing is burned.
    function _payFee(PqzPoolDigest calldata nf, bytes32 feeTo, uint64 fee, bytes32 to, bool r) internal {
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
        PqzPoolExitLib.poolAuth(registry, ua, digest, auth);
    }

    /// @notice The pool hash library of `matrix` (0 Cauchy MDS, 1 Poseidon2), reached by `IPqzPoolHash`. Module `O` alone
    ///         overrides it with the linked library's address (`gen_faces.py`); the face and the other modules never reach a
    ///         pool hash, and no source they import names a hash library (controller call T11-1). Here the zero address.
    function _poolHash(uint8 matrix) internal view virtual returns (address) {}

    /// @notice A PQP-0042 view: this call's arguments under `PqzPoolViewLib`'s entry `sel` (the same ABI), by DELEGATECALL;
    ///         its return or revert data is this call's, byte for byte (`UARegistry._libRaw`'s form). The library entry
    ///         writes nothing; the function pointer is cast to `view` as `UARegistry._libView`'s.
    function _view(bytes4 sel) private view {
        _lib(address(PqzPoolViewLib), sel);
    }

    /// @notice A view whose answer a linked pool library builds from this call's own arguments (a statement view): this
    ///         call's calldata under `lib`'s entry `sel` (the same ABI), its return or revert data this call's (`_view`'s form).
    function _lib(address lib, bytes4 sel) internal view {
        function(address, bytes4) f = _libRaw;
        function(address, bytes4) view v;
        assembly ("memory-safe") {
            v := f
        }
        v(lib, sel);
    }

    function _libRaw(address lib, bytes4 sel) private {
        assembly {
            mstore(0, sel)
            calldatacopy(4, 4, sub(calldatasize(), 4))
            let ok := delegatecall(gas(), lib, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if ok { return(0, returndatasize()) }
            revert(0, returndatasize())
        }
    }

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

    /// @notice The id a verdict on a proof of `op` names: `poolPsid`; the taxed payment's own on kinds 12 / 13 (PPX-0042).
    function _poolPsidOf(uint8) internal view virtual returns (bytes32) {
        return PqzPoolStore.layout().psid;
    }

    /// @notice PQP-0060: a pool proof of `op` (8–12, 14) over `statement` (built by the token) and the calldata `proof`. A
    ///         `PRECOMPILE` token calls the precompile with `op ‖ len(statement) ‖ statement ‖ proof` and never reads
    ///         `pqzVerdict`: the word 1 accepts, any other word is `ProofRejected()`, a failed call or an answer that is no
    ///         word `UAVerifyGas` (op 1's rule, `PqzCore.verdict`). An `OFFCHAIN` token never calls it: the verdict of its
    ///         verifier over the statement's and the proof's hashes, field 2 compared with `_poolPsidOf(op)` (PQP-0061).
    ///         Returns the proof's hash, which every landing keeps in its record (CTR-PQZ-0083).
    function _poolVerify(
        uint8 op,
        bytes memory statement,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32 ph) {
        if (PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN) {
            ph = PqzCore.offchainProofHash(proof, pqzVerdict);
            _poolVerdict(op, statement, ph, pqzVerdict);
        } else {
            bytes memory buf = _poolPrecompile(op, statement, proof);
            assembly ("memory-safe") {
                ph := keccak256(add(add(buf, 37), mload(statement)), proof.length) // the proof where the precompile read it
            }
        }
    }

    /// @dev `_poolVerify`'s `OFFCHAIN` half over the proof's hash.
    function _poolVerdict(uint8 op, bytes memory statement, bytes32 ph, IPqzToken.PqzSignedVerdict calldata pqzVerdict)
        private
    {
        PqzCore.Env memory e = _envOf(0);
        PqzPoolStmtLib.requireVerdict(
            keccak256(statement), ph, pqzVerdict, _poolPsidOf(op), e.registry, e.domainSeparator
        );
    }

    /// @dev `_poolVerify`'s `PRECOMPILE` half; the input it built.
    function _poolPrecompile(uint8 op, bytes memory statement, bytes calldata proof)
        private
        view
        returns (bytes memory buf)
    {
        buf = bytes.concat(bytes1(op), bytes4(uint32(statement.length)), statement, proof);
        if (!PqzCore.verdict(PqzCore.$().pqz, buf)) revert IPqzToken.ProofRejected();
    }

    /// @dev CTR-PQZ-0083: a spend's proof hash into its nullifier record.
    function _keepSpendProof(PqzPoolDigest calldata nf, bytes32 ph) private {
        PqzPoolStore.layout().spends[PqzPoolDigestLib.nfKey(nf)].proofHash = ph;
    }

    /// @dev CTR-PQZ-0083: step B's or the taxed payment's, into the step A record it consumes; step A's own stays in the spend's.
    function _keepStepAProof(PqzPoolDigest calldata nf, bytes32 ph) internal {
        PqzPoolStore.layout().stepA[PqzPoolDigestLib.nfKey(nf)].proofHash = ph;
    }
}
