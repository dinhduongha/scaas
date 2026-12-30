// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {GovernanceUse} from "../../governance/GovernanceBase.sol";
import {GovernanceBits} from "../../governance/GovernanceBits.sol";
import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../IZetherSecondAuditor.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorLib} from "./ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorTaxLib} from "./ZetherPoolSecondAuditorTaxLib.sol";
import {ZetherPoolSpendLib} from "./ZetherPoolSpendLib.sol";
import {ZetherPoolTaxLib} from "./ZetherPoolTaxLib.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The bodies of the Zether pool's entries (anonymity contract spec §5; the taxed payment from the pool, ZPX-0010 to
///        ZPX-0012), apart from `ZetherLayer`: module O of kinds 2, 3, 10 and 11 alone inherits it.
/// @notice **UNAUDITED.** A face's compilation then holds none of the pool's libraries. It inherits no token base: what the bodies
///         call of the token are the hooks below, which module O binds one to one to the token's functions of the same name
///         (`gen_faces.py`, `ZPOOL_HOOKS`).
abstract contract ZetherPoolLayer {
    function _zpHolderOnChain(uint8 bit, bytes32 chainUid_) internal view virtual returns (bytes32);
    function _zpSeparator(bytes32 chainUid_) internal view virtual returns (bytes32);
    function _zpRegistry() internal view virtual returns (address);
    function _zpRegPoolPause() internal view virtual;
    function _zpRegSender(bytes32 a) internal view virtual;
    function _zpRegReceiver(bytes32 a) internal view virtual;
    function _zpRegName(bytes32 a) internal view virtual;
    function _zpRegFeeTo(bytes32 a, uint256 fee) internal view virtual;
    function _zpRequireBeneficiary(bytes32 a) internal view virtual;
    function _zpWithdrawPayees(uint8 leg, bytes32 recipient, bytes32 relayer, uint64 fee) internal view virtual;
    function _zpRelayerPayee(bytes32 relayer, uint64 fee) internal view virtual;
    function _zpPoolMove(bytes32 from, bytes32 to, uint256 value) internal virtual;
    function _zpFromPool(ZetherTypes.UA to, uint256 fee) internal virtual;
    function _zpEnv() internal view virtual returns (ZetherLib.Env memory);
    function _zpLib(address lib, bytes4 sel, bytes memory tail) internal virtual returns (bytes memory);
    function _zpForwardViewAs(address lib, bytes4 sel) internal view virtual;

    // ZAP-0066: the pool's views, module O's bodies (CTR-TOK-0030's Change of 2026-12-06), each the linked library's

    function _poolOnBody() internal view returns (bool) {
        return ZetherPoolLib.poolOn();
    }

    function _poolConfigBody() internal view returns (IFactoryToken.ZetherPoolConfig memory) {
        return ZetherPoolLib.poolConfig();
    }

    function _poolSinkBody() internal view returns (IZetherToken.G1 memory) {
        return ZetherPoolLib.poolSink();
    }

    function _poolIdBody() internal view returns (uint256) {
        return ZetherPoolLib.poolId();
    }

    function _poolDeliveriesBody(uint32 from, uint32 n)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory)
    {
        return ZetherPoolLib.poolDeliveries(from, n);
    }

    function _poolDeliveryCountBody() internal view returns (uint64) {
        return ZetherPoolLib.poolDeliveryCount();
    }

    function _poolDepositBody(bytes32 label) internal view returns (ZetherPoolTypes.ZetherPoolDepositRecord memory) {
        return ZetherPoolLib.poolDeposit(label);
    }

    function _poolNonceBody(bytes32 ua) internal view returns (uint64) {
        return ZetherPoolLib.poolNonce(ua);
    }

    function _poolLeavesBody(uint32 from, uint32 n) internal view returns (bytes32[] memory) {
        return ZetherPoolLib.poolLeaves(from, n);
    }

    function _poolNextIndexBody() internal view returns (uint64) {
        return ZetherPoolLib.poolNextIndex();
    }

    function _poolRootsBody() internal view returns (bytes32[30] memory, uint64) {
        return ZetherPoolLib.poolRoots();
    }

    function _poolDepositCountBody() internal view returns (uint64) {
        return ZetherPoolLib.poolDepositCount();
    }

    function _poolNullifierBody(bytes32 nf) internal view returns (ZetherPoolTypes.ZetherPoolNullifierRecord memory) {
        return ZetherPoolLib.poolNullifier(nf);
    }

    function _poolAuditorLinkBody(bytes32 nf)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory)
    {
        return ZetherPoolLib.poolAuditorLink(nf);
    }

    function _poolCreditBody(bytes32 nf) internal view returns (ZetherPoolTypes.ZetherPoolCreditRecord memory) {
        return ZetherPoolLib.poolCredit(nf);
    }

    /// @notice ZAP-0025 (§5.6): `freeze`'s pair, in its order (`RegulatedBase._freezeBody` → `RegulatedLib.freeze`): the
    ///         holder of bit 5 on this chain's word (`_holderOnChain`), then `GovernanceUse.use` (bit 5 set, held, a limited
    ///         grant's expiry and budget, one use); then the library's checks and effects. `PAUSE` is not checked
    ///         (ZAP-0045). The faces of kinds 10 / 11 only.
    function _poolExcludeBody(bytes32 label, bytes32 ref, bytes32[32] calldata siblings, bytes32 chainUid_) internal {
        GovernanceUse.use(GovernanceBits.FREEZE, _zpHolderOnChain(GovernanceBits.FREEZE, chainUid_), 0);
        ZetherPoolLib.exclude(label, ref, siblings);
    }

    function _poolAssocRootsBody() internal view returns (bytes32[30] memory, uint32, uint32) {
        return ZetherPoolLib.poolAssocRoots();
    }

    function _poolDepositsBody(uint32 from, uint32 n)
        internal
        view
        returns (bytes32[] memory, ZetherPoolTypes.ZetherPoolDepositRecord[] memory)
    {
        return ZetherPoolLib.poolDeposits(from, n);
    }

    function _poolSpendsBody(uint32 from, uint32 n)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolSpendRecord[] memory, uint64)
    {
        return ZetherPoolLib.poolSpends(from, n);
    }

    /// ZPX-0012: the taxed records at the spends' positions; one nullifier's.
    function _poolTaxedSpendsBody(uint32 from, uint32 n)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory, uint64)
    {
        return ZetherPoolTaxLib.poolTaxedSpends(from, n);
    }

    function _poolTaxedBody(bytes32 nf) internal view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory) {
        return ZetherPoolTaxLib.poolTaxed(nf);
    }

    // The second auditor's views (SAU-0038, SAU-0039): the library answers with the call's own calldata, and its answer is the
    // call's. They run here, not from the face: a pool library the face names enters the release build of kind 11's face, whose
    // code generation the pool's built libraries do not pass.

    function _poolWithdrawHiddenSecondAuditorStatementBody(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata,
        ZetherPoolTypes.ZetherPoolCredit calldata,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata
    ) internal view returns (bytes32) {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorLib),
            ZetherPoolSecondAuditorLib.poolWithdrawHiddenSecondAuditorStatement.selector
        );
    }

    function _poolCreditSecondAuditorBody(bytes32)
        internal
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord memory)
    {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorLib), ZetherPoolSecondAuditorLib.poolCreditSecondAuditor.selector
        );
    }

    function _poolCreditSecondAuditorSpendsBody(uint32, uint32)
        internal
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory, uint64)
    {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorLib), ZetherPoolSecondAuditorLib.poolCreditSecondAuditorSpends.selector
        );
    }

    function _poolPayWithTaxSecondAuditorStatementBody(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata
    ) internal view returns (bytes32) {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorTaxLib),
            ZetherPoolSecondAuditorTaxLib.poolPayWithTaxSecondAuditorStatement.selector
        );
    }

    function _poolTaxedSecondAuditorBody(bytes32) internal view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory) {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorTaxLib), ZetherPoolSecondAuditorTaxLib.poolTaxedSecondAuditor.selector
        );
    }

    function _poolTaxedSecondAuditorSpendsBody(uint32, uint32)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory, uint64)
    {
        _zpForwardViewAs(
            address(ZetherPoolSecondAuditorTaxLib), ZetherPoolSecondAuditorTaxLib.poolTaxedSecondAuditorSpends.selector
        );
    }

    function _poolAspRootsBody() internal view returns (bytes32[30] memory, uint64) {
        return ZetherPoolLib.poolAspRoots();
    }

    /// @notice ZAP-0026 (§5.6): the library's checks and push (`ZetherPoolLib.setAspRoot`), then `aspUA`'s signature over
    ///         `ZetherPoolAspRoot` (`PURPOSE_ZETHER_POOL`); a refused signature reverts the push.
    function _mtxPoolSetAspRootBody(bytes32 root, uint64 seq, uint64 validUntilBlock, IUARegistry.UASig calldata auth)
        internal
    {
        (bytes32 asp, bytes32 signed) =
            ZetherPoolLib.setAspRoot(root, seq, validUntilBlock, _zpSeparator(ChainEnvCode.chainUid()));
        IUARegistry(_zpRegistry()).requireAuthorized(asp, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
    }

    /// @notice ZAP-0017, ZAP-0018 (§5.2): a public deposit. The checks in ZAP-0017's order: the pool, the expiry and the
    ///         denominations (the library), `PAUSE` (`_regPoolPause`), the library's checks to the label, the
    ///         depositor's admission on kinds 10 / 11 (`_regSender`, then `_regReceiver`, before the signature, ZAP-0045),
    ///         the depositor's signature over `ZetherPoolDepositPublic` (any UA, `PURPOSE_ZETHER_POOL`). Effects: the
    ///         units `depositor → SHIELD_POOL` by `_poolMove` (no hooks), then the library's.
    function _mtxPoolDepositPublicBody(
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32 label) {
        ZetherPoolLib.depositPublicOpen(validUntilBlock);
        _zpRegPoolPause();
        label = ZetherPoolLib.depositPublicCheck(depositor, denomination, rightPair, nonce, delivery);
        _zpRegSender(depositor);
        _zpRegReceiver(depositor);
        IUARegistry(_zpRegistry())
            .requireAuthorized(
                depositor,
                ZetherPoolTypes.PURPOSE_ZETHER_POOL,
                _depositPublicDigest(depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock),
                auth
            );
        _zpPoolMove(depositor, MetaTxLib.pad(MetaTxLib.SHIELD_POOL), denomination * ZetherLib.$().shieldScale);
        ZetherPoolLib.depositPublicEffects(depositor, denomination, rightPair, salt, label, delivery);
    }

    /// @notice ZAP-0015, ZAP-0016 (§5.1): the hidden deposit, in ZAP-0015's order: (1) `PoolDisabled`, `Expired`, the
    ///         regulated kinds' `PAUSE`; (2), (3)'s registration in the library, then the kind's `_regSender` and
    ///         `_regReceiver` on the depositor; (4), (5), the transfer's cheap checks and the digests in the library; (6) the
    ///         depositor's signature (purpose `zether-pool`); (7) the transfer through `ZetherLib.transferPool` (the pool
    ///         leg, its beneficiary under the unshield's recipient rule before the proof, CTR-ZTH-0005's Change of
    ///         2026-12-08), its inner fee paid from `SHIELD_POOL`; (8) to (10) and the pool's effects in the library. The
    ///         transfer's effects precede (8) to (10) in this one call; a later refusal reverts them all.
    function _mtxPoolDepositHiddenBody(
        IZetherToken.ZetherMulti calldata t,
        bytes calldata transferProof,
        bytes32 leaf,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32 label) {
        (transferProof, leaf, sigma, depositProof, delivery);
        ZetherPoolLib.poolOpen(validUntilBlock);
        _zpRegPoolPause();
        bytes32 digest;
        (label, digest) = _poolDepositAuthorize(auth);
        bytes32 entryRef = _poolDepositTransfer(t.beneficiaryUA, digest);
        _zpLib(address(ZetherPoolLib), ZetherPoolLib.depositHiddenFinish.selector, abi.encode(label, digest, entryRef));
    }

    /// ZAP-0015 (2) to (6).
    function _poolDepositAuthorize(IUARegistry.UASig calldata auth) private returns (bytes32 label, bytes32 digest) {
        bytes32 depositor =
            abi.decode(_zpLib(address(ZetherPoolLib), ZetherPoolLib.depositHiddenAdmit.selector, ""), (bytes32));
        _zpRegSender(depositor);
        _zpRegReceiver(depositor);
        bytes32 signed;
        (label, digest, signed) = abi.decode(
            _zpLib(
                address(ZetherPoolLib),
                ZetherPoolLib.depositHiddenDigests.selector,
                abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
            ),
            (bytes32, bytes32, bytes32)
        );
        IUARegistry(_zpRegistry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
    }

    /// ZAP-0015 (7): the transfer with the pool leg; the inner fee to the beneficiary.
    function _poolDepositTransfer(bytes32 beneficiary, bytes32 digest) private returns (bytes32 entryRef) {
        _zpRegName(beneficiary);
        _zpRequireBeneficiary(beneficiary);
        ZetherLib.Paid memory f;
        (entryRef, f) = abi.decode(
            _zpLib(
                address(ZetherLib),
                ZetherLib.transferPool.selector,
                abi.encode(ZetherLib.defaultMode(), _zpEnv(), digest)
            ),
            (bytes32, ZetherLib.Paid)
        );
        _zpFromPool(ZetherTypes.UA.wrap(beneficiary), f.txFee);
    }

    /// @notice ZAP-0019 to ZAP-0021 (§5.3): the withdraw, unsigned (any sender; `relayer` is the fee's payee only), in
    ///         ZAP-0020's order: (1) `PoolDisabled`, `ChainUidMismatch`, `Expired` (the library), the regulated kinds'
    ///         `PAUSE`; (2) the payees (`_withdrawPayees`); (3) to (6) in the library; (7) `_regReceiver` on a `PUBLIC`
    ///         recipient, `_regFeeTo` on the relayer's fee (a frozen recipient still receives, ZAP-0047); (8) the proof
    ///         and the pool's effects in the library (its tail: the token's domain separator); then the payouts from
    ///         `SHIELD_POOL` by `_poolMove` (no hooks): `amount` to a `PUBLIC` recipient, `fee` to the relayer.
    function _mtxPoolWithdrawBody(
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) internal {
        (delivery, link, proof);
        ZetherPoolSpendLib.withdrawOpen(w.chainUid, w.validUntilBlock);
        _zpRegPoolPause();
        _zpWithdrawPayees(w.leg, w.recipient, w.relayer, w.fee);
        _zpLib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.withdrawChecks.selector, "");
        bool pub = w.leg == ZetherPoolTypes.LEG_PUBLIC;
        if (pub) _zpRegReceiver(w.recipient);
        _zpRegFeeTo(w.relayer, w.fee);
        _zpLib(
            address(ZetherPoolSpendLib),
            ZetherPoolSpendLib.withdrawFinish.selector,
            abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
        );
        if (pub) _zpFromPool(ZetherTypes.UA.wrap(w.recipient), w.amount);
        _zpFromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
    }

    /// @notice ZAP-0061 to ZAP-0063 (§5.7): the hidden-amount withdraw, unsigned (any sender), in ZAP-0062's order: (1)
    ///         `PoolDisabled`, `ChainUidMismatch`, `Expired` (the library), the regulated kinds' `PAUSE`; (2) `recipient` a
    ///         registered Zether UA (`AccountNotRegistered`), the relayer rules (`_relayerPayee`); (3) to (7) in the
    ///         library; (8) `_regFeeTo` on the relayer's fee (the recipient takes a shielded credit and is not checked,
    ///         ZAP-0047); (9) the proof, the Σ links and the effects in the library (its tail: the token's domain
    ///         separator); then `fee` to the relayer from `SHIELD_POOL` by `_poolMove` (no hooks).
    function _mtxPoolWithdrawHiddenBody(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) internal {
        (credit, sigma, delivery, link, proof);
        ZetherPoolSpendLib.withdrawOpen(w.chainUid, w.validUntilBlock);
        _zpRegPoolPause();
        if (!ZetherLib.registeredOn(_zpRegistry(), ZetherTypes.UA.wrap(w.recipient))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(w.recipient));
        }
        _zpRelayerPayee(w.relayer, w.fee);
        _zpLib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.withdrawHiddenChecks.selector, "");
        _zpRegFeeTo(w.relayer, w.fee);
        _zpLib(
            address(ZetherPoolSpendLib),
            ZetherPoolSpendLib.withdrawHiddenFinish.selector,
            abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
        );
        _zpFromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
    }

    /// @notice ZPX-0010 to ZPX-0012: the taxed payment from the pool, unsigned (any sender), in ZPX-0011's order: (1) the pool's
    ///         common checks, `PAUSE`, then feature 23 and a live class; (2), (3) the terms, the parties and the relayer rules
    ///         (`_relayerPayee`); (4), (5) the spend, the credit and the payload, all in `ZetherPoolTaxLib`; (6) `_regFeeTo` on the
    ///         relayer's fee, the fee-leg seat of the tax account and of a hidden fee's payee (the payee takes a shielded credit
    ///         and is not read, CTR-GOV-0017); (7) the proofs, then the effects; then `fee` to the relayer from `SHIELD_POOL`.
    function _mtxPoolPayWithTaxBody(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata,
        bytes calldata,
        bytes memory,
        bytes memory,
        bytes memory,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata,
        bytes calldata
    ) internal {
        address lib = address(ZetherPoolTaxLib);
        ZetherPoolSpendLib.withdrawOpen(p.chainUid, p.validUntilBlock);
        _zpRegPoolPause();
        _zpLib(lib, ZetherPoolTaxLib.payTerms.selector, "");
        _zpRelayerPayee(p.relayer, p.fee);
        bytes memory digest =
            _zpLib(lib, ZetherPoolTaxLib.payChecks.selector, abi.encode(_zpSeparator(ChainEnvCode.chainUid())));
        _zpRegFeeTo(p.relayer, p.fee);
        _zpRegName(p.taxAccount);
        _zpRegName(p.feePayee);
        _zpLib(lib, ZetherPoolTaxLib.payVerify.selector, digest);
        _zpLib(lib, ZetherPoolTaxLib.payEffects.selector, "");
        _zpFromPool(ZetherTypes.UA.wrap(p.relayer), p.fee);
    }

    /// @notice SAU-0033: the hidden withdraw with C, in `_mtxPoolWithdrawHiddenBody`'s order; C's checks are the library's, against
    ///         no hook.
    function _mtxPoolWithdrawHiddenSecondAuditorBody(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata,
        bytes calldata
    ) internal {
        address lib = address(ZetherPoolSecondAuditorLib);
        ZetherPoolSpendLib.withdrawOpen(w.chainUid, w.validUntilBlock);
        _zpRegPoolPause();
        if (!ZetherLib.registeredOn(_zpRegistry(), ZetherTypes.UA.wrap(w.recipient))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(w.recipient));
        }
        _zpRelayerPayee(w.relayer, w.fee);
        _zpLib(lib, ZetherPoolSecondAuditorLib.withdrawHiddenChecks.selector, "");
        _zpRegFeeTo(w.relayer, w.fee);
        _zpLib(
            lib,
            ZetherPoolSecondAuditorLib.withdrawHiddenFinish.selector,
            abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
        );
        _zpFromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
    }

    /// @notice SAU-0039: the taxed payment from the pool with C, in `_mtxPoolPayWithTaxBody`'s order, C's checks after the terms and
    ///         the parties, against no hook.
    function _mtxPoolPayWithTaxSecondAuditorBody(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata,
        bytes calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata,
        bytes calldata
    ) internal {
        address lib = address(ZetherPoolSecondAuditorTaxLib);
        ZetherPoolSpendLib.withdrawOpen(p.chainUid, p.validUntilBlock);
        _zpRegPoolPause();
        _zpLib(address(ZetherPoolTaxLib), ZetherPoolTaxLib.payTerms.selector, "");
        _zpLib(lib, ZetherPoolSecondAuditorTaxLib.payParties.selector, "");
        _zpRelayerPayee(p.relayer, p.fee);
        bytes memory digest = _zpLib(
            lib, ZetherPoolSecondAuditorTaxLib.payChecks.selector, abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
        );
        _zpRegFeeTo(p.relayer, p.fee);
        _zpRegName(p.taxAccount);
        _zpRegName(p.feePayee);
        _zpLib(lib, ZetherPoolSecondAuditorTaxLib.payVerify.selector, digest);
        _zpLib(lib, ZetherPoolSecondAuditorTaxLib.payEffects.selector, "");
        _zpFromPool(ZetherTypes.UA.wrap(p.relayer), p.fee);
    }

    /// @notice ZAP-0022, ZAP-0023 (§5.4): the ragequit, in ZAP-0022's order: the library's checks (`PoolDisabled`,
    ///         `Expired`, `LabelUnknown`, `LeafUnknown`, `NotAField`, `NullifierSpent`; no `PAUSE`, no freeze or receiver
    ///         hook, ruling 9 and 10), the recorded depositor's signature over `ZetherPoolRagequit` (purpose `zether-pool`;
    ///         the proof may be the note owner's, the cooperative ragequit), the proof and the effects in the library (its
    ///         tail: the statement digest); then a public source's units `SHIELD_POOL → depositor` by `_poolMove` (no hooks).
    function _mtxPoolRagequitBody(
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64 validUntilBlock,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal {
        (label, leafIndex, nullifier, validUntilBlock, proof);
        (bytes32 depositor, bytes32 digest, bytes32 signed) = abi.decode(
            _zpLib(
                address(ZetherPoolSpendLib),
                ZetherPoolSpendLib.ragequitChecks.selector,
                abi.encode(_zpSeparator(ChainEnvCode.chainUid()))
            ),
            (bytes32, bytes32, bytes32)
        );
        IUARegistry(_zpRegistry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
        uint8 source = abi.decode(
            _zpLib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.ragequitFinish.selector, abi.encode(digest)), (uint8)
        );
        if (source == ZetherPoolTypes.SOURCE_PUBLIC) _zpFromPool(ZetherTypes.UA.wrap(depositor), amount);
    }

    /// §5.2: the signed digest under the token's domain, `chainUid` the token's own.
    function _depositPublicDigest(
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) private view returns (bytes32) {
        bytes32 uid = ChainEnvCode.chainUid();
        return ZetherPoolLib._depositPublicDigest(
            ZetherPoolLib.Typed(_zpSeparator(uid), uid),
            depositor,
            denomination,
            rightPair,
            salt,
            nonce,
            delivery,
            validUntilBlock
        );
    }
}
