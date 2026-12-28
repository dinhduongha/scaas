// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;
import {IFactoryToken} from "../factory/IFactoryToken.sol";
import {IERC20MetaTx} from "../metatx/IERC20MetaTx.sol";
import {IUALedger} from "../metatx/IUALedger.sol";

import {ERC20MetaTx} from "../metatx/ERC20MetaTx.sol";
import {MetaTokenBase} from "../metatx/MetaTokenBase.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {IZetherVerifier, IZetherBurnVerifier} from "./IZetherVerifier.sol";
import {ITransferDisclosure} from "./ITransferDisclosure.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherLib} from "./ZetherLib.sol";
import {ZetherTaxLib} from "./ZetherTaxLib.sol";
import {IZetherTaxToken} from "./IZetherTaxToken.sol";
import {IZetherTaxVerifier} from "./ZetherTaxVerifier.sol";
import {ZetherPoolLib} from "./pool/ZetherPoolLib.sol";
import {ZetherPoolSpendLib} from "./pool/ZetherPoolSpendLib.sol";
import {ZetherPoolTaxLib} from "./pool/ZetherPoolTaxLib.sol";
import {IZetherPool} from "./pool/IZetherPool.sol";
import {ZetherPoolTypes} from "./pool/ZetherPoolTypes.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {
    ENV_ZETHER_TRANSFER,
    ENV_ZETHER_BURN,
    ENV_ZETHER_DISCLOSURE,
    ENV_ZETHER_TAX
} from "../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {GovernanceUse} from "../governance/GovernanceBase.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {AuditorRules} from "../confidential/AuditorRules.sol";

/// @title The Zether layer of the kinds `NORMAL_ZETHER` and `WRAPPED_ZETHER` (CTR-ZTH-0044): the entry points of
///        CTR-ZTH-0045 and the views; the state and the logic are `ZetherLib` (`scaas.zether`).
/// @notice **UNAUDITED.** Open on every chain (owner ruling 2026-10-31; the factory kind gate stays). A layer over the
///         public ERC-20 balance: `mtxShield` moves public units to `SHIELD_POOL`, `mtxUnshield` moves them back (D19: no
///         burn, no mint; to an address or a signing UA, CTR-ZTH-0051); the confidential layer
///         keeps no underlying of its own. The registry, the disclosure contract and the curve's transfer and burn
///         verifiers are the instance's env (CTR-ZTH-0020, CTR-TOK-0029: the release's published env, appended to the clone's
///         code by `OpenFactory`, checked once per release by `validateEnv`), so the curve is an attribute of the release
///         and the chain (`curve()`); the
///         auditor key and the two modes (`disclosureMode`, `auditorMode`) are chosen at creation and never change.
///         Every entry point is `nonReentrant`. The direct ops take explicit parameters and the proof, the only authority
///         (`IZetherToken`, TS-D17); each has one signed overload (`UAEnvelope` first, `UASig` last, ua-mtx-merge R35)
///         for native and derived ids, which runs it through the ticket self-call, so the op's body and the statement's
///         binding are the generic path's.
abstract contract ZetherLayer is MetaTokenBase {
    bytes32 private constant UA_ROLL_OVER_TYPEHASH = keccak256(
        "UARollOver(bytes32 from,bytes32 ua,uint256 n,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant UA_ROLL_OVER_BATCH_TYPEHASH = keccak256(
        "UARollOverBatch(bytes32 from,bytes32[] uas,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant UA_ROLL_OVER_SIGNED_TYPEHASH = keccak256(
        "UARollOverSigned(bytes32 from,bytes32 ua,uint64 expectedPendingSeq,uint64 validUntilBlock,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant UA_SET_MODE_TYPEHASH = keccak256(
        "UASetRollOverMode(bytes32 from,bytes32 ua,uint8 rollOverMode,uint64 validUntilBlock,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // The typehashes of the transfer and unshield entries are `ZetherLib`'s (CTR-ZTH-0094). The address forms of every
    // signed entry are in legacy/ua-mtx-merge/ (R35): the `UA*` structs are the one signed form, native ids included.

    /// @dev The env's dependencies (`ENV_ZETHER_*`, chain-neutral spec §2.2): the transfer verifier (transfer proofs, the
    ///      group operations; `ZetherLib` reads it from the code too), the burn verifier (unshield proofs, through
    ///      `ZetherLib.Env`), the disclosure contract. The env's checks are `ZetherLib.validateEnv`.
    function _transferVerifier() internal view returns (IZetherVerifier) {
        return IZetherVerifier(ChainEnvCode.dep(ENV_ZETHER_TRANSFER));
    }

    function _burnVerifier() internal view returns (IZetherBurnVerifier) {
        return IZetherBurnVerifier(ChainEnvCode.dep(ENV_ZETHER_BURN));
    }

    function _validateEnv(IFactoryToken.ChainEnv calldata env) internal view virtual override {
        ZetherLib.validateEnv(env.deps, env.hedera, env.registry);
    }

    /// @notice CTR-MTX-0002: confidential tokens sign under `"SCaaS ZetherToken"`.
    function _domainName() internal pure virtual override returns (string memory) {
        return "SCaaS ZetherToken";
    }

    // ------------------------------------------------------------------ views

    function _verifierBody() internal view returns (IZetherVerifier) {
        return _transferVerifier();
    }

    function _burnVerifierBody() internal view returns (IZetherBurnVerifier) {
        return _burnVerifier();
    }

    function _curveBody() internal view returns (string memory) {
        return _transferVerifier().curveName();
    }

    function _disclosureBody() internal view returns (ITransferDisclosure) {
        return ITransferDisclosure(ChainEnvCode.dep(ENV_ZETHER_DISCLOSURE));
    }

    function _shieldScaleBody() internal view returns (uint256) {
        return ZetherLib.$().shieldScale;
    }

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
        GovernanceUse.use(GovernanceBits.FREEZE, _holderOnChain(GovernanceBits.FREEZE, chainUid_), 0);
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

    function _poolAspRootsBody() internal view returns (bytes32[30] memory, uint64) {
        return ZetherPoolLib.poolAspRoots();
    }

    /// @notice ZAP-0026 (§5.6): the library's checks and push (`ZetherPoolLib.setAspRoot`), then `aspUA`'s signature over
    ///         `ZetherPoolAspRoot` (`PURPOSE_ZETHER_POOL`); a refused signature reverts the push.
    function _mtxPoolSetAspRootBody(bytes32 root, uint64 seq, uint64 validUntilBlock, IUARegistry.UASig calldata auth)
        internal
    {
        (bytes32 asp, bytes32 signed) =
            ZetherPoolLib.setAspRoot(root, seq, validUntilBlock, _separator(ChainEnvCode.chainUid()));
        IUARegistry(_registry()).requireAuthorized(asp, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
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
        _regPoolPause();
        label = ZetherPoolLib.depositPublicCheck(depositor, denomination, rightPair, nonce, delivery);
        _regSender(depositor);
        _regReceiver(depositor);
        IUARegistry(_registry())
            .requireAuthorized(
                depositor,
                ZetherPoolTypes.PURPOSE_ZETHER_POOL,
                _depositPublicDigest(depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock),
                auth
            );
        _poolMove(depositor, MetaTxLib.pad(MetaTxLib.SHIELD_POOL), denomination * ZetherLib.$().shieldScale);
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
        _regPoolPause();
        bytes32 digest;
        (label, digest) = _poolDepositAuthorize(auth);
        bytes32 entryRef = _poolDepositTransfer(t.beneficiaryUA, digest);
        _lib(address(ZetherPoolLib), ZetherPoolLib.depositHiddenFinish.selector, abi.encode(label, digest, entryRef));
    }

    /// ZAP-0015 (2) to (6).
    function _poolDepositAuthorize(IUARegistry.UASig calldata auth) private returns (bytes32 label, bytes32 digest) {
        bytes32 depositor =
            abi.decode(_lib(address(ZetherPoolLib), ZetherPoolLib.depositHiddenAdmit.selector, ""), (bytes32));
        _regSender(depositor);
        _regReceiver(depositor);
        bytes32 signed;
        (label, digest, signed) = abi.decode(
            _lib(
                address(ZetherPoolLib),
                ZetherPoolLib.depositHiddenDigests.selector,
                abi.encode(_separator(ChainEnvCode.chainUid()))
            ),
            (bytes32, bytes32, bytes32)
        );
        IUARegistry(_registry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
    }

    /// ZAP-0015 (7): the transfer with the pool leg; the inner fee to the beneficiary.
    function _poolDepositTransfer(bytes32 beneficiary, bytes32 digest) private returns (bytes32 entryRef) {
        _regName(beneficiary);
        _requireBeneficiary(beneficiary);
        ZetherLib.Paid memory f;
        (entryRef, f) = abi.decode(
            _lib(
                address(ZetherLib), ZetherLib.transferPool.selector, abi.encode(ZetherLib.defaultMode(), _env(), digest)
            ),
            (bytes32, ZetherLib.Paid)
        );
        _fromPool(ZetherTypes.UA.wrap(beneficiary), f.txFee);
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
        _regPoolPause();
        _withdrawPayees(w.leg, w.recipient, w.relayer, w.fee);
        _lib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.withdrawChecks.selector, "");
        bool pub = w.leg == ZetherPoolTypes.LEG_PUBLIC;
        if (pub) _regReceiver(w.recipient);
        _regFeeTo(w.relayer, w.fee);
        _lib(
            address(ZetherPoolSpendLib),
            ZetherPoolSpendLib.withdrawFinish.selector,
            abi.encode(_separator(ChainEnvCode.chainUid()))
        );
        if (pub) _fromPool(ZetherTypes.UA.wrap(w.recipient), w.amount);
        _fromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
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
        _regPoolPause();
        if (!ZetherLib.registeredOn(_registry(), ZetherTypes.UA.wrap(w.recipient))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(w.recipient));
        }
        _relayerPayee(w.relayer, w.fee);
        _lib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.withdrawHiddenChecks.selector, "");
        _regFeeTo(w.relayer, w.fee);
        _lib(
            address(ZetherPoolSpendLib),
            ZetherPoolSpendLib.withdrawHiddenFinish.selector,
            abi.encode(_separator(ChainEnvCode.chainUid()))
        );
        _fromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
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
        _regPoolPause();
        _lib(lib, ZetherPoolTaxLib.payTerms.selector, "");
        _relayerPayee(p.relayer, p.fee);
        bytes memory digest =
            _lib(lib, ZetherPoolTaxLib.payChecks.selector, abi.encode(_separator(ChainEnvCode.chainUid())));
        _regFeeTo(p.relayer, p.fee);
        _regName(p.taxAccount);
        _regName(p.feePayee);
        _lib(lib, ZetherPoolTaxLib.payVerify.selector, digest);
        _lib(lib, ZetherPoolTaxLib.payEffects.selector, "");
        _fromPool(ZetherTypes.UA.wrap(p.relayer), p.fee);
    }

    /// ZAP-0020 (2), in order: `leg` 1 or 2 (`PoolLeg`); `recipient` neither zero nor a pool id (`PoolPayee`); a
    /// `PUBLIC` recipient under `mtxUnshield`'s rule (CTR-ZTH-0051, `_requireRecipient`), a `ZETHER` one a registered
    /// Zether UA (`AccountNotRegistered`); neither the token (`PoolPayee`); `fee` only with a relayer
    /// (`FeeWithoutRelayer`); a relayer neither a pool id (`PoolPayee`) and under the `PUBLIC` recipient's rule.
    function _withdrawPayees(uint8 leg, bytes32 recipient, bytes32 relayer, uint64 fee) private view {
        if (leg != ZetherPoolTypes.LEG_PUBLIC && leg != ZetherPoolTypes.LEG_ZETHER) revert IZetherPool.PoolLeg();
        if (recipient == 0 || _isPoolId(recipient)) revert IZetherPool.PoolPayee();
        if (leg == ZetherPoolTypes.LEG_PUBLIC) {
            _requireRecipient(recipient);
        } else if (!ZetherLib.registeredOn(_registry(), ZetherTypes.UA.wrap(recipient))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(recipient));
        }
        if (recipient == MetaTxLib.pad(address(this))) revert IZetherPool.PoolPayee();
        _relayerPayee(relayer, fee);
    }

    /// ZAP-0020 (2)'s relayer rules, ZAP-0062 (2): not the token (`PoolPayee`); `fee` only with a relayer
    /// (`FeeWithoutRelayer`); a relayer neither a pool id (`PoolPayee`) and under the `PUBLIC` recipient's rule.
    function _relayerPayee(bytes32 relayer, uint64 fee) private view {
        if (relayer == MetaTxLib.pad(address(this))) revert IZetherPool.PoolPayee();
        if (relayer == 0) {
            if (fee != 0) revert IZetherPool.FeeWithoutRelayer();
            return;
        }
        if (_isPoolId(relayer)) revert IZetherPool.PoolPayee();
        _requireRecipient(relayer);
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
            _lib(
                address(ZetherPoolSpendLib),
                ZetherPoolSpendLib.ragequitChecks.selector,
                abi.encode(_separator(ChainEnvCode.chainUid()))
            ),
            (bytes32, bytes32, bytes32)
        );
        IUARegistry(_registry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);
        uint8 source = abi.decode(
            _lib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.ragequitFinish.selector, abi.encode(digest)), (uint8)
        );
        if (source == ZetherPoolTypes.SOURCE_PUBLIC) _fromPool(ZetherTypes.UA.wrap(depositor), amount);
    }

    function _isPoolId(bytes32 a) private pure returns (bool) {
        return a == MetaTxLib.pad(MetaTxLib.SHIELD_POOL) || a == MetaTxLib.pad(MetaTxLib.UA_POOL);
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
            ZetherPoolLib.Typed(_separator(uid), uid),
            depositor,
            denomination,
            rightPair,
            salt,
            nonce,
            delivery,
            validUntilBlock
        );
    }

    function _maxDecryptableShieldedBody() internal view returns (uint256) {
        return ZetherLib.$().maxShielded;
    }

    function _confidentialFeeBody() internal view returns (uint256) {
        return ZetherLib.$().confidentialFee;
    }

    function _minDecoyFeeBody() internal view returns (uint256) {
        return ZetherLib.$().minDecoyFee;
    }

    function _auditorKeyBody() internal view returns (bytes memory) {
        return ZetherLib.$().auditorKey;
    }

    function _auditorModeBody() internal view returns (ZetherTypes.AuditorMode) {
        return ZetherLib.$().auditorMode;
    }

    function _disclosureModeBody() internal view returns (ZetherTypes.DisclosureMode) {
        return ZetherLib.$().disclosureMode;
    }

    function _totalShieldedBody() internal view returns (uint256) {
        return ZetherLib.$().totalShielded;
    }

    /// @notice The record `R` for `disclosure()`, always from state: inline (BUNDLE, single) or read from its SSTORE2
    ///         pointer (commit-reveal); empty for an unknown ref.
    function _transferEntryBody(bytes32 entryRef) internal view returns (bytes memory) {
        address ptr = ZetherLib.$().entryPtrs[entryRef].ptr;
        return ptr != address(0) ? SSTORE2.read(ptr) : ZetherLib.$().entries[entryRef];
    }

    /// @notice The sender memo of a commit-reveal entry (CTR-ZTH-0050), empty otherwise.
    function _transferMemoBody(bytes32 entryRef) internal view returns (bytes memory) {
        return ZetherLib.$().memos[entryRef];
    }

    function _creditAtBody(ZetherTypes.UA ua, uint64 pendingSeq) internal view returns (bytes32) {
        return ZetherLib.$().creditRefs[ua][pendingSeq];
    }

    function _shieldAtBody(ZetherTypes.UA ua, uint64 pendingSeq)
        internal
        view
        returns (bytes32 payer, uint64 amount, uint64 blockNumber)
    {
        ZetherLib.ShieldRecord storage r = ZetherLib.$().shieldRecords[ua][pendingSeq];
        payer = r.payer == MetaTxLib.UA_POOL ? r.payerUA : MetaTxLib.pad(r.payer);
        (amount, blockNumber) = (r.amount, r.blockNumber);
    }

    function _entryOriginBody(bytes32 entryRef) internal view returns (bytes32, uint64) {
        ZetherLib.EntryRecord storage o = ZetherLib.$().entryRecords[entryRef];
        return (o.fromUA, o.sendCounter);
    }

    function _sendCounterBody(ZetherTypes.UA ua) internal view returns (uint256) {
        return ZetherLib.$().acct[ua].sendCounter;
    }

    /// @notice Registered as this token's Zether kind (`registry.kindOf`, accounts.md §1.13).
    function _registeredBody(ZetherTypes.UA ua) internal view returns (bool) {
        return ZetherLib.registeredOn(_registry(), ua);
    }

    function _accountStateBody(ZetherTypes.UA ua) internal view returns (IZetherToken.AccountState memory) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        ZetherLib.Account storage a = s.acct[ua];
        uint256 p = s.p;
        return IZetherToken.AccountState({
            accC: ZetherLib._pt(a.accC, p),
            accD: ZetherLib._pt(a.accD, p),
            pendingC: ZetherLib._pt(a.pendC, p),
            pendingD: ZetherLib._pt(a.pendD, p),
            accSeq: a.accSeq,
            pendingSeq: a.pendingSeq,
            sendCounter: a.sendCounter,
            modeNonce: a.modeNonce,
            mode: a.mode
        });
    }

    /// @notice CTR-ZTH-0051, R35: the binding of every relayed proof on the merged entries, tag
    ///         `SCAAS-ZETHER-UA-ENVELOPE-V1`, `from` as `bytes32` (native ids zero-padded); every envelope field except
    ///         `data` (which carries the proof), plus `chainUid`. `executeMetaTransaction` keeps the address binding
    ///         (`SCAAS-ZETHER-ENVELOPE-V1` over its `MetaTransaction`, CTR-ZTH-0006), which clients compute; its view is in
    ///         legacy/ua-mtx-merge/.
    function _envelopeBindingBody(MetaTxLib.UAMetaTransaction calldata m) internal view returns (bytes32) {
        return _uaEnvelopeBinding(m);
    }

    // ------------------------------------------------------------------ shield (CTR-ZTH-0035)

    /// @notice Moves `amount · shieldScale` public units of the signer to `SHIELD_POOL` (D19: a transfer, not a burn);
    ///         `pending[toUA] += [amount]G`. The Zether key is the UA (CTR-UA-0030): `toUA` must be registered as this
    ///         token's Zether kind. A derived UA signer pays from its UA-ledger balance.
    function _mtxShieldBody(bytes32 toUA, uint256 amount) internal {
        _regPayer();
        address m = _msgSender();
        bytes32 from = m == MetaTxLib.UA_POOL ? _ticketSubject() : MetaTxLib.pad(m);
        ZetherLib.shield(ZetherTypes.UA.wrap(toUA), amount, _registry(), from);
        _poolMove(from, MetaTxLib.pad(MetaTxLib.SHIELD_POOL), amount * ZetherLib.$().shieldScale);
    }

    /// @notice The signed `mtxShield` (TS-D14, TS-D16) over `UAShield`, an explicit `UASig` (R47).
    function _mtxShieldBody(
        MetaTxLib.UAEnvelope calldata e,
        bytes32 toUA,
        uint256 amount,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes memory) {
        return _namedUA(
            MetaTxLib.UA_SHIELD_TYPEHASH, IConfidentialToken.mtxShield.selector, e, abi.encode(toUA, amount), auth
        );
    }

    // ------------------------------------------------------------------ transfer (CTR-ZTH-0037, CTR-ZTH-0038)

    /// @notice The token's default: the record stored (`BUNDLE` token) or commit-reveal (`COMPACT` token). The body is
    ///         `ZetherLib`'s, which reads `t` and `proof` from this call's own arguments (CTR-ZTH-0094).
    function _mtxConfidentialTransferBody(
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) internal returns (bytes32) {
        (auditorUA, auditorCheck, proof);
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        return _multi(t.beneficiaryUA, ZetherLib.defaultMode());
    }

    function _mtxConfidentialTransferCompactBody(
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) internal returns (bytes32) {
        (auditorUA, auditorCheck, proof);
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        return _multi(t.beneficiaryUA, ZetherTypes.TransferMode.HASH);
    }

    function _mtxConfidentialTransferSingleBody(
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) internal returns (bytes32) {
        (auditorUA, auditorCheck, proof);
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        (bytes32 ref, uint256 fee) = abi.decode(
            _lib(address(ZetherLib), ZetherLib.transferSingle.selector, abi.encode(_env())), (bytes32, uint256)
        );
        _fromPool(ZetherTypes.UA.wrap(t.beneficiaryUA), fee);
        return ref;
    }

    /// @notice The signed forms (TS-D14, TS-D16): the struct's `args` and `proof` by hash, as a wallet shows them;
    ///         `ZetherLib` builds the struct's words and the op's call from this call's own arguments (CTR-ZTH-0094).
    function _mtxConfidentialTransferBody(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32) {
        (t, auditorUA, auditorCheck, proof);
        return _ref(_namedZUA(ZetherLib.uaMultiCall.selector, false, e, auth));
    }

    function _mtxConfidentialTransferCompactBody(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32) {
        (t, auditorUA, auditorCheck, proof);
        return _ref(_namedZUA(ZetherLib.uaMultiCall.selector, true, e, auth));
    }

    function _mtxConfidentialTransferSingleBody(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32) {
        (t, auditorUA, auditorCheck, proof);
        return _ref(_namedZUA(ZetherLib.uaSingleCall.selector, false, e, auth));
    }

    // ------------------------------------------------------------------ the taxed payment (ZTX-0020; the faces of kinds 10 / 11
    // only, over `ZetherTaxLib`)

    function _proofSystemIdTaxBody() internal view returns (bytes32) {
        return IZetherTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_TAX)).proofSystemIdTax();
    }

    /// @notice The entry (ZTX-0020, ZTX-0022): the library's first checks, then the hooks of a confidential transfer for the
    ///         sender and the beneficiary and the fee-leg seat of the tax account and of a hidden fee's payee (the payee of the
    ///         net is not read, CTR-GOV-0017), then the rest in the library; the public fee from `SHIELD_POOL`.
    function _mtxConfidentialPayWithTaxBody(
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) internal returns (bytes32 entryRef) {
        (auditorUA, auditorCheck, proof);
        (bytes32 taxAccount, bytes32 feePayee) =
            abi.decode(_lib(address(ZetherTaxLib), ZetherTaxLib.payOpen.selector, ""), (bytes32, bytes32));
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        _regName(taxAccount);
        _regName(feePayee);
        uint256 fee;
        (entryRef, fee) = abi.decode(
            _lib(address(ZetherTaxLib), ZetherTaxLib.payWithTax.selector, abi.encode(_env())), (bytes32, uint256)
        );
        _fromPool(ZetherTypes.UA.wrap(t.beneficiaryUA), fee);
    }

    /// @notice The signed form (`UAZetherPayWithTax`): the envelope's signer authorizes the outer fee, the proof the payment.
    function _mtxConfidentialPayWithTaxBody(
        MetaTxLib.UAEnvelope calldata e,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes32) {
        (t, auditorUA, auditorCheck, proof);
        (bytes32 th, bytes memory words, bytes memory data) =
            _built(address(ZetherTaxLib), ZetherTaxLib.uaTaxCall.selector, false);
        return _ref(_namedCallUA(th, e, words, data, auth));
    }

    function _taxedEntryBody(bytes32 entryRef) internal view returns (IZetherTaxToken.TaxedEntry memory) {
        return ZetherTaxLib.taxedEntry(entryRef);
    }

    function _payEnvelopeBody(bytes32 entryRef, uint8 role) internal view returns (bytes memory, uint64) {
        return ZetherTaxLib.payEnvelope(entryRef, role);
    }

    /// @notice The statement view (ZTX-0011): `ZetherTaxLib`'s builder on this call's own arguments.
    function _taxStatementBody(
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes32 envelopeBinding
    ) internal view returns (bytes memory) {
        (t, auditorUA, auditorCheck, envelopeBinding);
        return
            abi.decode(_libView(address(ZetherTaxLib), ZetherTaxLib.taxStatement.selector, abi.encode(_env())), (bytes));
    }

    // ------------------------------------------------------------------ unshield

    /// @notice The unshield statement binds `amount` and `recipient`; moves `amount · shieldScale` public units from
    ///         `SHIELD_POOL` to `recipient` (D19): a padded address (not a pool) or a registered SIGNING UA, credited on
    ///         the UA ledger (CTR-ZTH-0051); then the fee to the beneficiary. The proof part is `ZetherLib`'s (CTR-ZTH-0094).
    function _mtxUnshieldBody(
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes calldata proof
    ) internal {
        proof;
        _regZetherSender(b.yFrom);
        _regName(b.beneficiaryUA);
        _requireBeneficiary(b.beneficiaryUA);
        if (amount != 0) _regReceiver(recipient);
        _requireRecipient(recipient);
        uint256 fee = abi.decode(_lib(address(ZetherLib), ZetherLib.unshield.selector, abi.encode(_env())), (uint256));
        _poolMove(MetaTxLib.pad(MetaTxLib.SHIELD_POOL), recipient, amount * ZetherLib.$().shieldScale);
        _fromPool(ZetherTypes.UA.wrap(b.beneficiaryUA), fee);
    }

    /// @notice The signed `mtxUnshield`: `amount` and `recipient` flat in the struct, as in the op.
    function _mtxUnshieldBody(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes memory) {
        (b, amount, recipient, proof);
        return _namedZUA(ZetherLib.uaUnshieldCall.selector, false, e, auth);
    }

    // ------------------------------------------------------------------ roll-over (all four allowlisted, CTR-ZTH-0034)

    /// @notice The one aggregated pending of `ua` into `acc` for any `n ≥ 1` (`RollOverRange` for 0).
    function _mtxRollOverBody(bytes32 ua, uint256 n) internal {
        if (n == 0) revert IZetherToken.RollOverRange(n);
        ZetherLib.rollOver(ZetherTypes.UA.wrap(ua));
    }

    function _mtxRollOverBatchBody(ZetherTypes.UA[] calldata uas) internal {
        ZetherLib.rollOverBatch(uas);
    }

    /// @dev Owner roll-over: a registered Zether UA only (`AccountNotRegistered` otherwise).
    function _mtxRollOverSignedBody(
        ZetherTypes.UA ua,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) internal {
        ZetherLib.rollOverSigned(ua, expectedPendingSeq, validUntilBlock, ownerSig, _env());
    }

    /// @dev Owner mode change: a registered Zether UA only (`AccountNotRegistered` otherwise).
    function _mtxSetRollOverModeBody(
        ZetherTypes.UA ua,
        ZetherTypes.RollOverMode mode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) internal {
        ZetherLib.setRollOverMode(ua, mode, validUntilBlock, ownerSig, _env());
    }

    /// @notice The signed roll-overs; the owner's signature travels beside the struct, never in it (Appendix X.1).
    function _mtxRollOverBody(MetaTxLib.UAEnvelope calldata e, bytes32 ua, uint256 n, IUARegistry.UASig calldata auth)
        internal
        returns (bytes memory)
    {
        return _namedUA(UA_ROLL_OVER_TYPEHASH, IZetherToken.mtxRollOver.selector, e, abi.encode(ua, n), auth);
    }

    function _mtxRollOverBatchBody(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA[] calldata uas,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes memory) {
        (bytes memory words, bytes memory data) = _batchCall(uas);
        return _namedCallUA(UA_ROLL_OVER_BATCH_TYPEHASH, e, words, data, auth);
    }

    function _mtxRollOverSignedBody(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA ua,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes memory) {
        (bytes memory words, bytes memory data) = _signedCall(ua, expectedPendingSeq, validUntilBlock, ownerSig);
        return _namedCallUA(UA_ROLL_OVER_SIGNED_TYPEHASH, e, words, data, auth);
    }

    function _mtxSetRollOverModeBody(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA ua,
        ZetherTypes.RollOverMode rollOverMode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig,
        IUARegistry.UASig calldata auth
    ) internal returns (bytes memory) {
        (bytes memory words, bytes memory data) = _modeCall(ua, rollOverMode, validUntilBlock, ownerSig);
        return _namedCallUA(UA_SET_MODE_TYPEHASH, e, words, data, auth);
    }

    // ------------------------------------------------------------------ internals

    /// @dev A public payee of an unshield or of the inner fee: not `SHIELD_POOL`, not `UA_POOL`; the token is refused by
    ///      the move and zero by `prepareUnshield` (`ZeroRecipient`; a zero beneficiary pays no fee).
    function _requirePayee(address to) internal pure {
        if (to == MetaTxLib.SHIELD_POOL) revert IUALedger.ShieldPoolNotPayable();
        if (to == MetaTxLib.UA_POOL) revert IUALedger.UAPoolNotPayable();
    }

    /// @dev The recipient id of `mtxUnshield` (CTR-ZTH-0051): a padded address (`_requirePayee`) or a registered SIGNING
    ///      derived UA (`_requireDerivedReceiver`).
    function _requireRecipient(bytes32 to) internal view {
        if (UAKinds.inNativeSpace(to)) _requirePayee(address(uint160(uint256(to))));
        else _requireDerivedReceiver(to);
    }

    /// @dev The inner fee's beneficiary (CTR-ZTH-0005's Change of 2026-12-08): zero pays no fee, any other id is under
    ///      the unshield's recipient rule (`_requireRecipient`). The token itself is refused here, not by the move: with an
    ///      inner fee of 0 nothing moves.
    function _requireBeneficiary(bytes32 beneficiary) internal view {
        if (beneficiary == MetaTxLib.pad(address(this))) revert IERC20MetaTx.TransferToSelf();
        if (beneficiary != 0) _requireRecipient(beneficiary);
    }

    /// @dev The multi-recipient entry points by stored form `mode`: the library's `txFee` to the beneficiary, then its
    ///      `decoyFee` to EVERY leg, the real recipient included (owner 2026-10-20: uniform, so it reveals no decoy).
    function _multi(bytes32 beneficiary, ZetherTypes.TransferMode mode) private returns (bytes32 ref) {
        ZetherLib.Paid memory f;
        (ref, f) = abi.decode(
            _lib(address(ZetherLib), ZetherLib.transferMulti.selector, abi.encode(mode, _env())),
            (bytes32, ZetherLib.Paid)
        );
        _fromPool(ZetherTypes.UA.wrap(beneficiary), f.txFee);
        if (f.decoyFee != 0) {
            for (uint256 j; j < f.legs.length; ++j) {
                _fromPool(f.legs[j], f.decoyFee);
            }
        }
    }

    /// @dev CTR-ZTH-0094: a DELEGATECALL into `lib` that hands it this call's own arguments as they arrived (`msg.data[4:]`,
    ///      decoded there, so no coder of a Zether struct stays in the token) under the library function `sel`, then
    ///      `tail` (what the library cannot read itself: the immutables of `_env()`); the library's revert bubbles.
    ///      Built in place, one copy of the arguments (a `bytes` argument to `delegatecall` would be copied once more).
    function _lib(address lib, bytes4 sel, bytes memory tail) internal returns (bytes memory r) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            let n := calldatasize()
            mstore(p, sel)
            calldatacopy(add(p, 4), 4, sub(n, 4))
            let t := mload(tail)
            mcopy(add(p, n), add(tail, 32), t)
            let ok := delegatecall(gas(), lib, p, add(n, t), 0, 0)
            r := p // the request is spent: the reply takes its place
            mstore(r, returndatasize())
            returndatacopy(add(r, 32), 0, returndatasize())
            mstore(0x40, add(add(r, 32), and(add(returndatasize(), 31), not(31))))
            if iszero(ok) { revert(add(r, 32), returndatasize()) }
        }
    }

    /// @dev `_lib` for a view function of `lib` (a DELEGATECALL into code that writes nothing).
    function _libView(address lib, bytes4 sel, bytes memory tail) private view returns (bytes memory) {
        function(address, bytes4, bytes memory) internal returns (bytes memory) f = _lib;
        function(address, bytes4, bytes memory) internal view returns (bytes memory) g;
        assembly ("memory-safe") { g := f }
        return g(lib, sel, tail);
    }

    /// @dev What a signed entry signs and runs, built by `lib` (`sel`) from this call's own arguments (`_lib`, `compact` the
    ///      tail word): its typehash, the words its struct hashes and the op's call. Read in place from the library's
    ///      return `(bytes32, bytes, bytes)`, the library's own encoding: no second copy of the op's call.
    function _built(address lib, bytes4 sel, bool compact)
        internal
        returns (bytes32 typehash, bytes memory words, bytes memory data)
    {
        bytes memory r = _lib(lib, sel, abi.encode(compact));
        assembly ("memory-safe") {
            let p := add(r, 32)
            typehash := mload(p)
            words := add(p, mload(add(p, 32)))
            data := add(p, mload(add(p, 64)))
        }
    }

    /// @dev A signed entry `ZetherLib` builds (`_built`), through the UA path (native and derived ids).
    function _namedZUA(bytes4 sel, bool compact, MetaTxLib.UAEnvelope calldata e, IUARegistry.UASig calldata auth)
        private
        returns (bytes memory)
    {
        (bytes32 th, bytes memory words, bytes memory data) = _built(address(ZetherLib), sel, compact);
        return _namedCallUA(th, e, words, data, auth);
    }

    // What a signed roll-over hashes (TS-D17) and the op's call.

    function _batchCall(ZetherTypes.UA[] calldata uas) private pure returns (bytes memory, bytes memory) {
        return (abi.encode(keccak256(abi.encodePacked(uas))), abi.encodeCall(IZetherToken.mtxRollOverBatch, (uas)));
    }

    function _signedCall(
        ZetherTypes.UA ua,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) private pure returns (bytes memory, bytes memory) {
        return (
            abi.encode(ua, expectedPendingSeq, validUntilBlock),
            abi.encodeCall(IZetherToken.mtxRollOverSigned, (ua, expectedPendingSeq, validUntilBlock, ownerSig))
        );
    }

    function _modeCall(
        ZetherTypes.UA ua,
        ZetherTypes.RollOverMode rollOverMode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) private pure returns (bytes memory, bytes memory) {
        return (
            abi.encode(ua, rollOverMode, validUntilBlock),
            abi.encodeCall(IZetherToken.mtxSetRollOverMode, (ua, rollOverMode, validUntilBlock, ownerSig))
        );
    }

    /// @dev The entry reference the self-call returned.
    function _ref(bytes memory ret) private pure returns (bytes32) {
        return abi.decode(ret, (bytes32));
    }

    /// @dev A fee the library took out of `totalShielded` (D19): `fee · shieldScale` public units (0: nothing) from the
    ///      pool to a public balance: the beneficiary's inner fee (`_requireBeneficiary`), a leg's `decoyFee`.
    function _fromPool(ZetherTypes.UA to, uint256 fee) internal {
        if (fee != 0) {
            _poolMove(MetaTxLib.pad(MetaTxLib.SHIELD_POOL), ZetherTypes.UA.unwrap(to), fee * ZetherLib.$().shieldScale);
        }
    }

    /// @dev The statement binding of this call (CTR-ZTH-0034, CTR-ZTH-0051, R35): the envelope's inside a merged entry or
    ///      `mtxExecute` (the UA tag) or `executeMetaTransaction` (the address tag), `ZTX_V1_RELAYED`; else 0
    ///      (`ZTX_V1_DIRECT`), so a proof lifted out of a pending envelope fails as a direct call, and one lifted between
    ///      the two paths fails on the other's tag.
    function _env() internal view returns (ZetherLib.Env memory) {
        bytes32 b = _ticketBinding();
        ChainEnvCode.Head memory h = ChainEnvCode.head();
        if (h.chainUid == bytes32(0)) revert ChainUidZero();
        return ZetherLib.Env(h.registry, h.chainUid, ZetherLib.tagOf(b), b, _burnVerifier(), _separator(h.chainUid));
    }

    /// @dev The base stores it in the ticket for the self-call of every `executeMetaTransaction` on this token (R3).
    function _envelopeBinding(MetaTxLib.MetaTransaction memory m) internal view virtual override returns (bytes32) {
        return _zetherBinding(m);
    }

    /// @dev Likewise for every merged entry and `mtxExecute` (CTR-ZTH-0051, R35): `TAG_UA_ENVELOPE`, `from` as `bytes32`,
    ///      never 0.
    function _uaEnvelopeBinding(MetaTxLib.UAMetaTransaction memory m) internal view virtual override returns (bytes32) {
        address r = (m.mode & MetaTxLib.MODE_RESTRICT_RELAYER) != 0 ? m.relayer : address(0);
        address f = (m.mode & MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT) != 0 ? m.feeRecipient : address(0);
        return keccak256(
            abi.encode(
                ZetherLib.TAG_UA_ENVELOPE,
                block.chainid,
                _chainUid(),
                address(this),
                m.from,
                m.batch,
                m.nonce,
                m.validUntil,
                m.mode,
                r,
                m.fee,
                f
            )
        );
    }

    /// @dev The allowlist entries of the layer (CTR-ZTH-0034, CTR-MTX-0019): every signer-authorised confidential op,
    ///      `ABSOLUTE` (no percentage of a hidden amount, CTR-ZTH-0007), dynamic arguments; every roll-over function is
    ///      listed too (owner 2026-10-20: every mtx* write is relayable; the fee may be 0); the signed ones keep
    ///      checking their own owner signature. The same set is on the UA allowlist (CTR-ZTH-0051).
    function _isZetherOp(bytes4 sel) internal pure returns (bool) {
        return sel == IConfidentialToken.mtxShield.selector || sel == IZetherToken.mtxConfidentialTransfer.selector
            || sel == IZetherToken.mtxConfidentialTransferCompact.selector
            || sel == IZetherToken.mtxConfidentialTransferSingle.selector || sel == IZetherToken.mtxUnshield.selector
            || sel == IZetherToken.mtxRollOver.selector || sel == IZetherToken.mtxRollOverBatch.selector
            || sel == IZetherToken.mtxRollOverSigned.selector || sel == IZetherToken.mtxSetRollOverMode.selector;
    }

    /// @notice Regulated hook (regulated-kinds spec §2.2, §4.1), empty here ("+0"): each direct Zether transfer and
    ///         unshield entry, before `_multi` or the library; the raw `yFrom` (the override computes `ZetherLib.uaOf`).
    function _regZetherSender(
        IZetherToken.G1 calldata /* yFrom */
    )
        internal
        view
        virtual {}

    /// @notice Regulated hook, empty here: the pool deposits' `PAUSE` step (ZAP-0015 (1), ZAP-0017), the kind's error.
    function _regPoolPause() internal view virtual {}

    function _zetherBinding(MetaTxLib.MetaTransaction memory m) internal view returns (bytes32) {
        (address r, address f) = MetaTxLib.canon(m);
        return keccak256(
            abi.encode(
                ZetherLib.TAG_ENVELOPE,
                block.chainid,
                _chainUid(),
                address(this),
                m.from,
                m.batch,
                m.nonce,
                m.validUntil,
                m.mode,
                r,
                m.fee,
                f
            )
        );
    }
}
