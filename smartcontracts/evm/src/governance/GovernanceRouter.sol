// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {GovernanceRouterBase, GovernanceRouterTypes as T} from "./GovernanceRouterBase.sol";
import {IWrappedToken} from "../metatx/IWrappedToken.sol";
import {ISCaaSDex} from "../dex/ISCaaSDex.sol";
import {IRegulatedToken, IConfidentialTax} from "../regulated/IRegulatedToken.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {RescueLib} from "../governance/RescueLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {IPqzToken} from "../pqz/IPqzToken.sol";
import {IZetherToken} from "../zether/IZetherToken.sol";
import {IFactoryToken} from "../factory/IFactoryToken.sol";
import {IComplianceRegistry} from "../regulated/IComplianceRegistry.sol";
import {PqzPoolDigest} from "../pqz/pool/PqzPoolTypes.sol";

/// @title One per chain, CREATE2 at a predictable address (CTR-GOV-0015 Change, owner 2026-11-04; spec
///        `2026-11-04-governance-ua-identity.md` §3): the closed table of governance spec §3.2 over every governed contract
///        of SCaaS whose `GOV_ROUTER` it is. The admin's and a holder's ops come from `GovernanceRouterBase`; here the powers
///        of the token kinds (`mint`, `mintToUA`, `disableWrap`, the rate entries; the eight controls of the regulated kinds
///        8-13, plan T32; the PQZ verifier UA of the PQZ kinds, group 3f) and of `SCaaSDex` (the market setters, `setFeeSplit`), each one `mtx<Op>(UAEnvelope, …, UASig)`
///        (ua-mtx-merge T7). Every op of a role holder or the admin signs the target's chain word `chainUid` as its last
///        field and forwards it as the entry's trailing argument (CTR-GOV-0028 and its Change of round 3zb + 3zc). Domain
///        `("SCaaS GovernanceRouter", "1", chainId, router, chain_uid)`. **UNAUDITED.**
contract GovernanceRouter is GovernanceRouterBase {
    /// @param factory_ the chain's `OpenFactory`, deployed first (G1, CTR-GOV-0033); 0 = none.
    constructor(bytes32 chainUid_, address registry_, address smartKeyAccountImpl_, bool hedera_, address factory_)
        GovernanceRouterBase("SCaaS GovernanceRouter", chainUid_, registry_, smartKeyAccountImpl_, hedera_, factory_)
    {}

    // ------------------------------------------------------------------ the powers on the token kinds

    function mtxMint(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        address to,
        uint256 amount,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_MINT, e, target, IWrappedToken.mint.selector, abi.encode(to, amount, chainUid), auth);
    }

    function mtxMintToUA(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 to,
        uint256 amount,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_MINT_TO_UA, e, target, IWrappedToken.mintToUA.selector, abi.encode(to, amount, chainUid), auth);
    }

    function mtxDisableWrap(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        address leg,
        bytes32 reason,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_DISABLE_WRAP, e, target, IWrappedToken.disableWrap.selector, abi.encode(leg, reason, chainUid), auth);
    }

    function mtxProposeRate(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        address leg,
        uint96 num,
        uint96 den,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_PROPOSE_RATE, e, target, IWrappedToken.proposeRate.selector, abi.encode(leg, num, den, chainUid), auth);
    }

    function mtxCancelRate(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_CANCEL_RATE, e, target, IWrappedToken.cancelRate.selector, abi.encode(chainUid), auth);
    }

    function mtxExecuteRate(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_EXECUTE_RATE, e, target, IWrappedToken.executeRate.selector, abi.encode(chainUid), auth);
    }

    // ------------------------------------------------------------------ the controls of the regulated kinds 8-13 (plan T32)

    function mtxFreeze(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 account,
        bytes32 ref,
        bytes32 recordId,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_FREEZE, e, target, IRegulatedToken.freeze.selector, abi.encode(account, ref, recordId, chainUid), auth);
    }

    function mtxUnfreeze(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 account,
        bytes32 ref,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_UNFREEZE, e, target, IRegulatedToken.unfreeze.selector, abi.encode(account, ref, chainUid), auth);
    }

    function mtxForceTransfer(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 recordId,
        uint256 amount,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_FORCE_TRANSFER,
            e,
            target,
            IRegulatedToken.forceTransfer.selector,
            abi.encode(recordId, amount, chainUid),
            auth
        );
    }

    function mtxPause(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 ref,
        uint64 until,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_PAUSE, e, target, IRegulatedToken.pause.selector, abi.encode(ref, until, chainUid), auth);
    }

    function mtxUnpause(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 ref,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_UNPAUSE, e, target, IRegulatedToken.unpause.selector, abi.encode(ref, chainUid), auth);
    }

    function mtxRecordOrder(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 orderId,
        bytes32 documentHash,
        bytes32 subject,
        bytes32 beneficiary,
        uint256 maxAmount,
        uint64 freezeUntil,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_RECORD_ORDER,
            e,
            target,
            IRegulatedToken.recordOrder.selector,
            abi.encode(orderId, documentHash, subject, beneficiary, maxAmount, freezeUntil, chainUid),
            auth
        );
    }

    function mtxRevokeOrder(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 recordId,
        bytes32 reasonRef,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_REVOKE_ORDER,
            e,
            target,
            IRegulatedToken.revokeOrder.selector,
            abi.encode(recordId, reasonRef, chainUid),
            auth
        );
    }

    /// @notice CTR-GOV-0020: any holder of bit 22; `account` is the direct entry's `from` (the struct's `from` is the signer).
    function mtxOperatorTransfer(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 account,
        bytes32 to,
        uint256 amount,
        bytes32 ref,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_OPERATOR_TRANSFER,
            e,
            target,
            IRegulatedToken.operatorTransfer.selector,
            abi.encode(account, to, amount, ref, chainUid),
            auth
        );
    }

    /// @notice Bit 23 `TAX` (pay-meta-tax spec §6.2): any holder; fee mode `NONE`, relayable at fee 0.
    function mtxSetTaxRate(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint32 ratePpm,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_TAX_RATE, e, target, IRegulatedToken.setTaxRate.selector, abi.encode(ratePpm, chainUid), auth);
    }

    function mtxSetTaxRecipient(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 taxRecipient,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_TAX_RECIPIENT,
            e,
            target,
            IRegulatedToken.setTaxRecipient.selector,
            abi.encode(taxRecipient, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ the taxed confidential payment's configuration
    // (PTX-0005 to PTX-0008; the kinds that offer it): each twin relays one setter, fee mode `NONE`, relayable at fee 0

    /// @notice Bit 23: adds or changes a tax class; `taxMode` is the class's mode (`mode` is the envelope's).
    function mtxSetConfTaxClass(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 taxClass,
        uint8 taxMode,
        uint32 rateMinPpm,
        uint32 rateMaxPpm,
        bool capped,
        uint64 floor,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_CONF_TAX_CLASS,
            e,
            target,
            IConfidentialTax.setConfTaxClass.selector,
            abi.encode(taxClass, taxMode, rateMinPpm, rateMaxPpm, capped, floor, chainUid),
            auth
        );
    }

    /// @notice Bit 23: retires a class after the notice period.
    function mtxRetireConfTaxClass(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 taxClass,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_RETIRE_CONF_TAX_CLASS,
            e,
            target,
            IConfidentialTax.retireConfTaxClass.selector,
            abi.encode(taxClass, chainUid),
            auth
        );
    }

    /// @notice Bit 23: the least net amount of a taxed payment.
    function mtxSetConfMinAmt(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 minAmt,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_CONF_MIN_AMT,
            e,
            target,
            IConfidentialTax.setConfMinAmt.selector,
            abi.encode(minAmt, chainUid),
            auth
        );
    }

    /// @notice Bit 33 `RELAY_FEE_MIN`: the two floors of a hidden relayer fee.
    function mtxSetConfFeeFloors(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint32 feeRatePpm,
        uint64 feeFloor,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_CONF_FEE_FLOORS,
            e,
            target,
            IConfidentialTax.setConfFeeFloors.selector,
            abi.encode(feeRatePpm, feeFloor, chainUid),
            auth
        );
    }

    /// @notice Bit 23: the default tax account.
    function mtxSetConfTaxAccount(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 account,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_CONF_TAX_ACCOUNT,
            e,
            target,
            IConfidentialTax.setConfTaxAccount.selector,
            abi.encode(account, chainUid),
            auth
        );
    }

    /// @notice Bit 34 `TAX_ACCOUNT`: one seller's tax account (0: the default).
    function mtxSetTaxAccountOf(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 seller,
        bytes32 account,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_TAX_ACCOUNT_OF,
            e,
            target,
            IConfidentialTax.setTaxAccountOf.selector,
            abi.encode(seller, account, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ the pool exclusions (CTR-GOV-0034)

    /// @notice Bit 5's holder excludes a PQZ pool deposit: forwards `poolExclude(depositNo, ref, path, chainUid)`; `path`
    ///         (empty or 32 digests, the token checks) signed as the `keccak256` of its members' `hashStruct`s.
    function mtxPqzPoolExclude(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 depositNo,
        bytes32 ref,
        PqzPoolDigest[] calldata path,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        bytes32[] memory h = new bytes32[](path.length);
        for (uint256 i; i < path.length; ++i) {
            h[i] = keccak256(abi.encode(T.PQZ_POOL_DIGEST_TYPEHASH, path[i].w0, path[i].w1));
        }
        _uaCall(
            T.UA_PQZ_POOL_EXCLUDE,
            e,
            target,
            abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), chainUid),
            abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR, depositNo, ref, path, chainUid),
            auth
        );
    }

    /// @notice Bit 5's holder excludes a Zether pool deposit: forwards `poolExclude(label, ref, siblings, chainUid)`;
    ///         `siblings` signed as the `keccak256` of its 32 words.
    function mtxZetherPoolExclude(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 label,
        bytes32 ref,
        bytes32[32] calldata siblings,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_ZETHER_POOL_EXCLUDE,
            e,
            target,
            abi.encode(label, ref, keccak256(abi.encodePacked(siblings)), chainUid),
            abi.encodeWithSelector(T.POOL_EXCLUDE_ZETHER_SELECTOR, label, ref, siblings, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ the lists (round 3s, spec 2026-11-10-token-lists.md §6.2)

    /// @notice Bit 8's holder: `accounts` on (or off) the allow list, at once; the array signed as the `keccak256` of its words.
    function mtxSetAllowed(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32[] calldata accounts,
        bool on,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_ALLOWED,
            e,
            target,
            abi.encode(keccak256(abi.encodePacked(accounts)), on, chainUid),
            abi.encodeCall(IRegulatedToken.setAllowed, (accounts, on, chainUid)),
            auth
        );
    }

    /// @notice Bit 9's holder: `accounts` on (or off) the deny list, at once.
    function mtxSetDenied(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32[] calldata accounts,
        bool on,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_DENIED,
            e,
            target,
            abi.encode(keccak256(abi.encodePacked(accounts)), on, chainUid),
            abi.encodeCall(IRegulatedToken.setDenied, (accounts, on, chainUid)),
            auth
        );
    }

    /// @notice The admin switches on 8, 9 or 28 at once (spec §5.3).
    function mtxEnableFeature(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_ENABLE_FEATURE, e, target, IRegulatedToken.enableFeature.selector, abi.encode(bit, chainUid), auth);
    }

    // ------------------------------------------------------------------ the PQZ verifier UA (group 3f, spec §4.2, §4.3)

    /// @notice The admin proposes, then confirms after the notice period, `next` as a transferable `OFFCHAIN` token's
    ///         verifier; fee mode `NONE`, relayable at fee 0.
    function mtxPqzSetVerifier(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 next,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_PQZ_SET_VERIFIER, e, target, IPqzToken.pqzSetVerifier.selector, abi.encode(next, chainUid), auth);
    }

    function mtxPqzCancelVerifier(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_PQZ_CANCEL_VERIFIER, e, target, IPqzToken.pqzCancelVerifier.selector, abi.encode(chainUid), auth);
    }

    function mtxPqzRevokeVerifier(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_PQZ_REVOKE_VERIFIER, e, target, IPqzToken.pqzRevokeVerifier.selector, abi.encode(chainUid), auth);
    }

    /// @notice Round 3t (CTR-PQZ-0036): the admin sets an `OFFCHAIN` PQZ token's verifier fee (`setVerifierFee`: a decrease at
    ///         once, an increase after the notice period); fee mode `NONE`, relayable at fee 0. `next` the new verifier fee; the
    ///         envelope's `fee` is the relay fee.
    function mtxSetVerifierFee(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 next,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_VERIFIER_FEE, e, target, IPqzToken.setVerifierFee.selector, abi.encode(next, chainUid), auth);
    }

    /// @notice Bit 24 `PQZ_PROOF` (group 3h, PQZ proof path spec §5): any holder sets a PQZ token's `proofStore` (`NONE` /
    ///         `LOG`, from its next debit); fee mode `NONE`, relayable at fee 0.
    function mtxSetProofStore(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 next,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_PROOF_STORE, e, target, IPqzToken.setProofStore.selector, abi.encode(next, chainUid), auth);
    }

    /// @notice Bit 32 `AUDITOR` (CTR-GOV-0031, CTR-ZTH-0095): a holder's `setAuditorKey` on a Zether token; the proposal and the
    ///         confirm are the same signed op sent twice (two nonces, two uses of the grant). The struct signs `keccak256(newKey)`,
    ///         `epoch` and the chain word; `pop`, the new auditor's own proof over its `AuditorConsent`, rides beside it. Fee mode
    ///         `NONE`, relayable at fee 0.
    function mtxSetAuditorKey(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes calldata newKey,
        uint32 epoch,
        bytes calldata pop,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_AUDITOR_KEY,
            e,
            target,
            abi.encode(keccak256(newKey), epoch, chainUid),
            abi.encodeCall(IZetherToken.setAuditorKey, (newKey, epoch, pop, chainUid)),
            auth
        );
    }

    /// @notice Bit 32 `AUDITOR` (CTR-GOV-0031, CTR-PQZ-0043): a holder's `setAuditorUA` on a PQZ token, as `mtxSetAuditorKey`;
    ///         `consent`, the new auditor's own signature over its `AuditorConsent`, rides beside the struct. Fee mode `NONE`.
    function mtxSetAuditorUA(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 newAuditor,
        uint32 epoch,
        IUARegistry.UASig calldata consent,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_AUDITOR_UA,
            e,
            target,
            abi.encode(newAuditor, epoch, chainUid),
            abi.encodeCall(IPqzToken.setAuditorUA, (newAuditor, epoch, consent, chainUid)),
            auth
        );
    }

    // ------------------------------------------------------------------ the auditor list (ABS-0003 to ABS-0006), bit 32

    /// @notice A holder's `enrolAuditorKey` on a Zether token: `key` hashed into the struct as EIP-712 hashes `bytes`; `pop`, the
    ///         auditor's own proof over its `AuditorListConsent`, rides beside it. Fee mode `NONE`, relayable at fee 0.
    function mtxEnrolAuditorKey(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes calldata key,
        bytes calldata pop,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_ENROL_AUDITOR_KEY,
            e,
            target,
            abi.encode(keccak256(key), chainUid),
            abi.encodeCall(IZetherToken.enrolAuditorKey, (key, pop, chainUid)),
            auth
        );
    }

    /// @notice A disabled entry back on the list after the grant delay. Fee mode `NONE`, on every confidential family.
    function mtxEnableAuditor(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 auditorUA,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_ENABLE_AUDITOR, e, target, IZetherToken.enableAuditor.selector, abi.encode(auditorUA, chainUid), auth);
    }

    /// @notice An entry off the list at once. Fee mode `NONE`, on every confidential family.
    function mtxDisableAuditor(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 auditorUA,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_DISABLE_AUDITOR, e, target, IZetherToken.disableAuditor.selector, abi.encode(auditorUA, chainUid), auth
        );
    }

    /// @notice `ua`'s own auditor, 0 for none. Fee mode `NONE`, on every confidential family.
    function mtxSetUaAuditor(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 ua,
        bytes32 auditorUA,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_UA_AUDITOR,
            e,
            target,
            IZetherToken.setUaAuditor.selector,
            abi.encode(ua, auditorUA, chainUid),
            auth
        );
    }

    /// @notice The group `ua` belongs to, 0 for none. Fee mode `NONE`, on every confidential family.
    function mtxSetUaAuditorGroup(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 ua,
        uint32 group,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_UA_AUDITOR_GROUP,
            e,
            target,
            IZetherToken.setUaAuditorGroup.selector,
            abi.encode(ua, group, chainUid),
            auth
        );
    }

    /// @notice The auditor of `group`, 0 for none. Fee mode `NONE`, on every confidential family.
    function mtxSetGroupAuditor(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint32 group,
        bytes32 auditorUA,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_GROUP_AUDITOR,
            e,
            target,
            IZetherToken.setGroupAuditor.selector,
            abi.encode(group, auditorUA, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ wrap limits on the hybrids (group 3l, spec 2026-11-10 §9)

    /// @notice The admin's limits of every leg, the net rule and the two lists (`setWrapLimits`): a wrap-side relaxation or an
    ///         unwrap-side tightening is proposed by the first call and applied by the same call after the factory's
    ///         `noticePeriod()`; fee mode `NONE`, relayable at fee 0. The struct words: `target`, the leg array's hash, the
    ///         three flags.
    function mtxSetWrapLimits(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IWrappedToken.WrapLegLimits[] calldata legs,
        bool netUnwrap,
        bool wrapList,
        bool unwrapList,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_WRAP_LIMITS,
            e,
            target,
            abi.encode(_legsHash(legs), netUnwrap, wrapList, unwrapList, chainUid),
            abi.encodeCall(IWrappedToken.setWrapLimits, (legs, netUnwrap, wrapList, unwrapList, chainUid)),
            auth
        );
    }

    // ------------------------------------------------------------------ the supply caps (round 3zc, CTR-GOV-0030)

    /// @notice The admin's `setMaxSupply` (bit 31, a hybrid's cap): the propose and the apply are the same signed op sent
    ///         twice (two nonces); fee mode `NONE`, relayable at fee 0.
    function mtxSetMaxSupply(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint256 maxSupply,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_MAX_SUPPLY, e, target, IWrappedToken.setMaxSupply.selector, abi.encode(maxSupply, chainUid), auth);
    }

    function mtxSetMaxWrapSupply(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint256 maxWrapSupply,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_MAX_WRAP_SUPPLY,
            e,
            target,
            IWrappedToken.setMaxWrapSupply.selector,
            abi.encode(maxWrapSupply, chainUid),
            auth
        );
    }

    /// @notice Bit 26's holder: `account`'s membership of the wrapper and unwrapper lists, at once.
    function mtxSetWrapMember(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 account,
        bool canWrap,
        bool canUnwrap,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_WRAP_MEMBER,
            e,
            target,
            IWrappedToken.setWrapMember.selector,
            abi.encode(account, canWrap, canUnwrap, chainUid),
            auth
        );
    }

    /// @dev EIP-712 `WrapLegLimits[]`: `keccak256` of the concatenated struct hashes.
    function _legsHash(IWrappedToken.WrapLegLimits[] calldata legs) private pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](legs.length);
        for (uint256 i; i < legs.length; ++i) {
            IWrappedToken.WrapLegLimits calldata l = legs[i];
            h[i] = keccak256(
                abi.encode(
                    T.WRAP_LEG_LIMITS,
                    l.underlying,
                    l.unitExp,
                    l.decayDays,
                    _limitHash(l.wrapShort),
                    _limitHash(l.wrapLong),
                    _limitHash(l.unwrapShort),
                    _limitHash(l.unwrapLong)
                )
            );
        }
        return keccak256(abi.encodePacked(h));
    }

    function _limitHash(IWrappedToken.WrapLimit calldata x) private pure returns (bytes32) {
        return keccak256(abi.encode(T.WRAP_LIMIT, x.perUser, x.tokenWide, x.period));
    }

    // ------------------------------------------------------------------ the powers on the DEX

    function mtxSetMarket(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        address base,
        address quote,
        bool listed,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_MARKET, e, target, ISCaaSDex.setMarket.selector, abi.encode(base, quote, listed, chainUid), auth);
    }

    function mtxSetExchangeTarget(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        address exchangeTarget,
        bool listed,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_EXCHANGE_TARGET,
            e,
            target,
            ISCaaSDex.setExchangeTarget.selector,
            abi.encode(exchangeTarget, listed, chainUid),
            auth
        );
    }

    function mtxSetListedOnly(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bool on,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_SET_LISTED_ONLY, e, target, ISCaaSDex.setListedOnly.selector, abi.encode(on, chainUid), auth);
    }

    function mtxSetFeeSplit(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint32 relayerSharePpm,
        address treasury,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_FEE_SPLIT,
            e,
            target,
            ISCaaSDex.setFeeSplit.selector,
            abi.encode(relayerSharePpm, treasury, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ the factory's creations (S3)

    /// @notice Chain-neutral spec §4.4 (S3, owner 2026-11-07; plan T76): the signing UA creates. `target` is the chain's
    ///         `OpenFactory`, which reads `subject()` once at entry as the creator; `initHash = keccak256(initArgs)` is
    ///         signed, the arguments go to the factory as they are.
    function mtxCreateToken(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.TokenKind kind,
        uint64 version,
        bytes calldata initArgs,
        bytes32 salt,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_CREATE_TOKEN,
            e,
            target,
            abi.encode(kind, version, keccak256(initArgs), salt),
            abi.encodeCall(IOpenFactory.createToken, (kind, version, initArgs, salt)),
            auth
        );
    }

    function mtxCreateDex(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 version,
        bytes calldata initArgs,
        bytes32 salt,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_CREATE_DEX,
            e,
            target,
            abi.encode(version, keccak256(initArgs), salt),
            abi.encodeCall(IOpenFactory.createDex, (version, initArgs, salt)),
            auth
        );
    }

    /// @notice The generic class's creation (index spec §8.4): the release's three ids flat, `initHash = keccak256(initCall)`.
    function mtxCreateInstance(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint16 contractClass,
        uint16 kind,
        uint64 version,
        bytes calldata initCall,
        bytes32 salt,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_CREATE_INSTANCE,
            e,
            target,
            abi.encode(contractClass, kind, version, keccak256(initCall), salt),
            abi.encodeCall(
                IOpenFactory.createInstance, (IOpenFactory.ReleaseId(contractClass, kind, version), salt, initCall)
            ),
            auth
        );
    }

    // ------------------------------------------------------------------ the factory's admin (round 3r, spec §5.4, §5.6, §13.3)

    /// @notice Round 3r (CTR-GOV-0023, spec 2026-11-10-admin-not-owner.md §5.4): the factory admin's ops, `target` the chain's
    ///         `OpenFactory`, which reads `subject()` as its admin (`UAAdmin`); the direct entry's parameters, the ids flat;
    ///         `Env` hashed as EIP-712 (`_envHash`), a `reason` as `keccak256(bytes(reason))`. Fee mode `NONE`.
    ///         The env publishes carry the factory's `chainUid` word after the static fields, before `env` (CTR-GOV-0027).
    function mtxPublishTokenEnv(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.TokenKind kind,
        uint16 envVersion,
        bytes32 chainUid,
        IFactoryToken.Env calldata env,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_PUBLISH_TOKEN_ENV,
            e,
            target,
            abi.encode(kind, envVersion, chainUid, _envHash(env)),
            abi.encodeCall(IOpenFactory.publishTokenEnv, (kind, envVersion, chainUid, env)),
            auth
        );
    }

    function mtxPublishDexEnv(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint16 envVersion,
        bytes32 chainUid,
        IFactoryToken.Env calldata env,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_PUBLISH_DEX_ENV,
            e,
            target,
            abi.encode(envVersion, chainUid, _envHash(env)),
            abi.encodeCall(IOpenFactory.publishDexEnv, (envVersion, chainUid, env)),
            auth
        );
    }

    function mtxPublishClassEnv(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint16 contractClass,
        uint16 kind,
        uint16 envVersion,
        bytes32 chainUid,
        IFactoryToken.Env calldata env,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_PUBLISH_CLASS_ENV,
            e,
            target,
            abi.encode(contractClass, kind, envVersion, chainUid, _envHash(env)),
            abi.encodeCall(IOpenFactory.publishClassEnv, (contractClass, kind, envVersion, chainUid, env)),
            auth
        );
    }

    /// @notice Spec §5.6 item 1: one release approved by hash; the deploy goes to the factory, open to anyone.
    function mtxApproveTokenRelease(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.TokenKind kind,
        uint64 version,
        uint16 envVersion,
        bytes32 initcodeHash,
        bytes32 implArgsHash,
        bytes32 chainUid,
        address factory,
        uint32 adminGeneration,
        uint64 until,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_APPROVE_TOKEN_RELEASE,
            e,
            target,
            IOpenFactory.approveTokenRelease.selector,
            abi.encode(
                kind, version, envVersion, initcodeHash, implArgsHash, chainUid, factory, adminGeneration, until
            ),
            auth
        );
    }

    function mtxApproveDexRelease(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 version,
        uint16 envVersion,
        bytes32 initcodeHash,
        bytes32 implArgsHash,
        bytes32 chainUid,
        address factory,
        uint32 adminGeneration,
        uint64 until,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_APPROVE_DEX_RELEASE,
            e,
            target,
            IOpenFactory.approveDexRelease.selector,
            abi.encode(version, envVersion, initcodeHash, implArgsHash, chainUid, factory, adminGeneration, until),
            auth
        );
    }

    /// @notice The class release's approval: the words of `UAApproveRelease` after `target`, flat and in order (the ids
    ///         flat, as `UACreateInstance`). A static struct, so the calldata is the fifteen flat parameters' bytes; fifteen
    ///         top-level parameters leave the legacy code generator no stack to decode them. Its ABI encoding is the
    ///         factory's `approveRelease(ReleaseId, …)` arguments (`ReleaseId` inline).
    struct ReleaseApproval {
        uint16 contractClass;
        uint16 kind;
        uint64 version;
        uint16 envVersion;
        bytes4 initSelector;
        bytes4 interfaceId;
        bytes32 initcodeHash;
        bytes32 implArgsHash;
        bytes32 chainUid;
        address factory;
        uint32 adminGeneration;
        uint64 until;
    }

    function mtxApproveRelease(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        ReleaseApproval calldata approval,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_APPROVE_RELEASE, e, target, IOpenFactory.approveRelease.selector, abi.encode(approval), auth);
    }

    function mtxRevokeApproval(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 key,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(T.UA_REVOKE_APPROVAL, e, target, IOpenFactory.revokeApproval.selector, abi.encode(key, chainUid), auth);
    }

    /// @notice The deprecations and kind switches carry the factory's `chainUid` word as their direct entries do (Fable
    ///         D P3-2): after the op's static fields, before a `reason`.
    function mtxDeprecateToken(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.TokenKind kind,
        uint64 version,
        bytes32 chainUid,
        string calldata reason,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_DEPRECATE_TOKEN,
            e,
            target,
            abi.encode(kind, version, chainUid, keccak256(bytes(reason))),
            abi.encodeCall(IOpenFactory.deprecateToken, (kind, version, chainUid, reason)),
            auth
        );
    }

    function mtxDeprecateDex(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint64 version,
        bytes32 chainUid,
        string calldata reason,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_DEPRECATE_DEX,
            e,
            target,
            abi.encode(version, chainUid, keccak256(bytes(reason))),
            abi.encodeCall(IOpenFactory.deprecateDex, (version, chainUid, reason)),
            auth
        );
    }

    function mtxDeprecateRelease(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint16 contractClass,
        uint16 kind,
        uint64 version,
        bytes32 chainUid,
        string calldata reason,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_DEPRECATE_RELEASE,
            e,
            target,
            abi.encode(contractClass, kind, version, chainUid, keccak256(bytes(reason))),
            abi.encodeCall(
                IOpenFactory.deprecateRelease, (IOpenFactory.ReleaseId(contractClass, kind, version), chainUid, reason)
            ),
            auth
        );
    }

    function mtxSetTokenKindEnabled(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.TokenKind kind,
        bool on,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_TOKEN_KIND_ENABLED,
            e,
            target,
            IOpenFactory.setTokenKindEnabled.selector,
            abi.encode(kind, on, chainUid),
            auth
        );
    }

    function mtxSetClassKindEnabled(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint16 contractClass,
        uint16 kind,
        bool on,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_CLASS_KIND_ENABLED,
            e,
            target,
            IOpenFactory.setClassKindEnabled.selector,
            abi.encode(contractClass, kind, on, chainUid),
            auth
        );
    }

    /// @notice Spec §13.3: the chain's write-once directory entries, one named struct signed as the EIP-712 `ChainEntries`,
    ///         then the factory's `chainUid` word (CTR-GOV-0027).
    function mtxSetChainEntries(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        IOpenFactory.ChainEntries calldata entries,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_CHAIN_ENTRIES,
            e,
            target,
            abi.encode(keccak256(abi.encode(T.CHAIN_ENTRIES, entries)), chainUid),
            abi.encodeCall(IOpenFactory.setChainEntries, (entries, chainUid)),
            auth
        );
    }

    // ------------------------------------------------------------------ a compliance registry (round 3r, spec §5.3.1)

    /// @notice `target` a `ComplianceRegistry` whose router this is: its admin enables or disables a KYC provider (a UA id).
    function mtxSetKycProvider(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 provider,
        bool enabled,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            T.UA_SET_KYC_PROVIDER,
            e,
            target,
            IComplianceRegistry.setKycProvider.selector,
            abi.encode(provider, enabled, chainUid),
            auth
        );
    }

    /// @notice The registry's admin (id 0) or an enabled KYC provider (its id) writes rows; each array is signed as the
    ///         `keccak256` of its 32-byte words; `until` each row's `validUntil` (E has its own).
    function mtxSetCompliance(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32[] calldata accounts,
        uint64[] calldata flags,
        uint64[] calldata until,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            T.UA_SET_COMPLIANCE,
            e,
            target,
            abi.encode(
                keccak256(abi.encodePacked(accounts)),
                keccak256(abi.encodePacked(flags)),
                keccak256(abi.encodePacked(until)),
                chainUid
            ),
            abi.encodeCall(IComplianceRegistry.setCompliance, (accounts, flags, until, chainUid)),
            auth
        );
    }

    /// @dev EIP-712 `Env`: the three scalars, each array the `keccak256` of its 32-byte words.
    function _envHash(IFactoryToken.Env calldata v) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                T.ENV,
                v.registry,
                v.smartKeyAccountImpl,
                v.hedera,
                keccak256(abi.encodePacked(v.deps)),
                keccak256(abi.encodePacked(v.params)),
                keccak256(abi.encodePacked(v.libs)),
                keccak256(abi.encodePacked(v.libCodeHashes))
            )
        );
    }

    // ------------------------------------------------------------------ rescue (CTR-GOV-0026)

    /// @notice CTR-GOV-0026 (owner 2026-11-12): anyone; this contract holds nothing by design, so the whole balance of
    ///         `asset` (`address(0)`: the native coin) goes to `RescueLib.SCAAS_DEV_RESCUE`, `IRescuable.Rescued`.
    function rescue(address asset) external {
        RescueLib.all(asset, RescueLib.SCAAS_DEV_RESCUE);
    }
}
