// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title The regulated kinds 8-13 (CTR-GOV-0003, regulated-kinds spec §3.1): the controls as direct entries, the views, the
///        errors and events. A regulated kind answers `type(IRegulatedToken).interfaceId` in ERC-165 (M-10); kinds 0-5 do not.
/// @notice **UNAUDITED.** Every entry is `nonReentrant` and gated by `GovernanceUse.use(bit, subject, scalar)`; a relayed
///         holder comes through the `GovernanceRouter` (G19: no `mtx*` twin here). Ids are `bytes32` UA ids (CTR-GOV-0001).
interface IRegulatedToken {
    /// @notice `regulatedConfig()`: the hot slot, the flags and the terms in one struct (fewer selectors, spec §3.1).
    struct RegulatedConfig {
        address complianceRegistry;
        uint8 controls; // bits 5-10 of `features`, shifted; byte bit 6 = bit 28 `KYC` (I12, round 3s)
        uint64 requiredFlags;
        uint64 deniedFlags;
        bytes32 termsHash;
        uint64 pausedUntil;
        uint64 pauseCooldownUntil;
        bytes32 pauseRef; // PFS-0023: the latest pause's or unpause's `ref`, and which: 1 a pause, 2 an unpause
        uint8 pauseAct;
    }

    /// @notice Pay-meta-tax spec §6.2: slot +6 of `scaas.regulated`, the one token-wide PERCENT rate (O10).
    struct TaxRate {
        uint32 ratePpm;
        uint32 pendingPpm;
        uint64 eta;
        uint16 version;
    }

    /// @notice `taxConfig()` (one struct view, B-1). `rateVersion` is the version of `effectivePpm` (PFS-0014); a waiting rate is
    ///         that number plus 1.
    struct TaxConfig {
        bytes32 taxRecipient;
        bool enabled;
        uint32 ratePpm;
        uint32 pendingPpm;
        uint64 eta;
        uint32 effectivePpm;
        uint64 noticePeriod;
        uint16 rateVersion;
    }

    /// @notice One account's freeze (spec §2.3) and the reference of the latest act on it (PFS-0023): `refAct` 1 a freeze, 2 an
    ///         unfreeze, 3 ended by the revocation of its order; 0 none yet.
    struct FreezeState {
        uint64 until;
        uint64 episodeStart;
        uint64 issuerCooldownUntil;
        bool recordBacked;
        bytes32 recordId;
        bytes32 ref;
        uint8 refAct;
    }

    /// @notice A recorded order (CTR-AS-0004, spec §2.3); `recordId = keccak256(abi.encode(orderId, subject, beneficiary))`.
    ///         PFS-0020: what the order named is in state; `documentHash` 0: none was given; `reasonRef` 0 until the revocation.
    struct OrderRecord {
        bytes32 subject;
        bytes32 beneficiary;
        uint64 freezeUntil;
        bool revoked;
        uint256 maxAmount;
        uint256 executed;
        bytes32 orderId;
        bytes32 documentHash;
        bytes32 reasonRef;
    }

    event AccountFrozen(bytes32 indexed account, bytes32 indexed ref, bytes32 recordId, uint64 until);
    event AccountUnfrozen(bytes32 indexed account, bytes32 indexed ref);
    event ForcedTransfer(bytes32 indexed recordId, bytes32 indexed from, bytes32 indexed to, uint256 amount);
    event Paused(bytes32 indexed ref, uint64 until);
    event Unpaused(bytes32 indexed ref);
    event OrderRecorded(
        bytes32 indexed recordId,
        bytes32 indexed orderId,
        bytes32 indexed subject,
        bytes32 beneficiary,
        uint256 maxAmount,
        uint64 freezeUntil,
        bytes32 documentHash
    );
    event OrderRevoked(bytes32 indexed recordId, bytes32 reasonRef);
    event OperatorTransfer(bytes32 indexed from, bytes32 indexed to, uint256 amount, bytes32 indexed ref);

    /// @notice Pay-meta-tax spec §6.2: `effectiveAt` is now for a decrease, `now + noticePeriod` for an increase.
    event TaxRateSet(uint32 ratePpm, uint64 effectiveAt);
    event TaxRecipientSet(bytes32 indexed taxRecipient);
    /// @notice After the payment's events, also at `tax == 0` (C6, F-05); `digest` 0 on `payWithTax` (no signed struct).
    event PaymentTaxed(
        bytes32 indexed entryRef,
        bytes32 indexed payee,
        bytes32 indexed taxRecipient,
        bytes32 from,
        uint8 taxMode,
        uint256 tax,
        bytes32 digest
    );

    /// @notice Round 3s (spec 2026-11-10-token-lists.md §6.1, CTR-GOV-0024): one event per account of `setAllowed` /
    ///         `setDenied`, `by` the subject (0 for init's row of the initial holder).
    event AllowedSet(bytes32 indexed account, bytes32 indexed by, bool on);
    event DeniedSet(bytes32 indexed account, bytes32 indexed by, bool on);

    error Frozen(bytes32 account);
    /// @notice Round 3s (spec §4.2): `L(account)`, under `ALLOWLIST` not `ALLOWED`, under `DENYLIST` `DENIED`.
    error NotAllowed(bytes32 account);
    error Denied(bytes32 account);
    /// @notice A list batch of 0 or more than 256 accounts; an account 0 in it.
    error ListBatchInvalid(uint256 length);
    error ListAccountZero();
    /// @notice `enableFeature(28)` with no compliance registry (it is set at creation only).
    error ComplianceRegistryNotSet();
    /// @notice `enableFeature(8 | 9)` while the bit has no holder root (Fable P1-1).
    error ListHolderMissing(uint8 bit);
    error TaxRateInvalid(uint32 ratePpm);
    error TaxRecipientInvalid(bytes32 taxRecipient);
    error TaxModeInvalid(uint8 taxMode);
    error TaxExceedsAmount(uint256 tax, uint256 amount);
    error TaxMismatch(uint256 expected, uint256 got);
    error TaxRecipientIsPayee();
    error TokenPaused(uint64 until);
    /// @notice `reason` 0: refused by `hasFlags` on the hot path (under `KYC`); 1-4 from `canReceive`.
    error NotEligible(bytes32 account, uint8 reason);
    error FeeRecipientFrozen(bytes32 account);
    error RefRequired();
    error RegulatedConfigInvalid();
    error ComplianceRegistryCodeMismatch(address complianceRegistry, bytes32 codehash);
    /// @notice The registry's `govRouter()` is neither 0 nor the token's own `ChainEnv.govRouter` (spec
    ///         2026-11-10-admin-not-owner.md §5.3, Fable P1-1): the code hash pins the code, not the router.
    error ComplianceRegistryRouterMismatch(address complianceRegistry, address got);
    error ComplianceRegistryUnavailable(address complianceRegistry);
    error ComplianceRegistryGasStarved(uint256 cap, uint256 left);
    error OrderExists(bytes32 recordId);
    error OrderUnknown(bytes32 recordId);
    error OrderInactive(bytes32 recordId);
    error SubjectNotFrozen(bytes32 subject);
    error OrderExceeded(uint256 remaining);
    error FreezeTooLong(uint64 maxUntil);
    error FreezeCooldown(uint64 until);
    error NotFrozen(bytes32 account);
    error AlreadyRecordFrozen(bytes32 account);
    error RecordFreezeShorter(uint64 until);
    error FreezeTargetRefused(bytes32 account);
    error PauseTooLong(uint64 until);
    error PauseCooldown(uint64 until);
    error ForceTargetRefused(bytes32 account);
    /// @notice `operatorTransfer`'s refusals of CTR-GOV-0008 (CTR-GOV-0020; spec §3.1's `ModerateTargetRefused`, read for bit
    ///         22): `from == to`, 0, `pad(UA_POOL)`, `pad(SHIELD_POOL)` or the token on either side, a native `from` with code.
    error OperatorTargetRefused(bytes32 account);
    /// @notice `forceTransfer(…, 0)` and `operatorTransfer(…, 0, …)` (F-08). Not in spec §3.1's list (plan T28).
    error AmountZero();
    /// @notice `unpause` while not paused (spec §3.4 "unpause: paused"). Not in spec §3.1's list (plan T28).
    error NotPaused();

    /// @notice Bit 5, issuer (T1, T2, T4 of spec §3.3).
    function freeze(bytes32 account, bytes32 ref, bytes32 recordId, bytes32 chainUid_) external;
    /// @notice Bit 5, issuer (T5).
    function unfreeze(bytes32 account, bytes32 ref, bytes32 chainUid_) external;
    /// @notice Bit 6, issuer, scalar `amount`: the subject's public balance to the record's beneficiary.
    function forceTransfer(bytes32 recordId, uint256 amount, bytes32 chainUid_) external;
    /// @notice Bit 7, issuer (CTR-AS-0006).
    function pause(bytes32 ref, uint64 until, bytes32 chainUid_) external;
    function unpause(bytes32 ref, bytes32 chainUid_) external;
    /// @notice Bit 10, compliance. `orderId` is required, `documentHash` is optional: 0 for none (PFS-0021).
    function recordOrder(
        bytes32 orderId,
        bytes32 documentHash,
        bytes32 subject,
        bytes32 beneficiary,
        uint256 maxAmount,
        uint64 freezeUntil,
        bytes32 chainUid_
    ) external;
    /// @notice Bit 10, compliance; with `RECORD` disabled the role alone (T8).
    function revokeOrder(bytes32 recordId, bytes32 reasonRef, bytes32 chainUid_) external;
    /// @notice Bit 22, any holder, scalar `amount` (CTR-GOV-0020): public balances only.
    function operatorTransfer(bytes32 from, bytes32 to, uint256 amount, bytes32 ref, bytes32 chainUid_) external;

    /// @notice Bit 23, any holder (pay-meta-tax spec §6.2): the one PERCENT rate, `<= 10^6` ppm; a decrease at once, an
    ///         increase after the factory's `noticePeriod()`.
    function setTaxRate(uint32 ratePpm, bytes32 chainUid_) external;
    /// @notice Bit 23: not 0, a pool or the token; a derived id registered SIGNING; not frozen and eligible (`R`).
    function setTaxRecipient(bytes32 taxRecipient, bytes32 chainUid_) external;
    function taxConfig() external view returns (TaxConfig memory);
    /// @notice PFS-0014: the rate of `version` and the time from which it is in force; both 0 for a version that never was.
    function taxRateAt(uint16 version) external view returns (uint32 ratePpm, uint64 inForceFrom);
    /// @notice Bits 0 (`PAYABLE`) and 23: a payment with its tax, signed `UAPayWithTax` by `t.from` (spec §5.3).
    function mtxPayWithTax(
        MetaTxLib.UAMetaTransfer calldata t,
        uint8 taxMode,
        uint256 tax,
        IUARegistry.UASig calldata auth,
        MetaTxLib.PayMeta calldata meta
    ) external returns (bool);
    /// @notice The direct twin, the caller pays (spec §5.6).
    function payWithTax(
        bytes32 to,
        uint256 amount,
        uint8 taxMode,
        uint256 tax,
        bytes32 entryRef,
        MetaTxLib.PayMeta calldata meta
    ) external returns (bool);

    /// @notice Round 3s (spec §6.1): bit 8's holder writes the allow list, bit 9's the deny list, 1-256 accounts, at once both
    ///         ways; a dormant list (its bit off) too. On 10-13 `setAllowed` exists and always reverts `MissingRole` (bit 8
    ///         is not valid there, so no holder can exist).
    function setAllowed(bytes32[] calldata accounts, bool on, bytes32 chainUid_) external;
    function setDenied(bytes32[] calldata accounts, bool on, bytes32 chainUid_) external;
    /// @notice `ALLOWED` (1) | `DENIED` (2).
    function listFlagsOf(bytes32 account) external view returns (uint8);
    /// @notice Round 3s (spec §5.2): the admin switches on 8, 9 or 28 at once; 8 and 9 never go off again. `NotAdmin`, then
    ///         `chainUid_` not the token's chain word (`ChainUidMismatch`, CTR-GOV-0028).
    function enableFeature(uint8 bit, bytes32 chainUid_) external;

    function regulatedConfig() external view returns (RegulatedConfig memory);
    function freezeOf(bytes32 account) external view returns (FreezeState memory);
    /// @notice PFS-0023: the `ref` of the latest `operatorTransfer` out of `account`; 0: none.
    function operatorRefOf(bytes32 account) external view returns (bytes32);
    /// @notice `F(account)` of spec §3.2.
    function isFrozen(bytes32 account) external view returns (bool);
    /// @notice The lists first (round 3s): 5 not on the allow list, 6 on the deny list; then, under `KYC`, 1-4 from the
    ///         registry's `complianceOf` and `kycProviderEnabled`.
    function canReceive(bytes32 account) external view returns (bool ok, uint8 reason);
    function order(bytes32 recordId) external view returns (OrderRecord memory);
}

/// @title The configuration of the taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §3.3; CTR-GOV-0035,
///        CTR-GOV-0036): the setters, views, events and refusals of the kinds that offer it (10 to 13; not in
///        `IRegulatedToken`, whose ERC-165 id every regulated kind answers).
/// @notice **UNAUDITED.** Each setter is a holder's direct entry with the chain word last; the `GovernanceRouter` relays it.
///         Each emits one event with the old and the new value and `eta`, the time a pending change applies (0: at once).
interface IConfidentialTax {
    /// @notice PTX-0003: a mode (1 T1 exact percentage, 2 T2 within rates, 3 T3 above a floor) and the four words it gives.
    struct TaxTerms {
        uint8 mode;
        uint32 taxRateLo;
        uint64 taxFloor;
        uint32 taxRateHi;
        uint64 taxCap;
    }

    /// @notice A tax class: its terms in force, the pending ones (all 0 when none) with their `eta`, its retirement time (0:
    ///         none; retired once it passed), the version of the terms in force (PFS-0010; a waiting change is that number plus 1).
    struct ConfTaxClass {
        uint8 taxClass;
        TaxTerms terms;
        TaxTerms pending;
        uint64 eta;
        uint64 retiresAt;
        uint16 version;
    }

    event ConfTaxClassSet(uint8 indexed taxClass, TaxTerms previous, TaxTerms next, uint64 eta);
    event ConfTaxClassRetirementSet(uint8 indexed taxClass, uint64 previousRetiresAt, uint64 retiresAt);
    event ConfMinAmtSet(uint64 previous, uint64 next, uint64 eta);
    event ConfFeeFloorsSet(
        uint32 previousFeeRatePpm, uint64 previousFeeFloor, uint32 feeRatePpm, uint64 feeFloor, uint64 eta
    );
    event ConfTaxAccountSet(bytes32 previous, bytes32 next);
    event TaxAccountOfSet(bytes32 indexed seller, bytes32 previous, bytes32 next);

    /// @notice A tax class id that is 0, above 16 or was never added.
    error ConfTaxClassUnknown(uint8 taxClass);
    /// @notice A retired class id: retired for good, never given to another class.
    error ConfTaxClassRetired(uint8 taxClass);
    /// @notice A parameter outside PTX-0003's table (one its mode does not use included), a `minAmt` or `floor` above
    ///         `maxShielded`, or a class added while the token has no default tax account.
    error ConfTaxTermsInvalid();
    /// @notice A fee rate above 10^6 ppm, a fee floor above `maxShielded`, or both non-zero.
    error FeeFloorInvalid();
    /// @notice No tax account of this token: no current key of its class and scope, its auditor, a pool, the sink, the token,
    ///         the seller itself, or 0 while a class exists.
    error TaxAccountInvalid(bytes32 ua);
    /// @notice A taxed payment on a token without a live tax class (PTX-0033).
    error ConfTaxNotConfigured();
    /// @notice PTX-0009: the payment's `taxAccount` is not the account in force for its payee.
    error TaxAccountMismatch(bytes32 expected, bytes32 got);
    /// @notice PTX-0009: a tax word or the `minAmt` of the payment differs from the value in force.
    error TaxTermsMismatch();
    /// @notice PTX-0009: a fee word of the payment's hidden fee leg differs from the floor in force.
    error FeeFloorMismatch();

    /// @notice Bit 23 (PTX-0006): adds class `taxClass` (1 to 16) or changes a live one. `taxMode` 1 to 3. T1: `rateMinPpm` is the rate; T2:
    ///         `rateMinPpm`, and `rateMaxPpm` when `capped`; T3: `floor`. A parameter the mode does not use is 0 or false.
    function setConfTaxClass(
        uint8 taxClass,
        uint8 taxMode,
        uint32 rateMinPpm,
        uint32 rateMaxPpm,
        bool capped,
        uint64 floor,
        bytes32 chainUid_
    ) external;
    /// @notice Bit 23: retires a live class after the notice period; `setConfTaxClass` on it before then cancels it.
    function retireConfTaxClass(uint8 taxClass, bytes32 chainUid_) external;
    function confTaxClasses() external view returns (ConfTaxClass[] memory);
    function confTaxClass(uint8 taxClass) external view returns (ConfTaxClass memory);
    /// @notice PFS-0010: the terms of a class's `version` and the time from which they are in force, of a retired class too; all
    ///         0 for a version that never was in force (a waiting change's, an unknown class's).
    function confTaxClassAt(uint8 taxClass, uint16 version)
        external
        view
        returns (TaxTerms memory terms, uint64 inForceFrom);
    function liveTaxClassCount() external view returns (uint256);
    /// @notice Bit 23 (PTX-0005): the floor on the net amount of every taxed payment, `≤ maxShielded`; a raise waits.
    function setConfMinAmt(uint64 minAmt, bytes32 chainUid_) external;
    /// @notice `version` is that of `minAmt`, the value in force; a waiting change is that number plus 1.
    function confMinAmt() external view returns (uint64 minAmt, uint64 pendingMinAmt, uint64 eta, uint16 version);
    /// @notice PFS-0010, as `confTaxClassAt`.
    function confMinAmtAt(uint16 version) external view returns (uint64 minAmt, uint64 inForceFrom);
    /// @notice Bit 33 `RELAY_FEE_MIN` (PTX-0007): the two floors of a hidden relayer fee, not both non-zero; a raise waits.
    function setConfFeeFloors(uint32 feeRatePpm, uint64 feeFloor, bytes32 chainUid_) external;
    /// @notice `version` is that of the pair in force; a waiting change is that number plus 1.
    function confFeeFloors()
        external
        view
        returns (
            uint32 feeRateLo,
            uint64 feeFloor,
            uint32 pendingFeeRateLo,
            uint64 pendingFeeFloor,
            uint64 eta,
            uint16 version
        );
    /// @notice PFS-0010, as `confTaxClassAt`.
    function confFeeFloorsAt(uint16 version)
        external
        view
        returns (uint32 feeRateLo, uint64 feeFloor, uint64 inForceFrom);
    /// @notice Bit 23 (PTX-0008): the tax account of every seller without an entry of its own.
    function setConfTaxAccount(bytes32 account, bytes32 chainUid_) external;
    function confTaxAccount() external view returns (bytes32);
    /// @notice Bit 34 `TAX_ACCOUNT` (PTX-0008): `seller`'s own tax account; an `account` of 0 returns it to the default.
    function setTaxAccountOf(bytes32 seller, bytes32 account, bytes32 chainUid_) external;
    /// @notice The account that receives the tax of a payment to `seller`.
    function taxAccountOf(bytes32 seller) external view returns (bytes32);
}
