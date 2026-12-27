// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "./IPqzToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title The taxed confidential payment of the kinds 12 and 13 (spec 2026-12-22-pqz-taxed-payment.md §5, PTX-0030 to
///        PTX-0035): one debit that credits a hidden net amount to the payee, a hidden tax to the tax account of the payee
///        and, when a fee payee is named, a hidden fee to it, under one proof that the tax meets the class's terms. The
///        classes, `minAmt`, the fee floors and the tax accounts are `IConfidentialTax`'s.
/// @notice **UNAUDITED.** The relayed form (`UAEnvelope` first, `UASig` before the verdict) is the token's own overload.
interface IPqzTaxedPayment {
    /// @notice PTX-0031, every field by name; a field its form does not use is empty or 0 (`BadPayload`). The sender's fields
    ///         are `PqzTransferArgs`'. `feePayee` 0: no fee leg. `taxClass` is the buyer's own choice; `taxAccount`, the four
    ///         tax words, `minAmt` and, with a fee leg, the two fee words must equal the token's values in force. Token without
    ///         the opening: `envelopePayee` and `envelopeTax` (each empty or 1,680 B) with the payment KEM version each is
    ///         sealed to; opening token: `sealedRef` (empty or 80 B), `uFrom` and the openings. The auditor copies
    ///         (`vNetAuditor`, `vTaxAuditor`, `vFeeAuditor`) are all present or all empty. `sealedMemo` as op 7's with 2 or 3
    ///         legs.
    struct PqzPayWithTaxArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 beneficiaryUA;
        bytes16 salt;
        bytes32 ownTag;
        bytes vFrom;
        bytes uFrom;
        bytes sealedMemo;
        bytes32 payee;
        bytes32 taxAccount;
        bytes32 feePayee;
        uint8 taxClass;
        uint32 taxRateLo;
        uint64 taxFloor;
        uint32 taxRateHi;
        uint64 taxCap;
        uint64 minAmt;
        uint32 feeRateLo;
        uint64 feeFloor;
        bytes32 payId;
        bytes envelopePayee;
        uint64 kemVersionPayee;
        bytes envelopeTax;
        uint64 kemVersionTax;
        bytes sealedRef;
        bytes uPay;
        bytes vNet;
        bytes vTax;
        bytes vNetAuditor;
        bytes vTaxAuditor;
        bytes uFee;
        bytes vFee;
        bytes vFeeAuditor;
        IPqzToken.PqzOpening openingPayee;
        IPqzToken.PqzOpening openingTax;
        IPqzToken.PqzOpening openingAuditor;
        IPqzToken.PqzOpening openingFeePayee;
        IPqzToken.PqzOpening openingFeeAuditor;
    }

    /// @notice PTX-0034, the record of a blob of a taxed payment. `part` 0: the blob is of another op; 1 the main blob, 2 the
    ///         fee blob. `opening`, `auditorOn`, `feeLeg`, `envelope0` (the payee's), `envelope1` (the tax account's) and
    ///         `sealedRef` place every object in it. `auditorEpoch` and `auditorUA` are the landing's (0 with the auditor off).
    ///         `other`: a main blob's fee blob (0 without one), a fee blob's main blob. `pool` (PPX-0044): the blob is a taxed
    ///         pool payout's (`mtxPoolPayWithTax`), which holds no object of the sender; `feeShared`: its fee leg is in the main
    ///         blob, in the payment's randomness group. ABS-0010: `shared` as `entryAuditorMeta`'s, `auditorCheck` the payment's
    ///         flag, `auditorUA` the list auditor recorded, else the shared one of `auditorEpoch`.
    struct TaxedBlobView {
        uint8 part;
        bool opening;
        bool auditorOn;
        bool feeLeg;
        bool envelope0;
        bool envelope1;
        bool sealedRef;
        uint8 taxClass;
        uint32 auditorEpoch;
        bytes32 auditorUA;
        address other;
        bool pool;
        bool feeShared;
        bool shared;
        uint8 auditorCheck;
    }

    /// @notice PFS-0011: the words of a landing by their versions (`confTaxClassAt`, `confMinAmtAt`, `confFeeFloorsAt`, 0 without a fee
    ///         leg). All 0 for a taxed pool payout, whose blob holds the words themselves.
    struct TaxedLanding {
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
    }

    /// @notice PTX-0035: a landed taxed payment; no amount but the public fee (`fee`, the statement's word 8).
    event ConfidentialPaymentTaxed(
        bytes32 indexed entryRef,
        bytes32 indexed fromUA,
        bytes32 indexed payee,
        bytes32 taxAccount,
        bytes32 feePayee,
        bytes32 beneficiary,
        uint256 fee,
        uint64 sendCounter,
        bytes32 payId,
        uint8 taxClass,
        address blob,
        address feeBlob
    );

    /// @notice The registry holds no such version of `ua`'s `pqz-pool` payment KEM key.
    error PayEnvelopeNoKey(bytes32 ua, uint64 version);
    /// @notice An envelope (`role` 0 the payee's, 1 the tax account's) or the sealed reference (2) of the wrong length.
    error PayEnvelopeLength(uint8 role, uint256 length);
    /// @notice An envelope or a sealed reference on a payment whose `payId` is 0.
    error PayEnvelopeWithoutPayId();

    /// @notice The taxed payment, in the token's disclosure mode; returns its `entryRef`. `pqzAuth` is the holder's signature over
    ///         the typed `PqzTaxAuth` (purpose `pqz-tax-auth`), which names every rule word, the class, the proof
    ///         and the auditor's three words (as `mtxConfidentialTransfer`'s; flag 2 asks for the payee's auditor alone).
    function mtxConfidentialPayWithTax(
        PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);

    /// @notice The statement the token builds for `t` from its state, after the entry's checks but the feature and the regulated
    ///         hooks; `binding` 0 for a direct call, else the relaying envelope's (`envelopeBinding`).
    function taxStatement(
        PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes32 binding
    ) external view returns (bytes memory);
    /// @notice The proof system id of this token's taxed payments, by its opening flag; the id a verdict on one carries.
    function proofSystemIdTax() external view returns (bytes32);
    function taxedBlob(address blob) external view returns (TaxedBlobView memory);
    /// @notice The main blob of `entryRef` and its record; 0 and `part` 0 for an entry that is unknown or not taxed.
    function taxedEntry(bytes32 entryRef)
        external
        view
        returns (address blob, TaxedBlobView memory record, TaxedLanding memory landing);
    /// @notice The fee word and the verifier fee of the landing, stored only for a payment made under `proofStore` 2.
    function taxedFeeOf(bytes32 entryRef) external view returns (bool stored, uint64 fee, uint64 verifierFee);
}
