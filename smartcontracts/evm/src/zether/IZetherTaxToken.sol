// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "./IZetherToken.sol";

/// @title The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment.md §5; kinds 10 and 11 only).
/// @notice **UNAUDITED.** The proof (`Z_TX_TAX`) shows that the tax follows the class's rule for the hidden net amount; no
///         amount but the public fee is on the chain. The classes, `minAmt`, the fee floors and the tax accounts are
///         `IConfidentialTax`'s.
interface IZetherTaxToken {
    /// @notice ZTX-0021: the explicit parameters. `net` is the payee's leg, `tax` the tax account's, `relayFee` the fee
    ///         payee's (every point `O` without one). The seven terms are the words the sender proved against. An envelope is
    ///         empty (its version 0) or 1,680 bytes. A field its form does not use is empty, 0 or `O` (`BadPayload`).
    struct ZetherTaxPay {
        uint64 accSeq;
        uint64 sendCounter;
        uint256 validUntilBlock;
        bytes16 salt;
        bytes32 beneficiaryUA;
        IZetherToken.G1 yFrom;
        IZetherToken.G1 dOut;
        IZetherToken.G1 cDeb;
        bytes sealedMemo;
        IZetherToken.ZetherLeg net;
        IZetherToken.ZetherLeg tax;
        IZetherToken.ZetherLeg relayFee;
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
    }

    /// @notice ZTX-0023: what state keeps of a landed taxed payment beside its record `R` (`transferEntry`) and the sender's
    ///         memo. `taxClass` 0: no taxed payment. `fromUA` and `sendCounter` (before the increment) hash to the
    ///         `entryRef`; `envelopePayee`, `envelopeTax`: whether that envelope is present; `envelopeData`: the contract
    ///         that holds them. The words of the landing by their versions (PFS-0011: `confTaxClassAt`, `confMinAmtAt`,
    ///         `confFeeFloorsAt`, 0 without a fee leg); `fee`: the public fee of its statement, 0 without a beneficiary (PFS-0017).
    struct TaxedEntry {
        bytes32 fromUA;
        uint64 sendCounter;
        uint8 taxClass;
        bool feeLeg;
        bool auditorOn;
        bool envelopePayee;
        bool envelopeTax;
        bytes32 payId;
        address envelopeData;
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
        uint256 fee;
    }

    /// @notice A taxed payment landed (ZTX-0024): the public fee is its one amount. `feePayee` 0: no hidden fee leg.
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
        uint8 taxClass
    );

    /// @notice A present envelope that is not 1,680 bytes long; `role` 0 the payee's, 1 the tax account's.
    error PayEnvelopeLength(uint8 role, uint256 length);
    /// @notice An envelope on a payment whose `payId` is 0.
    error PayEnvelopeWithoutPayId();
    /// @notice `ua` has no `zether-pool` payment KEM record of `version` in the registry.
    error PayEnvelopeNoKey(bytes32 ua, uint64 version);

    /// @notice ZTX-0020: pays `t.net` to the payee and `t.tax` to its tax account in one proof, and `t.relayFee` to a fee
    ///         payee when the call has that leg; returns the `entryRef`. The proof is the only authority; relayed by the
    ///         signed overload, `mtxExecute` or `executeMetaTransaction`, never in a batch. One stored form.
    ///         `auditorUA` and `auditorCheck` as on `IZetherToken.mtxConfidentialTransferSingle`; the recipient's side is
    ///         the payee's.
    function mtxConfidentialPayWithTax(
        ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) external returns (bytes32 entryRef);

    /// @notice The record of the taxed payment `entryRef`. Any other transfer: `fromUA` and `sendCounter` alone, as
    ///         `IZetherToken.entryOrigin` gives them.
    function taxedEntry(bytes32 entryRef) external view returns (TaxedEntry memory);
    /// @notice The envelope of `role` (0 the payee's, 1 the tax account's) and its KEM version; empty and 0 without one.
    function payEnvelope(bytes32 entryRef, uint8 role) external view returns (bytes memory envelope, uint64 kemVersion);

    /// @notice The id of `Z_TX_TAX` (ZTX-0010), from the release's taxed verifier.
    function proofSystemIdTax() external view returns (bytes32);
    /// @notice The statement the token builds for `t` at this block (ZTX-0011), after its cheap checks but the tax
    ///         configuration's; `envelopeBinding` 0 for a direct call, else the relaying envelope's.
    ///         `auditorUA` and `auditorCheck` are the call's; with the auditor's copies on, a direct call's binding is
    ///         their digest (ABS-0011).
    function taxStatement(ZetherTaxPay calldata t, bytes32 auditorUA, uint8 auditorCheck, bytes32 envelopeBinding)
        external
        view
        returns (bytes memory);
}
