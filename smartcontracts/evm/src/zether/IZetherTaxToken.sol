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

    /// @notice A present envelope that is not 1,680 bytes long; `role` 0 the payee's, 1 the tax account's.
    error PayEnvelopeLength(uint8 role, uint256 length);
    /// @notice An envelope on a payment whose `payId` is 0.
    error PayEnvelopeWithoutPayId();
    /// @notice `ua` has no `zether-pool` payment KEM record of `version` in the registry.
    error PayEnvelopeNoKey(bytes32 ua, uint64 version);

    /// @notice The id of `Z_TX_TAX` (ZTX-0010), from the release's taxed verifier.
    function proofSystemIdTax() external view returns (bytes32);
    /// @notice The statement the token builds for `t` at this block (ZTX-0011), after its cheap checks but the tax
    ///         configuration's; `envelopeBinding` 0 for a direct call, else the relaying envelope's.
    function taxStatement(ZetherTaxPay calldata t, bytes32 envelopeBinding) external view returns (bytes memory);
}
