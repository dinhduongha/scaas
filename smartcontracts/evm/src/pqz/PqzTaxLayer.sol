// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzTaxLib} from "./PqzTaxLib.sol";
import {PqzPoolLayer} from "./pool/PqzPoolLayer.sol";

/// @title The taxed confidential payment's layer of the kinds 12 and 13 (spec 2026-12-22-pqz-taxed-payment.md §5, PTX-0030 to
///        PTX-0035): the bodies the generated module `R` entries call (`script/modules/add_conf_pay.py`); the payment itself is
///        `PqzTaxLib`'s, the comparison with the terms in force `ConfTaxLib`'s. **UNAUDITED.**
abstract contract PqzTaxLayer is PqzPoolLayer {
    /// @dev `mtxConfidentialPayWithTax(UAEnvelope, PqzPayWithTaxArgs, bytes, UASig, bytes, UASig, PqzSignedVerdict)`'s selector,
    ///      declared on the faces (`PqzTax.t.sol` reads it from the ABI): refused in the batches as the direct form is.
    bytes4 internal constant PAY_WITH_TAX_TWIN = 0xd512fa6b;
    bytes32 private constant UA_PAY_WITH_TAX_TYPEHASH = keccak256(
        "UAPqzPayWithTax(bytes32 from,PqzPayWithTaxArgs args,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzPayWithTaxArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor)"
    );

    /// @notice PTX-0033, in its order: feature 23, a live class, the block bound, the hooks of a confidential transfer and the
    ///         fee-leg seat of the tax account and the fee payee (the payee is not read, CTR-GOV-0017); the class, the account
    ///         and the terms in force; then the library's checks, the buyer's signature and the proof.
    function _mtxConfidentialPayWithTaxBody(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32 r) {
        GovernanceLib.requireFeature(GovernanceBits.TAX);
        ConfTaxLib.requireLive(t.taxClass);
        if (block.number > t.validUntilBlock) revert IPqzToken.Expired(t.validUntilBlock);
        _regSender(t.fromUA);
        if (t.shieldIn != 0) _regPayer();
        _regName(t.beneficiaryUA);
        _regName(PqzCore.verifierPayee());
        _regName(t.taxAccount);
        _regName(t.feePayee);
        _requireTerms(t);
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = PqzTaxLib.pay(_env(), t, accHint, proof, pqzAuth, pqzVerdict);
        _payFees(f, f.fee - f.verifierFee);
    }

    /// @notice The enveloped form (PTX-0030): the envelope's `from` signs `UAPqzPayWithTax`, the self-call is the direct form.
    function _mtxConfidentialPayWithTaxBody(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32) {
        bytes memory words = abi.encode(PqzTaxLib.hashArgs(t), keccak256(proof), keccak256(accHint));
        bytes memory data = _payData(t, proof, pqzAuth, accHint, pqzVerdict);
        return _ref(_namedCallUA(UA_PAY_WITH_TAX_TYPEHASH, e, words, data, auth));
    }

    function _payData(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private pure returns (bytes memory) {
        return abi.encodeCall(IPqzTaxedPayment.mtxConfidentialPayWithTax, (t, proof, pqzAuth, accHint, pqzVerdict));
    }

    /// @dev PTX-0009: every rule word of the call against the value in force.
    function _requireTerms(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private view {
        ConfTaxLib.PaymentTerms memory p;
        (p.taxClass, p.payee, p.taxAccount) = (t.taxClass, t.payee, t.taxAccount);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap);
        (p.minAmt, p.feeLeg, p.feeRateLo, p.feeFloor) = (t.minAmt, t.feePayee != 0, t.feeRateLo, t.feeFloor);
        ConfTaxLib.requireTerms(p);
    }

    // ------------------------------------------------------------------ views

    function _taxStatementBody(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t, bytes32 binding)
        internal
        view
        returns (bytes memory)
    {
        _requireTerms(t);
        return PqzTaxLib.statement(_envOf(binding), t);
    }

    function _proofSystemIdTaxBody() internal view returns (bytes32) {
        return PqzTaxLib.taxId();
    }

    function _taxedBlobBody(address blob) internal view returns (IPqzTaxedPayment.TaxedBlobView memory) {
        return PqzTaxLib.blobRecord(blob);
    }

    function _taxedEntryBody(bytes32 entryRef) internal view returns (address, IPqzTaxedPayment.TaxedBlobView memory) {
        return PqzTaxLib.entryRecord(entryRef);
    }

    function _taxedFeeOfBody(bytes32 entryRef) internal view returns (bool, uint64, uint64) {
        PqzCore.TaxedFee storage f = PqzCore.$().taxedFees[entryRef];
        return (f.stored, f.fee, f.verifierFee);
    }

    // ------------------------------------------------------------------ the allowlist (CTR-PQZ-0021)

    function _isPqzOp(bytes4 sel) internal pure virtual override returns (bool) {
        return super._isPqzOp(sel) || sel == IPqzTaxedPayment.mtxConfidentialPayWithTax.selector;
    }

    function _batchable(bytes4 sel) internal view virtual override returns (bool) {
        return sel != PAY_WITH_TAX_TWIN && super._batchable(sel);
    }

    /// @dev The base kind's list and the taxed payment, `ABSOLUTE`.
    function _withPayWithTax(bytes4[] memory s, uint8[] memory c, uint8[] memory a)
        internal
        pure
        returns (bytes4[] memory s1, uint8[] memory c1, uint8[] memory a1)
    {
        uint256 n = s.length;
        (s1, c1, a1) = (new bytes4[](n + 1), new uint8[](n + 1), new uint8[](n + 1));
        for (uint256 i; i < n; ++i) {
            (s1[i], c1[i], a1[i]) = (s[i], c[i], a[i]);
        }
        (s1[n], c1[n]) = (IPqzTaxedPayment.mtxConfidentialPayWithTax.selector, FEE_CLASS_ABSOLUTE);
    }
}
