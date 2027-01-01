// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {IPqzSecondAuditorTax} from "./IPqzSecondAuditor.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzTaxLib} from "./PqzTaxLib.sol";
import {PqzSecondAuditorTaxLib} from "./PqzSecondAuditorTaxLib.sol";
import {PqzPoolLayer} from "./pool/PqzPoolLayer.sol";
import {PqzPoolPayWithTaxSecondAuditor, PqzPoolTaxSecondAuditorOutput} from "./pool/PqzPoolSecondAuditorTypes.sol";
import {PqzPoolSecondAuditorTaxLib} from "./pool/PqzPoolSecondAuditorTaxLib.sol";
import {PqzPoolTaxLib} from "./pool/PqzPoolTaxLib.sol";
import {IPqzPoolTax} from "./pool/IPqzPoolTax.sol";
import {PqzPoolPayWithTax, PqzPoolTaxOutput} from "./pool/PqzPoolTypes.sol";

/// @title The taxed confidential payment's layer of the kinds 12 and 13 (spec 2026-12-22-pqz-taxed-payment.md §5, PTX-0030 to
///        PTX-0035): the bodies the generated module `R` entries call (`script/modules/add_conf_pay.py`); the payment itself is
///        `PqzTaxLib`'s, the comparison with the terms in force `ConfTaxLib`'s. Also the pool's taxed payment (spec
///        2026-12-22-pqz-pool-taxed-payment.md §7, module `O`, `add_pool_tax.py`), over `PqzPoolTaxLib`. **UNAUDITED.**
abstract contract PqzTaxLayer is PqzPoolLayer {
    /// @dev `mtxConfidentialPayWithTax(UAEnvelope, PqzPayWithTaxArgs, bytes, UASig, bytes, UASig, PqzSignedVerdict)`'s selector,
    ///      declared on the faces (`PqzTax.t.sol` reads it from the ABI): refused in the batches as the direct form is.
    bytes4 internal constant PAY_WITH_TAX_TWIN = 0x21aed76e;
    /// @dev The same of `mtxConfidentialPayWithTaxSecondAuditor` (`PqzSecondAuditorTax.t.sol` reads it from the ABI).
    bytes4 internal constant PAY_WITH_TAX_SECOND_AUDITOR_TWIN = 0xc3d68f42;
    bytes32 private constant UA_PAY_WITH_TAX_TYPEHASH = keccak256(
        "UAPqzPayWithTax(bytes32 from,PqzPayWithTaxArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzPayWithTaxArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor)"
    );

    /// @notice PTX-0033, in its order: feature 23, a live class, the block bound, the hooks of a confidential transfer and the
    ///         fee-leg seat of the tax account and the fee payee (the payee is not read, CTR-GOV-0017); the class, the account
    ///         and the terms in force; then the library's checks, the buyer's signature and the proof.
    function _mtxConfidentialPayWithTaxBody(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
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
        _requireTerms();
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = PqzTaxLib.pay(
            _env(), _named(auditorUA, auditorKeyVersion, auditorCheck), t, accHint, proof, pqzAuth, pqzVerdict
        );
        _payFees(f, f.fee - f.verifierFee);
    }

    /// @notice The enveloped form (PTX-0030): the envelope's `from` signs `UAPqzPayWithTax`, the self-call is the direct form.
    function _mtxConfidentialPayWithTaxBody(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal returns (bytes32) {
        return _payUA(
            _payData(t, auditorUA, auditorKeyVersion, auditorCheck, proof, pqzAuth, accHint, pqzVerdict),
            _libAnswer(address(PqzTaxLib), PqzTaxLib.payWords.selector),
            e,
            UA_PAY_WITH_TAX_TYPEHASH,
            auth
        );
    }

    function _payData(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private pure returns (bytes memory) {
        return abi.encodeCall(
            IPqzTaxedPayment.mtxConfidentialPayWithTax,
            (t, auditorUA, auditorKeyVersion, auditorCheck, proof, pqzAuth, accHint, pqzVerdict)
        );
    }

    /// @dev PTX-0009: every rule word of the call against the value in force (`ConfTaxLib`), `t` its first argument.
    function _requireTerms() private view {
        function(address, bytes4) internal returns (bytes memory) f = _libAnswer;
        function(address, bytes4) internal view returns (bytes memory) v;
        assembly ("memory-safe") {
            v := f // a read alone: the library's function is a view
        }
        v(address(ConfTaxLib), ConfTaxLib.requirePqzTerms.selector);
    }

    // ------------------------------------------------------------------ the taxed payment with a second auditor (SAU-0030)

    /// @notice The twin's hooks in the twin's order, the rest in `PqzSecondAuditorTaxLib`. No hook is given C: it is no party
    ///         of the money, and no rule of the token or of its regulator can forbid it (SAU-0036).
    function _mtxConfidentialPayWithTaxSecondAuditorBody(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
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
        _requireTerms();
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = PqzSecondAuditorTaxLib.paySecondAuditor(_env(), t, a, accHint, proof, pqzAuth, pqzVerdict);
        _payFees(f, f.fee - f.verifierFee);
    }

    /// @notice Its signed form (`UAPqzPayWithTaxSecondAuditor`): the library hashes the call's own calldata and builds the self-call.
    function _mtxConfidentialPayWithTaxSecondAuditorBody(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata,
        bytes calldata,
        IUARegistry.UASig calldata,
        bytes calldata,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata
    ) internal returns (bytes32) {
        return _payAnswer(
            _libAnswer(address(PqzSecondAuditorTaxLib), PqzSecondAuditorTaxLib.uaPayCall.selector), e, auth
        );
    }

    // ------------------------------------------------------------------ the pool's taxed payment (PPX-0040 to PPX-0045)

    /// @notice PPX-0042, in its order: the pool's common checks; `PqzPoolTaxLib.check` (the record, a live class with feature 23
    ///         not read, the terms in force for the record's recipient, the parties and their keys); the fee-leg seat of the tax
    ///         account and of the fee payee at every payment, then the untaxed step B's own read of the payee and of `feeB`'s
    ///         recipient (`_deferred`); the output's shape and op 17's proof or verdict; the effects, and `feeB` out of
    ///         `SHIELD_POOL` as step B pays it. No `PAUSE` read.
    function _mtxPoolPayWithTaxBody(
        PqzPoolPayWithTax calldata b,
        PqzPoolTaxOutput calldata,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        bytes memory st = _poolTaxLib(PqzPoolTaxLib.check.selector);
        (bytes32 payee, uint64 feeB) = (0, 0);
        assembly ("memory-safe") {
            payee := mload(add(st, 0x20))
            feeB := mload(add(st, 0x40)) // a `uint64` as the linked library's own encoder wrote it
        }
        _regName(b.taxAccount);
        _regName(b.feePayee);
        bool r = _deferred(payee, true, b.feeRecipient, feeB);
        st = _poolTaxLib(PqzPoolTaxLib.statement.selector);
        assembly ("memory-safe") {
            st := add(st, 0x40) // the ABI's `bytes` inside the answer: its length word follows the offset word
        }
        _keepStepAProof(b.nullifier, _poolVerify(PqzPoolTaxLib.OP, st, proof, pqzVerdict));
        _poolTaxLib(PqzPoolTaxLib.spend.selector);
        _payFee(b.nullifier, b.feeRecipient, feeB, payee, r);
    }

    /// @dev One of `mtxPoolPayWithTax`'s three calls into `PqzPoolTaxLib`.
    function _poolTaxLib(bytes4 sel) private returns (bytes memory) {
        return _libAnswer(address(PqzPoolTaxLib), sel);
    }

    function _poolTaxPsidBody() internal view returns (bytes32) {
        return PqzPoolTaxLib.psid();
    }

    function _poolPsidOf(uint8 op) internal view virtual override returns (bytes32) {
        return op == PqzPoolTaxLib.OP ? PqzPoolTaxLib.psid() : super._poolPsidOf(op);
    }

    /// @dev PPX-0044: a taxed pool payout's blob has no sender object, so `R` is read by its record; every other entry as built.
    function _transferCiphertextHashBody(bytes32 entryRef) internal view virtual override returns (bytes32) {
        bytes memory r = PqzPoolTaxLib.entryR(entryRef);
        return r.length != 0 ? keccak256(r) : super._transferCiphertextHashBody(entryRef);
    }

    function _transferEntryBody(bytes32 entryRef) internal view virtual override returns (bytes memory) {
        bytes memory r = PqzPoolTaxLib.entryR(entryRef);
        return r.length != 0 ? r : super._transferEntryBody(entryRef);
    }

    // ------------------------------------------------------------------ views

    function _proofSystemIdTaxBody() internal view returns (bytes32) {
        return PqzTaxLib.taxId();
    }

    // ------------------------------------------------------------------ the allowlist (CTR-PQZ-0021)

    function _isPqzOp(bytes4 sel) internal pure virtual override returns (bool) {
        return super._isPqzOp(sel) || sel == IPqzTaxedPayment.mtxConfidentialPayWithTax.selector
            || sel == IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector;
    }

    function _batchable(bytes4 sel) internal view virtual override returns (bool) {
        return sel != PAY_WITH_TAX_TWIN && sel != PAY_WITH_TAX_SECOND_AUDITOR_TWIN
            && sel != IPqzPoolTax.mtxPoolPayWithTax.selector
            && sel != IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector && super._batchable(sel);
    }

    /// @dev The base kind's list and the taxed payment without and with a second auditor, `ABSOLUTE`.
    function _withPayWithTax(bytes4[] memory s, uint8[] memory c, uint8[] memory a)
        internal
        pure
        returns (bytes4[] memory s1, uint8[] memory c1, uint8[] memory a1)
    {
        uint256 n = s.length;
        (s1, c1, a1) = (new bytes4[](n + 2), new uint8[](n + 2), new uint8[](n + 2));
        for (uint256 i; i < n; ++i) {
            (s1[i], c1[i], a1[i]) = (s[i], c[i], a[i]);
        }
        (s1[n], c1[n]) = (IPqzTaxedPayment.mtxConfidentialPayWithTax.selector, FEE_CLASS_ABSOLUTE);
        (s1[n + 1], c1[n + 1]) =
        (IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector, FEE_CLASS_ABSOLUTE); // SAU-0030
    }

    // ------------------------------------------------------------------ the pool's taxed payment with a second auditor C (SAU-0039)

    /// @notice In the twin's order: the pool's common checks; the library's (the record, a live class, the terms, the parties and C,
    ///         their keys); the seats of the tax account and the fee payee, then the payee's and `feeB`'s recipient's; the library's
    ///         proof and effects; `feeB`. C is checked against no hook (SAU-0036). No `PAUSE` and no feature 23 read.
    function _mtxPoolPayWithTaxSecondAuditorBody(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata,
        bytes calldata,
        IPqzToken.PqzSignedVerdict calldata
    ) internal {
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        (bytes32 payee, uint64 feeB) =
            _poolObligation(address(PqzPoolSecondAuditorTaxLib), PqzPoolSecondAuditorTaxLib.check.selector);
        _regName(b.taxAccount);
        _regName(b.feePayee);
        bool r = _deferred(payee, true, b.feeRecipient, feeB);
        _poolFinish(address(PqzPoolSecondAuditorTaxLib), PqzPoolSecondAuditorTaxLib.finish.selector);
        _payFee(b.nullifier, b.feeRecipient, feeB, payee, r);
    }
}
