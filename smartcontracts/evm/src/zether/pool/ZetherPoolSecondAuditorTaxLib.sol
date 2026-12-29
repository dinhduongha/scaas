// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ENV_ZETHER_POOL_TAX} from "../../factory/IFactoryToken.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {ConfTaxLib} from "../../regulated/ConfTaxLib.sol";
import {IZetherSecondAuditorTax} from "../IZetherSecondAuditor.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherSecondAuditorLib as A2} from "../ZetherSecondAuditorLib.sol";
import {ZetherTaxLib} from "../ZetherTaxLib.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolTax} from "./IZetherPoolTax.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorLib} from "./ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorTaxVerifier} from "./ZetherPoolSecondAuditorTaxVerifier.sol";
import {ZetherPoolSecondAuditorTypes as S} from "./ZetherPoolSecondAuditorTypes.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {ZetherPoolTaxLib} from "./ZetherPoolTaxLib.sol";
import {IZetherPoolTaxVerifier} from "./ZetherPoolTaxVerifier.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The taxed payment from the pool with a second auditor C on the payee's leg (spec 2026-12-27-second-auditor.md, SAU-0039;
///        kinds 10 and 11): its checks, statement, verification, effects and stored form, the readers.
/// @notice **UNAUDITED.** Linked external library reached by `DELEGATECALL` (CTR-ZTH-0094): the token forwards the twin's
///         `payTerms`, then `payParties`, `payChecks`, `payVerify` and `payEffects` in that order. They read
///         `mtxPoolPayWithTaxSecondAuditor`'s own arguments, a prefix of them by position, and the tail words named at each. What the
///         twin checks and C does not change is the twin's own code.
library ZetherPoolSecondAuditorTaxLib {
    // ------------------------------------------------------------------ the checks and the statement (SAU-0004, SAU-0014)

    /// @notice C's key, and C none of the payee, the tax account, the fee payee and, with a copy for it, the token's auditor.
    function payParties(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a
    ) public view {
        _parties(p, credit, a);
    }

    /// @notice `ZetherPoolTaxLib.payChecks` with C, then this entry's statement digest. Tail: the token's domain separator.
    function payChecks(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public view returns (bytes32 digest) {
        ZetherPoolTaxLib._spendChecks(p, delivery, link);
        _creditChecks(p, credit, a);
        if (p.feePayee == 0 && !ZetherPoolTaxLib._zero(abi.encode(sigma.relayFee))) revert IZetherToken.BadPayload(0);
        return _digest(ZetherPoolLib._tailWord(), p, credit, a, delivery, link);
    }

    /// @notice The call's statement digest, after its cheap checks but the tax configuration's.
    function poolPayWithTaxSecondAuditorStatement(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public view returns (bytes32 digest) {
        ZetherPoolSecondAuditorLib._open(p.chainUid, p.validUntilBlock);
        _parties(p, credit, a);
        ZetherPoolTaxLib._spendChecks(p, delivery, link);
        _creditChecks(p, credit, a);
        return _digest(ZetherPoolSecondAuditorLib._separator(), p, credit, a, delivery, link);
    }

    function _parties(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a
    ) private view {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        bytes32 ua = a.secondAuditorUA;
        A2._key(z, ChainEnvCode.registry(), ua);
        A2._notParty(ua, p.payee);
        A2._notParty(ua, p.taxAccount);
        A2._notParty(ua, p.feePayee);
        if (z.auditorMode != ZetherTypes.AuditorMode.NONE && !ZetherPoolTaxLib._isO(credit.net.cA)) {
            A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherTypes.toUA(z.auditorKey)));
        }
    }

    /// @dev The twin's step 5 on this form's credit: the token's auditor's copies are every leg's `cA` and the other legs' `dA`, all
    ///      or none as `auditorMode` asks (`PoolAuditorCopy`); no party the token's auditor; `dW`, `cCpW` and the points C's copy
    ///      stands on, `dA_0` and `cA2_0`, not `O` (`BadCredit`); without a fee leg its credit all zero.
    function _creditChecks(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a
    ) private view {
        bool fee = p.feePayee != 0;
        uint256 all = fee ? 5 : 3;
        uint256 n = _there(credit.net.cA) + _there(credit.tax.cA) + _there(credit.tax.dA);
        if (fee) n += _there(credit.relayFee.cA) + _there(credit.relayFee.dA);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherTypes.AuditorMode m = z.auditorMode;
        if (m == ZetherTypes.AuditorMode.FULL
                ? n != all
                : m == ZetherTypes.AuditorMode.NONE ? n != 0 : n != 0 && n != all) revert IZetherPool.PoolAuditorCopy();
        if (m != ZetherTypes.AuditorMode.NONE) {
            bytes32 aud = ZetherTypes.UA.unwrap(ZetherTypes.toUA(z.auditorKey));
            if (p.payee == aud || p.taxAccount == aud || p.feePayee == aud) revert IZetherToken.AuditorKeyAsParty();
        }
        if (_there(credit.dW) + _there(credit.cCpW) + _there(credit.net.dA) + _there(a.cA2) != 4) {
            revert IZetherPool.BadCredit();
        }
        if (!fee && !ZetherPoolTaxLib._zero(abi.encode(credit.relayFee))) revert IZetherToken.BadPayload(0);
        if (a.splitMemo.length != ZetherPoolTaxLib.SPLIT_MEMO_BYTES) {
            revert IZetherToken.BadPayload(a.splitMemo.length);
        }
    }

    function _there(IZetherToken.G1 calldata x) private pure returns (uint256) {
        return ZetherPoolTaxLib._isO(x) ? 0 : 1;
    }

    /// @dev SAU-0033's digest over the twin's fields, then `secondAuditorUA`.
    function _digest(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) private view returns (bytes32) {
        return ZetherPoolSecondAuditorTaxVerifier.payWithTaxDigest(
            separator,
            abi.decode(abi.encode(p, a.secondAuditorUA), (S.ZetherPoolPayWithTaxSecondAuditor)),
            ZetherPoolTaxLib._envHash(p, a.envelopePayee, a.envelopeTax),
            _credit(credit, a.cA2),
            keccak256(a.splitMemo),
            ZetherPoolLib._deliveryHash(delivery),
            ZetherPoolLib._auditorLinkHash(link, ZetherPoolStore.$().auditorLink)
        );
    }

    /// @dev The twin's credit with `cA2` after the net leg's `dA`: the struct's order.
    function _credit(ZetherPoolTypes.ZetherPoolTaxCredit calldata c, IZetherToken.G1 calldata cA2)
        private
        pure
        returns (S.ZetherPoolTaxCreditSecondAuditor memory)
    {
        return abi.decode(
            bytes.concat(
                abi.encode(c.dW, c.cCpW, c.net.c, c.net.cA, c.net.dA, cA2, c.net.v), abi.encode(c.tax, c.relayFee)
            ),
            (S.ZetherPoolTaxCreditSecondAuditor)
        );
    }

    /// @dev The twin's link with `a7` after `a5`: the struct's order.
    function _sigma(ZetherPoolTypes.ZetherPoolTaxSigma calldata s, IZetherToken.G1 calldata a7)
        private
        pure
        returns (S.ZetherPoolTaxSigmaSecondAuditor memory)
    {
        return abi.decode(
            bytes.concat(abi.encode(s.a1, s.a5, a7, s.net, s.tax, s.relayFee), abi.encode(s.zS, s.zR0, s.zR1, s.pok)),
            (S.ZetherPoolTaxSigmaSecondAuditor)
        );
    }

    // ------------------------------------------------------------------ the verification

    /// @notice The twin's step 7 for this entry's digest, the taxed link C's (`BadTaxSigma`). Tail: that digest, from `payChecks`.
    function payVerify(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        ZetherPoolTypes.ZetherPoolDelivery calldata,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) public view {
        ZetherPoolTaxLib._verifyNote(p, credit.cCpW, link, proof);
        bool on = ZetherPoolStore.$().auditorLink;
        if (on) ZetherPoolTaxLib._verifyLink(link);
        ZetherPoolLib.Bases memory b = ZetherPoolTaxLib._bases(on ? 1 : 0);
        _verifyCredit(p, credit, a, sigma, rangeProofs, b);
        bytes32 ph = keccak256(proof);
        ZetherPoolTaxLib._verifyPok(2, ph, b, credit.cCpW, sigma.pok);
        if (on) ZetherPoolTaxLib._verifyPok(3, ph, ZetherPoolTaxLib._bases(0), link.cCp, link.pok);
    }

    /// @dev The inner-product verifier is the one the token's own taxed pool verifier was built over.
    function _verifyCredit(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        ZetherPoolLib.Bases memory b
    ) private view {
        IZetherToken.G1 memory yC = abi.decode(
            A2._key(ZetherLib.$(), ChainEnvCode.registry(), a.secondAuditorUA), (IZetherToken.G1)
        );
        if (!ZetherPoolSecondAuditorTaxVerifier.verifyTaxLink(
                IZetherPoolTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL_TAX)).innerProduct(),
                ZetherPoolTaxLib._taxStatement(p, credit, b),
                yC,
                a.secondAuditorUA,
                _credit(credit, a.cA2),
                _sigma(sigma, a.a7),
                rangeProofs
            )) {
            revert IZetherPoolTax.BadTaxSigma();
        }
    }

    // ------------------------------------------------------------------ the effects (SAU-0038, SAU-0039)

    /// @notice The twin's effects with nullifier kind 6, this form's credit and tax records and C's record words.
    function payEffects(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata,
        bytes calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public {
        uint32 changeIndex = _spend(p, delivery, link);
        _credits(p, credit, a.cA2);
        _taxRecord(p, credit, a);
        A2._name(
            p.nullifier,
            a.secondAuditorUA,
            !ZetherPoolTaxLib._isO(credit.net.cA),
            true,
            p.feePayee != 0 ? 3 : 2,
            A2.FORM_POOL_TAXED
        );
        ZetherPoolTaxLib._paid(p, changeIndex);
    }

    function _spend(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) private returns (uint32 changeIndex) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        changeIndex = uint32(l.nextIndex);
        l.nullifiers[p.nullifier] =
            ZetherPoolTypes.SPEND_PAY_WITH_TAX_SECOND_AUDITOR | (uint256(changeIndex) << 8) | (uint256(p.fee) << 104);
        l.withdrawMemos[p.nullifier] = p.wMemo;
        l.spends[l.spendCount++] = p.nullifier;
        ZetherPoolLib._insert(p.changeLeaf);
        ZetherPoolLib._storeDelivery(changeIndex, delivery);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (l.auditorLink) {
            l.auditorLinks[p.nullifier] =
                ZetherPoolStore.AuditorLink(SSTORE2.write(abi.encode(link.cA, link.dA, link.cCp)), z.auditorEpoch);
        }
        z.totalShielded -= p.fee;
    }

    /// @dev Leg 0 as `Y ‖ c ‖ dW ‖ cA ‖ dA ‖ cA2` (768 B), the others the twin's 640 B.
    function _credits(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherToken.G1 calldata cA2
    ) private {
        bytes memory dW = abi.encode(credit.dW);
        bytes memory r = bytes.concat(
            ZetherPoolTaxLib._creditLeg(p.payee, credit.net, dW, p.nullifier),
            abi.encode(cA2),
            ZetherPoolTaxLib._creditLeg(p.taxAccount, credit.tax, dW, p.nullifier)
        );
        if (p.feePayee != 0) {
            r = bytes.concat(r, ZetherPoolTaxLib._creditLeg(p.feePayee, credit.relayFee, dW, p.nullifier));
        }
        ZetherPoolStore.$().poolTaxCreditsSecondAuditor[p.nullifier] =
            ZetherPoolStore.TaxCredit(SSTORE2.write(r), ZetherLib.$().auditorEpoch);
    }

    function _taxRecord(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a
    ) private {
        ZetherPoolStore.TaxRecord storage o = ZetherPoolStore.$().poolTaxRecordsSecondAuditor[p.nullifier];
        uint8 f = p.feePayee != 0 ? ZetherTaxLib.FLAG_FEE_LEG : 0;
        if (!ZetherPoolTaxLib._isO(credit.net.cA)) f |= ZetherTaxLib.FLAG_AUDITOR;
        bytes memory d;
        if (a.envelopePayee.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_PAYEE;
            d = bytes.concat(a.envelopePayee, bytes8(p.kemVersionPayee));
        }
        if (a.envelopeTax.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_TAX;
            d = bytes.concat(d, a.envelopeTax, bytes8(p.kemVersionTax));
        }
        (o.taxClass, o.flags, o.envelopes) = (p.taxClass, f, d.length == 0 ? address(0) : SSTORE2.write(d));
        (o.payee, o.taxAccount, o.feePayee) = (p.payee, p.taxAccount, p.feePayee);
        (o.payId, o.splitMemo) = (p.payId, bytes24(a.splitMemo));
        (o.termsVersion, o.minAmtVersion, o.feeFloorsVersion) = ConfTaxLib.versionsNow(p.taxClass, p.feePayee != 0);
    }

    // ------------------------------------------------------------------ the readers (SAU-0039)

    /// @notice As `ZetherPoolTaxLib.poolTaxed`; `auditorKey` empty without the token's auditor's copies.
    function poolTaxedSecondAuditor(bytes32 nf) public view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory r) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        r = ZetherPoolTaxLib._taxed(l.poolTaxRecordsSecondAuditor[nf], l.poolTaxCreditsSecondAuditor[nf]);
        if (!r.tax.auditorOn) r.auditorKey = "";
    }

    function poolTaxedSecondAuditorSpends(uint32 from, uint32 n)
        public
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory spends, uint64 spendCount)
    {
        if (n > ZetherPoolLib.MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        spendCount = l.spendCount;
        uint256 m = from >= spendCount ? 0 : spendCount - from < n ? spendCount - from : n;
        spends = new ZetherPoolTypes.ZetherPoolTaxedSpend[](m);
        for (uint256 i; i < m; ++i) {
            spends[i] = poolTaxedSecondAuditor(l.spends[from + i]);
        }
    }
}
