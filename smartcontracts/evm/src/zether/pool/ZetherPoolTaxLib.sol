// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ENV_ZETHER_POOL_TAX} from "../../factory/IFactoryToken.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {GovernanceBits} from "../../governance/GovernanceBits.sol";
import {GovernanceLib} from "../../governance/GovernanceLib.sol";
import {IGovernance} from "../../governance/IGovernance.sol";
import {ConfTaxLib} from "../../regulated/ConfTaxLib.sol";
import {IRegulatedToken, IConfidentialTax} from "../../regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherTaxLib} from "../ZetherTaxLib.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolTax} from "./IZetherPoolTax.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {IZetherPoolTaxVerifier} from "./ZetherPoolTaxVerifier.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The taxed payment from the anonymity pool (spec 2026-12-22-zether-pool-taxed-payment.md §4; kinds 10 and 11): the
///        entry's checks, context, verification and effects, and its two views.
/// @notice **UNAUDITED.** Linked external library beside `ZetherPoolSpendLib`, reached by `DELEGATECALL` (CTR-ZTH-0094): `payTerms`,
///         `payChecks`, `payVerify` and `payEffects` are forwarded by the token in that order. They read
///         `mtxPoolPayWithTax`'s own arguments, a prefix of them by position (an argument a step does not read is declared as
///         its head word), and the two that say so a tail word the token appends. No condition on gas, on a block limit or on
///         a width (ZPX-0014).
library ZetherPoolTaxLib {
    uint256 private constant R = ZetherPoolTypes.R;
    /// @dev ZPX-0009: `be8(N) ‖ be8(T) ‖ be8(F)` under the payer's mask.
    uint256 internal constant SPLIT_MEMO_BYTES = 24;

    bytes32 internal constant TH_PAY = keccak256(
        "ZetherPoolPayWithTax(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass)"
    );
    bytes32 internal constant TH_CTX = keccak256(
        "ZetherPoolPayWithTaxCtx(ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolPayWithTax(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass)"
    );

    /// @dev The context's members beside `p`, in the struct's order, each computed here (ZPX-0003).
    struct CtxHashes {
        bytes32 env;
        bytes32 credit;
        bytes32 memo;
        bytes32 delivery;
        bytes32 link;
    }

    // ------------------------------------------------------------------ the terms and the parties (ZPX-0011, steps 1 to 3)

    /// @notice Step 1 after the pool's common checks and `PAUSE`: feature 23, a live class. Step 2: the class the payer names
    ///         live, the terms the words in force, the tax account state's for the payee, the fee words the floors in force with a
    ///         fee leg and 0 without one. Step 3: every party a registered Zether UA, pairwise distinct; the token checks the
    ///         relayer after.
    function payTerms(ZetherPoolTypes.ZetherPoolPayWithTax calldata p) public view {
        if (GovernanceLib.$().features & (uint256(1) << GovernanceBits.TAX) == 0) {
            revert IGovernance.FeatureNotSet(GovernanceBits.TAX);
        }
        if (ConfTaxLib.liveCount() == 0) revert IConfidentialTax.ConfTaxNotConfigured();
        _terms(p);
        address registry = ChainEnvCode.registry();
        _registered(registry, p.payee);
        _registered(registry, p.taxAccount);
        if (p.payee == p.taxAccount) revert IRegulatedToken.TaxRecipientIsPayee();
        if (p.feePayee == 0) return;
        _registered(registry, p.feePayee);
        if (p.feePayee == p.payee || p.feePayee == p.taxAccount) {
            revert IZetherToken.DuplicateRecipient(ZetherTypes.UA.wrap(p.feePayee));
        }
    }

    function _terms(ZetherPoolTypes.ZetherPoolPayWithTax calldata p) private view {
        IConfidentialTax.ConfTaxClass memory k = ConfTaxLib.class_(p.taxClass);
        if (k.retiresAt != 0 && block.timestamp >= k.retiresAt) {
            revert IConfidentialTax.ConfTaxClassRetired(p.taxClass);
        }
        (uint64 minAmt,,) = ConfTaxLib.minAmt();
        IConfidentialTax.TaxTerms memory w = k.terms;
        if (
            p.taxRateLo != w.taxRateLo || p.taxFloor != w.taxFloor || p.taxRateHi != w.taxRateHi || p.taxCap != w.taxCap
                || p.minAmt != minAmt
        ) revert IConfidentialTax.TaxTermsMismatch();
        bytes32 expected = ConfTaxLib.accountOf(p.payee);
        if (p.taxAccount != expected) revert IConfidentialTax.TaxAccountMismatch(expected, p.taxAccount);
        if (p.feePayee == 0) {
            if (p.feeRateLo != 0 || p.feeFloor != 0) revert IZetherToken.BadPayload(0);
            return;
        }
        (uint32 feeRateLo, uint64 feeFloor,,,) = ConfTaxLib.feeFloors();
        if (p.feeRateLo != feeRateLo || p.feeFloor != feeFloor) revert IConfidentialTax.FeeFloorMismatch();
    }

    function _registered(address registry, bytes32 ua) private view {
        if (!ZetherLib.registeredOn(registry, ZetherTypes.UA.wrap(ua))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(ua));
        }
    }

    // ------------------------------------------------------------------ the spend, the credit, the payload (steps 4 and 5)

    /// @notice Steps 4 and 5 in order, every read before the verify, then the statement digest (ZPX-0003), which refuses
    ///         nothing. Tail: the token's domain separator.
    function payChecks(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        uint256,
        bytes calldata envelopePayee,
        bytes calldata envelopeTax,
        bytes memory splitMemo,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public view returns (bytes32 digest) {
        _spendChecks(p, delivery, link);
        _creditChecks(p, credit, sigma);
        if (splitMemo.length != SPLIT_MEMO_BYTES) revert IZetherToken.BadPayload(splitMemo.length);
        CtxHashes memory h;
        h.env = _envHash(p, envelopePayee, envelopeTax);
        h.credit = keccak256(abi.encode(credit));
        h.memo = keccak256(splitMemo);
        h.delivery = ZetherPoolLib._deliveryHash(delivery);
        h.link = ZetherPoolLib._auditorLinkHash(link, ZetherPoolStore.$().auditorLink);
        return _digest(ZetherPoolLib._tailWord(), p, h);
    }

    /// @dev Step 4, the hidden withdraw's checks (ZAP-0062 (3) to (6)) by the same names.
    function _spendChecks(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) internal view {
        if (uint256(p.nullifier) >= R || uint256(p.changeLeaf) >= R || uint256(p.wMemo) >= R) {
            revert IZetherPool.NotAField();
        }
        if (p.nullifier == 0) revert IZetherPool.NullifierZero(); // PFS-0007
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (l.nextIndex >> ZetherPoolLib.DEPTH != 0) revert IZetherPool.TreeFull();
        if (!ZetherPoolLib._rootKnown(p.root)) revert IZetherPool.UnknownRoot();
        _checkAspRoot(l, p.aspRoot);
        if (l.nullifiers[p.nullifier] != 0) revert IZetherPool.NullifierSpent();
        bool creator = l.ragequitMode == ZetherPoolLib.RAGEQUIT_CREATOR;
        if (!creator && !ZetherPoolLib._deliveryEmpty(delivery)) revert IZetherPool.DeliveryForbidden();
        ZetherPoolLib._checkDelivery(delivery, creator);
        bool on = l.auditorLink;
        if (_zero(abi.encode(link)) == on) {
            if (on) revert IZetherPool.AuditorLinkRequired();
            revert IZetherPool.AuditorLinkForbidden();
        }
    }

    function _checkAspRoot(ZetherPoolStore.Layout storage l, bytes32 aspRoot) private view {
        uint8 m = l.associationMode;
        if (m == 0) {
            if (aspRoot != 0) revert IZetherPool.AspRootForbidden();
        } else if (m == ZetherPoolLib.CHAIN_DERIVED
                ? !ZetherPoolLib._inWindow(l.assocRoots, l.assocWindow, aspRoot)
                : !ZetherPoolLib._inWindow(l.aspRoots, l.aspSeq, aspRoot)) {
            revert IZetherPool.UnknownAspRoot();
        }
    }

    /// @dev Step 5 before the payload: every leg's copy or none, as `auditorMode` asks; no party the token's auditor, with the
    ///      copies or without them; `dW`, `cCpW` not `O`; without a fee leg its credit and its part of the link all zero.
    function _creditChecks(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma
    ) private view {
        bool fee = p.feePayee != 0;
        uint256 legs = fee ? 3 : 2;
        uint256 n = _copy(credit.net) + _copy(credit.tax) + (fee ? _copy(credit.relayFee) : 0);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherTypes.AuditorMode m = z.auditorMode;
        if (m == ZetherTypes.AuditorMode.FULL
                ? n != 2 * legs
                : m == ZetherTypes.AuditorMode.NONE ? n != 0 : n != 0 && n != 2 * legs) revert IZetherPool.PoolAuditorCopy();
        if (m != ZetherTypes.AuditorMode.NONE) {
            bytes32 a = ZetherTypes.UA.unwrap(ZetherTypes.toUA(z.auditorKey));
            if (p.payee == a || p.taxAccount == a || p.feePayee == a) revert IZetherToken.AuditorKeyAsParty();
        }
        if (_isO(credit.dW) || _isO(credit.cCpW)) revert IZetherPool.BadCredit();
        if (!fee && !(_zero(abi.encode(credit.relayFee)) && _zero(abi.encode(sigma.relayFee)))) {
            revert IZetherToken.BadPayload(0);
        }
    }

    /// @dev Of a leg's `cA` and `dA`, the number that is not `O`.
    function _copy(ZetherPoolTypes.ZetherPoolTaxCreditLeg calldata c) private pure returns (uint256) {
        return (_isO(c.cA) ? 0 : 1) + (_isO(c.dA) ? 0 : 1);
    }

    function _isO(IZetherToken.G1 calldata a) internal pure returns (bool) {
        return a.x0 | a.x1 | a.y0 | a.y1 == 0;
    }

    function _zero(bytes memory b) internal pure returns (bool) {
        return ZetherLib._isO(b);
    }

    /// @dev Block word 11, part 1's: each present envelope checked and hashed with its version, from its bytes.
    function _envHash(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        bytes calldata envelopePayee,
        bytes calldata envelopeTax
    ) internal view returns (bytes32) {
        ZetherLib.Ctx memory c;
        c.registry = ChainEnvCode.registry();
        bytes memory e0 =
            ZetherTaxLib._envelope(c, 0, ZetherTypes.UA.wrap(p.payee), p.payId, envelopePayee, p.kemVersionPayee);
        bytes memory e1 =
            ZetherTaxLib._envelope(c, 1, ZetherTypes.UA.wrap(p.taxAccount), p.payId, envelopeTax, p.kemVersionTax);
        uint8 n = (e0.length != 0 ? 1 : 0) + (e1.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(bytes.concat(bytes1(n), e0, e1));
    }

    function _digest(bytes32 separator, ZetherPoolTypes.ZetherPoolPayWithTax calldata p, CtxHashes memory h)
        internal
        pure
        returns (bytes32)
    {
        return MessageHashUtils.toTypedDataHash(
            separator, keccak256(abi.encode(TH_CTX, keccak256(abi.encode(TH_PAY, p)), h))
        );
    }

    // ------------------------------------------------------------------ the verification (step 7)

    /// @notice The note's proof under the token's hidden-withdraw key (`BadProof`, `PrecompileMissing`); the auditor link
    ///         (`BadAuditorLink`); the taxed link with the range proofs (`BadTaxSigma`); the opening proofs of `cCpW` (role 2) and
    ///         of the link's commitment (role 3) (`BadOpeningPok`); all for this entry's digest. Tail: that digest, from
    ///         `payChecks`.
    function payVerify(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        uint256,
        uint256,
        uint256,
        uint256,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) public view {
        _verifyNote(p, credit.cCpW, link, proof);
        if (ZetherPoolStore.$().auditorLink) _verifyLink(link);
        _verifyCredit(p, credit, sigma, rangeProofs, link, proof);
    }

    /// @dev ZPX-0002: the hidden withdraw's circuit, public inputs and commitments, `ctx` this entry's.
    function _verifyNote(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        IZetherToken.G1 calldata cCpW,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) internal view {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bool assoc = l.associationMode != 0;
        uint256[] memory x = new uint256[](assoc ? 8 : 7);
        (x[0], x[1], x[2], x[3]) = (uint256(p.root), uint256(p.nullifier), uint256(p.changeLeaf), uint256(p.wMemo));
        (x[4], x[5], x[6]) = (p.fee, ZetherPoolLib._ctx(ZetherPoolLib._tailWord()), l.poolId);
        if (assoc) x[7] = uint256(p.aspRoot);
        IZetherToken.G1[] memory c = new IZetherToken.G1[](l.auditorLink ? 2 : 1);
        c[0] = cCpW;
        if (l.auditorLink) c[1] = link.cCp;
        ZetherPoolLib._set().verify(ZetherPoolLib._withdrawId(true), x, c, proof);
    }

    function _bases(uint256 back) internal view returns (ZetherPoolLib.Bases memory) {
        return ZetherPoolLib._keyBases(ZetherPoolLib._set(), ZetherPoolLib._withdrawId(true), back);
    }

    function _verifyLink(ZetherPoolTypes.ZetherPoolAuditorLink calldata link) internal view {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherPoolTypes.ZetherPoolAuditorLink memory m = link;
        IZetherToken.G1 memory yA = abi.decode(z.auditorKey, (IZetherToken.G1));
        ZetherPoolLib._verifyAuditorLink(
            ZetherPoolLib._dom(), ZetherPoolLib._tailWord(), yA, z.auditorEpoch, _bases(0), m
        );
    }

    /// @dev The taxed link with the range proofs, then the opening proofs, over the bases of `cCpW`'s own column: the last but one
    ///      with the auditor link, whose commitment is the last.
    function _verifyCredit(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) private view {
        bool on = ZetherPoolStore.$().auditorLink;
        ZetherPoolLib.Bases memory b = _bases(on ? 1 : 0);
        if (!IZetherPoolTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL_TAX))
                .verifyTaxLink(_taxStatement(p, credit, b), credit, sigma, rangeProofs)) {
            revert IZetherPoolTax.BadTaxSigma();
        }
        bytes32 ph = keccak256(proof);
        _verifyPok(2, ph, b, credit.cCpW, sigma.pok);
        if (on) _verifyPok(3, ph, _bases(0), link.cCp, link.pok);
    }

    /// @dev The link's statement: the parties' keys from the registry, never calldata; the auditor's key exactly when the credit
    ///      carries the copies, its epoch always.
    function _taxStatement(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolLib.Bases memory b
    ) internal view returns (IZetherPoolTaxVerifier.TaxLinkStatement memory s) {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        (s.chainUid, s.chainId, s.token) = (ChainEnvCode.chainUid(), block.chainid, address(this));
        s.digest = ZetherPoolLib._tailWord();
        (s.payee, s.taxAccount, s.feePayee) = (p.payee, p.taxAccount, p.feePayee);
        (s.yPayee, s.yTax) = (_key(p.payee), _key(p.taxAccount));
        if (p.feePayee != 0) s.yFee = _key(p.feePayee);
        if (!_isO(credit.net.cA)) s.yA = abi.decode(z.auditorKey, (IZetherToken.G1));
        s.keyEpoch = z.auditorEpoch;
        (s.b1, s.b2, s.b3) = (b.b1, b.b2, b.b3);
        (s.taxRateLo, s.taxFloor, s.taxRateHi, s.taxCap) = (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap);
        (s.minAmt, s.feeRateLo, s.feeFloor) = (p.minAmt, p.feeRateLo, p.feeFloor);
    }

    function _key(bytes32 ua) internal view returns (IZetherToken.G1 memory) {
        return abi.decode(IUARegistry(ChainEnvCode.registry()).keyOf(ua), (IZetherToken.G1));
    }

    function _verifyPok(
        uint8 role,
        bytes32 proofHash,
        ZetherPoolLib.Bases memory b,
        IZetherToken.G1 calldata cCp,
        ZetherPoolTypes.ZetherPoolOpeningPok calldata pok
    ) internal view {
        (IZetherToken.G1 memory c, ZetherPoolTypes.ZetherPoolOpeningPok memory k) = (cCp, pok);
        ZetherPoolLib._verifyOpeningPok(ZetherPoolLib._dom(), ZetherPoolLib._tailWord(), role, proofHash, b, c, k);
    }

    // ------------------------------------------------------------------ the effects (ZPX-0012)

    /// @notice The note side as the hidden withdraw's with kind 4; the credit of each leg with the record of them all; the tax
    ///         record with the envelopes; the auditor link's record; `totalShielded` lowered by the public fee, which the token
    ///         pays after. The credits move no unit.
    function payEffects(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata,
        uint256,
        bytes calldata envelopePayee,
        bytes calldata envelopeTax,
        bytes memory splitMemo,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public {
        uint32 changeIndex = _spend(p, delivery, link);
        _credits(p, credit);
        _taxRecord(p, credit, envelopePayee, envelopeTax, splitMemo);
        _paid(p, changeIndex);
    }

    function _paid(ZetherPoolTypes.ZetherPoolPayWithTax calldata p, uint32 changeIndex) internal {
        emit IZetherPoolTax.PoolPaidWithTax(
            p.nullifier, p.payee, p.taxAccount, p.feePayee, p.relayer, p.fee, changeIndex, p.payId, p.taxClass
        );
    }

    function _spend(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) private returns (uint32 changeIndex) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        changeIndex = uint32(l.nextIndex);
        l.nullifiers[p.nullifier] =
            ZetherPoolTypes.SPEND_PAY_WITH_TAX | (uint256(changeIndex) << 8) | (uint256(p.fee) << 104);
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

    function _credits(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit
    ) private {
        bytes memory dW = abi.encode(credit.dW);
        bytes memory r = bytes.concat(
            _creditLeg(p.payee, credit.net, dW, p.nullifier), _creditLeg(p.taxAccount, credit.tax, dW, p.nullifier)
        );
        if (p.feePayee != 0) r = bytes.concat(r, _creditLeg(p.feePayee, credit.relayFee, dW, p.nullifier));
        ZetherPoolStore.$().poolTaxCredits[p.nullifier] =
            ZetherPoolStore.TaxCredit(SSTORE2.write(r), ZetherLib.$().auditorEpoch);
    }

    /// @dev One credit: `pending += (c, dW)`, indexed by the nullifier `nf` (PFS-0007); returns the leg's part of the record.
    function _creditLeg(bytes32 ua, ZetherPoolTypes.ZetherPoolTaxCreditLeg calldata c, bytes memory dW, bytes32 nf)
        internal
        returns (bytes memory)
    {
        ZetherLib._creditRef(ZetherLib.$(), ZetherTypes.UA.wrap(ua), abi.encode(c.c), dW, nf);
        return bytes.concat(abi.encode(_key(ua), c.c), dW, abi.encode(c.cA, c.dA));
    }

    function _taxRecord(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        bytes calldata envelopePayee,
        bytes calldata envelopeTax,
        bytes memory splitMemo
    ) private {
        ZetherPoolStore.TaxRecord storage o = ZetherPoolStore.$().poolTaxRecords[p.nullifier];
        uint8 f = p.feePayee != 0 ? ZetherTaxLib.FLAG_FEE_LEG : 0;
        if (!_isO(credit.net.cA)) f |= ZetherTaxLib.FLAG_AUDITOR;
        bytes memory d;
        if (envelopePayee.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_PAYEE;
            d = bytes.concat(envelopePayee, bytes8(p.kemVersionPayee));
        }
        if (envelopeTax.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_TAX;
            d = bytes.concat(d, envelopeTax, bytes8(p.kemVersionTax));
        }
        (o.taxClass, o.flags, o.envelopes) = (p.taxClass, f, d.length == 0 ? address(0) : SSTORE2.write(d));
        (o.payee, o.taxAccount, o.feePayee) = (p.payee, p.taxAccount, p.feePayee);
        (o.payId, o.splitMemo) = (p.payId, bytes24(splitMemo));
        (o.termsVersion, o.minAmtVersion, o.feeFloorsVersion) = ConfTaxLib.versionsNow(p.taxClass, p.feePayee != 0);
    }

    // ------------------------------------------------------------------ the views (ZPX-0012)

    function poolTaxedSpends(uint32 from, uint32 n)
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
            spends[i] = poolTaxed(l.spends[from + i]);
        }
    }

    function poolTaxed(bytes32 nf) public view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return _taxed(l.poolTaxRecords[nf], l.poolTaxCredits[nf]);
    }

    function _taxed(ZetherPoolStore.TaxRecord storage o, ZetherPoolStore.TaxCredit storage c)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory r)
    {
        if (o.taxClass == 0) return r;
        (r.creditRecord, r.keyEpoch) = (SSTORE2.read(c.pointer), c.keyEpoch);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        r.auditorKey = r.keyEpoch == z.auditorEpoch ? z.auditorKey : z.auditorKeys[r.keyEpoch];
        ZetherPoolTypes.ZetherPoolTaxRecord memory t = r.tax;
        uint8 f = o.flags;
        t.taxClass = o.taxClass;
        (t.feeLeg, t.auditorOn) = (f & ZetherTaxLib.FLAG_FEE_LEG != 0, f & ZetherTaxLib.FLAG_AUDITOR != 0);
        t.envelopePayee = f & ZetherTaxLib.FLAG_ENVELOPE_PAYEE != 0;
        t.envelopeTax = f & ZetherTaxLib.FLAG_ENVELOPE_TAX != 0;
        (t.payee, t.taxAccount, t.feePayee) = (o.payee, o.taxAccount, o.feePayee);
        (t.payId, t.splitMemo, t.envelopeData) = (o.payId, o.splitMemo, o.envelopes);
        (t.termsVersion, t.minAmtVersion, t.feeFloorsVersion) = (o.termsVersion, o.minAmtVersion, o.feeFloorsVersion);
        if (t.envelopeData != address(0)) r.envelopes = SSTORE2.read(t.envelopeData);
    }
}
