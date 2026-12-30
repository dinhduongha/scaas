// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {ENV_ZETHER_TAX} from "../factory/IFactoryToken.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {IGovernance} from "../governance/IGovernance.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {IConfidentialTax} from "../regulated/IRegulatedToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IZetherSecondAuditorTax} from "./IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "./IZetherTaxToken.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {ZetherAuditorLib} from "./ZetherAuditorLib.sol";
import {ZetherLib} from "./ZetherLib.sol";
import {ZetherSecondAuditorLib as A2} from "./ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorVerifier} from "./ZetherSecondAuditorVerifier.sol";
import {ZetherTaxLib} from "./ZetherTaxLib.sol";
import {IZetherTaxVerifier} from "./ZetherTaxVerifier.sol";
import {ZetherTypes} from "./ZetherTypes.sol";

/// @title The taxed payment from the confidential balance with a second auditor C on the payee's leg (spec
///        2026-12-27-second-auditor.md; kinds 10 and 11): its entry, statement and stored form, the readers.
/// @notice **UNAUDITED.** Linked external library over the token's `scaas.zether`, reached by `DELEGATECALL`.
library ZetherSecondAuditorTaxLib {
    bytes32 private constant UA_PAY_WITH_TAX_TYPEHASH = keccak256(
        "UAZetherPayWithTaxSecondAuditor(bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherTaxPay(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax)"
    );

    // ------------------------------------------------------------------ the entry (SAU-0004, SAU-0012, SAU-0030 to SAU-0032)

    /// @notice `ZetherTaxLib.payOpen` over this entry's arguments, forwarded as the token got them.
    function payOpen(
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata,
        bytes calldata
    ) public view returns (bytes32 taxAccount, bytes32 feePayee) {
        if (GovernanceLib.$().features & (uint256(1) << GovernanceBits.TAX) == 0) {
            revert IGovernance.FeatureNotSet(GovernanceBits.TAX);
        }
        if (ConfTaxLib.liveCount() == 0) revert IConfidentialTax.ConfTaxNotConfigured();
        ZetherLib.Account storage a = ZetherLib.$().acct[ZetherLib.uaOf(t.yFrom)];
        ZetherLib._checkSeqs(
            ZetherLib.Acct("", "", a.accSeq, a.sendCounter), t.accSeq, t.sendCounter, t.validUntilBlock
        );
        taxAccount = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo));
        if (!ZetherLib._isO(abi.encode(t.relayFee.yTo))) {
            feePayee = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.relayFee.yTo));
        }
    }

    /// @notice `ZetherTaxLib.payWithTax` with C's copy on the payee's leg: the terms, C's checks, the token's auditor's, the rest of
    ///         the twin's, the proof, then the same debit, credits, origin and audit record, C's record and its own stored form.
    ///         Forwarded: the entry's arguments as the token got them, then its `Env`.
    function payWithTaxSecondAuditor(
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes calldata proof
    ) public returns (bytes32 entryRef, uint256 fee) {
        (ZetherLib.Ctx memory c, ZetherLib.Acct memory acct, ZetherLib.Prepared memory pp) =
            ZetherTaxLib._open(t, ZetherLib.envTail());
        ZetherTaxLib._config(t);
        bytes memory yC = _second(c, pp.from, t, a);
        // ABS-0015: the recipient's side is the payee's alone, never the tax account's nor the fee payee's
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        ZetherAuditorLib.select(s, c, a.auditorUA);
        if (a.auditorUA != 0 && (a.auditorCheck == 1 || a.auditorCheck == 2)) {
            ZetherAuditorLib.requireAssigned(
                s, a.auditorUA, a.auditorCheck == ZetherAuditorLib.CHECK_SENDER ? pp.from : ZetherLib.uaOf(t.net.yTo)
            );
        }
        _prepare(c, acct, pp, t, a, yC);
        if (!ZetherSecondAuditorVerifier.verifyTransferTax(
                IZetherTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_TAX)).innerProduct(), pp.statement, proof
            )) {
            revert IZetherToken.ProofRejected();
        }
        return (_settle(c, pp, t, a), pp.fee);
    }

    /// @notice The statement the token builds for the call at this block, after its cheap checks but the tax configuration's;
    ///         `envelopeBinding` 0 for a direct call, else the relaying envelope's.
    function taxSecondAuditorStatement(
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes32 envelopeBinding
    ) public view returns (bytes memory) {
        (ZetherLib.Ctx memory c, ZetherLib.Acct memory acct, ZetherLib.Prepared memory pp) =
            ZetherTaxLib._open(t, ZetherTaxLib._viewEnv(envelopeBinding));
        bytes memory yC = _second(c, pp.from, t, a);
        ZetherAuditorLib.select(ZetherLib.$(), c, a.auditorUA);
        _prepare(c, acct, pp, t, a, yC);
        return pp.statement;
    }

    /// @notice What the signed entry signs and runs (`ZetherTaxLib.uaTaxCall`'s twin). C's copy is the statement's own, bound by
    ///         the proof the envelope does hold.
    function uaTaxCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_PAY_WITH_TAX_TYPEHASH,
            abi.encode(ZetherTaxLib.hashTaxPay(t), a.auditorUA, a.auditorCheck, a.secondAuditorUA, keccak256(proof)),
            abi.encodeCall(IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (t, a, proof))
        );
    }

    /// @dev SAU-0004: C's key, and C none of the payer, the payee, the tax account, the fee payee and, with a copy, the token's
    ///      auditor of this payment. An absent fee leg's key is `O`, no UA's.
    function _second(
        ZetherLib.Ctx memory c,
        ZetherTypes.UA from,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a
    ) private view returns (bytes memory yC) {
        bytes32 ua = a.secondAuditorUA;
        yC = A2._key(ZetherLib.$(), c.registry, ua);
        A2._notParty(ua, ZetherTypes.UA.unwrap(from));
        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.net.yTo)));
        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo)));
        A2._notParty(ua, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.relayFee.yTo)));
        uint256 m = ZetherTaxLib._feeLeg(t) ? 3 : 2;
        if (ZetherTaxLib._audOff(t, m) != m) A2._notParty(ua, a.auditorUA);
    }

    /// @dev `ZetherTaxLib._prepare` with this form's binding, op tag and id, and SAU-0012's statement: `Y_c` after `Y_a`, C's copy
    ///      after the payee's leg.
    function _prepare(
        ZetherLib.Ctx memory c,
        ZetherLib.Acct memory acct,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes memory yC
    ) private view {
        A2._deadline(t.validUntilBlock);
        pp.to = ZetherTaxLib._parties(c, pp.from, t);
        uint256 m = pp.to.length;
        bytes memory ya = ZetherLib._auditorOn(c, ZetherTaxLib._audOff(t, m), m, a.auditorUA, a.auditorCheck);
        ZetherTaxLib._auditorNoParty(c, pp.from, pp.to);
        if (c.tag == ZetherLib.TAG_DIRECT) c.binding = A2._binding(a.auditorUA, a.auditorCheck);
        if (t.sealedMemo.length != 1 + 40 * m) revert IZetherToken.BadPayload(t.sealedMemo.length);
        (pp.salt, pp.memoHash) = (t.salt, keccak256(bytes.concat(t.salt, t.sealedMemo)));
        bytes32 envHash = ZetherTaxLib._envHash(c, pp.to, t);
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.fee = ZetherLib._innerFee(c, pp.beneficiary);
        if (pp.fee >= ZetherLib.VALUE_BOUND) revert IZetherToken.AmountOutOfRange(pp.fee, ZetherLib.VALUE_BOUND);
        bytes memory head = bytes.concat(
            ZetherLib._header(
                c, ZetherSecondAuditorVerifier.OP_TAX, ZetherSecondAuditorVerifier.ID_TAX, acct, pp, 0, 0
            ),
            ZetherTaxLib._block(pp.to, envHash, t),
            abi.encode(t.yFrom),
            ya,
            yC
        );
        head = bytes.concat(head, acct.accC, acct.accD, abi.encode(t.dOut, t.cDeb));
        pp.statement = bytes.concat(
            head, abi.encode(t.net), abi.encode(a.cAud2), abi.encode(t.tax), m == 3 ? abi.encode(t.relayFee) : bytes("")
        );
    }

    /// @dev `ZetherTaxLib._settle` with C's record and stored forms in place of the built ones.
    function _settle(
        ZetherLib.Ctx memory c,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a
    ) private returns (bytes32 entryRef) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes memory dOut = abi.encode(t.dOut);
        bool feeLeg = pp.to.length == 3;
        ZetherLib._debit(c, s.acct[pp.from], abi.encode(t.cDeb), dOut, pp.fee);
        ZetherLib._payFee(s, pp);
        entryRef = ZetherLib._sent(s, c, pp);
        ZetherLib._origin(s, entryRef, pp);
        ZetherLib._creditRef(s, pp.to[0], abi.encode(t.net.cOut), dOut, entryRef);
        ZetherLib._creditRef(s, pp.to[1], abi.encode(t.tax.cOut), dOut, entryRef);
        if (feeLeg) ZetherLib._creditRef(s, pp.to[2], abi.encode(t.relayFee.cOut), dOut, entryRef);
        _storeTaxed(entryRef, t, a.cAud2, feeLeg);
        bytes memory cAud = abi.encode(t.net.cAud);
        A2._name(entryRef, a.secondAuditorUA, !ZetherLib._isO(cAud), false, pp.to.length, A2.FORM_TAXED);
        ZetherLib._auditorEntry(s, entryRef, cAud, a.auditorUA, a.auditorCheck);
        ZetherTaxLib._paid(entryRef, pp, t);
    }

    // ------------------------------------------------------------------ the writes (SAU-0038; internal)

    /// @notice The record `R2`, the versions of the words it was proven against beside its address, the sender's memo, the
    ///         envelopes and the tax record of two words. The sender and the counter are the entry's origin's, not repeated.
    function _storeTaxed(
        bytes32 ref,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherToken.G1 calldata cAud2,
        bool feeLeg
    ) internal {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes memory r = _taxedRecord(t, cAud2, feeLeg);
        ZetherLib.EntryPtr memory o;
        o.ptr = SSTORE2.write(r);
        (o.termsVersion, o.minAmtVersion, o.feeFloorsVersion) = ConfTaxLib.versionsNow(t.taxClass, feeLeg);
        s.secondAuditorPtrs[ref] = o;
        s.secondAuditorMemos[ref] = bytes.concat(t.salt, t.sealedMemo);
        _taxRecord(s.secondAuditorTaxRecords[ref], t, feeLeg);
        emit IZetherToken.TransferBundles(ref, r);
    }

    /// @dev `salt ‖ 0x03`, leg 0 as a transfer's with `C_aud2_0`, then the legs of the tax and of a hidden fee with the built
    ///      five points: 1,425 or 2,065 bytes.
    function _taxedRecord(IZetherTaxToken.ZetherTaxPay calldata t, IZetherToken.G1 calldata cAud2, bool feeLeg)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            abi.encodePacked(t.salt, A2.RECORD_TAXED),
            _leg(t.net, t.dOut),
            abi.encode(cAud2),
            _leg(t.tax, t.dOut),
            feeLeg ? _leg(t.relayFee, t.dOut) : bytes("")
        );
    }

    function _leg(IZetherToken.ZetherLeg calldata l, IZetherToken.G1 calldata dOut)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(l.yTo, l.cOut, dOut, l.cAud, l.dAud);
    }

    function _taxRecord(
        ZetherLib.SecondAuditorTaxRecord storage o,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bool feeLeg
    ) private {
        uint8 f = feeLeg ? ZetherTaxLib.FLAG_FEE_LEG : 0;
        if (!ZetherLib._isO(abi.encode(t.net.cAud))) f |= ZetherTaxLib.FLAG_AUDITOR;
        if (t.beneficiaryUA != 0) f |= ZetherTaxLib.FLAG_PUBLIC_FEE;
        bytes memory d;
        if (t.envelopePayee.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_PAYEE;
            d = bytes.concat(t.envelopePayee, bytes8(t.kemVersionPayee));
        }
        if (t.envelopeTax.length != 0) {
            f |= ZetherTaxLib.FLAG_ENVELOPE_TAX;
            d = bytes.concat(d, t.envelopeTax, bytes8(t.kemVersionTax));
        }
        (o.envelopes, o.taxClass, o.flags) = (d.length == 0 ? address(0) : SSTORE2.write(d), t.taxClass, f);
        if (t.payId != 0) o.payId = t.payId;
    }

    // ------------------------------------------------------------------ the readers (SAU-0038)

    function secondAuditorTaxedEntry(bytes32 ref) public view returns (IZetherTaxToken.TaxedEntry memory e) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        ZetherLib.SecondAuditorTaxRecord storage o = s.secondAuditorTaxRecords[ref];
        if (o.taxClass == 0) return e;
        uint8 f = o.flags;
        (e.fromUA, e.sendCounter) = (s.entryRecords[ref].fromUA, s.entryRecords[ref].sendCounter);
        (e.taxClass, e.payId, e.envelopeData) = (o.taxClass, o.payId, o.envelopes);
        (e.feeLeg, e.auditorOn) = (f & ZetherTaxLib.FLAG_FEE_LEG != 0, f & ZetherTaxLib.FLAG_AUDITOR != 0);
        e.envelopePayee = f & ZetherTaxLib.FLAG_ENVELOPE_PAYEE != 0;
        e.envelopeTax = f & ZetherTaxLib.FLAG_ENVELOPE_TAX != 0;
        ZetherLib.EntryPtr storage v = s.secondAuditorPtrs[ref];
        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = (v.termsVersion, v.minAmtVersion, v.feeFloorsVersion);
        if (f & ZetherTaxLib.FLAG_PUBLIC_FEE != 0) e.fee = s.confidentialFee;
    }

    function secondAuditorPayEnvelope(bytes32 ref, uint8 role)
        public
        view
        returns (bytes memory envelope, uint64 kemVersion)
    {
        ZetherLib.SecondAuditorTaxRecord storage o = ZetherLib.$().secondAuditorTaxRecords[ref];
        (uint8 f, uint256 n) = (o.flags, ZetherTaxLib.ENVELOPE_BYTES);
        bool payee = f & ZetherTaxLib.FLAG_ENVELOPE_PAYEE != 0;
        if (role == 0 ? !payee : role != 1 || f & ZetherTaxLib.FLAG_ENVELOPE_TAX == 0) return ("", 0);
        uint256 at = role == 1 && payee ? n + 8 : 0;
        envelope = SSTORE2.read(o.envelopes, at, n);
        kemVersion = uint64(bytes8(SSTORE2.read(o.envelopes, at + n, 8)));
    }
}
