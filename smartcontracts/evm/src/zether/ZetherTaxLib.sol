// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ENV_ZETHER_POOL, ENV_ZETHER_TAX, ENV_ZETHER_POOL_TAX} from "../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {SaltedEIP712Core} from "../common/SaltedEIP712.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {IGovernance} from "../governance/IGovernance.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {IRegulatedToken, IConfidentialTax} from "../regulated/IRegulatedToken.sol";
import {IZetherSecondAuditorTax} from "./IZetherSecondAuditor.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IZetherTaxToken} from "./IZetherTaxToken.sol";
import {IZetherTaxVerifier, IZetherTaxVerifierCommon} from "./ZetherTaxVerifier.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherLib} from "./ZetherLib.sol";
import {ZetherAuditorLib} from "./ZetherAuditorLib.sol";

/// @title The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment.md §5; kinds 10 and 11): the
///        release's env check, the statement and its view, the typed struct, the entry's checks and effects, its readers.
/// @notice **UNAUDITED.** Linked external library, reached by `DELEGATECALL` as `ZetherLib` is (CTR-ZTH-0094): a forwarded
///         function reads its arguments as the token got them and the `ZetherLib.Env` from the call's tail, and the state it
///         touches is the token's `scaas.zether`. It adds no condition on gas, on a block limit or on a width (ZTX-0030).
library ZetherTaxLib {
    /// @dev ZTX-0010; both pinned by `vectors/zether/tax_ids.json`.
    bytes32 internal constant PSID_TAX = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/tax");
    bytes32 internal constant OP_TAX = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH");
    /// @dev The role view of the pool's taxed verifier (ZTX-0025), which the balance's does not declare.
    bytes4 internal constant ROLE_POOL = bytes4(keccak256("taxRolePool()"));

    /// @dev The registry's payment KEM family of an envelope's key (`zether-pool`) and an envelope's length.
    uint8 internal constant KEM_FAMILY = 1;
    uint256 internal constant ENVELOPE_BYTES = 1680;

    /// @dev `EntryRecord.flags`: the hidden fee leg, the auditor's copies, the envelope of each role.
    uint8 internal constant FLAG_FEE_LEG = 1;
    uint8 internal constant FLAG_AUDITOR = 2;
    uint8 internal constant FLAG_ENVELOPE_PAYEE = 4;
    uint8 internal constant FLAG_ENVELOPE_TAX = 8;
    /// @dev PFS-0017: a beneficiary was named, so the statement's fee word is `confidentialFee`; never in the pool's record.
    uint8 internal constant FLAG_PUBLIC_FEE = 16;

    bytes32 internal constant TH_TAX_PAY = keccak256(
        "ZetherTaxPay(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)"
    );
    bytes32 internal constant UA_PAY_WITH_TAX_TYPEHASH = keccak256(
        "UAZetherPayWithTax(bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherTaxPay(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax)"
    );

    // ------------------------------------------------------------------ the release (ZTX-0025)

    /// @notice A taxed release's env: six dependencies with position 4 zero (no pool) or seven with it. Positions 0 to 3 (0
    ///         to 4 with the pool) are `ZetherLib.validateEnv`'s, unchanged; position 5 is the balance's taxed verifier and
    ///         position 6 the pool's, two contracts of ZTX-0010's id, each in its role by a view that only it answers.
    function validateEnv(address[] calldata d, bool hedera, address registry) public view {
        uint256 n = d.length;
        if (n != 6 && n != 7) revert IZetherToken.BadInit();
        bool pool = d[ENV_ZETHER_POOL] != address(0);
        if (pool != (n == 7)) revert IZetherToken.BadInit();
        ZetherLib.validateEnv(d[:pool ? ENV_ZETHER_TAX : ENV_ZETHER_POOL], hedera, registry);
        _role(d[ENV_ZETHER_TAX], IZetherTaxVerifier.taxRoleBalance.selector, ROLE_POOL);
        if (!pool) return;
        if (d[ENV_ZETHER_TAX] == d[ENV_ZETHER_POOL_TAX]) revert IZetherToken.BadInit();
        _role(d[ENV_ZETHER_POOL_TAX], ROLE_POOL, IZetherTaxVerifier.taxRoleBalance.selector);
    }

    /// @dev The id is read by a raw call: one that fails, or answers anything but one word, is `BadInit` as another id is.
    function _role(address v, bytes4 own, bytes4 other) private view {
        if (!SigCheck.isContract(v) || !ZetherLib._answers(v, own) || ZetherLib._answers(v, other)) {
            revert IZetherToken.BadInit();
        }
        (bool ok, bytes memory id) = v.staticcall(abi.encodeCall(IZetherTaxVerifierCommon.proofSystemIdTax, ()));
        if (!ok || id.length != 32 || bytes32(id) != PSID_TAX) revert IZetherToken.BadInit();
    }

    // ------------------------------------------------------------------ the entry (ZTX-0020, ZTX-0022, ZTX-0023)

    /// @notice A kind's rule table with the taxed payment last: `ABSOLUTE`, as every op on a hidden amount.
    function withPay(bytes4[] memory s, uint8[] memory c, uint8[] memory a)
        internal
        pure
        returns (bytes4[] memory s2, uint8[] memory c2, uint8[] memory a2)
    {
        uint256 n = s.length;
        (s2, c2, a2) = (new bytes4[](n + 2), new uint8[](n + 2), new uint8[](n + 2));
        for (uint256 i; i < n; ++i) {
            (s2[i], c2[i], a2[i]) = (s[i], c[i], a[i]);
        }
        (s2[n], c2[n]) = (IZetherTaxToken.mtxConfidentialPayWithTax.selector, MtxPipelineLib.FEE_CLASS_ABSOLUTE);
        (s2[n + 1], c2[n + 1]) =
        (IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector, MtxPipelineLib.FEE_CLASS_ABSOLUTE);
    }

    /// @notice ZTX-0022 step 1 but the hooks: feature 23, a live class, the expiry, the counters. Forwarded: the entry's
    ///         arguments as the token got them. Returns the UAs of the tax leg and of the fee leg (0 without one), whose
    ///         seats the token checks next: public names, no decoy among them.
    function payOpen(IZetherTaxToken.ZetherTaxPay calldata t, bytes32, uint8, bytes calldata)
        public
        view
        returns (bytes32 taxAccount, bytes32 feePayee)
    {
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

    /// @notice ZTX-0022 steps 2 to 6, then ZTX-0023's effects but the public fee, which the token pays from `SHIELD_POOL` as
    ///         every transfer's. Forwarded: the entry's arguments as the token got them, then its `Env`.
    function payWithTax(
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) public returns (bytes32 entryRef, uint256 fee) {
        (ZetherLib.Ctx memory c, ZetherLib.Acct memory a, ZetherLib.Prepared memory pp) = _open(t, ZetherLib.envTail());
        _config(t);
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        ZetherAuditorLib.select(s, c, auditorUA);
        // ABS-0015: the recipient's side is the payee's alone, never the tax account's nor the fee payee's
        if (auditorUA != 0 && (auditorCheck == 1 || auditorCheck == 2)) {
            ZetherAuditorLib.requireAssigned(
                s, auditorUA, auditorCheck == ZetherAuditorLib.CHECK_SENDER ? pp.from : ZetherLib.uaOf(t.net.yTo)
            );
        }
        _prepare(c, a, pp, t, auditorUA, auditorCheck);
        if (!_verifier().verifyTransferTax(pp.statement, proof)) revert IZetherToken.ProofRejected();
        return (_settle(c, pp, t, auditorUA, auditorCheck), pp.fee);
    }

    function _verifier() private view returns (IZetherTaxVerifier) {
        return IZetherTaxVerifier(ChainEnvCode.dep(ENV_ZETHER_TAX));
    }

    /// @dev ZTX-0022 step 2 (PTX-0009): the class live and the call's terms its words in force; the tax leg to the account
    ///      state names for the payee; the fee words the floors in force with a fee leg, both 0 without one.
    function _config(IZetherTaxToken.ZetherTaxPay calldata t) internal view {
        IConfidentialTax.ConfTaxClass memory k = ConfTaxLib.class_(t.taxClass);
        if (k.retiresAt != 0 && block.timestamp >= k.retiresAt) {
            revert IConfidentialTax.ConfTaxClassRetired(t.taxClass);
        }
        (uint64 minAmt,,) = ConfTaxLib.minAmt();
        IConfidentialTax.TaxTerms memory w = k.terms;
        if (
            t.taxRateLo != w.taxRateLo || t.taxFloor != w.taxFloor || t.taxRateHi != w.taxRateHi || t.taxCap != w.taxCap
                || t.minAmt != minAmt
        ) revert IConfidentialTax.TaxTermsMismatch();
        bytes32 expected = ConfTaxLib.accountOf(ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.net.yTo)));
        bytes32 got = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.tax.yTo));
        if (got != expected) revert IConfidentialTax.TaxAccountMismatch(expected, got);
        if (!_feeLeg(t)) return;
        (uint32 feeRateLo, uint64 feeFloor,,,) = ConfTaxLib.feeFloors();
        if (t.feeRateLo != feeRateLo || t.feeFloor != feeFloor) revert IConfidentialTax.FeeFloorMismatch();
    }

    /// @dev ZTX-0023: the debit, the credits with their index, the record, the memo, the envelopes, the events.
    function _settle(
        ZetherLib.Ctx memory c,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck
    ) private returns (bytes32 entryRef) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes memory dOut = abi.encode(t.dOut);
        ZetherLib._debit(c, s.acct[pp.from], abi.encode(t.cDeb), dOut, pp.fee);
        ZetherLib._payFee(s, pp);
        entryRef = ZetherLib._sent(s, c, pp);
        bytes memory r = bytes.concat(
            t.salt, _creditLeg(s, pp.to[0], t.net, dOut, entryRef), _creditLeg(s, pp.to[1], t.tax, dOut, entryRef)
        );
        if (pp.to.length == 3) r = bytes.concat(r, _creditLeg(s, pp.to[2], t.relayFee, dOut, entryRef));
        s.entryPtrs[entryRef] = _pointer(r, t.taxClass, pp.to.length == 3);
        s.memos[entryRef] = bytes.concat(t.salt, t.sealedMemo);
        ZetherLib._auditorEntry(s, entryRef, abi.encode(t.net.cAud), auditorUA, auditorCheck);
        _record(s.entryRecords[entryRef], pp, t);
        emit IZetherToken.TransferBundles(entryRef, r);
        _paid(entryRef, pp, t);
    }

    /// @dev One credit: `pending += (C_out_j, D_out)`, its `pendingSeq` in the index; returns the leg's part of `R`.
    function _creditLeg(
        ZetherLib.ZetherStorage storage s,
        ZetherTypes.UA to,
        IZetherToken.ZetherLeg calldata l,
        bytes memory dOut,
        bytes32 entryRef
    ) private returns (bytes memory) {
        ZetherLib._creditRef(s, to, abi.encode(l.cOut), dOut, entryRef);
        return bytes.concat(abi.encode(l.yTo, l.cOut), dOut, abi.encode(l.cAud, l.dAud));
    }

    /// @dev PFS-0011: the entry's one word, `r`'s contract and the versions of the words `_config` compared.
    function _pointer(bytes memory r, uint8 taxClass, bool feeLeg) private returns (ZetherLib.EntryPtr memory o) {
        o.ptr = SSTORE2.write(r);
        (o.termsVersion, o.minAmtVersion, o.feeFloorsVersion) = ConfTaxLib.versionsNow(taxClass, feeLeg);
    }

    /// @dev The tax record; the present envelopes in one SSTORE2 contract, each with its version, told by the two flags.
    function _record(
        ZetherLib.EntryRecord storage o,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t
    ) private {
        uint8 f = pp.to.length == 3 ? FLAG_FEE_LEG : 0;
        if (!ZetherLib._isO(abi.encode(t.net.cAud))) f |= FLAG_AUDITOR;
        if (t.beneficiaryUA != 0) f |= FLAG_PUBLIC_FEE;
        bytes memory d;
        if (t.envelopePayee.length != 0) {
            f |= FLAG_ENVELOPE_PAYEE;
            d = bytes.concat(t.envelopePayee, bytes8(t.kemVersionPayee));
        }
        if (t.envelopeTax.length != 0) {
            f |= FLAG_ENVELOPE_TAX;
            d = bytes.concat(d, t.envelopeTax, bytes8(t.kemVersionTax));
        }
        if (d.length != 0) o.envelopes = SSTORE2.write(d);
        (o.taxClass, o.flags, o.sendCounter) = (t.taxClass, f, pp.sendCounter);
        o.fromUA = ZetherTypes.UA.unwrap(pp.from);
        if (t.payId != 0) o.payId = t.payId;
    }

    function _paid(bytes32 entryRef, ZetherLib.Prepared memory pp, IZetherTaxToken.ZetherTaxPay calldata t) internal {
        emit IZetherTaxToken.ConfidentialPaymentTaxed(
            entryRef,
            ZetherTypes.UA.unwrap(pp.from),
            ZetherTypes.UA.unwrap(pp.to[0]),
            ZetherTypes.UA.unwrap(pp.to[1]),
            pp.to.length == 3 ? ZetherTypes.UA.unwrap(pp.to[2]) : bytes32(0),
            t.beneficiaryUA,
            pp.fee,
            pp.sendCounter,
            t.payId,
            t.taxClass
        );
    }

    // ------------------------------------------------------------------ the readers (ZTX-0023)

    function taxedEntry(bytes32 entryRef) public view returns (IZetherTaxToken.TaxedEntry memory e) {
        ZetherLib.EntryRecord storage o = ZetherLib.$().entryRecords[entryRef];
        uint8 f = o.flags;
        (e.fromUA, e.sendCounter, e.taxClass) = (o.fromUA, o.sendCounter, o.taxClass);
        (e.feeLeg, e.auditorOn) = (f & FLAG_FEE_LEG != 0, f & FLAG_AUDITOR != 0);
        (e.envelopePayee, e.envelopeTax) = (f & FLAG_ENVELOPE_PAYEE != 0, f & FLAG_ENVELOPE_TAX != 0);
        (e.payId, e.envelopeData) = (o.payId, o.envelopes);
        ZetherLib.EntryPtr storage v = ZetherLib.$().entryPtrs[entryRef];
        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = (v.termsVersion, v.minAmtVersion, v.feeFloorsVersion);
        if (f & FLAG_PUBLIC_FEE != 0) e.fee = ZetherLib.$().confidentialFee;
    }

    function payEnvelope(bytes32 entryRef, uint8 role) public view returns (bytes memory envelope, uint64 kemVersion) {
        ZetherLib.EntryRecord storage o = ZetherLib.$().entryRecords[entryRef];
        uint8 f = o.flags;
        if (role > 1 || f & (role == 0 ? FLAG_ENVELOPE_PAYEE : FLAG_ENVELOPE_TAX) == 0) return ("", 0);
        uint256 at = role == 1 && f & FLAG_ENVELOPE_PAYEE != 0 ? ENVELOPE_BYTES + 8 : 0;
        envelope = SSTORE2.read(o.envelopes, at, ENVELOPE_BYTES);
        kemVersion = uint64(bytes8(SSTORE2.read(o.envelopes, at + ENVELOPE_BYTES, 8)));
    }

    // ------------------------------------------------------------------ the statement (ZTX-0011)

    /// @notice The statement view, forwarded by the face straight to this library (no body module): the view's arguments as
    ///         the token got them. The registry and the chain are the token's own, read from its env; the binding is the argument.
    function taxStatement(
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes32 envelopeBinding
    ) public view returns (bytes memory) {
        ZetherLib.Env memory e = _viewEnv(envelopeBinding);
        (ZetherLib.Ctx memory c, ZetherLib.Acct memory a, ZetherLib.Prepared memory pp) = _open(t, e);
        ZetherAuditorLib.select(ZetherLib.$(), c, auditorUA);
        _prepare(c, a, pp, t, auditorUA, auditorCheck);
        return pp.statement;
    }

    /// @dev What a statement view needs of `ZetherLayer._env`: no burn verifier and no domain, which no statement reads.
    function _viewEnv(bytes32 binding) internal view returns (ZetherLib.Env memory e) {
        ChainEnvCode.Head memory h = ChainEnvCode.head();
        if (h.chainUid == 0) revert SaltedEIP712Core.ChainUidZero();
        (e.registry, e.chainUid, e.tag, e.binding) = (h.registry, h.chainUid, ZetherLib.tagOf(binding), binding);
    }

    /// @dev The token's context, the sender's account, and ZTX-0022 step 1's expiry and counters.
    function _open(IZetherTaxToken.ZetherTaxPay calldata t, ZetherLib.Env memory e)
        internal
        view
        returns (ZetherLib.Ctx memory c, ZetherLib.Acct memory a, ZetherLib.Prepared memory pp)
    {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        c = ZetherLib.ctx(s, e);
        pp.from = ZetherLib.uaOf(t.yFrom);
        a = ZetherLib.acct(s.acct[pp.from], c.p);
        (pp.sendCounter, pp.validUntil) = ZetherLib._checkSeqs(a, t.accSeq, t.sendCounter, t.validUntilBlock);
    }

    /// @dev ZTX-0022 steps 3 to 5 in order (the parties and the auditor, the shapes, the public fee word), then the statement.
    function _prepare(
        ZetherLib.Ctx memory c,
        ZetherLib.Acct memory a,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck
    ) private view {
        pp.to = _parties(c, pp.from, t);
        bytes memory ya = ZetherLib._auditorOn(c, _audOff(t, pp.to.length), pp.to.length, auditorUA, auditorCheck);
        _auditorNoParty(c, pp.from, pp.to);
        if (t.sealedMemo.length != 1 + 40 * pp.to.length) revert IZetherToken.BadPayload(t.sealedMemo.length);
        (pp.salt, pp.memoHash) = (t.salt, keccak256(bytes.concat(t.salt, t.sealedMemo)));
        bytes32 envHash = _envHash(c, pp.to, t);
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.fee = ZetherLib._innerFee(c, pp.beneficiary);
        if (pp.fee >> 64 != 0) revert IZetherToken.AmountOutOfRange(pp.fee, 1 << 64);
        bytes memory head = bytes.concat(ZetherLib._header(c, OP_TAX, PSID_TAX, a, pp, 0, 0), _block(pp.to, envHash, t));
        head = bytes.concat(head, abi.encode(t.yFrom), ya, a.accC, a.accD, abi.encode(t.dOut, t.cDeb));
        pp.statement =
            bytes.concat(head, abi.encode(t.net, t.tax), pp.to.length == 3 ? abi.encode(t.relayFee) : bytes(""));
    }

    /// @dev The fee leg is present iff its key is not `O`. Without one every other point of it is `O` and both fee words are
    ///      0 (`BadPayload`).
    function _feeLeg(IZetherTaxToken.ZetherTaxPay calldata t) internal pure returns (bool on) {
        on = !ZetherLib._isO(abi.encode(t.relayFee.yTo));
        if (!on && (!ZetherLib._isO(abi.encode(t.relayFee)) || t.feeRateLo != 0 || t.feeFloor != 0)) {
            revert IZetherToken.BadPayload(0);
        }
    }

    /// @dev ZTX-0022 step 3: the legs' UAs. The sender and each leg registered, pairwise distinct by name.
    function _parties(ZetherLib.Ctx memory c, ZetherTypes.UA from, IZetherTaxToken.ZetherTaxPay calldata t)
        internal
        view
        returns (ZetherTypes.UA[] memory to)
    {
        to = new ZetherTypes.UA[](_feeLeg(t) ? 3 : 2);
        (to[0], to[1]) = (ZetherLib.uaOf(t.net.yTo), ZetherLib.uaOf(t.tax.yTo));
        if (to.length == 3) to[2] = ZetherLib.uaOf(t.relayFee.yTo);
        ZetherLib._requireRegistered(c, from);
        for (uint256 j; j < to.length; ++j) {
            ZetherLib._requireRegistered(c, to[j]);
            if (_same(to[j], from)) revert IZetherToken.SelfTransfer();
        }
        if (_same(to[0], to[1])) revert IRegulatedToken.TaxRecipientIsPayee();
        if (to.length == 3 && (_same(to[2], to[0]) || _same(to[2], to[1]))) {
            revert IZetherToken.DuplicateRecipient(to[2]);
        }
    }

    /// @dev Step 3, after the copies and the named auditor (`_auditorOn`): on a token with an auditor key no party's key is
    ///      the named auditor's (ABS-0001 (4)), or the shared auditor's when this payment carries no copy.
    function _auditorNoParty(ZetherLib.Ctx memory c, ZetherTypes.UA from, ZetherTypes.UA[] memory to) internal pure {
        if (c.auditorMode == ZetherTypes.AuditorMode.NONE) return;
        ZetherTypes.UA key = ZetherTypes.toUA(c.auditorKey);
        bool party = _same(from, key);
        for (uint256 j; j < to.length; ++j) {
            party = party || _same(to[j], key);
        }
        if (party) revert IZetherToken.AuditorKeyAsParty();
    }

    function _same(ZetherTypes.UA a, ZetherTypes.UA b) private pure returns (bool) {
        return ZetherTypes.UA.unwrap(a) == ZetherTypes.UA.unwrap(b);
    }

    /// @dev Number of the legs with `C_aud_j = O` (the verifier then requires `D_aud_j = O` too).
    function _audOff(IZetherTaxToken.ZetherTaxPay calldata t, uint256 m) internal pure returns (uint256 n) {
        if (ZetherLib._isO(abi.encode(t.net.cAud))) ++n;
        if (ZetherLib._isO(abi.encode(t.tax.cAud))) ++n;
        if (m == 3 && ZetherLib._isO(abi.encode(t.relayFee.cAud))) ++n;
    }

    /// @dev ZTX-0022 step 4 for the envelopes, then block word 11: 0 without one, else `keccak256(u8(n) ‖ (u8(role) ‖
    ///      envelope ‖ be8(kemVersion)) per present envelope, in role order)`.
    function _envHash(ZetherLib.Ctx memory c, ZetherTypes.UA[] memory to, IZetherTaxToken.ZetherTaxPay calldata t)
        internal
        view
        returns (bytes32)
    {
        bytes memory e0 = _envelope(c, 0, to[0], t.payId, t.envelopePayee, t.kemVersionPayee);
        bytes memory e1 = _envelope(c, 1, to[1], t.payId, t.envelopeTax, t.kemVersionTax);
        uint8 n = (e0.length != 0 ? 1 : 0) + (e1.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(bytes.concat(bytes1(n), e0, e1));
    }

    /// @dev One envelope's part of `envHash`, empty when absent. The pool's entry calls it too (`ZetherPoolTaxLib`): of `c` only
    ///      the registry is read.
    function _envelope(
        ZetherLib.Ctx memory c,
        uint8 role,
        ZetherTypes.UA ua,
        bytes32 payId,
        bytes calldata env,
        uint64 version
    ) internal view returns (bytes memory) {
        if (env.length == 0) {
            if (version != 0) revert IZetherToken.BadPayload(0);
            return "";
        }
        if (env.length != ENVELOPE_BYTES) revert IZetherTaxToken.PayEnvelopeLength(role, env.length);
        if (payId == 0) revert IZetherTaxToken.PayEnvelopeWithoutPayId();
        (, bytes32 key,) = IUARegistry(c.registry).paymentKemAt(ZetherTypes.UA.unwrap(ua), KEM_FAMILY, version);
        if (key == 0) revert IZetherTaxToken.PayEnvelopeNoKey(ZetherTypes.UA.unwrap(ua), version);
        return bytes.concat(bytes1(role), env, bytes8(version));
    }

    /// @dev The rule block (12 words, PTX-0001's order), then the class word.
    function _block(ZetherTypes.UA[] memory to, bytes32 envHash, IZetherTaxToken.ZetherTaxPay calldata t)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            abi.encode(to[0], to[1], to.length == 3 ? to[2] : ZetherTypes.UA.wrap(0)),
            abi.encode(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt),
            abi.encode(t.feeRateLo, t.feeFloor, t.payId, envHash, t.taxClass)
        );
    }

    // ------------------------------------------------------------------ the typed struct (ZTX-0020, ZTX-0021)

    /// @notice What the signed entry signs and runs, from its own arguments as the token got them (`ZetherLayer._built`): the
    ///         typehash, the words its struct hashes (`args` and `proof` by hash) and the op's call.
    function uaTaxCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_PAY_WITH_TAX_TYPEHASH,
            abi.encode(hashTaxPay(t), auditorUA, auditorCheck, keccak256(proof)),
            abi.encodeCall(IZetherTaxToken.mtxConfidentialPayWithTax, (t, auditorUA, auditorCheck, proof))
        );
    }

    /// @notice EIP-712's `hashStruct` of the parameters.
    function hashTaxPay(IZetherTaxToken.ZetherTaxPay calldata t) internal pure returns (bytes32) {
        bytes memory a = abi.encode(TH_TAX_PAY, t.accSeq, t.sendCounter, t.validUntilBlock, t.salt, t.beneficiaryUA);
        a = bytes.concat(
            a,
            abi.encode(ZetherLib._hash(t.yFrom), ZetherLib._hash(t.dOut), ZetherLib._hash(t.cDeb)),
            abi.encode(keccak256(t.sealedMemo), _hashLeg(t.net), _hashLeg(t.tax), _hashLeg(t.relayFee))
        );
        a = bytes.concat(a, abi.encode(t.taxClass, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt));
        return keccak256(
            bytes.concat(
                a,
                abi.encode(t.feeRateLo, t.feeFloor, t.payId),
                abi.encode(keccak256(t.envelopePayee), t.kemVersionPayee, keccak256(t.envelopeTax), t.kemVersionTax)
            )
        );
    }

    function _hashLeg(IZetherToken.ZetherLeg calldata l) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ZetherLib.TH_LEG,
                ZetherLib._hash(l.yTo),
                ZetherLib._hash(l.cOut),
                ZetherLib._hash(l.cAud),
                ZetherLib._hash(l.dAud)
            )
        );
    }
}
