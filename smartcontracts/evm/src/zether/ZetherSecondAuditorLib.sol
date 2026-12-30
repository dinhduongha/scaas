// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {ENV_ZETHER_INNER_PRODUCT} from "../factory/IFactoryToken.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IZetherSecondAuditor} from "./IZetherSecondAuditor.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IZetherInnerProductVerifier} from "./IZetherVerifier.sol";
import {ZetherAuditorLib} from "./ZetherAuditorLib.sol";
import {ZetherLib} from "./ZetherLib.sol";
import {ZetherSecondAuditorVerifier} from "./ZetherSecondAuditorVerifier.sol";
import {ZetherTaxLib} from "./ZetherTaxLib.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherPoolStore} from "./pool/ZetherPoolStore.sol";

/// @title A second auditor C on a Zether payment (spec 2026-12-27-second-auditor.md): its record words and list, the transfer's
///        entry, statement and stored form, the readers.
/// @notice **UNAUDITED.** Linked external library over the token's `scaas.zether`, reached by `DELEGATECALL` as `ZetherLib` is.
///         Every stored form with C is in a mapping of its own (SAU-0038): no built reader reaches one.
library ZetherSecondAuditorLib {
    /// @dev `SecondAuditorRecord.form` (SAU-0034).
    uint256 internal constant FORM_TRANSFER = 1;
    uint256 internal constant FORM_TAXED = 3;
    uint256 internal constant FORM_POOL = 4;
    uint256 internal constant FORM_POOL_TAXED = 5;

    /// @dev The byte after the salt: a transfer's record, a taxed payment's.
    bytes1 internal constant RECORD_TRANSFER = 0x02;
    bytes1 internal constant RECORD_TAXED = 0x03;

    uint256 private constant MAX_PAGE = 100;

    /// @dev `TransferMode` as the entry's `recordMode`.
    uint8 private constant MODE_HASH = 0;
    uint8 private constant MODE_BUNDLE = 1;

    /// @dev SAU-0031: the binding word of a direct call, `ZetherLib.TAG_AUDITOR`'s twin, also without the token's auditor's copies.
    bytes32 private constant TAG_AUDITOR2 = keccak256("SCAAS-ZETHER-AUDITOR2-V1");
    bytes32 private constant UA_TRANSFER_TYPEHASH = keccak256(
        "UAZetherTransferSecondAuditor(bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes32 payId,uint8 recordMode,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
    );

    // ------------------------------------------------------------------ the transfer (SAU-0004, SAU-0030 to SAU-0032)

    /// @notice `ZetherLib.transferMulti` with C on every leg: the checks, the proof, then the same debit, credits, origin and audit
    ///         record, C's record and its own stored form. Forwarded (CTR-ZTH-0094): the arguments of
    ///         `mtxConfidentialTransferSecondAuditor` as the token got them, then its `Env`.
    function transferSecondAuditor(
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes calldata proof
    ) public returns (bytes32 entryRef, ZetherLib.Paid memory) {
        (ZetherLib.Ctx memory c, ZetherLib.Prepared memory pp, bool audited) = _prepare(t, a, ZetherLib.envTail());
        if (!ZetherSecondAuditorVerifier.verifyTransfer(
                IZetherInnerProductVerifier(ChainEnvCode.dep(ENV_ZETHER_INNER_PRODUCT)), pp.statement, proof
            )) {
            revert IZetherToken.ProofRejected();
        }
        entryRef = _settle(c, pp, t, a, audited);
        return (entryRef, ZetherLib.Paid(pp.fee - pp.to.length * pp.decoyFee, pp.decoyFee, pp.to));
    }

    /// @notice The statement the token builds for the call at this block, after its cheap checks; `envelopeBinding` 0 for a direct
    ///         call, else the relaying envelope's.
    function transferSecondAuditorStatement(
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes32 envelopeBinding
    ) public view returns (bytes memory) {
        (, ZetherLib.Prepared memory pp,) = _prepare(t, a, ZetherTaxLib._viewEnv(envelopeBinding));
        return pp.statement;
    }

    /// @notice What the signed entry signs and runs (`ZetherLib.uaMultiCall`'s twin). C's copies are no word of the envelope: the
    ///         statement's own, bound by the proof the envelope does hold.
    function uaTransferCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_TRANSFER_TYPEHASH,
            abi.encode(
                ZetherLib.hashMulti(t),
                a.auditorUA,
                a.auditorCheck,
                a.secondAuditorUA,
                a.payId,
                a.recordMode,
                keccak256(proof)
            ),
            abi.encodeCall(IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor, (t, a, proof))
        );
    }

    /// @dev Every check before the proof, in SAU-0032's order: `ZetherLib._prepareMulti`'s, C's before the token's auditor's, and
    ///      no public amount asked of a payment to one payee, which has no decoy.
    function _prepare(
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        ZetherLib.Env memory e
    ) private view returns (ZetherLib.Ctx memory c, ZetherLib.Prepared memory pp, bool audited) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        c = ZetherLib.ctx(s, e);
        pp.from = ZetherLib.multiFrom(t);
        uint256 m = t.legs.length;
        uint256 off = ZetherLib._audOff(t.legs);
        bytes memory yC = _key(s, c.registry, a.secondAuditorUA);
        _notParty(a.secondAuditorUA, ZetherTypes.UA.unwrap(pp.from));
        for (uint256 j; j < m; ++j) {
            _notParty(a.secondAuditorUA, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.legs[j].yTo)));
        }
        if (off != m) _notParty(a.secondAuditorUA, a.auditorUA);
        _selectAuditor(s, c, pp.from, t, a);
        if (
            a.recordMode > MODE_BUNDLE
                || (a.recordMode == MODE_BUNDLE && c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT)
        ) {
            revert IZetherSecondAuditor.RecordModeUnsupported(a.recordMode);
        }
        ZetherLib._requireRegistered(c, pp.from);
        pp.to = ZetherLib._recipients(c, t.legs, pp.from);
        _fees(c, pp, t, m);
        _deadline(t.validUntilBlock);
        ZetherLib.Acct memory acct = ZetherLib.acct(s.acct[pp.from], c.p);
        (pp.sendCounter, pp.validUntil) = ZetherLib.preTransfer(acct, t);
        pp.salt = t.salt;
        if (a.cAud2.length != m) revert IZetherToken.BadPayload(a.cAud2.length);
        if (t.sealedMemo.length != (a.recordMode == MODE_HASH ? 1 + 40 * m : 0)) {
            revert IZetherToken.BadPayload(t.sealedMemo.length);
        }
        if (a.recordMode == MODE_HASH) pp.memoHash = keccak256(bytes.concat(t.salt, t.sealedMemo));
        bytes memory ya = ZetherLib._auditorOn(c, off, m, a.auditorUA, a.auditorCheck);
        ZetherLib._noAuditorParty(ya, pp.from, pp.to);
        if (c.tag == ZetherLib.TAG_DIRECT) c.binding = _binding(a.auditorUA, a.auditorCheck);
        pp.statement = _statement(c, pp, acct, t, a, ya, yC);
        audited = off == 0;
    }

    /// @dev ABS-0001 and ABS-0015 as `ZetherLib._prepareMulti` has them.
    function _selectAuditor(
        ZetherLib.ZetherStorage storage s,
        ZetherLib.Ctx memory c,
        ZetherTypes.UA from,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a
    ) private view {
        ZetherAuditorLib.select(s, c, a.auditorUA);
        if (a.auditorUA == 0) return;
        if (a.auditorCheck == ZetherAuditorLib.CHECK_SENDER) ZetherAuditorLib.requireAssigned(s, a.auditorUA, from);
        if (a.auditorCheck == ZetherAuditorLib.CHECK_RECIPIENT) {
            for (uint256 j; j < t.legs.length; ++j) {
                ZetherAuditorLib.requireAssigned(s, a.auditorUA, ZetherLib.uaOf(t.legs[j].yTo));
            }
        }
    }

    /// @dev The public fee word: the beneficiary's fee and `M · decoyFee`, each and their sum below `2^64`. One payee: no decoy
    ///      fee, and `minDecoyFee` is not asked for (SAU-0003).
    function _fees(ZetherLib.Ctx memory c, ZetherLib.Prepared memory pp, IZetherToken.ZetherMulti calldata t, uint256 m)
        private
        pure
    {
        uint256 min = m == 1 ? 0 : c.minDecoyFee;
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.decoyFee = t.decoyFee;
        if (pp.decoyFee < min || pp.decoyFee >= ZetherLib.VALUE_BOUND || (m == 1 && pp.decoyFee != 0)) {
            revert IZetherToken.DecoyFeeOutOfRange(pp.decoyFee, min);
        }
        pp.fee = ZetherLib._innerFee(c, pp.beneficiary) + m * pp.decoyFee;
        if (pp.fee >= ZetherLib.VALUE_BOUND) revert IZetherToken.AmountOutOfRange(pp.fee, ZetherLib.VALUE_BOUND);
    }

    /// @dev SAU-0010: `header ‖ payId ‖ Y_f ‖ Y_a ‖ Y_c ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖
    ///      D_aud_j ‖ C_aud2_j)_j`; the record mode is in the op tag.
    function _statement(
        ZetherLib.Ctx memory c,
        ZetherLib.Prepared memory pp,
        ZetherLib.Acct memory acct,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes memory ya,
        bytes memory yC
    ) private view returns (bytes memory st) {
        bytes32 op = a.recordMode == MODE_HASH
            ? ZetherSecondAuditorVerifier.OP_HASH
            : ZetherSecondAuditorVerifier.OP_BUNDLE;
        st = bytes.concat(
            ZetherLib._header(c, op, ZetherSecondAuditorVerifier.ID, acct, pp, 0, 0),
            a.payId,
            abi.encode(t.yFrom),
            ya,
            yC
        );
        st = bytes.concat(st, acct.accC, acct.accD, abi.encode(t.dOut, t.cDeb, pp.to.length));
        for (uint256 j; j < pp.to.length; ++j) {
            st = bytes.concat(st, abi.encode(t.legs[j]), abi.encode(a.cAud2[j]));
        }
    }

    /// @dev `ZetherLib._settleMulti` with C's record and stored form in place of the built record.
    function _settle(
        ZetherLib.Ctx memory c,
        ZetherLib.Prepared memory pp,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bool audited
    ) private returns (bytes32 entryRef) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes memory dOut = abi.encode(t.dOut);
        ZetherLib._debit(c, s.acct[pp.from], abi.encode(t.cDeb), dOut, pp.fee);
        entryRef = ZetherLib._sent(s, c, pp);
        ZetherLib._origin(s, entryRef, pp);
        ZetherLib._creditLegs(s, pp.to, t.legs, dOut, entryRef);
        ZetherLib._payFee(s, pp);
        _storeTransfer(entryRef, t, a.cAud2, a.recordMode == MODE_HASH);
        _storePayId(entryRef, a.payId);
        _name(entryRef, a.secondAuditorUA, audited, false, pp.to.length, FORM_TRANSFER);
        ZetherLib._auditorEntry(s, entryRef, abi.encode(t.legs[0].cAud), a.auditorUA, a.auditorCheck);
        ZetherTypes.UA[] memory to = pp.to;
        bytes32[] memory rec;
        assembly ("memory-safe") { rec := to } // `UA` is `bytes32`: the same memory array
        emit IConfidentialToken.ConfidentialTransferMulti(
            entryRef,
            ZetherTypes.UA.unwrap(pp.from),
            ZetherTypes.UA.unwrap(pp.beneficiary),
            pp.fee,
            pp.sendCounter,
            rec,
            a.recordMode,
            address(0)
        );
    }

    // ------------------------------------------------------------------ C's checks (SAU-0004; internal, every entry's)

    /// @notice Steps 1 and 2: C's key, the registry's of a Zether UA, else its entry's of the token's auditor list whatever that
    ///         entry's state, else the shared auditor's when C is its UA. Each is the key C's UA is the hash of. It finds a key
    ///         and checks no listing (SAU-0006).
    function _key(ZetherLib.ZetherStorage storage s, address registry, bytes32 secondAuditorUA)
        internal
        view
        returns (bytes memory k)
    {
        if (secondAuditorUA == 0) revert IZetherSecondAuditor.SecondAuditorRequired();
        if (ZetherLib.registeredOn(registry, ZetherTypes.UA.wrap(secondAuditorUA))) {
            return IUARegistry(registry).keyOf(secondAuditorUA);
        }
        k = s.listedAuditors[secondAuditorUA].key;
        if (k.length != 0) return k;
        k = s.auditorKey;
        if (k.length == 0 || ZetherTypes.UA.unwrap(ZetherTypes.toUA(k)) != secondAuditorUA) {
            revert IZetherSecondAuditor.SecondAuditorKeyMissing(secondAuditorUA);
        }
    }

    /// @notice Step 4 against one party; `party` 0, a party the payment does not have, is never C.
    function _notParty(bytes32 secondAuditorUA, bytes32 party) internal pure {
        if (secondAuditorUA == party) revert IZetherSecondAuditor.SecondAuditorAsParty(secondAuditorUA);
    }

    /// @notice The deadline below 2^64, else `AmountOutOfRange(validUntilBlock, 2^64)`, the kind's error for a word over its bound:
    ///         the reference verifier reads 8 bytes of it. The built entries take a wider one, which only means no deadline.
    function _deadline(uint256 validUntilBlock) internal pure {
        if (validUntilBlock >= ZetherLib.VALUE_BOUND) {
            revert IZetherToken.AmountOutOfRange(validUntilBlock, ZetherLib.VALUE_BOUND);
        }
    }

    /// @notice SAU-0031: the binding word of a direct call of an entry with C.
    function _binding(bytes32 auditorUA, uint8 auditorCheck) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG_AUDITOR2, auditorUA, auditorCheck));
    }

    // ------------------------------------------------------------------ the writes (SAU-0034, SAU-0038; internal)

    /// @notice The two record words, the entry of C's list and the event, once at the landing of `ref`. The meta word from its low
    ///         bit: `index` (64), `stateCopy` (1), `pool` (1), `legs` (8), `form` (8), `landedBlock` (64).
    function _name(bytes32 ref, bytes32 secondAuditorUA, bool stateCopy, bool pool, uint256 legs, uint256 form)
        internal
    {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes32[] storage list = s.secondAuditorEntries[secondAuditorUA];
        uint64 index = uint64(list.length);
        list.push(ref);
        s.entrySecondAuditor[ref] = secondAuditorUA;
        s.entrySecondAuditorMeta[ref] = uint256(index) | (stateCopy ? 1 << 64 : 0) | (pool ? 1 << 65 : 0) | (legs << 66)
            | (form << 74) | (uint256(uint64(block.number)) << 82);
        emit IZetherSecondAuditor.SecondAuditorNamed(secondAuditorUA, ref, index, pool);
    }

    /// @notice The reference's word, never written for 0. A taxed payment's reference is in its tax record.
    function _storePayId(bytes32 ref, bytes32 payId) internal {
        if (payId != 0) ZetherLib.$().entrySecondAuditorPayId[ref] = payId;
    }

    /// @notice The transfer's `R2`, inline with the full record, else by SSTORE2 with the sender's memo beside it.
    function _storeTransfer(
        bytes32 ref,
        IZetherToken.ZetherMulti calldata t,
        IZetherToken.G1[] calldata cAud2,
        bool hashed
    ) internal {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes memory r = _transferRecord(t, cAud2);
        if (hashed) {
            s.secondAuditorPtrs[ref].ptr = SSTORE2.write(r);
            s.secondAuditorMemos[ref] = bytes.concat(t.salt, t.sealedMemo);
            emit IZetherToken.TransferBundles(ref, r);
        } else {
            s.secondAuditorRecords[ref] = r;
        }
    }

    /// @dev `salt ‖ 0x02 ‖ (Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j ‖ C_aud2_j)_j`: 17 + 768·M bytes.
    function _transferRecord(IZetherToken.ZetherMulti calldata t, IZetherToken.G1[] calldata cAud2)
        internal
        pure
        returns (bytes memory r)
    {
        r = abi.encodePacked(t.salt, RECORD_TRANSFER);
        for (uint256 j; j < t.legs.length; ++j) {
            IZetherToken.ZetherLeg calldata l = t.legs[j];
            r = bytes.concat(r, abi.encode(l.yTo, l.cOut, t.dOut, l.cAud, l.dAud, cAud2[j]));
        }
    }

    // ------------------------------------------------------------------ the readers (SAU-0035, SAU-0038)

    function secondAuditorOf(bytes32 ref) public view returns (IZetherSecondAuditor.SecondAuditorRecord memory r) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        uint256 w = s.entrySecondAuditorMeta[ref];
        r.secondAuditorUA = s.entrySecondAuditor[ref];
        (r.index, r.stateCopy, r.pool) = (uint64(w), w >> 64 & 1 != 0, w >> 65 & 1 != 0);
        (r.legs, r.form, r.landedBlock) = (uint8(w >> 66), uint8(w >> 74), uint64(w >> 82));
        r.payId = r.form == FORM_TAXED
            ? s.secondAuditorTaxRecords[ref].payId
            : r.form == FORM_POOL_TAXED
                ? ZetherPoolStore.$().poolTaxRecordsSecondAuditor[ref].payId
                : s.entrySecondAuditorPayId[ref];
    }

    function secondAuditorEntryCount(bytes32 secondAuditorUA) public view returns (uint64) {
        return uint64(ZetherLib.$().secondAuditorEntries[secondAuditorUA].length);
    }

    function secondAuditorEntryAt(bytes32 secondAuditorUA, uint64 index) public view returns (bytes32) {
        bytes32[] storage list = ZetherLib.$().secondAuditorEntries[secondAuditorUA];
        return index < list.length ? list[index] : bytes32(0);
    }

    function secondAuditorEntries(bytes32 secondAuditorUA, uint64 offset, uint64 limit)
        public
        view
        returns (bytes32[] memory page)
    {
        if (limit > MAX_PAGE) revert IOpenFactory.PageTooLarge(limit);
        bytes32[] storage list = ZetherLib.$().secondAuditorEntries[secondAuditorUA];
        uint256 n = list.length;
        n = offset >= n ? 0 : n - offset < limit ? n - offset : limit;
        page = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            page[i] = list[offset + i];
        }
    }

    function secondAuditorEntry(bytes32 ref) public view returns (bytes memory) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        address p = s.secondAuditorPtrs[ref].ptr;
        return p == address(0) ? s.secondAuditorRecords[ref] : SSTORE2.read(p);
    }

    function secondAuditorMemo(bytes32 ref) public view returns (bytes memory) {
        return ZetherLib.$().secondAuditorMemos[ref];
    }
}
