// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../common/SSTORE2.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {IPqzSecondAuditor} from "./IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzAuditorLib} from "./PqzAuditorLib.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSecondAuditorStore} from "./PqzSecondAuditorStore.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzPoolStore} from "./pool/PqzPoolStore.sol";
import {PqzPoolDigest, PqzPoolStepARecord, PqzPoolTyped} from "./pool/PqzPoolTypes.sol";

/// @title The views of the payments with a second auditor (SAU-0035, SAU-0038; kinds 4, 5, 12 and 13): `DELEGATECALL`ed by the
///        token's face for its declared entries of the same names (`IPqzSecondAuditor`, `IPqzSecondAuditorTax`), whose NatSpec holds.
/// @notice **UNAUDITED.** `address(this)` is the token.
library PqzSecondAuditorViewLib {
    uint256 private constant MAX_PAGE = 100; // OpenFactory.MAX_PAGE

    function secondAuditorOf(bytes32 ref) external view returns (IPqzSecondAuditor.SecondAuditorRecord memory r) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        r.payId = s.entrySecondAuditorPayId[ref];
        r.secondAuditorUA = s.entrySecondAuditor[ref];
        if (r.secondAuditorUA == 0) return r;
        uint256 w = s.entrySecondAuditorMeta[ref];
        (r.index, r.stateCopy, r.pool) = (uint64(w), w >> 64 & 1 != 0, w >> 65 & 1 != 0);
        (r.legs, r.form, r.landedBlock) = (uint8(w >> 66), uint8(w >> 74), uint64(w >> 82));
        PqzSecondAuditorStore.Main memory m = PqzSecondAuditorStore.mainOf(ref);
        (r.blob, r.other, r.split) = (m.blob, m.other, m.other != address(0));
        r.keyVersion = _version(m.blob, m.kv + 8 * (m.n - 1));
        if (r.form == PqzSecondAuditorStore.TAXED) r.payId = bytes32(SSTORE2.read(m.blob, m.payId, 32));
    }

    function secondAuditorEntryCount(bytes32 secondAuditorUA) external view returns (uint64) {
        return uint64(PqzCore.$().secondAuditorEntries[secondAuditorUA].length);
    }

    function secondAuditorEntryAt(bytes32 secondAuditorUA, uint64 index) external view returns (bytes32) {
        bytes32[] storage list = PqzCore.$().secondAuditorEntries[secondAuditorUA];
        return index < list.length ? list[index] : bytes32(0);
    }

    function secondAuditorEntries(bytes32 secondAuditorUA, uint64 offset, uint64 limit)
        external
        view
        returns (bytes32[] memory page)
    {
        bytes32[] storage list = PqzCore.$().secondAuditorEntries[secondAuditorUA];
        page = new bytes32[](_page(offset, limit, list.length));
        for (uint256 i; i < page.length; ++i) {
            page[i] = list[offset + i];
        }
    }

    function secondAuditorEntry(bytes32 ref) external view returns (bytes memory) {
        bytes memory r = _r(ref);
        bytes memory memo = PqzCore.$().secondAuditorMemos[ref];
        return memo.length == 0 ? r : abi.encodePacked(keccak256(r), memo);
    }

    function secondAuditorCiphertextHash(bytes32 ref) external view returns (bytes32) {
        bytes memory r = _r(ref);
        return r.length == 0 ? bytes32(0) : keccak256(r);
    }

    function secondAuditorEntryBlob(bytes32 ref) external view returns (bytes memory main, bytes memory other) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        (main, other) = (SSTORE2.read(s.secondAuditorPtrs[ref].blob), SSTORE2.read(s.secondAuditorOther[ref]));
    }

    function secondAuditorLeg(bytes32 ref, uint256 leg)
        external
        view
        returns (IPqzSecondAuditor.SecondAuditorLeg memory r)
    {
        PqzSecondAuditorStore.Leg memory l = PqzSecondAuditorStore.legOf(ref, leg);
        r.ua = bytes32(SSTORE2.read(l.blob, l.ua, 32));
        r.u = SSTORE2.read(l.blob, l.u, PqzCt.PKP);
        r.v = SSTORE2.read(l.blob, l.v, PqzCt.VP);
        r.vAuditor = _part(l.blob, l.vAuditor, PqzCt.VP);
        r.vSecondAuditor = _part(l.blob, l.vSecondAuditor, PqzCt.VP);
        r.opening = _part(l.blob, l.o, PqzCore.OPEN);
        r.openingAuditor = _part(l.blob, l.oAuditor, PqzCore.OPEN);
        r.openingSecondAuditor = _part(l.blob, l.oSecondAuditor, PqzCore.OPEN);
        r.keyVersion = _version(l.blob, l.kv);
        r.auditorKeyVersion = _version(l.blob, l.kvAuditor);
        r.secondAuditorKeyVersion = _version(l.blob, l.kvSecondAuditor);
    }

    /// @dev `PqzTaxLib.entryRecord` of the payment with C; the token's auditor from the entry's record (ABS-0008).
    function secondAuditorTaxedEntry(bytes32 ref)
        external
        view
        returns (
            address blob,
            bool split,
            IPqzTaxedPayment.TaxedBlobView memory v,
            IPqzTaxedPayment.TaxedLanding memory l
        )
    {
        PqzCore.PqzStorage storage s = PqzCore.$();
        PqzCore.TaxedBlob memory t = s.secondAuditorTaxedBlobs[ref];
        if (t.part == 0) return (blob, split, v, l);
        PqzCore.EntryPtr memory e = s.secondAuditorPtrs[ref];
        (blob, split) = (e.blob, t.part & PqzCore.PART_SPLIT != 0);
        (v.part, v.opening, v.auditorOn, v.feeLeg) = (t.part & PqzCore.PART, t.opening, t.auditorOn, t.feeLeg);
        (v.pool, v.feeShared) = (t.part & PqzCore.PART_POOL != 0, t.part & PqzCore.PART_FEE_SHARED != 0);
        (v.envelope0, v.envelope1, v.sealedRef) = (t.envelope0, t.envelope1, t.sealedRef);
        (v.taxClass, v.auditorEpoch, v.other) = (t.taxClass, t.auditorEpoch, t.other);
        (v.shared, v.auditorCheck) = (t.part & PqzCore.PART_SHARED != 0, t.part >> PqzCore.PART_CHECK & 3);
        if (t.auditorOn) v.auditorUA = PqzCore.auditorUAOf(ref);
        (l.termsVersion, l.minAmtVersion, l.feeFloorsVersion) = (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion);
        l.verifierFee = s.verifierFeeRows[e.verifierFeeVersion].fee;
        l.fee = l.verifierFee + (e.publicFee ? uint64(s.confidentialFee) : 0);
    }

    // ------------------------------------------------------------------ the disclosure (SAU-0050)

    uint8 private constant AUDITOR = 2;
    uint8 private constant SECOND_AUDITOR = 3;

    function disclosureSecondAuditorStatement(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion
    ) external view returns (bytes memory) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (kind > SECOND_AUDITOR || amount > type(uint64).max) revert IPqzToken.BadPayload(kind);
        if (kind != 0 && s.pqzOpening) revert IPqzToken.OpUnsupported();
        PqzSecondAuditorStore.Leg memory l = PqzSecondAuditorStore.legOf(entryRef, leg);
        (uint256 v, bytes32 owner) = (l.v, bytes32(0));
        if (kind == SECOND_AUDITOR) {
            if (l.vSecondAuditor == 0) revert IPqzSecondAuditor.NoSecondAuditorCopy(uint8(leg));
            (v, owner) = (l.vSecondAuditor, s.entrySecondAuditor[entryRef]);
            // C's copy was made for the recorded version's key: no other opens it
            if (keyVersion != _version(l.blob, l.kvSecondAuditor)) {
                revert IPqzToken.KeyVersionUnknown(owner, keyVersion);
            }
        } else if (kind == AUDITOR) {
            if (l.vAuditor == 0) revert IPqzToken.BadPayload(leg);
            (v, owner) = (l.vAuditor, PqzCore.auditorUAOf(entryRef));
        } else {
            owner = bytes32(SSTORE2.read(l.blob, l.ua, 32));
        }
        PqzCore.Env memory e = PqzCore.viewEnv(0);
        bytes memory buf = PqzCore._buffer(_op(kind), PqzCore.DISCLOSE, 0);
        PqzCore._discHead(buf, entryRef, amount, kind < AUDITOR ? kind : kind + 256 * l.window, e);
        if (kind == SECOND_AUDITOR) PqzCore._mem(buf, 0, abi.encode(PqzSet.AUD2_DISCLOSE_TAG, PqzSet.PQZL_AUD2_ID));
        PqzCore._key(buf, 288, PqzCore._discKey(e.registry, owner, keyVersion));
        bytes memory ct = bytes.concat(SSTORE2.read(l.blob, l.u, PqzCt.PKP), SSTORE2.read(l.blob, v, PqzCt.VP));
        PqzCore._discCt(buf, ct, 0, PqzCt.PKP);
        return PqzCore._stmtOf(buf);
    }

    function verifyTransferAmountSecondAuditor(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof
    ) external view returns (bool) {
        if (PqzCore.$().pqzVerifyMode != PqzCore.PRECOMPILE) revert IPqzToken.PqzVerdictRequired();
        bytes memory st = _disclosed(entryRef, leg, amount, kind, keyVersion, proof);
        return st.length != 0 && _precompile(kind, st, proof);
    }

    function verifyTransferAmountSecondAuditorWithVerdict(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external view returns (bool) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        bytes memory st = _disclosed(entryRef, leg, amount, kind, keyVersion, proof);
        if (st.length == 0) return false;
        if (s.pqzVerifyMode == PqzCore.PRECOMPILE) return _precompile(kind, st, proof);
        PqzCore.Env memory e = PqzCore.viewEnv(0);
        bytes32 id = kind == SECOND_AUDITOR ? PqzSet.PQZL_AUD2_ID : s.psid;
        return PqzCore.verdictStatus(
            keccak256(st), keccak256(proof), pqzVerdict, id, e.registry, PqzAuditorLib._domain(e.chainUid)
        ) == 0;
    }

    function _op(uint8 kind) private pure returns (uint8) {
        return kind == 0 ? 4 : 5;
    }

    /// @dev C2-6: a precompile call that fails reverts, whoever sets the gas.
    function _precompile(uint8 kind, bytes memory st, bytes calldata proof) private view returns (bool) {
        return PqzCore.verdict(PqzCore.$().pqz, abi.encodePacked(_op(kind), uint32(st.length), st, proof));
    }

    /// @dev The statement by the token's own entry, empty for an empty proof and on the statement's shape errors. An empty revert (out
    ///      of gas in the sub-call), an unknown version, a kind the token does not open and a leg without C's copy propagate.
    function _disclosed(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof
    ) private view returns (bytes memory st) {
        if (proof.length == 0) return st;
        try IPqzSecondAuditor(address(this))
            .disclosureSecondAuditorStatement(entryRef, leg, amount, kind, keyVersion) returns (
            bytes memory r
        ) {
            st = r;
        } catch (bytes memory err) {
            bytes4 e = bytes4(err);
            if (
                err.length == 0 || e == IPqzToken.KeyVersionUnknown.selector || e == IPqzToken.OpUnsupported.selector
                    || e == IPqzSecondAuditor.NoSecondAuditorCopy.selector
            ) {
                assembly ("memory-safe") { revert(add(err, 32), mload(err)) }
            }
        }
    }

    // ------------------------------------------------------------------ the pool

    function poolSecondAuditorSpends(uint64 from, uint64 count)
        external
        view
        returns (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[] memory r, uint64 spendCount)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        spendCount = uint64(l.spendKey.length);
        r = new IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[](_page(from, count, spendCount));
        for (uint256 i; i < r.length; ++i) {
            r[i] = _stepA(l.spendKey[from + i]);
        }
    }

    function poolStepASecondAuditor(PqzPoolDigest calldata nullifier)
        external
        view
        returns (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory)
    {
        PqzPoolTyped.canonical(nullifier);
        return _stepA(keccak256(abi.encode(nullifier)));
    }

    function _stepA(bytes32 k) private view returns (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory r) {
        PqzPoolStore.StepASecondAuditor storage s = PqzPoolStore.layout().stepASecondAuditor[k];
        PqzPoolStepARecord memory a = r.stepA;
        (a.cw, a.recipient, a.wMemo, a.feeB, a.auditorEpoch, a.consumed, a.proofHash) =
        (s.a.cw, s.a.recipient, s.a.wMemo, s.a.feeB, s.a.auditorEpoch, s.a.consumed, s.a.proofHash);
        r.secondAuditorUA = s.secondAuditorUA;
        if (s.entryRef != 0) r.payId = PqzCore.$().entrySecondAuditorPayId[s.entryRef];
    }

    // ------------------------------------------------------------------ the proof system ids

    function secondAuditorPsid() external view returns (bytes32) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.psid == PqzSet.PQZH_ID) return 0;
        return s.pqzOpening ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID;
    }

    function poolSecondAuditorPsid() external view returns (bytes32) {
        return _poolId(PqzSet.PQZH_POOL_AUD2_ID_MDS, PqzSet.PQZH_POOL_AUD2_ID_P2);
    }

    function poolTaxSecondAuditorPsid() external view returns (bytes32) {
        return _poolId(PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS, PqzSet.PQZH_POOL_TAX_AUD2_ID_P2);
    }

    function _poolId(bytes32 mds, bytes32 p2) private view returns (bytes32) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        return !l.on ? bytes32(0) : l.config.hashMatrix == 0 ? mds : p2;
    }

    // ------------------------------------------------------------------ helpers

    /// @dev `R2`, empty for an entry without C.
    function _r(bytes32 ref) private view returns (bytes memory) {
        if (PqzCore.$().entrySecondAuditor[ref] == 0) return "";
        PqzSecondAuditorStore.Main memory m = PqzSecondAuditorStore.mainOf(ref);
        if (m.other == address(0)) return SSTORE2.read(m.blob, 0, m.r);
        // SAU-0078: `R2` whole again, each blob's `u` before both blobs' legs
        PqzSecondAuditorStore.Main memory x = PqzSecondAuditorStore.otherOf(m);
        return bytes.concat(
            SSTORE2.read(m.blob, 0, m.at),
            SSTORE2.read(x.blob, 0, x.at),
            SSTORE2.read(m.blob, m.at, m.r - m.at),
            SSTORE2.read(x.blob, x.at, x.r - x.at)
        );
    }

    function _part(address blob, uint256 at, uint256 len) private view returns (bytes memory) {
        return at == 0 ? bytes("") : SSTORE2.read(blob, at, len);
    }

    function _version(address blob, uint256 at) private view returns (uint64) {
        return at == 0 ? 0 : uint64(bytes8(SSTORE2.read(blob, at, 8)));
    }

    function _page(uint64 from, uint64 count, uint256 total) private pure returns (uint256) {
        if (count > MAX_PAGE) revert IOpenFactory.PageTooLarge(count);
        return from >= total ? 0 : total - from < count ? total - from : count;
    }
}
