// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {ConfTaxLib} from "../../../src/regulated/ConfTaxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSecondAuditorStore} from "../../../src/pqz/PqzSecondAuditorStore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../../src/pqz/PqzTaxLib.sol";
import {PqzViewLib} from "../../../src/pqz/PqzViewLib.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @notice The libraries of the entries with a second auditor as they stood before their buffers shared one memory (P9's commit
///         2d34cd931, and P10's first build): the statement beside the sum, the proof hashed from a copy, the blobs beside the statement,
///         the relayed call held twice. `PqzSecondAuditorOneBuffer.t.sol` and `PqzSecondAuditorTaxOneBuffer.t.sol` run the built ones
///         against them. Not deployed, not changed. UNAUDITED.
library PqzSecondAuditorBefore {
    uint8 private constant OP = 18;
    /// @dev SAU-0031: the 26 words of `PqzAuth` in their order, then C's four.
    bytes32 private constant AUTH_TYPEHASH = keccak256(
        "PqzSecondAuditorAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,uint8 recordMode)"
    );

    bytes32 private constant ARGS_TYPEHASH = keccak256(
        "PqzSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"
    );
    /// @dev The relayed form's outer struct; its referenced types in name order.
    bytes32 private constant UA_TYPEHASH = keccak256(
        "UAPqzTransferSecondAuditor(bytes32 from,PqzMultiArgs args,PqzSecondAuditorArgs second,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzLeg(bytes32 ua,bytes v,bytes vAuditor)PqzMultiArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,uint256 decoyFee,bytes16 salt,bytes32 ownTag,bytes[] u,PqzLeg[] legs,bytes vFrom,bytes sealedMemo)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode)"
    );

    /// @dev C as checked, and the rest of what the payer signs beside the built words.
    struct Second {
        bytes32 ua;
        uint64 v;
        address key;
        bytes32 payId;
        bytes32 id; // the statement's proof system id, by the token's opening flag
        bool open;
    }

    // ------------------------------------------------------------------ the entry and its statement view

    /// @notice `PqzTransferLib.transferMulti` with C on every leg.
    function transferSecondAuditor(
        PqzCore.Env memory e,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata hint,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public returns (bytes32 ref, PqzCore.Paid memory paid) {
        (PqzCore.Op memory o, Second memory c, bytes memory buf) = _prepare(e, t, a, hint, proof.length);
        _check(o, c, buf, proof, authSig, pqzVerdict);
        ref = _settle(o, c, t, a);
        PqzCore._logProof(o, buf, proof);
        paid = PqzCore._paid(o);
    }

    /// @notice The statement of the call at this block; `binding` 0 for a direct call, else the relaying envelope's.
    function transferSecondAuditorStatement(
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata hint,
        bytes32 binding
    ) public view returns (bytes memory) {
        (,, bytes memory buf) = _prepare(PqzCore.viewEnv(binding), t, a, hint, 0);
        return PqzCore._stmtOf(buf);
    }

    /// @notice The relayed form: its typehash, the struct words of the op's own members and the self-call. Raw: called with the
    ///         calldata of the enveloped entry.
    function uaTransferCall(
        MetaTxLib.UAEnvelope calldata,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_TYPEHASH,
            abi.encode(PqzViewLib.hashMulti(t), _hashArgs(a), keccak256(proof), keccak256(accHint)),
            abi.encodeCall(
                IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (t, a, proof, pqzAuth, accHint, pqzVerdict)
            )
        );
    }

    function _hashArgs(IPqzSecondAuditor.PqzSecondAuditorArgs calldata a) private pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    ARGS_TYPEHASH,
                    a.auditorUA,
                    a.auditorKeyVersion,
                    a.auditorCheck,
                    a.secondAuditorUA,
                    a.secondAuditorKeyVersion,
                    PqzViewLib.hashParts(a.vSecondAuditor),
                    keccak256(a.uFrom)
                ),
                abi.encode(
                    PqzViewLib.hashOpening(a.openingTo),
                    PqzViewLib.hashOpening(a.openingAuditor),
                    PqzViewLib.hashOpening(a.openingSecondAuditor),
                    a.payId,
                    a.recordMode
                )
            )
        );
    }

    // ------------------------------------------------------------------ the checks before the proof (SAU-0032)

    /// @dev `PqzCore.prepareMulti`'s order, C's checks before the state's auditor's.
    function _prepare(
        PqzCore.Env memory e,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (PqzCore.Op memory o, Second memory c, bytes memory buf) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        c.open = s.pqzOpening;
        // SAU-0030: several payees on an opening token, before any field; a PQZH token has no relation with C
        if ((c.open && t.legs.length != 1) || s.psid == PqzSet.PQZH_ID) revert IPqzToken.OpUnsupported();
        c.id = c.open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID;
        if (
            a.recordMode > uint8(ZetherTypes.TransferMode.BUNDLE)
                || (a.recordMode == uint8(ZetherTypes.TransferMode.BUNDLE)
                    && s.disclosureMode == ZetherTypes.DisclosureMode.COMPACT)
        ) revert IPqzSecondAuditor.RecordModeUnsupported(a.recordMode);
        e.mode = ZetherTypes.TransferMode(a.recordMode);
        PqzCore._bindMode(e);
        o.mode = e.mode;
        _parse(o, c.open, t, a);
        PqzCore._common(o, e);
        _fees(o, t.decoyFee);
        _second(o, c, a);
        PqzCore._legs(o, e);
        _distinct(o, c);
        buf = _buffer(o, c, e, t, a, hint, proofLen);
    }

    /// @dev `PqzCore._parseMulti` for op 18: its groups, a copy of C on every leg, the split fields of an opening token.
    function _parse(
        PqzCore.Op memory o,
        bool open,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a
    ) private view {
        PqzCore.PqzStorage storage s = PqzCore.$();
        uint256 m = t.legs.length;
        if (!(m == 1 || m == 2 || m == 4 || m == 8)) revert IPqzToken.BadRecipientCount(m);
        uint256 on = t.legs[0].vAuditor.length == 0 ? 0 : 1;
        if (on == 1 && m != 1) _payees(m);
        (o.op, o.opTag, o.legs, o.auditorOn) = (OP, PqzSet.AUD2_OP_TAG, m, on);
        bool hash = o.mode == ZetherTypes.TransferMode.HASH;
        _len(t.sealedMemo, hash ? 2 + 40 * m : 0);
        if (a.vSecondAuditor.length != m) revert IPqzToken.BadPayload(a.vSecondAuditor.length);
        o.rec = new bytes32[](m);
        for (uint256 j; j < m; ++j) {
            _len(t.legs[j].v, PqzCt.V);
            _len(t.legs[j].vAuditor, on * PqzCt.V);
            _len(a.vSecondAuditor[j], PqzCt.V);
            o.rec[j] = t.legs[j].ua;
        }
        o.groups = PqzSecondAuditorStore.groups(m, on);
        if (t.u.length != o.groups) revert IPqzToken.BadPayload(t.u.length);
        for (uint256 i; i < o.groups; ++i) {
            _len(t.u[i], PqzCt.PK);
        }
        _len(t.vFrom, PqzCt.V);
        _len(a.uFrom, open ? PqzCt.PK : 0);
        bytes memory os = _openings(a, open, on == 1);
        if (on == 1 && s.auditorMode == ZetherTypes.AuditorMode.NONE) revert IPqzToken.AuditorForbidden();
        if (on == 0 && s.auditorMode == ZetherTypes.AuditorMode.FULL) revert IPqzToken.AuditorRequired();
        o.outLen = PqzCt.PK * (o.groups + (open ? 1 : 0)) + PqzCt.V * (m * (2 + on) + 1);
        (o.p, o.validUntil, o.shieldIn, o.from) = (t.p, t.validUntilBlock, t.shieldIn, t.fromUA);
        (o.kv, o.ben, o.salt, o.ownTag) = (t.keyVersion, t.beneficiaryUA, t.salt, t.ownTag);
        // the header is op 7's, on an opening token op 1's: the payee itself and no count
        o.to = open ? o.rec[0] : keccak256(abi.encodePacked(o.rec));
        o.recipient = bytes32(open ? 0 : m);
        o.named = [a.auditorUA, bytes32(uint256(a.auditorKeyVersion)), bytes32(uint256(a.auditorCheck))];
        bytes memory pre = PqzCore._memoPre(hash, t.salt, t.sealedMemo, t.ownTag);
        o.memoHash = open ? keccak256(abi.encodePacked(pre, keccak256(os))) : keccak256(pre);
    }

    /// @dev SAU-0022: the release's most payees with both auditors, the implementation's immutable, read from the token itself: this
    ///      library's code is one for every value of it.
    function _payees(uint256 m) private view {
        uint256 cap = IPqzSecondAuditor(address(this)).secondAuditorBothMaxPayees();
        if (m > cap) revert IPqzSecondAuditor.SecondAuditorPayeesOverCap(m, cap);
    }

    /// @dev The openings in blob order, the payee's, the state's auditor's with its copy, C's: `PqzCore.OPEN` bytes each on an
    ///      opening token, else every field empty.
    function _openings(IPqzSecondAuditor.PqzSecondAuditorArgs calldata a, bool open, bool on)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            PqzCore._opening(a.openingTo, open),
            PqzCore._opening(a.openingAuditor, open && on),
            PqzCore._opening(a.openingSecondAuditor, open)
        );
    }

    function _len(bytes calldata x, uint256 want) private pure {
        if (x.length != want) revert IPqzToken.BadPayload(x.length);
    }

    /// @dev Op 7's public fee; one payee has no decoys: `decoyFee` 0 and `minDecoyFee` not asked for (SAU-0003).
    function _fees(PqzCore.Op memory o, uint256 d) private view {
        uint256 min = o.legs == 1 ? 0 : PqzCore.$().minDecoyFee;
        if (d < min || d >= PqzCore.VALUE_BOUND || (o.legs == 1 && d != 0)) {
            revert IPqzToken.DecoyFeeOutOfRange(d, min);
        }
        o.decoyFee = d;
        o.fee += o.legs * d;
        if (o.fee >= PqzCore.VALUE_BOUND) revert IPqzToken.AmountOutOfRange(o.fee, PqzCore.VALUE_BOUND);
    }

    /// @dev SAU-0004, steps 1 to 4: C named, its key of the token's class and scope, that key's current version the signed one, and
    ///      C no party of the payment.
    function _second(PqzCore.Op memory o, Second memory c, IPqzSecondAuditor.PqzSecondAuditorArgs calldata a)
        private
        view
    {
        (c.ua, c.payId) = (a.secondAuditorUA, a.payId);
        (c.key, c.v) = secondKey(o.registry, a.secondAuditorUA, a.secondAuditorKeyVersion);
        notParty(c.ua, o.from);
        for (uint256 j; j < o.legs; ++j) {
            notParty(c.ua, o.rec[j]);
        }
        if (o.auditorOn == 1) notParty(c.ua, a.auditorUA);
    }

    /// @notice Steps 1 to 3 for every entry with C (`internal`).
    function secondKey(address registry, bytes32 ua, uint64 signed) internal view returns (address ptr, uint64 v) {
        if (ua == 0) revert IPqzSecondAuditor.SecondAuditorRequired();
        bool proven;
        (v, ptr, proven) = PqzCore._keyOf(registry, ua);
        if (!PqzCore._usable(proven, ptr)) revert IPqzSecondAuditor.SecondAuditorKeyMissing(ua);
        if (v != signed) revert IPqzSecondAuditor.SecondAuditorKeyMoved(ua, signed, v);
    }

    function notParty(bytes32 ua, bytes32 party) internal pure {
        if (ua == party) revert IPqzSecondAuditor.SecondAuditorAsParty(ua);
    }

    /// @dev KV-9 widened by C's key; the others among themselves are `PqzCore._distinct`'s.
    function _distinct(PqzCore.Op memory o, Second memory c) internal view {
        bytes32 h = c.key.codehash;
        bool same = h == o.keyF.codehash || (o.auditorOn == 1 && h == o.keyA.codehash);
        for (uint256 j; j < o.legs; ++j) {
            same = same || h == o.keys[j].codehash;
        }
        if (same) revert IPqzToken.KeyReused(c.ua);
    }

    // ------------------------------------------------------------------ the statement (SAU-0022, SAU-0023)

    /// @dev `header ‖ payId ‖ pk_f ‖ pk_0 … ‖ [pk_a] ‖ pk_c ‖ T ‖ u_0 … ‖ v_0 … ‖ v_f ‖ [v_{a,0} …] ‖ v_{c,0} … ‖ [u_f]`.
    function _buffer(
        PqzCore.Op memory o,
        Second memory c,
        PqzCore.Env memory e,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (bytes memory buf) {
        _canonical(o, c, t, a);
        bytes memory sum = PqzCore._total(o, hint);
        uint256 off = PqzCore.HEADER + 32;
        o.stLen = off + (2 + o.legs + o.auditorOn) * PqzCt.PK + PqzCt.CT + o.outLen;
        buf = PqzCore._buffer(OP, o.stLen, proofLen);
        PqzCore._header(buf, o, e);
        PqzCore._mem(buf, 32, abi.encode(c.id)); // `_header` wrote the token's own
        PqzCore._mem(buf, PqzCore.HEADER, abi.encode(c.payId));
        PqzCore._key(buf, off, o.keyF);
        off += PqzCt.PK;
        for (uint256 j; j < o.legs; ++j) {
            PqzCore._key(buf, off, o.keys[j]);
            off += PqzCt.PK;
        }
        if (o.auditorOn == 1) {
            PqzCore._key(buf, off, o.keyA);
            off += PqzCt.PK;
        }
        PqzCore._key(buf, off, c.key);
        off += PqzCt.PK;
        PqzCore._mem(buf, off, sum);
        _out(o, buf, off + PqzCt.CT, t, a);
    }

    /// @dev Every coefficient below `q`, every `u` not zero.
    function _canonical(
        PqzCore.Op memory o,
        Second memory c,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a
    ) private pure {
        for (uint256 g; g < o.groups; ++g) {
            PqzCore._canon(t.u[g]);
            if (PqzCt.isZero(t.u[g])) revert IPqzToken.ZeroU();
        }
        for (uint256 j; j < o.legs; ++j) {
            PqzCore._canon(t.legs[j].v);
            PqzCore._canon(t.legs[j].vAuditor);
            PqzCore._canon(a.vSecondAuditor[j]);
        }
        PqzCore._canon(t.vFrom);
        PqzCore._canon(a.uFrom);
        if (c.open && PqzCt.isZero(a.uFrom)) revert IPqzToken.ZeroU();
    }

    /// @dev The payment's own ciphertext objects, from `off` on.
    function _out(
        PqzCore.Op memory o,
        bytes memory buf,
        uint256 off,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a
    ) private pure {
        for (uint256 g; g < o.groups; ++g) {
            PqzCore._cd(buf, off, t.u[g]);
            off += PqzCt.PK;
        }
        uint256 m = o.legs;
        for (uint256 j; j < m; ++j) {
            PqzCore._cd(buf, off + PqzCt.V * j, t.legs[j].v);
            PqzCore._cd(buf, off + PqzCt.V * (m + 1 + j), t.legs[j].vAuditor);
            PqzCore._cd(buf, off + PqzCt.V * (m * (1 + o.auditorOn) + 1 + j), a.vSecondAuditor[j]);
        }
        PqzCore._cd(buf, off + PqzCt.V * m, t.vFrom);
        PqzCore._cd(buf, off + PqzCt.V * (m * (2 + o.auditorOn) + 1), a.uFrom);
    }

    // ------------------------------------------------------------------ the authority and the proof (SAU-0031, SAU-0076)

    /// @dev `PqzCore._check` with the entry's own struct and id.
    function _check(
        PqzCore.Op memory o,
        Second memory c,
        bytes memory buf,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private {
        bool offchain = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN;
        o.proofHash = offchain ? PqzCore.offchainProofHash(proof, pqzVerdict) : keccak256(proof);
        PqzCore.requireHolder(o.registry, o.from, _digest(o, c, buf), authSig);
        if (offchain) _verdict(o, c.id, buf, pqzVerdict);
        else _proof(o.stLen, buf, proof);
        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;
    }

    function _verdict(PqzCore.Op memory o, bytes32 id, bytes memory buf, IPqzToken.PqzSignedVerdict calldata pqzVerdict)
        internal
    {
        uint256 len = o.stLen;
        bytes32 sh;
        assembly ("memory-safe") { sh := keccak256(add(buf, 37), len) }
        PqzPoolStmtLib.requireVerdict(sh, o.proofHash, pqzVerdict, id, o.registry, o.domainSeparator);
    }

    function _proof(uint256 len, bytes memory buf, bytes calldata proof) internal view {
        assembly ("memory-safe") { calldatacopy(add(add(buf, 37), len), proof.offset, proof.length) }
        if (!PqzCore.verdict(PqzCore.$().pqz, buf)) revert IPqzToken.ProofRejected();
    }

    /// @dev `PqzCore.authDigest`'s words, then C's UA and key version, `payId` and the record mode.
    function _digest(PqzCore.Op memory o, Second memory c, bytes memory buf) private pure returns (bytes32) {
        bytes32 body;
        uint256 rest = o.stLen - PqzCore.HEADER;
        assembly ("memory-safe") { body := keccak256(add(buf, 677), rest) }
        bytes memory head = new bytes(PqzCore.HEADER);
        assembly ("memory-safe") { mcopy(add(head, 32), add(buf, 37), 640) }
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(AUTH_TYPEHASH, OP),
                head,
                abi.encode(body, o.proofHash, o.named, c.ua, c.v, c.payId, uint8(o.mode))
            )
        );
        return MessageHashUtils.toTypedDataHash(o.domainSeparator, h);
    }

    // ------------------------------------------------------------------ the landing (SAU-0034, SAU-0038, SAU-0078)

    /// @dev `PqzCore._settleMulti` with the blobs and the pointers of an entry with C, its record words and its list entry.
    function _settle(
        PqzCore.Op memory o,
        Second memory c,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a
    ) private returns (bytes32 ref) {
        uint256 h = _mainGroups(o, c.open);
        (bytes memory blob, uint256 end) = _part(o, c, t, a, 0, h);
        address main = SSTORE2.write(blob);
        address other;
        if (h != o.groups) {
            (blob,) = _part(o, c, t, a, h, o.groups);
            other = SSTORE2.write(blob);
        }
        PqzCore._debit(o, main, c.open ? end : 16, c.open ? end + PqzCt.PKP : end);
        ref = PqzCore._sent(o);
        _creditLegs(o, ref, main, other, h);
        _keep(o, c, ref, main, other, t.sealedMemo);
    }

    /// @dev What the state keeps of the landing beside the slots and the debit, and its event.
    function _keep(
        PqzCore.Op memory o,
        Second memory c,
        bytes32 ref,
        address main,
        address other,
        bytes calldata sealedMemo
    ) private {
        PqzCore.PqzStorage storage s = PqzCore.$();
        s.secondAuditorPtrs[ref].blob = main;
        if (o.mode == ZetherTypes.TransferMode.HASH) {
            s.secondAuditorMemos[ref] = abi.encodePacked(o.salt, sealedMemo);
        }
        PqzSecondAuditorStore.storePayId(ref, c.payId);
        PqzSecondAuditorStore.land(
            ref,
            c.ua,
            o.auditorOn == 1,
            o.legs,
            c.open ? PqzSecondAuditorStore.TRANSFER_OPENING : PqzSecondAuditorStore.TRANSFER,
            other
        );
        if (o.auditorOn == 1) PqzCore._recordAuditor(ref, o.auditorUA, uint8(uint256(o.named[2])));
        emit IConfidentialToken.ConfidentialTransferMulti(
            ref, o.from, o.ben, o.fee, o.sendCounter, o.rec, uint8(o.mode), main
        );
    }

    /// @dev A pending slot per leg in leg order, in the blob that holds the leg's group.
    function _creditLegs(PqzCore.Op memory o, bytes32 ref, address main, address other, uint256 h) private {
        for (uint256 j; j < o.legs; ++j) {
            (bool second, uint256 u, uint256 v) = _place(o, j, h);
            PqzCore._credit(o.rec[j], o.vers[j], second ? other : main, u, v, ref);
        }
    }

    /// @dev Where leg `j` stands: in the second blob or not, its group's `u` and its own `v` there.
    function _place(PqzCore.Op memory o, uint256 j, uint256 h)
        private
        pure
        returns (bool second, uint256 u, uint256 v)
    {
        uint256 s = PqzSecondAuditorStore.groupLegs(o.auditorOn);
        u = j / s;
        second = u >= h;
        (uint256 g0, uint256 n) = second ? (h, o.groups - h) : (0, h);
        uint256 head = second ? 0 : 16;
        v = head + PqzCt.PKP * n + _leg(o) * (j - g0 * s);
        u = head + PqzCt.PKP * (u - g0);
    }

    /// @dev The groups of the main blob (`PqzSecondAuditorStore.mainGroups`) from the length of the one-blob form.
    function _mainGroups(PqzCore.Op memory o, bool open) private pure returns (uint256) {
        uint256 one = 16 + PqzCt.PKP * o.groups + _leg(o) * o.legs + PqzCt.VP
            + PqzCore._tailLen(o.legs + o.auditorOn + 1) + (open ? PqzCt.PKP + PqzCore.OPEN * (2 + o.auditorOn) : 0);
        return PqzSecondAuditorStore.mainGroups(o.groups, one, PqzCore.PQZ_BLOB_MAX);
    }

    /// @dev The bytes of a leg: `P(v) ‖ [P(v_a)] ‖ P(v_c) ‖ word(UA)`.
    function _leg(PqzCore.Op memory o) private pure returns (uint256) {
        return PqzCt.VP * (2 + o.auditorOn) + 32;
    }

    /// @dev The blob of the groups `g0 .. g1`: the main one from group 0 on, with the salt before and the sender's part after its
    ///      legs, or the second one, which has neither; `end` the offset after the legs. Written in ascending order, as
    ///      `PqzCore._bundleMulti` (a pack spills zero bytes past its end; 32 bytes of slack).
    function _part(
        PqzCore.Op memory o,
        Second memory c,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        uint256 g0,
        uint256 g1
    ) private pure returns (bytes memory r, uint256 end) {
        uint256 j = g0 * PqzSecondAuditorStore.groupLegs(o.auditorOn);
        uint256 j1 = g1 == o.groups ? o.legs : g1 * PqzSecondAuditorStore.groupLegs(o.auditorOn);
        bytes memory last = PqzSecondAuditorStore.tail(_versions(o, c, j, j1), PqzCore._origin(o));
        if (g0 == 0) last = bytes.concat(_openings(a, c.open, o.auditorOn == 1), o.ownTag, last);
        uint256 at = g0 == 0 ? 16 : 0;
        end = at + PqzCt.PKP * (g1 - g0) + _leg(o) * (j1 - j);
        uint256 len = end + (g0 == 0 ? PqzCt.VP : 0) + (c.open ? PqzCt.PKP : 0) + last.length;
        r = new bytes(len + 32);
        if (g0 == 0) PqzCore._put(r, 0, abi.encodePacked(o.salt));
        for (; g0 < g1; ++g0) {
            PqzCt.packCd(r, at, t.u[g0]);
            at += PqzCt.PKP;
        }
        for (; j < j1; ++j) {
            at = _putLeg(r, at, t.legs[j], a.vSecondAuditor[j]);
        }
        // `at == end`: an opening token has one group, so its only blob is the main one
        if (c.open) {
            PqzCt.packCd(r, at, a.uFrom);
            at += PqzCt.PKP;
        }
        if (len - at != last.length) {
            PqzCt.packCd(r, at, t.vFrom);
            at += PqzCt.VP;
        }
        PqzCore._put(r, at, last);
        assembly ("memory-safe") { mstore(r, len) }
    }

    function _putLeg(bytes memory r, uint256 at, IPqzToken.PqzLeg calldata l, bytes calldata vC)
        private
        pure
        returns (uint256)
    {
        PqzCt.packCd(r, at, l.v);
        at += PqzCt.VP;
        if (l.vAuditor.length != 0) {
            PqzCt.packCd(r, at, l.vAuditor);
            at += PqzCt.VP;
        }
        PqzCt.packCd(r, at, vC);
        PqzCore._put(r, at + PqzCt.VP, abi.encode(l.ua));
        return at + PqzCt.VP + 32;
    }

    /// @dev The key versions of a blob: its own legs' in leg order, the state's auditor's with its copy, C's last.
    function _versions(PqzCore.Op memory o, Second memory c, uint256 j, uint256 j1)
        private
        pure
        returns (uint64[] memory kv)
    {
        uint256 n = j1 - j;
        kv = new uint64[](n + o.auditorOn + 1);
        for (uint256 i; i < n; ++i) {
            kv[i] = o.vers[j + i];
        }
        if (o.auditorOn == 1) kv[n] = o.verA;
        kv[n + o.auditorOn] = c.v;
    }
}

library PqzSecondAuditorTaxBefore {
    uint8 private constant OP = 19;
    /// @dev SAU-0031: the words of `PqzTaxAuth` in their order, then C's UA and key version.
    bytes32 private constant AUTH_TYPEHASH = keccak256(
        "PqzTaxSecondAuditorAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion)"
    );
    bytes32 private constant ARGS_TYPEHASH = keccak256(
        "PqzTaxSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes vNetSecondAuditor,bytes uTax,PqzOpening openingSecondAuditor)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"
    );
    /// @dev The relayed form's outer struct; its referenced types in name order.
    bytes32 private constant UA_TYPEHASH = keccak256(
        "UAPqzPayWithTaxSecondAuditor(bytes32 from,PqzPayWithTaxArgs args,PqzTaxSecondAuditorArgs second,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzPayWithTaxArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor)PqzTaxSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes vNetSecondAuditor,bytes uTax,PqzOpening openingSecondAuditor)"
    );

    /// @dev What the checks give the landing: one word of the stack.
    struct Call {
        PqzCore.Op o;
        PqzTaxLib.Form f;
        PqzSecondAuditorBefore.Second c;
        bytes buf;
    }

    // ------------------------------------------------------------------ the entry and its statement view

    /// @notice `PqzTaxLib.pay` with C on the payee's leg.
    function paySecondAuditor(
        PqzCore.Env memory e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata hint,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public returns (bytes32 ref, PqzCore.Paid memory paid) {
        Call memory x = _prepare(e, t, a, hint, proof.length);
        _check(x, t.taxClass, proof, authSig, pqzVerdict);
        ref = _settle(x, t, a);
        PqzCore._logHeader(x.o, x.buf, proof, PqzTaxLib.HEAD);
        paid = PqzCore._paid(x.o);
    }

    /// @notice The statement of the call at this block, the terms in force first, as `PqzTaxLib.taxStatement`; `binding` 0 for a direct
    ///         call, else the relaying envelope's.
    function taxSecondAuditorStatement(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes32 binding
    ) public view returns (bytes memory) {
        PqzTaxLib._requireTerms(t);
        return PqzCore._stmtOf(_prepare(PqzCore.viewEnv(binding), t, a, msg.data[0:0], 0).buf);
    }

    /// @notice The relayed form: its typehash, the struct words of the op's own members and the self-call. Raw: called with the
    ///         calldata of the enveloped entry.
    function uaPayCall(
        MetaTxLib.UAEnvelope calldata,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_TYPEHASH,
            abi.encode(PqzTaxLib._hashArgs(t), _hashArgs(a), keccak256(proof), keccak256(accHint)),
            abi.encodeCall(
                IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (t, a, proof, pqzAuth, accHint, pqzVerdict)
            )
        );
    }

    function _hashArgs(IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ARGS_TYPEHASH,
                a.auditorUA,
                a.auditorKeyVersion,
                a.auditorCheck,
                a.secondAuditorUA,
                a.secondAuditorKeyVersion,
                keccak256(a.vNetSecondAuditor),
                keccak256(a.uTax),
                PqzTaxLib._hashOpening(a.openingSecondAuditor)
            )
        );
    }

    // ------------------------------------------------------------------ the checks before the proof (SAU-0032)

    /// @dev `PqzTaxLib._prepare`'s order, C's checks before the state's auditor's.
    function _prepare(
        PqzCore.Env memory e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (Call memory x) {
        _parties(x, e, t, a);
        _shapes(x.o, x.f, t, a);
        x.f.envHash = PqzTaxLib._envHash(e.registry, x.f, t);
        _buffer(x, e, t, a, hint, proofLen);
    }

    function _parties(
        Call memory x,
        PqzCore.Env memory e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private view {
        (PqzCore.Op memory o, PqzTaxLib.Form memory f, PqzSecondAuditorBefore.Second memory c) = (x.o, x.f, x.c);
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.psid == PqzSet.PQZH_ID) revert IPqzToken.OpUnsupported(); // no relation with C there
        c.open = s.pqzOpening;
        c.id = c.open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID;
        (f.open, f.feeLeg, f.aud) = (c.open, t.feePayee != 0, t.vNetAuditor.length != 0);
        o.named = [a.auditorUA, bytes32(uint256(a.auditorKeyVersion)), bytes32(uint256(a.auditorCheck))];
        _parse(o, e, f.aud, t);
        _second(o, c, t, a);
        PqzTaxLib._parties(o, e, f, t);
        PqzSecondAuditorBefore._distinct(o, c);
    }

    /// @dev The twin's reading of the call: the token's own mode, no decoy fee.
    function _parse(PqzCore.Op memory o, PqzCore.Env memory e, bool aud, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        private
        view
    {
        e.mode = PqzCore._defaultMode();
        PqzCore._bindMode(e);
        (o.op, o.opTag, o.mode, o.auditorOn) = (OP, PqzSet.TAX_AUD2_OP_TAG, e.mode, aud ? 1 : 0);
        (o.p, o.validUntil, o.shieldIn, o.from) = (t.p, t.validUntilBlock, t.shieldIn, t.fromUA);
        (o.kv, o.ben, o.salt, o.ownTag) = (t.keyVersion, t.beneficiaryUA, t.salt, t.ownTag);
        PqzCore._common(o, e);
        if (o.fee >= PqzCore.VALUE_BOUND) revert IPqzToken.AmountOutOfRange(o.fee, PqzCore.VALUE_BOUND);
    }

    /// @dev SAU-0004, steps 1 to 4: C is none of the payer, the payee, the tax account, the fee payee and the auditor named.
    function _second(
        PqzCore.Op memory o,
        PqzSecondAuditorBefore.Second memory c,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private view {
        c.ua = a.secondAuditorUA;
        (c.key, c.v) = PqzSecondAuditorBefore.secondKey(o.registry, c.ua, a.secondAuditorKeyVersion);
        PqzSecondAuditorBefore.notParty(c.ua, t.fromUA);
        PqzSecondAuditorBefore.notParty(c.ua, t.payee);
        PqzSecondAuditorBefore.notParty(c.ua, t.taxAccount);
        PqzSecondAuditorBefore.notParty(c.ua, t.feePayee); // 0 without a fee leg, which C is not
        if (o.auditorOn == 1) PqzSecondAuditorBefore.notParty(c.ua, a.auditorUA);
    }

    /// @dev SAU-0024: both auditors on a token without the opening where one group would hold more hints than the set accepts: the
    ///      payee's leg alone in the payment group, the tax leg and the fee leg under `uTax`.
    function _split(PqzTaxLib.Form memory f) private pure returns (bool) {
        return PqzSet.TAX_AUD2_TWO_GROUPS && f.aud && !f.open;
    }

    /// @dev `PqzTaxLib._shapes` of the forms with C: its copy, the second group's `u` in the field of the form's own, its opening
    ///      after the payment group's in what `memoHash` covers.
    function _shapes(
        PqzCore.Op memory o,
        PqzTaxLib.Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private pure {
        bool two = _split(f);
        PqzTaxLib._part(a.vNetSecondAuditor, PqzCt.V);
        PqzTaxLib._part(a.uTax, two ? PqzCt.PK : 0);
        if (two && PqzCt.isZero(a.uTax)) revert IPqzToken.ZeroU();
        bool hash = o.mode == ZetherTypes.TransferMode.HASH;
        if (t.sealedMemo.length != (hash ? 2 + 40 * o.legs : 0)) revert IPqzToken.BadPayload(t.sealedMemo.length);
        _fields(f, t, f.feeLeg && !two);
        bytes memory os = _openings(f, t, a);
        bytes memory pre = PqzCore._memoPre(hash, t.salt, t.sealedMemo, t.ownTag);
        bytes memory fee = PqzTaxLib._feeOpenings(f, t);
        o.memoHash = f.open ? keccak256(abi.encodePacked(pre, keccak256(bytes.concat(os, fee)))) : keccak256(pre);
    }

    /// @dev The twin's own fields, `uFee` present exactly when `ownFee`: a fee leg in a group of its own.
    function _fields(PqzTaxLib.Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t, bool ownFee) private pure {
        (uint256 pk, uint256 v) = (PqzCt.PK, PqzCt.V);
        PqzTaxLib._part(t.uPay, pk);
        PqzTaxLib._part(t.vNet, v);
        PqzTaxLib._part(t.vTax, v);
        PqzTaxLib._part(t.vFrom, v);
        PqzTaxLib._part(t.uFrom, f.open ? pk : 0);
        PqzTaxLib._part(t.vNetAuditor, f.aud ? v : 0);
        PqzTaxLib._part(t.vTaxAuditor, f.aud ? v : 0);
        PqzTaxLib._part(t.uFee, ownFee ? pk : 0);
        PqzTaxLib._part(t.vFee, f.feeLeg ? v : 0);
        PqzTaxLib._part(t.vFeeAuditor, f.feeLeg && f.aud ? v : 0);
        if (!f.feeLeg && (t.feeRateLo != 0 || t.feeFloor != 0)) {
            revert IPqzToken.BadPayload(t.feeRateLo != 0 ? t.feeRateLo : t.feeFloor);
        }
        if (PqzCt.isZero(t.uPay) || (f.open && PqzCt.isZero(t.uFrom)) || (ownFee && PqzCt.isZero(t.uFee))) {
            revert IPqzToken.ZeroU();
        }
    }

    /// @dev The payment group's openings in blob order, C's last.
    function _openings(
        PqzTaxLib.Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private pure returns (bytes memory) {
        return bytes.concat(PqzTaxLib._mainOpenings(f, t), PqzCore._opening(a.openingSecondAuditor, f.open));
    }

    // ------------------------------------------------------------------ the statement (SAU-0024)

    /// @dev `header ‖ block ‖ pk_f ‖ pk_payee ‖ pk_tax ‖ [pk_fee] ‖ [pk_a] ‖ pk_c ‖ Σ ‖ u_pay ‖ [u_fee or u_tax] ‖ [u_f] ‖ v_N ‖ v_T ‖
    ///      [v_F] ‖ v_f ‖ [v_aN ‖ v_aT ‖ [v_aF]] ‖ v_cN` (`PqzSet.STMT_TAX_AUD2_<SFA>` bytes).
    function _buffer(
        Call memory x,
        PqzCore.Env memory e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata hint,
        uint256 proofLen
    ) private view {
        PqzCore.Op memory o = x.o;
        bytes memory sum = PqzCore._total(o, hint);
        uint256 us = t.uPay.length + t.uFee.length + a.uTax.length + t.uFrom.length;
        o.stLen = PqzTaxLib.HEAD + PqzCt.PK * (2 + o.legs + o.auditorOn) + PqzCt.CT + us + PqzCt.V
            * (2 + o.legs * (1 + o.auditorOn));
        bytes memory buf = PqzCore._buffer(OP, o.stLen, proofLen);
        x.buf = buf;
        PqzCore._header(buf, o, e);
        PqzCore._mem(buf, 32, abi.encode(x.c.id)); // `_header` wrote the token's own
        PqzTaxLib._block(buf, x.f, t);
        uint256 off = _keys(buf, o);
        PqzCore._key(buf, off, x.c.key);
        off += PqzCt.PK;
        PqzCore._mem(buf, off, sum);
        off = PqzTaxLib._cat(buf, off + PqzCt.CT, t.uPay);
        off = PqzTaxLib._cat(buf, off, t.uFee);
        off = PqzTaxLib._cat(buf, off, a.uTax); // one of the two is empty
        off = PqzTaxLib._cat(buf, off, t.uFrom);
        PqzTaxLib._cat(buf, _values(buf, off, t), a.vNetSecondAuditor);
    }

    /// @dev The twin's keys, and the offset after them.
    function _keys(bytes memory buf, PqzCore.Op memory o) private view returns (uint256 off) {
        off = PqzTaxLib.HEAD;
        PqzCore._key(buf, off, o.keyF);
        off += PqzCt.PK;
        for (uint256 j; j < o.legs; ++j) {
            PqzCore._key(buf, off, o.keys[j]);
            off += PqzCt.PK;
        }
        if (o.auditorOn == 1) {
            PqzCore._key(buf, off, o.keyA);
            off += PqzCt.PK;
        }
    }

    /// @dev The twin's `v`s, and the offset after them.
    function _values(bytes memory buf, uint256 off, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        private
        pure
        returns (uint256)
    {
        off = PqzTaxLib._cat(buf, off, t.vNet);
        off = PqzTaxLib._cat(buf, off, t.vTax);
        off = PqzTaxLib._cat(buf, off, t.vFee);
        off = PqzTaxLib._cat(buf, off, t.vFrom);
        off = PqzTaxLib._cat(buf, off, t.vNetAuditor);
        off = PqzTaxLib._cat(buf, off, t.vTaxAuditor);
        return PqzTaxLib._cat(buf, off, t.vFeeAuditor);
    }

    // ------------------------------------------------------------------ the authority and the proof (SAU-0031, SAU-0076)

    /// @dev `PqzTaxLib._check` with the entry's own struct and id, under the twin's purpose.
    function _check(
        Call memory x,
        uint8 taxClass,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private {
        (PqzCore.Op memory o, bytes memory buf) = (x.o, x.buf);
        bool offchain = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN;
        o.proofHash = offchain ? PqzCore.offchainProofHash(proof, pqzVerdict) : keccak256(proof);
        PqzCore.requireSigned(
            o.registry, o.from, PqzTaxLib.PURPOSE_PQZ_TAX_AUTH, _digest(o, x.c, buf, taxClass), authSig
        );
        if (offchain) PqzSecondAuditorBefore._verdict(o, x.c.id, buf, pqzVerdict);
        else PqzSecondAuditorBefore._proof(o.stLen, buf, proof);
        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;
    }

    /// @dev `PqzTaxLib.authDigest`'s words, then C's UA and key version.
    function _digest(PqzCore.Op memory o, PqzSecondAuditorBefore.Second memory c, bytes memory buf, uint8 taxClass)
        private
        pure
        returns (bytes32)
    {
        bytes32 body;
        uint256 rest = o.stLen - PqzTaxLib.HEAD;
        assembly ("memory-safe") { body := keccak256(add(buf, 1061), rest) }
        bytes memory head = new bytes(PqzTaxLib.HEAD);
        assembly ("memory-safe") { mcopy(add(head, 32), add(buf, 37), 1024) }
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(AUTH_TYPEHASH, OP), head, abi.encode(taxClass, body, o.proofHash, o.named, c.ua, c.v)
            )
        );
        return MessageHashUtils.toTypedDataHash(o.domainSeparator, h);
    }

    // ------------------------------------------------------------------ the landing (SAU-0034, SAU-0038)

    /// @dev `PqzTaxLib._settle` with the blobs, the pointers and the records of an entry with C.
    function _settle(
        Call memory x,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private returns (bytes32 ref) {
        (PqzCore.Op memory o, PqzTaxLib.Form memory f) = (x.o, x.f);
        (bytes memory blob, uint256 z) = _mainBlob(x, t, a);
        address main = SSTORE2.write(blob);
        address other;
        if (_split(f)) other = SSTORE2.write(_secondGroup(o, f, t, a));
        else if (f.feeLeg) other = SSTORE2.write(_feeBlob(o, f, t));
        PqzCore._debit(o, main, f.open ? z : 16, f.open ? z + PqzCt.PKP : z);
        ref = PqzCore._sent(o);
        _credits(o, f, ref, main, other);
        if (o.mode == ZetherTypes.TransferMode.HASH) {
            PqzCore.$().secondAuditorMemos[ref] = abi.encodePacked(o.salt, t.sealedMemo);
        }
        if (f.aud) PqzCore._recordAuditor(ref, o.auditorUA, uint8(uint256(o.named[2])));
        _records(o, f, t, ref, main, other);
        PqzSecondAuditorStore.land(ref, x.c.ua, f.aud, o.legs, PqzSecondAuditorStore.TAXED, address(0));
        PqzTaxLib._emit(t, o, ref, main, other);
    }

    /// @dev One pending slot per leg in leg order: the tax account's in the second group where there is one, the fee payee's in the
    ///      second blob always.
    function _credits(PqzCore.Op memory o, PqzTaxLib.Form memory f, bytes32 ref, address main, address other) private {
        uint256 leg = PqzCt.VP * (1 + o.auditorOn) + 32;
        uint256 v0 = 16 + PqzCt.PKP;
        PqzCore._credit(o.rec[0], o.vers[0], main, 16, v0, ref);
        uint256 at = PqzCt.PKP; // the second blob's first leg
        if (_split(f)) {
            PqzCore._credit(o.rec[1], o.vers[1], other, 0, at, ref);
            at += leg;
        } else {
            PqzCore._credit(o.rec[1], o.vers[1], main, 16, v0 + leg + PqzCt.VP, ref);
        }
        if (f.feeLeg) PqzCore._credit(o.rec[2], o.vers[2], other, 0, at, ref);
    }

    /// @dev The entry's pointer with the versions of the landing's words and of its fee, and the taxed record under `ref`, one word
    ///      for both blobs; the state's auditor stands in the entry's own record alone.
    function _records(
        PqzCore.Op memory o,
        PqzTaxLib.Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 ref,
        address main,
        address other
    ) private {
        PqzCore.PqzStorage storage s = PqzCore.$();
        PqzCore.EntryPtr storage e = s.secondAuditorPtrs[ref];
        e.blob = main;
        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = ConfTaxLib.versionsNow(t.taxClass, f.feeLeg);
        if (s.pqzVerifyMode == PqzCore.OFFCHAIN) e.verifierFeeVersion = s.verifierFeeVersion;
        e.publicFee = t.beneficiaryUA != 0;
        bool shared = f.aud && o.auditorUA == s.auditorUA; // ABS-0010, as the twin's record
        uint8 part = 1 | uint8(uint256(o.named[2])) << PqzCore.PART_CHECK
            | (shared && s.auditorList ? PqzCore.PART_SHARED : 0) | (_split(f) ? PqzCore.PART_SPLIT : 0);
        PqzCore.TaxedBlob memory r;
        (r.other, r.taxClass, r.part) = (other, t.taxClass, part);
        if (shared) r.auditorEpoch = s.auditorEpoch;
        (r.opening, r.auditorOn, r.feeLeg) = (f.open, f.aud, f.feeLeg);
        (r.envelope0, r.envelope1, r.sealedRef) =
        (t.envelopePayee.length != 0, t.envelopeTax.length != 0, t.sealedRef.length != 0);
        s.secondAuditorTaxedBlobs[ref] = r;
    }

    // ------------------------------------------------------------------ the blobs (SAU-0038, form 3)

    /// @dev `R ‖ [P(u_f)] ‖ P(v_f) ‖ [openings] ‖ ownTag ‖ kv ‖ origin ‖ u8(0x80 ∣ n)` with `z` the length of `R`; `R = salt ‖ P(u_pay) ‖
    ///      P(v_N) ‖ [P(v_aN)] ‖ P(v_cN) ‖ payee ‖ [P(v_T) ‖ [P(v_aT)] ‖ taxAccount] ‖ payId ‖ references`, the tax leg in the other blob where
    ///      the payment is in two groups. Written in ascending order (a pack spills zero bytes past its end; 32 bytes of slack).
    function _mainBlob(
        Call memory x,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private pure returns (bytes memory r, uint256 z) {
        (PqzCore.Op memory o, PqzTaxLib.Form memory f) = (x.o, x.f);
        bool two = _split(f);
        bytes memory refs = bytes.concat(t.payId, PqzTaxLib._refs(t));
        bytes memory end = bytes.concat(
            _openings(f, t, a), o.ownTag, PqzSecondAuditorStore.tail(_versions(o, x.c, two), PqzCore._origin(o))
        );
        z = 16 + PqzCt.PKP + PqzCt.VP + (PqzCt.VP * (1 + o.auditorOn) + 32) * (two ? 1 : 2) + refs.length;
        uint256 len = z + (f.open ? PqzCt.PKP : 0) + PqzCt.VP + end.length;
        r = new bytes(len + 32);
        PqzCore._put(r, 0, abi.encodePacked(o.salt));
        PqzCore._put(r, _legs(r, t, a, two), refs);
        uint256 at = z;
        if (f.open) at = PqzTaxLib._pack(r, at, t.uFrom, PqzCt.PKP);
        PqzCore._put(r, PqzTaxLib._pack(r, at, t.vFrom, PqzCt.VP), end);
        assembly ("memory-safe") { mstore(r, len) }
    }

    function _legs(
        bytes memory r,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bool two
    ) private pure returns (uint256 at) {
        at = PqzTaxLib._pack(r, 16, t.uPay, PqzCt.PKP);
        at = PqzTaxLib._pack(r, at, t.vNet, PqzCt.VP);
        if (t.vNetAuditor.length != 0) at = PqzTaxLib._pack(r, at, t.vNetAuditor, PqzCt.VP);
        at = PqzTaxLib._leg(r, at, a.vNetSecondAuditor, msg.data[0:0], t.payee);
        if (!two) at = PqzTaxLib._leg(r, at, t.vTax, t.vTaxAuditor, t.taxAccount);
    }

    /// @dev The main blob's key versions: its legs' in leg order, the state's auditor's with its copy, C's last.
    function _versions(PqzCore.Op memory o, PqzSecondAuditorBefore.Second memory c, bool two)
        private
        pure
        returns (uint64[] memory kv)
    {
        uint256 k = two ? 1 : 2;
        kv = new uint64[](k + o.auditorOn + 1);
        kv[0] = o.vers[0];
        if (!two) kv[1] = o.vers[1];
        if (o.auditorOn == 1) kv[k] = o.verA;
        kv[k + o.auditorOn] = c.v;
    }

    /// @dev `P(u_tax) ‖ P(v_T) ‖ P(v_aT) ‖ taxAccount ‖ [P(v_F) ‖ P(v_aF) ‖ feePayee] ‖ kv ‖ origin ‖ u8(0x80 ∣ m)`.
    function _secondGroup(
        PqzCore.Op memory o,
        PqzTaxLib.Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private pure returns (bytes memory r) {
        uint64[] memory kv = new uint64[](o.legs);
        kv[0] = o.vers[1];
        if (f.feeLeg) kv[1] = o.vers[2];
        kv[o.legs - 1] = o.verA;
        bytes memory end = PqzSecondAuditorStore.tail(kv, PqzCore._origin(o));
        uint256 len = PqzCt.PKP + (o.legs - 1) * (2 * PqzCt.VP + 32) + end.length;
        r = new bytes(len + 32);
        uint256 at = PqzTaxLib._pack(r, 0, a.uTax, PqzCt.PKP);
        at = PqzTaxLib._leg(r, at, t.vTax, t.vTaxAuditor, t.taxAccount);
        if (f.feeLeg) at = PqzTaxLib._leg(r, at, t.vFee, t.vFeeAuditor, t.feePayee);
        PqzCore._put(r, at, end);
        assembly ("memory-safe") { mstore(r, len) }
    }

    /// @dev The twin's fee blob with the count byte marked: it holds nothing for C.
    function _feeBlob(PqzCore.Op memory o, PqzTaxLib.Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        private
        pure
        returns (bytes memory r)
    {
        r = PqzTaxLib._feeBlob(o, f, t);
        r[r.length - 1] |= bytes1(uint8(PqzSecondAuditorStore.MARK));
    }
}
