// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {ZetherTypes} from "../zether/ZetherTypes.sol";
import {IPqzSecondAuditor} from "./IPqzSecondAuditor.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSecondAuditorStore} from "./PqzSecondAuditorStore.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzViewLib} from "./PqzViewLib.sol";
import {PqzPoolStmtLib} from "./pool/PqzPoolStmtLib.sol";

/// @title The PQZ transfer with a second auditor C (spec 2026-12-27-second-auditor.md, SAU-0022, SAU-0023, SAU-0030 to SAU-0032):
///        op 18, `R_TXM2` under `PQZL_AUD2_ID` and, on an opening token, `R_TXS2` under `PQZL_AUD2_SPLIT_ID`.
/// @notice **UNAUDITED.** Linked library over the token's `scaas.pqz`, `address(this)` the token; the steps it shares with op 7
///         are `internal` in `PqzCore`. The built statements, digests and blobs are none of these: the op, its tag, the id,
///         the signed struct and the marked count byte are its own.
library PqzSecondAuditorLib {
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
        _shrink(buf, PqzCore.HEADER);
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
        bytes memory head = _answerHead(
            UA_TYPEHASH, PqzViewLib.hashMulti(t), _hashArgs(a), keccak256(proof), keccak256(accHint)
        );
        _answer(
            head,
            abi.encodeCall(
                IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (t, a, proof, pqzAuth, accHint, pqzVerdict)
            )
        );
    }

    /// @dev The ABI answer `(bytes32, bytes, bytes)` of a relayed form up to its last member, the self-call, which the caller encodes
    ///      next in memory: `_answer` returns the two as they stand. The call is so held once here, not twice.
    function _answerHead(bytes32 typehash, bytes32 a, bytes32 b, bytes32 c, bytes32 d)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(typehash, uint256(0x60), uint256(0x100), uint256(0x80), a, b, c, d);
    }

    function _answer(bytes memory head, bytes memory data) internal pure {
        assembly ("memory-safe") {
            if iszero(eq(data, add(head, 0x120))) { revert(0, 0) } // allocated one after the other
            return(add(head, 0x20), add(0x120, and(add(mload(data), 31), not(31))))
        }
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
        // SAU-0030: several payees on an opening token, before any field. SAU-0025: a payment with C from a balance is
        // PQZL alone, as the taxed payment is, so a token whose own proofs are PQZH has none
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
        uint256 off = PqzCore.HEADER + 32;
        uint256 keys = (2 + o.legs + o.auditorOn) * PqzCt.PK;
        o.stLen = off + keys + PqzCt.CT + o.outLen;
        buf = _bufferOver(PqzCore._total(o, hint), OP, o.stLen, proofLen, off + keys);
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
        _out(o, buf, off + PqzCt.PK + PqzCt.CT, t, a); // the sum between them stands since `_bufferOver`
    }

    /// @dev `PqzCore._buffer` in the memory of the sum `sum` and of its scratch, both dead after it, the sum moved to `off` of the
    ///      statement: memory is paid by its peak. Not zeroed: the caller writes every other byte.
    function _bufferOver(bytes memory sum, uint8 op, uint256 stLen, uint256 proofLen, uint256 off)
        internal
        pure
        returns (bytes memory buf)
    {
        assembly ("memory-safe") {
            buf := sum
            mcopy(add(add(buf, 37), off), add(sum, 32), mload(sum)) // before the words below, which overwrite it
            let n := add(add(5, stLen), proofLen)
            mstore(buf, n)
            mstore(add(buf, 32), or(shl(248, op), shl(216, stLen)))
            mstore(0x40, and(add(add(buf, n), 63), not(31)))
        }
    }

    /// @dev Cuts a verified buffer to its first `head` statement bytes and gives the rest back: the blobs, their init code and the
    ///      event's bytes take its place. Nothing allocated after the buffer is read after this.
    function _shrink(bytes memory buf, uint256 head) internal pure {
        assembly ("memory-safe") {
            mstore(buf, add(5, head))
            mstore(0x40, and(add(add(buf, head), 68), not(31)))
        }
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
        o.proofHash = offchain && proof.length == 0
            ? PqzCore.offchainProofHash(proof, pqzVerdict)
            : _putProof(o.stLen, buf, proof);
        PqzCore.requireHolder(o.registry, o.from, _digest(o, c, buf), authSig);
        if (offchain) _verdict(o, c.id, buf, pqzVerdict);
        else _proof(buf);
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

    /// @dev The proof in its place after the statement, hashed there: `keccak256(proof)` would copy it once more.
    function _putProof(uint256 len, bytes memory buf, bytes calldata proof) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := add(add(buf, 37), len)
            calldatacopy(p, proof.offset, proof.length)
            h := keccak256(p, proof.length)
        }
    }

    function _proof(bytes memory buf) internal view {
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
