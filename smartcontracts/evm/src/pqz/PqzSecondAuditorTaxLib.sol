// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {ZetherTypes} from "../zether/ZetherTypes.sol";
import {IPqzSecondAuditorTax} from "./IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSecondAuditorLib} from "./PqzSecondAuditorLib.sol";
import {PqzSecondAuditorStore} from "./PqzSecondAuditorStore.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzTaxLib} from "./PqzTaxLib.sol";
import {PqzPoolStmtLib} from "./pool/PqzPoolStmtLib.sol";

/// @title The taxed payment with a second auditor C on the kinds 12 and 13 (spec 2026-12-27-second-auditor.md, SAU-0024, SAU-0030 to
///        SAU-0032, SAU-0038): op 19, `R_TX_TAX2` under `PQZL_AUD2_ID`, on an opening token under `PQZL_AUD2_SPLIT_ID`.
/// @notice **UNAUDITED.** Linked library over the token's `scaas.pqz`, `address(this)` the token; the parties, the envelopes, the
///         rule block, the openings and the fee blob are `PqzTaxLib`'s own functions (`internal`, compiled in), so both payments have
///         one text of each. C has a copy of the payee's leg alone (SAU-0002).
library PqzSecondAuditorTaxLib {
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
        PqzSecondAuditorLib.Second c;
        bytes buf; // the sum until `_buffer`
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
        PqzSecondAuditorLib._shrink(x.buf, PqzTaxLib.HEAD);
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
        bytes memory head = PqzSecondAuditorLib._answerHead(
            UA_TYPEHASH, PqzTaxLib._hashArgs(t), _hashArgs(a), keccak256(proof), keccak256(accHint)
        );
        PqzSecondAuditorLib._answer(
            head,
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
        x.buf = PqzCore._total(x.o, hint); // here, not in `_buffer`: via-IR has no stack left for it there
        _buffer(x, e, t, a, proofLen);
    }

    function _parties(
        Call memory x,
        PqzCore.Env memory e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private view {
        (PqzCore.Op memory o, PqzTaxLib.Form memory f, PqzSecondAuditorLib.Second memory c) = (x.o, x.f, x.c);
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.psid == PqzSet.PQZH_ID) revert IPqzToken.OpUnsupported(); // no relation with C there
        c.open = s.pqzOpening;
        c.id = c.open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID;
        (f.open, f.feeLeg, f.aud) = (c.open, t.feePayee != 0, t.vNetAuditor.length != 0);
        o.named = [a.auditorUA, bytes32(uint256(a.auditorKeyVersion)), bytes32(uint256(a.auditorCheck))];
        _parse(o, e, f.aud, t);
        _second(o, c, t, a);
        PqzTaxLib._parties(o, e, f, t);
        PqzSecondAuditorLib._distinct(o, c);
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
        PqzSecondAuditorLib.Second memory c,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a
    ) private view {
        c.ua = a.secondAuditorUA;
        (c.key, c.v) = PqzSecondAuditorLib.secondKey(o.registry, c.ua, a.secondAuditorKeyVersion);
        PqzSecondAuditorLib.notParty(c.ua, t.fromUA);
        PqzSecondAuditorLib.notParty(c.ua, t.payee);
        PqzSecondAuditorLib.notParty(c.ua, t.taxAccount);
        PqzSecondAuditorLib.notParty(c.ua, t.feePayee); // 0 without a fee leg, which C is not
        if (o.auditorOn == 1) PqzSecondAuditorLib.notParty(c.ua, a.auditorUA);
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
        uint256 proofLen
    ) private view {
        PqzCore.Op memory o = x.o;
        uint256 at = PqzTaxLib.HEAD + PqzCt.PK * (2 + o.legs + o.auditorOn);
        o.stLen = at + PqzCt.CT + t.uPay.length + t.uFee.length + a.uTax.length + t.uFrom.length + PqzCt.V
            * (2 + o.legs * (1 + o.auditorOn));
        bytes memory buf = PqzSecondAuditorLib._bufferOver(x.buf, OP, o.stLen, proofLen, at);
        x.buf = buf;
        PqzCore._header(buf, o, e);
        PqzCore._mem(buf, 32, abi.encode(x.c.id)); // `_header` wrote the token's own
        PqzTaxLib._block(buf, x.f, t);
        uint256 off = _keys(buf, o);
        PqzCore._key(buf, off, x.c.key);
        off = PqzTaxLib._cat(buf, off + PqzCt.PK + PqzCt.CT, t.uPay); // the sum between them stands since `_bufferOver`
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
        o.proofHash = offchain && proof.length == 0
            ? PqzCore.offchainProofHash(proof, pqzVerdict)
            : PqzSecondAuditorLib._putProof(o.stLen, buf, proof);
        PqzCore.requireSigned(
            o.registry, o.from, PqzTaxLib.PURPOSE_PQZ_TAX_AUTH, _digest(o, x.c, buf, taxClass), authSig
        );
        if (offchain) PqzSecondAuditorLib._verdict(o, x.c.id, buf, pqzVerdict);
        else PqzSecondAuditorLib._proof(buf);
        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;
    }

    /// @dev `PqzTaxLib.authDigest`'s words, then C's UA and key version.
    function _digest(PqzCore.Op memory o, PqzSecondAuditorLib.Second memory c, bytes memory buf, uint8 taxClass)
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
    function _versions(PqzCore.Op memory o, PqzSecondAuditorLib.Second memory c, bool two)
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
