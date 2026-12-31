// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../ua/IUARegistry.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ZetherTypes} from "../zether/ZetherTypes.sol";
import {ConfTaxLib} from "../regulated/ConfTaxLib.sol";
import {RegulatedLib} from "../regulated/RegulatedLib.sol";
import {Versions} from "../common/Versions.sol";
import {IRegulatedToken} from "../regulated/IRegulatedToken.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzCore} from "./PqzCore.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {PqzPoolStmtLib} from "./pool/PqzPoolStmtLib.sol";
import {IPqzPool} from "./pool/IPqzPool.sol";
import {POOL_SINK} from "./pool/PqzPoolTypes.sol";

/// @title Op 16, the taxed confidential payment of the kinds 12 and 13 (spec 2026-12-22-pqz-taxed-payment.md §4.3, §5; PTX-0021,
///        PTX-0031 to PTX-0035): a `DELEGATECALL` library of those kinds' release beside the four of plan 5h D14, in the ERC-7201
///        namespace `scaas.pqz`; the shared steps are `internal` in `PqzCore`, compiled in. The feature, the live class, the
///        regulated hooks and the comparison with the terms in force are the token's (`PqzTaxLayer`), before this library.
/// @notice **UNAUDITED.** `address(this)` is the token. The legs in order: the payee (net), the tax account (tax), the fee
///         payee (fee, only when named); `R_TX_TAX` proves the rule over the block's words, which the token wrote.
library PqzTaxLib {
    /// @notice The op byte of the precompile input, the authorization and the verdict (spec §6.2).
    uint8 internal constant OP = 16;
    /// @dev The statement's words before the body: the debit header (20), then the rule block (12, PTX-0001).
    uint256 internal constant HEAD = 1_024;
    /// @notice A payment envelope (PTX-0011) and an opening token's sealed reference (PTX-0016).
    uint256 internal constant ENVELOPE_BYTES = 1_680;
    uint256 internal constant SEALED_REF_BYTES = 80;
    /// @dev ZAP-0054 / PQP-0080: the payment KEM family `pqz-pool`.
    uint8 private constant KEM_FAMILY = 2;
    /// @notice PTX-0032: the purpose of `PqzTaxAuth`, its own and in no list of `UAKinds`: a route told a purpose can refuse it.
    bytes32 internal constant PURPOSE_PQZ_TAX_AUTH = keccak256("scaas.ua.purpose.pqz-tax-auth.v1");
    /// @notice PTX-0032: `PqzAuth`'s fields from `op` to `memoHash` letter for letter, the twelve block words, the class, the
    ///         statement after byte 1,024 and the proof by hash, then the payment's named auditor, its key version and the check
    ///         flag (ABS-0010).
    bytes32 internal constant TAX_AUTH_TYPEHASH = keccak256(
        "PqzTaxAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)"
    );
    bytes32 private constant TH_ARGS = keccak256(
        "PqzPayWithTaxArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"
    );
    bytes32 private constant TH_OPENING = keccak256("PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)");

    /// @dev What the form `(S, F, A)` fixes, and the block's last word.
    struct Form {
        bool open; // S
        bool feeLeg; // F
        bool aud; // A
        bytes32 envHash;
    }

    // ------------------------------------------------------------------ the payment

    /// @notice The checks of PTX-0033 from step 3 on, the statement, the buyer's `PqzTaxAuth`, the proof (`OFFCHAIN`: a verdict
    ///         under the tax id), then the debit, a credit per leg, the blobs with their records, the entry and the event.
    ///         Returns the entry and `paid`, as `PqzTransferLib`: the token pays the public fee from `SHIELD_POOL`.
    function pay(
        PqzCore.Env memory e,
        bytes32[3] memory named,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata hint,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public returns (bytes32 ref, PqzCore.Paid memory paid) {
        (PqzCore.Op memory o, Form memory f, bytes memory buf) = _prepare(e, named, t, hint, proof.length);
        _check(o, f, buf, t.taxClass, proof, authSig, pqzVerdict);
        ref = _settle(o, f, t);
        PqzCore._logHeader(o, buf, proof, HEAD);
        paid = PqzCore._paid(o);
    }

    // ------------------------------------------------------------------ views (the face's declared forwarders, `entries.json`)

    /// @notice The statement `pay` would verify for `t` (PTX-0033): the terms in force first, as the payment's entry reads them,
    ///         then the same checks and the same bytes. `binding` as `transferSingleStatement`'s.
    function taxStatement(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes32 binding
    ) external view returns (bytes memory) {
        _requireTerms(t);
        (,, bytes memory buf) = _prepare(
            PqzCore.viewEnv(binding),
            [auditorUA, bytes32(uint256(auditorKeyVersion)), bytes32(uint256(auditorCheck))],
            t,
            msg.data[0:0],
            0
        );
        return PqzCore._stmtOf(buf);
    }

    /// @dev `ConfTaxLib.requirePqzTerms`, the words alone encoded.
    function _requireTerms(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) internal view {
        ConfTaxLib.PaymentTerms memory p;
        (p.taxClass, p.payee, p.taxAccount) = (t.taxClass, t.payee, t.taxAccount);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap);
        (p.minAmt, p.feeLeg, p.feeRateLo, p.feeFloor) = (t.minAmt, t.feePayee != 0, t.feeRateLo, t.feeFloor);
        ConfTaxLib.requireTerms(p);
    }

    /// @notice `RegulatedBase._confMinAmtBody`, `_confFeeFloorsBody`, `_confTaxAccountBody` for the faces of kinds 12 and 13; the
    ///         other views of the tax configuration go to `ConfTaxLib` itself.
    function confMinAmt() external view returns (uint64 value, uint64 pending, uint64 eta, uint16 version) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        version = Versions.inForce(r.minAmtVersion, r.minAmtEta);
        (value, pending, eta) = ConfTaxLib.minAmt();
    }

    function confFeeFloors()
        external
        view
        returns (uint32 rate, uint64 floor, uint32 pendingRate, uint64 pendingFloor, uint64 eta, uint16 version)
    {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        version = Versions.inForce(r.feeFloorsVersion, r.feeFloorsEta);
        (rate, floor, pendingRate, pendingFloor, eta) = ConfTaxLib.feeFloors();
    }

    function confTaxAccount() external view returns (bytes32) {
        return RegulatedLib.$().defaultTaxAccount;
    }

    /// @notice PTX-0021: the id of the token's taxed statements, by its opening flag.
    function taxId() internal view returns (bytes32) {
        return PqzCore.$().pqzOpening ? PqzSet.PQZL_TAX_SPLIT_ID : PqzSet.PQZL_TAX_ID;
    }

    // ------------------------------------------------------------------ the checks and the statement

    function _prepare(
        PqzCore.Env memory e,
        bytes32[3] memory named,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (PqzCore.Op memory o, Form memory f, bytes memory buf) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        e.mode = PqzCore._defaultMode();
        PqzCore._bindMode(e);
        (f.open, f.feeLeg, f.aud) = (s.pqzOpening, t.feePayee != 0, t.vNetAuditor.length != 0);
        o.op = OP;
        o.named = named;
        o.opTag = PqzSet.TAX_OP_TAG;
        o.mode = e.mode;
        o.auditorOn = f.aud ? 1 : 0;
        (o.p, o.validUntil, o.shieldIn, o.from) = (t.p, t.validUntilBlock, t.shieldIn, t.fromUA);
        (o.kv, o.ben, o.salt, o.ownTag) = (t.keyVersion, t.beneficiaryUA, t.salt, t.ownTag);
        PqzCore._common(o, e);
        // step 5: no decoy fee on this entry; the creation bounds keep the sum below 2^64 (the word's range all the same)
        if (o.fee >= PqzCore.VALUE_BOUND) revert IPqzToken.AmountOutOfRange(o.fee, PqzCore.VALUE_BOUND);
        _parties(o, e, f, t);
        _shapes(o, f, t);
        f.envHash = _envHash(e.registry, f, t);
        buf = _build(o, e, f, t, hint, proofLen);
    }

    /// @dev PTX-0033 step 3: the sender, the payee, the tax account and a fee payee pairwise distinct, each with a usable current
    ///      key (a zero UA has none), the sender at its current version (an old one pays nobody else, KV-8), the auditor on under
    ///      `FULL`, off under `NONE`, the named one landing (ABS-0001) and no party, and the statement's keys pairwise distinct by their bytes.
    function _parties(
        PqzCore.Op memory o,
        PqzCore.Env memory e,
        Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t
    ) internal view {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (f.aud && s.auditorMode == ZetherTypes.AuditorMode.NONE) revert IPqzToken.AuditorForbidden();
        if (!f.aud && s.auditorMode == ZetherTypes.AuditorMode.FULL) revert IPqzToken.AuditorRequired();
        uint256 m = f.feeLeg ? 3 : 2;
        o.legs = m;
        o.rec = new bytes32[](m);
        (o.rec[0], o.rec[1]) = (t.payee, t.taxAccount);
        if (f.feeLeg) o.rec[2] = t.feePayee;
        o.keys = new address[](m);
        o.vers = new uint64[](m);
        if (t.payee == t.taxAccount && t.payee != 0) revert IRegulatedToken.TaxRecipientIsPayee();
        // ABS-0015: the recipient's side is the payee's alone, never the tax account's nor the fee payee's
        bytes32[] memory side = new bytes32[](1);
        side[0] = t.payee;
        PqzCore._auditor(o, e, side);
        PqzCore._noAuditorParty(o, o.from);
        for (uint256 j; j < m; ++j) {
            bytes32 ua = o.rec[j];
            if (ua == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005
            if (ua == o.from) revert IPqzToken.SelfTransfer();
            PqzCore._noAuditorParty(o, ua);
            if (j == 2 && (ua == o.rec[0] || ua == o.rec[1])) revert IPqzToken.DuplicateRecipient(ua);
            (o.keys[j], o.vers[j]) = PqzCore._creditKey(e.registry, ua);
        }
        if (o.kv != o.cur) revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        PqzCore._distinct(o);
    }

    /// @dev PTX-0033 step 4, PTX-0031: every field of the form present and of its length, every other one empty or 0; canonical
    ///      coefficients; no `u` all zero. Sets `memoHash`: with the opening, over the hash of every opening in blob order
    ///      (`O_payee ‖ O_tax ‖ [O_aud] ‖ [O_fee ‖ [O_audF]]`).
    function _shapes(PqzCore.Op memory o, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure {
        (uint256 pk, uint256 v) = (PqzCt.PK, PqzCt.V);
        bool hash = o.mode == ZetherTypes.TransferMode.HASH;
        _len(t.sealedMemo, hash ? 2 + 40 * o.legs : 0);
        _part(t.uPay, pk);
        _part(t.vNet, v);
        _part(t.vTax, v);
        _part(t.vFrom, v);
        _part(t.uFrom, f.open ? pk : 0);
        _part(t.vNetAuditor, f.aud ? v : 0);
        _part(t.vTaxAuditor, f.aud ? v : 0);
        _part(t.uFee, f.feeLeg ? pk : 0);
        _part(t.vFee, f.feeLeg ? v : 0);
        _part(t.vFeeAuditor, f.feeLeg && f.aud ? v : 0);
        if (!f.feeLeg && (t.feeRateLo != 0 || t.feeFloor != 0)) {
            revert IPqzToken.BadPayload(t.feeRateLo != 0 ? t.feeRateLo : t.feeFloor);
        }
        if (PqzCt.isZero(t.uPay) || (f.open && PqzCt.isZero(t.uFrom)) || (f.feeLeg && PqzCt.isZero(t.uFee))) {
            revert IPqzToken.ZeroU();
        }
        bytes memory main = _mainOpenings(f, t);
        bytes memory fee = _feeOpenings(f, t);
        o.memoHash = PqzCore._memoHash(hash, t.salt, t.sealedMemo, t.ownTag);
        if (f.open) {
            o.memoHash = keccak256(
                abi.encodePacked(
                    PqzCore._memoPre(hash, t.salt, t.sealedMemo, t.ownTag), keccak256(bytes.concat(main, fee))
                )
            );
        }
    }

    function _len(bytes calldata x, uint256 want) private pure {
        if (x.length != want) revert IPqzToken.BadPayload(x.length);
    }

    function _part(bytes calldata x, uint256 want) internal pure {
        _len(x, want);
        PqzCore._canon(x);
    }

    /// @dev The openings of the payment group in the stored form, each present or empty by the form (`BadPayload`).
    function _mainOpenings(Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            PqzCore._opening(t.openingPayee, f.open),
            PqzCore._opening(t.openingTax, f.open),
            PqzCore._opening(t.openingAuditor, f.open && f.aud)
        );
    }

    /// @dev The openings of the fee group.
    function _feeOpenings(Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        internal
        pure
        returns (bytes memory)
    {
        bool on = f.open && f.feeLeg;
        return bytes.concat(PqzCore._opening(t.openingFeePayee, on), PqzCore._opening(t.openingFeeAuditor, on && f.aud));
    }

    /// @dev PTX-0011, PTX-0016: the block's `envHash`, 0 without an envelope or a reference; nothing cryptographic is checked.
    function _envHash(address registry, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        internal
        view
        returns (bytes32)
    {
        if (f.open) {
            _len(t.envelopePayee, 0);
            _len(t.envelopeTax, 0);
        } else {
            _len(t.sealedRef, 0);
        }
        if (t.envelopePayee.length == 0 && t.kemVersionPayee != 0) revert IPqzToken.BadPayload(t.kemVersionPayee);
        if (t.envelopeTax.length == 0 && t.kemVersionTax != 0) revert IPqzToken.BadPayload(t.kemVersionTax);
        if (t.sealedRef.length != 0) {
            if (t.sealedRef.length != SEALED_REF_BYTES) {
                revert IPqzTaxedPayment.PayEnvelopeLength(2, t.sealedRef.length);
            }
            if (t.payId == 0) revert IPqzTaxedPayment.PayEnvelopeWithoutPayId();
            return keccak256(abi.encodePacked(uint8(1), uint8(2), t.sealedRef));
        }
        bytes memory a = _envelope(registry, 0, t.payee, t.envelopePayee, t.kemVersionPayee, t.payId);
        bytes memory b = _envelope(registry, 1, t.taxAccount, t.envelopeTax, t.kemVersionTax, t.payId);
        uint8 n = (a.length != 0 ? 1 : 0) + (b.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(abi.encodePacked(n, a, b));
    }

    /// @dev `u8(role) ‖ envelope ‖ be8(kemVersion)` of a present envelope: its length, a `payId`, a version the registry holds.
    function _envelope(address registry, uint8 role, bytes32 ua, bytes calldata x, uint64 version, bytes32 payId)
        internal
        view
        returns (bytes memory)
    {
        if (x.length == 0) return "";
        if (x.length != ENVELOPE_BYTES) revert IPqzTaxedPayment.PayEnvelopeLength(role, x.length);
        if (payId == 0) revert IPqzTaxedPayment.PayEnvelopeWithoutPayId();
        (, bytes32 key,) = IUARegistry(registry).paymentKemAt(ua, KEM_FAMILY, version);
        if (key == 0) revert IPqzTaxedPayment.PayEnvelopeNoKey(ua, version);
        return abi.encodePacked(role, x, version);
    }

    /// @dev Spec §4.3: `header ‖ block ‖ pk_f ‖ pk_payee ‖ pk_tax ‖ [pk_fee] ‖ [pk_a] ‖ Σ ‖ u_pay ‖ [u_fee] ‖ [u_f] ‖ v_N ‖ v_T ‖
    ///      [v_F] ‖ v_f ‖ [v_aN ‖ v_aT ‖ [v_aF]]` in the precompile buffer (`PqzSet.STMT_TRANSFER_TAX_<SFA>` bytes).
    function _build(
        PqzCore.Op memory o,
        PqzCore.Env memory e,
        Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) private view returns (bytes memory buf) {
        bytes memory c = PqzCore._total(o, hint);
        uint256 nk = 1 + o.legs + o.auditorOn;
        o.stLen = HEAD + PqzCt.PK * (nk + 2 + (f.feeLeg ? 1 : 0) + (f.open ? 1 : 0)) + PqzCt.V
            * (2 + o.legs * (1 + o.auditorOn));
        buf = PqzCore._buffer(OP, o.stLen, proofLen);
        PqzCore._header(buf, o, e);
        PqzCore._mem(buf, 32, abi.encode(taxId())); // word 1: the tax id, not the token's `proofSystemId`
        _block(buf, f, t);
        uint256 off = HEAD;
        PqzCore._key(buf, off, o.keyF);
        off += PqzCt.PK;
        for (uint256 j; j < o.legs; ++j) {
            PqzCore._key(buf, off, o.keys[j]);
            off += PqzCt.PK;
        }
        if (f.aud) {
            PqzCore._key(buf, off, o.keyA);
            off += PqzCt.PK;
        }
        PqzCore._mem(buf, off, c);
        off = _cat(buf, off + PqzCt.CT, t.uPay);
        off = _cat(buf, off, t.uFee);
        off = _cat(buf, off, t.uFrom);
        off = _cat(buf, off, t.vNet);
        off = _cat(buf, off, t.vTax);
        off = _cat(buf, off, t.vFee);
        off = _cat(buf, off, t.vFrom);
        off = _cat(buf, off, t.vNetAuditor);
        off = _cat(buf, off, t.vTaxAuditor);
        _cat(buf, off, t.vFeeAuditor);
    }

    /// @dev The part at `off` (none when its form lacks it), and the offset after it.
    function _cat(bytes memory buf, uint256 off, bytes calldata x) internal pure returns (uint256) {
        PqzCore._cd(buf, off, x);
        return off + x.length;
    }

    /// @dev PTX-0001's twelve words after the header. The caller's nine of the token's state were compared with it (PTX-0009).
    function _block(bytes memory buf, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) internal pure {
        PqzCore._mem(
            buf,
            PqzCore.HEADER,
            abi.encode(
                t.payee,
                t.taxAccount,
                t.feePayee,
                t.taxRateLo,
                t.taxFloor,
                t.taxRateHi,
                t.taxCap,
                t.minAmt,
                t.feeRateLo,
                t.feeFloor,
                t.payId,
                f.envHash
            )
        );
    }

    // ------------------------------------------------------------------ the authorization and the proof

    /// @dev The proof's hash with its refusals of an empty proof, then the buyer's `PqzTaxAuth` over it under its own
    ///      purpose, then the proof: `PQZ(16, statement ‖ proof)`, or on an `OFFCHAIN` token
    ///      the verifier's verdict on this statement and proof under the tax id (PTX-0021); the proof's hash into the debit's
    ///      record, as `PqzCore._check` (CTR-PQZ-0083).
    function _check(
        PqzCore.Op memory o,
        Form memory f,
        bytes memory buf,
        uint8 taxClass,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private {
        bool offchain = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN;
        bytes32 ph = offchain ? PqzCore.offchainProofHash(proof, pqzVerdict) : keccak256(proof);
        _signed(o, buf, taxClass, ph, authSig);
        if (offchain) {
            _verdict(o, f, buf, ph, pqzVerdict);
        } else {
            uint256 len = o.stLen;
            assembly ("memory-safe") { calldatacopy(add(add(buf, 37), len), proof.offset, proof.length) }
            if (!PqzCore.verdict(PqzCore.$().pqz, buf)) revert IPqzToken.ProofRejected();
        }
        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = ph;
    }

    function _verdict(
        PqzCore.Op memory o,
        Form memory f,
        bytes memory buf,
        bytes32 ph,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) private {
        uint256 len = o.stLen;
        bytes32 sh;
        assembly ("memory-safe") { sh := keccak256(add(buf, 37), len) }
        bytes32 id = f.open ? PqzSet.PQZL_TAX_SPLIT_ID : PqzSet.PQZL_TAX_ID;
        PqzPoolStmtLib.requireVerdict(sh, ph, pqzVerdict, id, o.registry, o.domainSeparator);
    }

    function _signed(
        PqzCore.Op memory o,
        bytes memory buf,
        uint8 taxClass,
        bytes32 ph,
        IUARegistry.UASig calldata authSig
    ) private view {
        bytes32 d = authDigest(buf, o.stLen, taxClass, ph, o.named, o.domainSeparator);
        PqzCore.requireSigned(o.registry, o.from, PURPOSE_PQZ_TAX_AUTH, d, authSig);
    }

    /// @notice The EIP-712 digest of `PqzTaxAuth` of the statement in `buf`: the typehash, the op byte, the 32 words of the header
    ///         and the block as they stand, the class, `keccak256(statement[1,024:])` in place, the proof's hash, the
    ///         auditor's three `words`.
    function authDigest(
        bytes memory buf,
        uint256 stLen,
        uint8 taxClass,
        bytes32 ph,
        bytes32[3] memory words,
        bytes32 domainSeparator
    ) internal pure returns (bytes32) {
        bytes32 th = TAX_AUTH_TYPEHASH;
        bytes32 h;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, th)
            mstore(add(p, 32), shr(248, mload(add(buf, 32))))
            mcopy(add(p, 64), add(buf, 37), 1024)
            mstore(add(p, 1088), and(taxClass, 0xff))
            mstore(add(p, 1120), keccak256(add(buf, 1061), sub(stLen, 1024)))
            mstore(add(p, 1152), ph)
            mcopy(add(p, 1184), words, 96)
            h := keccak256(p, 1280)
        }
        return MessageHashUtils.toTypedDataHash(domainSeparator, h);
    }

    // ------------------------------------------------------------------ the effects (PTX-0034)

    /// @dev The debit against the main blob, one pending slot per leg in leg order (the fee payee's into the fee blob), the
    ///      entry, the blob records, the event.
    function _settle(PqzCore.Op memory o, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        private
        returns (bytes32 ref)
    {
        (bytes memory blob, uint256 uf, uint256 vf) = _mainBlob(o, f, t);
        address main = SSTORE2.write(blob);
        address feeBlob = f.feeLeg ? SSTORE2.write(_feeBlob(o, f, t)) : address(0);
        PqzCore._debit(o, main, uf, vf);
        ref = PqzCore._sent(o);
        uint256 v0 = 16 + PqzCt.PKP;
        PqzCore._credit(o.rec[0], o.vers[0], main, 16, v0, ref);
        PqzCore._credit(o.rec[1], o.vers[1], main, 16, v0 + 32 + PqzCt.VP * (1 + o.auditorOn), ref);
        if (f.feeLeg) PqzCore._credit(o.rec[2], o.vers[2], feeBlob, 0, PqzCt.PKP, ref);
        PqzCore._entry(o, ref, main, t.sealedMemo);
        _record(o, f, t, ref, main, feeBlob);
        _emit(t, o, ref, main, feeBlob);
    }

    /// @dev Both blobs' records, each naming the other; the versions of the landing's words and of its fee beside the entry's
    ///      blob (PFS-0011, PFS-0015).
    function _record(
        PqzCore.Op memory o,
        Form memory f,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 ref,
        address main,
        address feeBlob
    ) private {
        PqzCore.PqzStorage storage s = PqzCore.$();
        // ABS-0010: a list auditor's UA in the second word, or the shared line's epoch, told apart on a token with a list
        bytes32 listed = o.auditorUA == s.auditorUA ? bytes32(0) : o.auditorUA;
        uint8 aud = uint8(uint256(o.named[2])) << PqzCore.PART_CHECK
            | (f.aud && listed == 0 && s.auditorList ? PqzCore.PART_SHARED : 0);
        PqzCore.TaxedBlob memory r = PqzCore.TaxedBlob(
            feeBlob,
            f.aud && listed == 0 ? s.auditorEpoch : 0,
            t.taxClass,
            1 | aud,
            f.open,
            f.aud,
            f.feeLeg,
            t.envelopePayee.length != 0,
            t.envelopeTax.length != 0,
            t.sealedRef.length != 0
        );
        s.taxedBlobs[main].w = r;
        if (listed != 0) s.taxedBlobs[main].auditorUA = listed;
        if (f.feeLeg) {
            (r.other, r.part) = (main, 2 | aud);
            s.taxedBlobs[feeBlob].w = r;
            if (listed != 0) s.taxedBlobs[feeBlob].auditorUA = listed;
        }
        PqzCore.EntryPtr storage e = s.entryPtr[ref];
        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = ConfTaxLib.versionsNow(t.taxClass, f.feeLeg);
        if (s.pqzVerifyMode == PqzCore.OFFCHAIN) e.verifierFeeVersion = s.verifierFeeVersion;
        e.publicFee = t.beneficiaryUA != 0;
    }

    function _emit(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        PqzCore.Op memory o,
        bytes32 ref,
        address main,
        address feeBlob
    ) internal {
        emit IPqzTaxedPayment.ConfidentialPaymentTaxed(
            ref,
            o.from,
            t.payee,
            t.taxAccount,
            t.feePayee,
            o.ben,
            o.fee,
            o.sendCounter,
            t.payId,
            t.taxClass,
            main,
            feeBlob
        );
    }

    /// @dev PTX-0034's main blob: `salt ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)] ‖ payee ‖ P(v_T) ‖ [P(v_aT)] ‖ taxAccount ‖ payId ‖
    ///      [envelopes, each with be8(version)] ‖ [sealedRef]`, then as every own debit `[P(u_f)] ‖ P(v_f) ‖ [openings] ‖ tail`;
    ///      with the offsets of the sender's `(u, v_f)`. Written in ascending order (each pack spills `32 − GROUP` zero bytes).
    function _mainBlob(PqzCore.Op memory o, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        private
        pure
        returns (bytes memory blob, uint256 uf, uint256 vf)
    {
        bytes memory refs = _refs(t);
        uint256 z = 112 + PqzCt.PKP + PqzCt.VP * 2 * (1 + o.auditorOn) + refs.length; // the length of `R`
        (uf, vf) = f.open ? (z, z + PqzCt.PKP) : (16, z);
        bytes memory opens = _mainOpenings(f, t);
        uint256 len = vf + PqzCt.VP + opens.length + PqzCore._tailLen(2 + o.auditorOn);
        blob = new bytes(len + 32);
        PqzCore._put(blob, 0, abi.encodePacked(o.salt));
        _putLegs(blob, t, refs);
        if (f.open) PqzCt.packCd(blob, uf, t.uFrom);
        PqzCore._put(blob, _pack(blob, vf, t.vFrom, PqzCt.VP), opens);
        uint64[] memory kv = new uint64[](2 + o.auditorOn);
        (kv[0], kv[1]) = (o.vers[0], o.vers[1]);
        if (f.aud) kv[2] = o.verA;
        PqzCore._putTail(blob, vf + PqzCt.VP + opens.length, o, kv);
        assembly ("memory-safe") { mstore(blob, len) }
    }

    /// @dev `R` after its salt.
    function _putLegs(bytes memory blob, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t, bytes memory refs)
        private
        pure
    {
        uint256 at = _pack(blob, 16, t.uPay, PqzCt.PKP);
        at = _leg(blob, at, t.vNet, t.vNetAuditor, t.payee);
        at = _leg(blob, at, t.vTax, t.vTaxAuditor, t.taxAccount);
        PqzCore._put(blob, at, bytes.concat(t.payId, refs));
    }

    /// @dev The envelopes present, each with its version, and the sealed reference.
    function _refs(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) internal pure returns (bytes memory) {
        return bytes.concat(
            t.envelopePayee.length == 0 ? bytes("") : abi.encodePacked(t.envelopePayee, t.kemVersionPayee),
            t.envelopeTax.length == 0 ? bytes("") : abi.encodePacked(t.envelopeTax, t.kemVersionTax),
            t.sealedRef
        );
    }

    /// @dev The fee blob: `P(u_fee) ‖ P(v_F) ‖ [P(v_aF)] ‖ feePayee ‖ [openings] ‖ kv ‖ origin ‖ u8(n)`; no own debit, so no `v_f` and
    ///      no `ownTag`.
    function _feeBlob(PqzCore.Op memory o, Form memory f, IPqzTaxedPayment.PqzPayWithTaxArgs calldata t)
        internal
        pure
        returns (bytes memory blob)
    {
        bytes memory end = f.aud
            ? abi.encodePacked(_feeOpenings(f, t), o.vers[2], o.verA, PqzCore._origin(o), uint8(2))
            : abi.encodePacked(_feeOpenings(f, t), o.vers[2], PqzCore._origin(o), uint8(1));
        uint256 len = PqzCt.PKP + PqzCt.VP * (1 + o.auditorOn) + 32 + end.length;
        blob = new bytes(len + 32);
        uint256 at = _pack(blob, 0, t.uFee, PqzCt.PKP);
        PqzCore._put(blob, _leg(blob, at, t.vFee, t.vFeeAuditor, t.feePayee), end);
        assembly ("memory-safe") { mstore(blob, len) }
    }

    /// @dev `P(v) ‖ [P(v_a)] ‖ ua` at `at`; the offset after it.
    function _leg(bytes memory blob, uint256 at, bytes calldata v, bytes calldata va, bytes32 ua)
        internal
        pure
        returns (uint256)
    {
        at = _pack(blob, at, v, PqzCt.VP);
        if (va.length != 0) at = _pack(blob, at, va, PqzCt.VP);
        PqzCore._put(blob, at, abi.encode(ua));
        return at + 32;
    }

    function _pack(bytes memory blob, uint256 at, bytes calldata x, uint256 len) internal pure returns (uint256) {
        PqzCt.packCd(blob, at, x);
        return at + len;
    }

    // ------------------------------------------------------------------ the readers (PTX-0034, PTX-0035)

    /// @notice The record of `blob` with the auditor of the landing, `part` 0 for a blob of any other op.
    function blobRecord(address blob) public view returns (IPqzTaxedPayment.TaxedBlobView memory v) {
        PqzCore.TaxedBlob memory r = PqzCore.$().taxedBlobs[blob].w;
        (v.part, v.opening, v.auditorOn, v.feeLeg) = (r.part & PqzCore.PART, r.opening, r.auditorOn, r.feeLeg);
        (v.pool, v.feeShared) = (r.part & PqzCore.PART_POOL != 0, r.part & PqzCore.PART_FEE_SHARED != 0);
        (v.envelope0, v.envelope1, v.sealedRef) = (r.envelope0, r.envelope1, r.sealedRef);
        (v.taxClass, v.auditorEpoch, v.other) = (r.taxClass, r.auditorEpoch, r.other);
        (v.shared, v.auditorCheck) = (r.part & PqzCore.PART_SHARED != 0, r.part >> PqzCore.PART_CHECK & 3);
        if (!r.auditorOn) return v;
        v.auditorUA = PqzCore.$().taxedBlobs[blob].auditorUA;
        if (v.auditorUA == 0) v.auditorUA = PqzCore.auditorAt(r.auditorEpoch);
    }

    /// @notice The main blob of `ref` and its record; 0 and `part` 0 for an entry that is unknown or not taxed.
    function entryRecord(bytes32 ref)
        public
        view
        returns (address blob, IPqzTaxedPayment.TaxedBlobView memory v, IPqzTaxedPayment.TaxedLanding memory l)
    {
        PqzCore.EntryPtr storage e = PqzCore.$().entryPtr[ref];
        blob = e.blob;
        v = blobRecord(blob);
        if (v.part == 0) blob = address(0);
        (l.termsVersion, l.minAmtVersion, l.feeFloorsVersion) = (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion);
        l.verifierFee = PqzCore.$().verifierFeeRows[e.verifierFeeVersion].fee;
        l.fee = l.verifierFee + (e.publicFee ? uint64(PqzCore.$().confidentialFee) : 0);
    }

    // ------------------------------------------------------------------ the outer struct (PTX-0030)

    /// @dev Raw: called with the calldata of the enveloped entry of the same parameters (`PqzLayer._libAnswer`), so the module encodes
    ///      nothing for it. What the outer struct holds of the op's own members, in its order.
    function payWords(
        MetaTxLib.UAEnvelope calldata,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata,
        bytes calldata accHint
    ) public pure returns (bytes32[6] memory) {
        return [
            _hashArgs(t),
            auditorUA,
            bytes32(uint256(auditorKeyVersion)),
            bytes32(uint256(auditorCheck)),
            keccak256(proof),
            keccak256(accHint)
        ];
    }

    function _hashArgs(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) internal pure returns (bytes32) {
        return keccak256(bytes.concat(_h0(t), _h1(t), _h2(t), _h3(t), _h4(t)));
    }

    function _h0(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure returns (bytes memory) {
        return abi.encode(
            TH_ARGS, t.p, t.validUntilBlock, t.shieldIn, t.fromUA, t.keyVersion, t.beneficiaryUA, t.salt, t.ownTag
        );
    }

    function _h1(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure returns (bytes memory) {
        return abi.encode(
            keccak256(t.vFrom),
            keccak256(t.uFrom),
            keccak256(t.sealedMemo),
            t.payee,
            t.taxAccount,
            t.feePayee,
            t.taxClass,
            t.taxRateLo,
            t.taxFloor,
            t.taxRateHi
        );
    }

    function _h2(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure returns (bytes memory) {
        return abi.encode(
            t.taxCap,
            t.minAmt,
            t.feeRateLo,
            t.feeFloor,
            t.payId,
            keccak256(t.envelopePayee),
            t.kemVersionPayee,
            keccak256(t.envelopeTax),
            t.kemVersionTax,
            keccak256(t.sealedRef)
        );
    }

    function _h3(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure returns (bytes memory) {
        return abi.encode(
            keccak256(t.uPay),
            keccak256(t.vNet),
            keccak256(t.vTax),
            keccak256(t.vNetAuditor),
            keccak256(t.vTaxAuditor),
            keccak256(t.uFee),
            keccak256(t.vFee),
            keccak256(t.vFeeAuditor)
        );
    }

    function _h4(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) private pure returns (bytes memory) {
        return abi.encode(
            _hashOpening(t.openingPayee),
            _hashOpening(t.openingTax),
            _hashOpening(t.openingAuditor),
            _hashOpening(t.openingFeePayee),
            _hashOpening(t.openingFeeAuditor)
        );
    }

    function _hashOpening(IPqzToken.PqzOpening calldata x) internal pure returns (bytes32) {
        return keccak256(abi.encode(TH_OPENING, keccak256(x.mlkemCt), x.x25519Eph, keccak256(x.sealedSeed)));
    }
}
