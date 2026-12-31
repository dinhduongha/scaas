// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IUALedger} from "../../metatx/IUALedger.sol";
import {ConfTaxLib} from "../../regulated/ConfTaxLib.sol";
import {IRegulatedToken} from "../../regulated/IRegulatedToken.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IPqzTaxedPayment} from "../IPqzTaxedPayment.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {PqzSecondAuditorLib} from "../PqzSecondAuditorLib.sol";
import {PqzSecondAuditorStore} from "../PqzSecondAuditorStore.sol";
import {PqzSet} from "../PqzSet.sol";
import {PqzTaxLib} from "../PqzTaxLib.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {IPqzPoolTax} from "./IPqzPoolTax.sol";
import {PqzPoolSecondAuditorLib} from "./PqzPoolSecondAuditorLib.sol";
import {
    PqzPoolPayWithTaxSecondAuditor,
    PqzPoolSecondAuditorTyped,
    PqzPoolTaxSecondAuditorOutput
} from "./PqzPoolSecondAuditorTypes.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {POOL_SINK, PqzPoolDigest, PqzPoolDigestLib, PqzPoolTyped} from "./PqzPoolTypes.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";

/// @title Op 22, the pool's taxed step B with a second auditor C, kinds 12 and 13 (spec 2026-12-27-second-auditor.md, SAU-0028,
///        SAU-0039): `PqzPoolTaxLib`'s payment on a step-A record made with C, which fixed the payee, C and the reference.
/// @notice **UNAUDITED.** Linked library as `PqzPoolSecondAuditorLib`, which holds what both steps B share. The legs in order: the payee
///         (net, with C's copy), the tax account (tax), the fee payee (fee, only when named).
library PqzPoolSecondAuditorTaxLib {
    uint8 private constant OP = 22;
    uint8 private constant EVENT = 10;

    // SAU-0028's tags over every set; a set's own list is what `_obligationOf` can answer there
    bytes32 private constant TAX_U0 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-AUD2-A0C0L0U0-V1");
    bytes32 private constant TAX_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-AUD2-A0C0L0U1-V1");
    bytes32 private constant FEE_U0 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE-AUD2-A0C0L0U0-V1");
    bytes32 private constant FEE_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE-AUD2-A0C0L0U1-V1");
    bytes32 private constant FEE2_U0 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE2-AUD2-A0C0L0U0-V1");
    bytes32 private constant FEE2_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE2-AUD2-A0C0L0U1-V1");
    bytes32 private constant SPLIT_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-SPLIT-AUD2-A0C0L0U1-V1");
    bytes32 private constant FEE_SPLIT_U1 = keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE-SPLIT-AUD2-A0C0L0U1-V1");

    /// @dev The hints the payee's leg, the tax leg and the fee leg take under one randomness with both auditors: 16 for each of the
    ///      three amounts, their three copies for the token's auditor and C's one.
    uint256 private constant THREE_LEGS_HINTS = 112;

    /// @dev What step A fixed, and the form. `feeOwn`: the fee leg under its own `u`; `feeShared`: in the payee's group; `split`: the
    ///      payee's leg alone in its group, the other legs in the second (SAU-0028's table).
    struct Obligation {
        bytes32 payee;
        bytes32 auditorUA; // 0 without its copy
        bytes32 secondAuditorUA;
        bytes32 payId;
        uint32 epoch;
        bool open;
        bool aud;
        bool feeLeg;
        bool feeOwn;
        bool feeShared;
        bool split;
    }

    /// @notice SAU-0025: the id of op 22 by the pool's `hashMatrix`.
    function psid() internal view returns (bytes32) {
        return PqzPoolStore.layout().config.hashMatrix == 0
            ? PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS
            : PqzSet.PQZH_POOL_TAX_AUD2_ID_P2;
    }

    /// @dev The form is the token's and never the call's: the two shapes over a set's hint count are an opening token's alone, and a
    ///      token without the opening whose payee's group cannot take C's copy too gets the split ones.
    function _obligationOf(PqzPoolDigest calldata nf, bytes32 feePayee) internal view returns (Obligation memory o) {
        PqzPoolStore.StepASecondAuditor storage r = PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(nf)];
        PqzCore.PqzStorage storage s = PqzCore.$();
        (o.payee, o.secondAuditorUA, o.epoch) = (r.a.recipient, r.secondAuditorUA, r.a.auditorEpoch);
        o.payId = s.entrySecondAuditorPayId[PqzPoolSecondAuditorLib._refOf(nf)];
        (o.open, o.aud, o.feeLeg) = (s.pqzOpening, s.auditorMode != ZetherTypes.AuditorMode.NONE, feePayee != 0);
        if (o.aud) o.auditorUA = PqzCore.auditorAt(o.epoch);
        o.split = o.aud && !o.open && PqzSet.TAX_AUD2_TWO_GROUPS;
        if (!o.feeLeg || o.split) return o;
        o.feeShared = !o.open && (!o.aud || 32 * PqzSet.S_AUD >= THREE_LEGS_HINTS);
        o.feeOwn = !o.feeShared;
    }

    // ------------------------------------------------------------------ the checks (PPX-0042 with SAU-0004)

    /// @notice `PqzPoolTaxLib.check` on a record made with C; the payee and `feeB`.
    function check(PqzPoolPayWithTaxSecondAuditor calldata b) public view returns (bytes32 payee, uint64 feeB) {
        PqzPoolTyped.canonical(b.nullifier);
        ConfTaxLib.requireLive(b.taxClass);
        PqzPoolStore.StepA storage r = PqzPoolSecondAuditorLib._obligation(b.nullifier, b.relayer).a;
        (payee, feeB) = (r.recipient, r.feeB);
        if (b.feePayee != 0 && feeB != 0) revert IPqzPool.PoolFieldForMode();
        PqzPoolWithdrawLib._feeAmounts(0, feeB, 0);
        PqzPoolWithdrawLib._feeRecipient(b.feeRecipient, feeB);
        _checkTerms(b, payee);
        _checkParties(b, _obligationOf(b.nullifier, b.feePayee));
    }

    function _checkTerms(PqzPoolPayWithTaxSecondAuditor calldata b, bytes32 payee) private view {
        ConfTaxLib.PaymentTerms memory p;
        (p.taxClass, p.payee, p.taxAccount) = (b.taxClass, payee, b.taxAccount);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap);
        (p.minAmt, p.feeLeg, p.feeRateLo, p.feeFloor) = (b.minAmt, b.feePayee != 0, b.feeRateLo, b.feeFloor);
        ConfTaxLib.requireTerms(p);
    }

    /// @dev The twin's rules over the parties; C, none of them, with its key at the version named, before the auditor's; then every
    ///      key's bytes pairwise distinct, the later one named.
    function _checkParties(PqzPoolPayWithTaxSecondAuditor calldata b, Obligation memory o) private view {
        if (o.payee == b.taxAccount) revert IRegulatedToken.TaxRecipientIsPayee();
        if (b.feePayee != 0 && (b.feePayee == o.payee || b.feePayee == b.taxAccount)) {
            revert IPqzToken.DuplicateRecipient(b.feePayee);
        }
        if (b.feePayee == MetaTxLib.pad(MetaTxLib.SHIELD_POOL)) revert IUALedger.ShieldPoolNotPayable();
        if (b.feePayee == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();
        address reg = ChainEnvCode.registry();
        bytes32[5] memory ua = [o.payee, b.taxAccount, b.feePayee, o.auditorUA, o.secondAuditorUA];
        bytes32[5] memory h;
        (address kc,) = PqzSecondAuditorLib.secondKey(reg, ua[4], b.secondAuditorKeyVersion);
        h[4] = kc.codehash;
        for (uint256 j; j < 4; ++j) {
            PqzSecondAuditorLib.notParty(ua[4], ua[j]); // an absent party is 0, which C is not
        }
        if (o.aud) {
            (address ka,) = PqzCore._keyPtrV(reg, ua[3]);
            h[3] = ka.codehash;
        }
        _checkLegKeys(reg, ua, h, [b.payeeKeyVersion, b.taxKeyVersion, b.feeKeyVersion], o.aud);
        for (uint256 i = 1; i < 5; ++i) {
            for (uint256 j; j < i; ++j) {
                if (h[i] != 0 && h[i] == h[j]) revert IPqzToken.KeyReused(ua[i]);
            }
        }
    }

    /// @dev Each leg's owner: not the sink, not the auditor, a credit key of the token's class at the version named; its hash into `h`.
    function _checkLegKeys(address reg, bytes32[5] memory ua, bytes32[5] memory h, uint64[3] memory v, bool aud)
        private
        view
    {
        for (uint256 j; j < 3; ++j) {
            if (j == 2 && ua[2] == 0) break; // no fee leg
            if (ua[j] == POOL_SINK) revert IPqzPool.PoolSinkReserved();
            if (aud && ua[j] == ua[3]) revert IPqzToken.AuditorAsParty(ua[j]);
            (address k, uint64 cur) = PqzCore._creditKey(reg, ua[j]);
            if (v[j] != cur) revert IPqzToken.StaleKeyVersion(ua[j], v[j], cur);
            h[j] = k.codehash;
        }
    }

    // ------------------------------------------------------------------ the statement (SAU-0028)

    /// @notice The statement `mtxPoolPayWithTaxSecondAuditor` verifies, over the record of `b.nullifier`; the output through the entry's
    ///         decoder, no other check.
    function poolPayWithTaxSecondAuditorStatement(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        Obligation memory o = _obligationOf(b.nullifier, b.feePayee);
        PqzPoolSecondAuditorLib.ProofInput memory x = PqzPoolSecondAuditorLib.ProofInput(new bytes(_length(o)), 0);
        _statement(x, b, out, o);
        return PqzPoolSecondAuditorLib._whole(x);
    }

    /// @dev The keys' bytes, then the ciphertexts': `8N · (3 + F + A)` and `8N · G + 128 · ((2 + F) · (1 + A) + 1)`, `G` the groups.
    function _lengths(Obligation memory o) private pure returns (uint256 keys, uint256 ct) {
        (uint256 f, uint256 a) = (o.feeLeg ? 1 : 0, o.aud ? 1 : 0);
        keys = PqzCt.PK * (3 + f + a);
        ct = PqzCt.PK * (o.split || o.feeOwn ? 2 : 1) + PqzCt.V * ((2 + f) * (1 + a) + 1);
    }

    /// @dev The header, `cw` and the twelve words (688 bytes), the keys, the ciphertexts.
    function _length(Obligation memory o) internal pure returns (uint256) {
        (uint256 keys, uint256 ct) = _lengths(o);
        return PqzPoolSecondAuditorLib.HEAD_BYTES + 64 + 384 + keys + ct;
    }

    /// @dev The twin's order with `pk_c` after the keys and `v_cN` after the payee's leg's. The ciphertexts are read first, at their place
    ///      at the end: their refusals come before the fields'.
    function _statement(
        PqzPoolSecondAuditorLib.ProofInput memory x,
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        Obligation memory o
    ) internal view {
        (uint256 start, uint256 end) = (x.at, x.at + _length(o));
        (, uint256 ct) = _lengths(o);
        x.at = end - ct;
        _ciphertexts(x, out, o);
        assert(x.at == end);
        _fields(b, out, o);
        x.at = start;
        PqzPoolSecondAuditorLib._add(
            x, PqzPoolSecondAuditorLib._head(_tag(o), psid(), PqzPoolSecondAuditorTyped.ctxOfPayWithTax(b))
        );
        PqzPoolDigest memory cw = PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(b.nullifier)].a.cw;
        PqzPoolSecondAuditorLib._add(x, abi.encode(cw));
        PqzPoolSecondAuditorLib._add(x, _block(b, out, o));
        _keys(x, b, o);
        assert(x.at == end - ct);
        x.at = end;
    }

    function _tag(Obligation memory o) internal pure returns (bytes32) {
        if (o.split) return o.feeLeg ? FEE_SPLIT_U1 : SPLIT_U1;
        if (o.feeShared) return o.aud ? FEE_U1 : FEE_U0;
        if (o.feeOwn) return o.aud ? FEE2_U1 : FEE2_U0;
        return o.aud ? TAX_U1 : TAX_U0;
    }

    /// @dev PTX-0001's twelve words; the payee and the reference are step A's.
    function _block(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        Obligation memory o
    ) internal view returns (bytes memory) {
        return bytes.concat(
            abi.encode(o.payee, b.taxAccount, b.feePayee, b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap),
            abi.encode(b.minAmt, b.feeRateLo, b.feeFloor, o.payId, _envHash(b, out, o))
        );
    }

    function _keys(
        PqzPoolSecondAuditorLib.ProofInput memory x,
        PqzPoolPayWithTaxSecondAuditor calldata b,
        Obligation memory o
    ) private view {
        address reg = ChainEnvCode.registry();
        _key(x, reg, o.payee, b.payeeKeyVersion);
        _key(x, reg, b.taxAccount, b.taxKeyVersion);
        if (o.feeLeg) _key(x, reg, b.feePayee, b.feeKeyVersion);
        if (o.aud) {
            (, address ka,) = PqzCore._keyOf(reg, o.auditorUA);
            PqzPoolSecondAuditorLib._add(x, PqzPoolStmtLib._sinkKey(ka));
        }
        _key(x, reg, o.secondAuditorUA, b.secondAuditorKeyVersion);
    }

    function _key(PqzPoolSecondAuditorLib.ProofInput memory x, address reg, bytes32 ua, uint64 v) private view {
        (address p,) = PqzCore._keyAtOf(reg, ua, v);
        PqzPoolSecondAuditorLib._add(x, PqzPoolStmtLib._sinkKey(p));
    }

    /// @dev Every part by PQP-0027's decoder: its exact length, or empty where the shape lacks it (`BadPayload`), every coefficient
    ///      below `q` (`PoolNotCanonical`); then no `u` all zero. In the statement's order.
    function _ciphertexts(
        PqzPoolSecondAuditorLib.ProofInput memory c,
        PqzPoolTaxSecondAuditorOutput calldata x,
        Obligation memory o
    ) private pure {
        (uint256 pk, uint256 v, uint256 va) = (PqzCt.PK / 32, PqzCt.V / 32, o.aud ? PqzCt.V / 32 : 0);
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.uPay, pk));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.uFee, o.feeOwn ? pk : 0));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.uTax, o.split ? pk : 0));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vNet, v));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vNetAuditor, va));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vNetSecondAuditor, v));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vTax, v));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vTaxAuditor, va));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vFee, o.feeLeg ? v : 0));
        PqzPoolSecondAuditorLib._add(c, PqzPoolStmtLib.unpack(x.vFeeAuditor, o.feeLeg ? va : 0));
        if (
            PqzCt.isZero(x.uPay) || (x.uFee.length != 0 && PqzCt.isZero(x.uFee))
                || (x.uTax.length != 0 && PqzCt.isZero(x.uTax))
        ) revert IPqzToken.ZeroU();
    }

    /// @dev The twin's: the fee words without a fee leg 0 (`BadPayload`); the openings and `openingsHash` on an opening token alone
    ///      (`PoolFieldForMode`), each present exactly where its form has it, the hash theirs in blob order.
    function _fields(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata x,
        Obligation memory o
    ) internal pure {
        if (!o.feeLeg) {
            uint256 w = b.feeRateLo != 0 ? b.feeRateLo : b.feeFloor != 0 ? b.feeFloor : b.feeKeyVersion;
            if (w != 0) revert IPqzToken.BadPayload(w);
        }
        if (!o.open) {
            if (
                b.openingsHash != 0 || _given(x.openingPayee) || _given(x.openingTax) || _given(x.openingAuditor)
                    || _given(x.openingSecondAuditor) || _given(x.openingFee) || _given(x.openingFeeAuditor)
            ) revert IPqzPool.PoolFieldForMode();
            return;
        }
        _openings(x, o);
        _feeOpenings(x, o);
        bytes32 h = keccak256(
            abi.encode(
                x.openingPayee,
                x.openingTax,
                x.openingAuditor,
                x.openingSecondAuditor,
                x.openingFee,
                x.openingFeeAuditor
            )
        );
        if (b.openingsHash != h) revert IPqzPool.PoolFieldForMode();
    }

    function _given(IPqzToken.PqzOpening calldata x) private pure returns (bool) {
        return x.mlkemCt.length != 0 || x.x25519Eph != 0 || x.sealedSeed.length != 0;
    }

    /// @dev The openings of the payee's group in the stored form, C's last.
    function _openings(PqzPoolTaxSecondAuditorOutput calldata x, Obligation memory o)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            PqzCore._opening(x.openingPayee, o.open),
            PqzCore._opening(x.openingTax, o.open),
            PqzCore._opening(x.openingAuditor, o.open && o.aud),
            PqzCore._opening(x.openingSecondAuditor, o.open)
        );
    }

    function _feeOpenings(PqzPoolTaxSecondAuditorOutput calldata x, Obligation memory o)
        private
        pure
        returns (bytes memory)
    {
        bool on = o.open && o.feeLeg;
        return bytes.concat(PqzCore._opening(x.openingFee, on), PqzCore._opening(x.openingFeeAuditor, on && o.aud));
    }

    /// @dev PTX-0011, PTX-0016 on this output: 0 without an envelope or a reference; neither can stand on a reference of 0.
    function _envHash(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata x,
        Obligation memory o
    ) private view returns (bytes32) {
        if (o.open) {
            if (x.envPayee.length != 0) {
                revert IPqzToken.BadPayload(x.envPayee.length);
            }
            if (x.envTax.length != 0) revert IPqzToken.BadPayload(x.envTax.length);
        } else if (x.sealedRef.length != 0) {
            revert IPqzToken.BadPayload(x.sealedRef.length);
        }
        if (x.envPayee.length == 0 && x.envPayeeKemVersion != 0) revert IPqzToken.BadPayload(x.envPayeeKemVersion);
        if (x.envTax.length == 0 && x.envTaxKemVersion != 0) revert IPqzToken.BadPayload(x.envTaxKemVersion);
        if (x.sealedRef.length != 0) {
            if (x.sealedRef.length != PqzTaxLib.SEALED_REF_BYTES) {
                revert IPqzTaxedPayment.PayEnvelopeLength(2, x.sealedRef.length);
            }
            if (o.payId == 0) revert IPqzTaxedPayment.PayEnvelopeWithoutPayId();
            return keccak256(abi.encodePacked(uint8(1), uint8(2), x.sealedRef));
        }
        address reg = ChainEnvCode.registry();
        bytes memory e0 = PqzTaxLib._envelope(reg, 0, o.payee, x.envPayee, x.envPayeeKemVersion, o.payId);
        bytes memory e1 = PqzTaxLib._envelope(reg, 1, b.taxAccount, x.envTax, x.envTaxKemVersion, o.payId);
        uint8 n = (e0.length != 0 ? 1 : 0) + (e1.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(abi.encodePacked(n, e0, e1));
    }

    // ------------------------------------------------------------------ the proof and the effects (SAU-0039)

    /// @notice Op 22's proof, then the blobs, a pending slot per leg in leg order, the entry and its taxed record in C's mappings, C's
    ///         words, list entry and event, the pool's records (consumed; `outBlob`; spend event 10). The token pays `feeB`.
    function finish(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) public {
        Obligation memory o = _obligationOf(b.nullifier, b.feePayee);
        PqzPoolSecondAuditorLib.ProofInput memory x = PqzPoolSecondAuditorLib._open(OP, _length(o), proof.length);
        _statement(x, b, out, o);
        bytes32 ph = PqzPoolSecondAuditorLib._verify(x, psid(), proof, pqzVerdict);
        _spend(b, out, o, ph);
    }

    function _spend(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        Obligation memory o,
        bytes32 proofHash
    ) private {
        uint64 va;
        if (o.aud) (, va) = PqzCore._keyPtrV(ChainEnvCode.registry(), o.auditorUA);
        address main = SSTORE2.write(_mainBlob(b, out, o, va));
        address second = o.feeOwn || o.split ? SSTORE2.write(_secondBlob(b, out, o, va)) : address(0);
        _credits(b, o, main, second);
        _keep(b, out, o, main, second);
        uint64 feeB = PqzPoolSecondAuditorLib._consume(PqzPoolDigestLib.nfKey(b.nullifier), proofHash, EVENT);
        _paid(b, o, feeB, main, second);
    }

    function _paid(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        Obligation memory o,
        uint64 feeB,
        address main,
        address second
    ) private {
        emit IPqzPoolTax.PoolPaidWithTax(
            b.nullifier, o.payee, b.taxAccount, b.feePayee, feeB, o.payId, b.taxClass, main, second
        );
    }

    /// @dev The payee's `v` after `salt ‖ P(u_pay)`; its leg is one copy longer than the others. A second blob starts with its own `u`
    ///      and its first leg's `v`.
    function _credits(PqzPoolPayWithTaxSecondAuditor calldata b, Obligation memory o, address main, address second)
        private
    {
        bytes32 ref = PqzPoolSecondAuditorLib._refOf(b.nullifier);
        uint256 leg = 32 + PqzCt.VP * (o.aud ? 2 : 1);
        uint256 v = 16 + PqzCt.PKP;
        PqzCore._credit(o.payee, b.payeeKeyVersion, main, 16, v, ref);
        if (o.split) {
            PqzCore._credit(b.taxAccount, b.taxKeyVersion, second, 0, PqzCt.PKP, ref);
            if (o.feeLeg) PqzCore._credit(b.feePayee, b.feeKeyVersion, second, 0, PqzCt.PKP + leg, ref);
            return;
        }
        v += leg + PqzCt.VP;
        PqzCore._credit(b.taxAccount, b.taxKeyVersion, main, 16, v, ref);
        if (o.feeShared) PqzCore._credit(b.feePayee, b.feeKeyVersion, main, 16, v + leg, ref);
        else if (o.feeOwn) PqzCore._credit(b.feePayee, b.feeKeyVersion, second, 0, PqzCt.PKP, ref);
    }

    /// @dev What state keeps under the payment's `ref`: no built mapping but the auditor's record. The reference's word is step A's.
    function _keep(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        Obligation memory o,
        address main,
        address second
    ) private {
        bytes32 ref = PqzPoolSecondAuditorLib._refOf(b.nullifier);
        PqzCore.PqzStorage storage c = PqzCore.$();
        c.secondAuditorPtrs[ref].blob = main;
        c.secondAuditorTaxedBlobs[ref] = _record(b.taxClass, out, o, second);
        if (o.aud) PqzCore._recordShared(ref, o.epoch, 0);
        PqzPoolStore.Spend storage s = PqzPoolStore.layout().spends[PqzPoolDigestLib.nfKey(b.nullifier)];
        (s.outBlob, s.auditorEpoch) = (main, c.entryAuditorMeta[ref].epoch);
        PqzSecondAuditorStore.land(
            ref, o.secondAuditorUA, o.aud, o.feeLeg ? 3 : 2, PqzSecondAuditorStore.POOL_TAXED, address(0)
        );
    }

    /// @dev One word for both blobs: each one's origin leads to `ref`.
    function _record(uint8 taxClass, PqzPoolTaxSecondAuditorOutput calldata x, Obligation memory o, address second)
        private
        view
        returns (PqzCore.TaxedBlob memory)
    {
        uint8 part = 1 | PqzCore.PART_POOL | (o.feeShared ? PqzCore.PART_FEE_SHARED : 0)
            | (o.split ? PqzCore.PART_SPLIT : 0) | (o.aud && PqzCore.$().auditorList ? PqzCore.PART_SHARED : 0);
        return PqzCore.TaxedBlob(
            second,
            o.aud ? o.epoch : 0,
            taxClass,
            part,
            o.open,
            o.aud,
            o.feeLeg,
            x.envPayee.length != 0,
            x.envTax.length != 0,
            x.sealedRef.length != 0
        );
    }

    /// @dev SAU-0039's main blob: `salt ‖ P(u_pay) ‖ the payee's leg with C's copy ‖ [the tax leg ‖ [a shared fee leg]] ‖ payId ‖ terms ‖
    ///      [envelopes] ‖ [sealedRef] ‖ [openings] ‖ ownTag (zero) ‖ tail`; in a split shape the legs in brackets are in the second blob.
    function _mainBlob(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata x,
        Obligation memory o,
        uint64 va
    ) private pure returns (bytes memory m) {
        m = bytes.concat(b.salt, x.uPay, x.vNet);
        m = bytes.concat(m, x.vNetAuditor, x.vNetSecondAuditor, o.payee);
        if (!o.split) m = bytes.concat(m, _taxLeg(b, x));
        if (o.feeShared) m = bytes.concat(m, _feeLeg(b, x));
        m = bytes.concat(m, o.payId, _terms(b));
        if (x.envPayee.length != 0) m = abi.encodePacked(m, x.envPayee, x.envPayeeKemVersion);
        if (x.envTax.length != 0) m = abi.encodePacked(m, x.envTax, x.envTaxKemVersion);
        return bytes.concat(m, x.sealedRef, _openings(x, o), bytes32(0), _mainTail(b, o, va));
    }

    /// @dev The second blob: a fee leg under its own `u` with its openings, or a split shape's second group, which has none.
    function _secondBlob(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata x,
        Obligation memory o,
        uint64 va
    ) private pure returns (bytes memory m) {
        m = o.split ? bytes.concat(x.uTax, _taxLeg(b, x)) : bytes.concat(x.uFee);
        if (o.feeLeg) m = bytes.concat(m, _feeLeg(b, x));
        uint64[] memory kv = new uint64[](3);
        uint256 n;
        if (o.split) kv[n++] = b.taxKeyVersion;
        if (o.feeLeg) kv[n++] = b.feeKeyVersion;
        if (o.aud) kv[n++] = va;
        return bytes.concat(m, _feeOpenings(x, o), _tail(kv, n, b.nullifier));
    }

    function _taxLeg(PqzPoolPayWithTaxSecondAuditor calldata b, PqzPoolTaxSecondAuditorOutput calldata x)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(x.vTax, x.vTaxAuditor, b.taxAccount);
    }

    function _feeLeg(PqzPoolPayWithTaxSecondAuditor calldata b, PqzPoolTaxSecondAuditorOutput calldata x)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(x.vFee, x.vFeeAuditor, b.feePayee);
    }

    /// @dev PPX-0043: the seven words the payment landed under (44 bytes).
    function _terms(PqzPoolPayWithTaxSecondAuditor calldata b) private pure returns (bytes memory) {
        return abi.encodePacked(b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap, b.minAmt, b.feeRateLo, b.feeFloor);
    }

    /// @dev The main blob's versions: its own legs' in leg order, the auditor's, C's last.
    function _mainTail(PqzPoolPayWithTaxSecondAuditor calldata b, Obligation memory o, uint64 va)
        private
        pure
        returns (bytes memory)
    {
        uint64[] memory kv = new uint64[](5);
        uint256 n;
        kv[n++] = b.payeeKeyVersion;
        if (!o.split) kv[n++] = b.taxKeyVersion;
        if (o.feeShared) kv[n++] = b.feeKeyVersion;
        if (o.aud) kv[n++] = va;
        kv[n++] = b.secondAuditorKeyVersion;
        return _tail(kv, n, b.nullifier);
    }

    /// @dev The first `n` of `kv`, the origin and the marked count.
    function _tail(uint64[] memory kv, uint256 n, PqzPoolDigest calldata nf) private pure returns (bytes memory) {
        assembly ("memory-safe") {
            mstore(kv, n) // never above the length it was allocated with
        }
        return PqzSecondAuditorStore.tail(kv, PqzPoolSecondAuditorLib._origin(nf));
    }
}
