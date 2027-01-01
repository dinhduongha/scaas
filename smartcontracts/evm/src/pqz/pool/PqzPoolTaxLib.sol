// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IUALedger} from "../../metatx/IUALedger.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IRegulatedToken} from "../../regulated/IRegulatedToken.sol";
import {ConfTaxLib} from "../../regulated/ConfTaxLib.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IPqzTaxedPayment} from "../IPqzTaxedPayment.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {PqzSet} from "../PqzSet.sol";
import {PqzTaxLib} from "../PqzTaxLib.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {IPqzPoolTax} from "./IPqzPoolTax.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {POOL_SINK, PqzPoolDigestLib, PqzPoolPayWithTax, PqzPoolTaxOutput, PqzPoolTyped} from "./PqzPoolTypes.sol";

/// @title Op 17, the pool's taxed payment of the kinds 12 and 13 (spec 2026-12-22-pqz-pool-taxed-payment.md §4, §7): a linked
///        `DELEGATECALL` library beside `PqzTaxLib`, in the namespaces `scaas.pqz` and `scaas.pqz.pool`; the comparison with the
///        terms in force is `ConfTaxLib`'s, linked here. The seats and the proof are the token's (`PqzTaxLayer`). **UNAUDITED.**
/// @notice The legs in order: the payee (net), the tax account (tax), the fee payee (fee, only when named). The letters: `S` an
///         opening token, `F` a fee leg, `A` the auditor copies (`auditorMode ≠ NONE`), `G` the randomness groups.
library PqzPoolTaxLib {
    /// @notice The op byte of the precompile input (PPX-0010).
    uint8 internal constant OP = 17;

    // PPX-0011's six tags, `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-A0C0L0U<u>-V1")`
    bytes32 internal constant TAX_U0 = 0x09ff7605cca5baae0987943bd478380bf9e376baafc8316c93c41566cee50bb9;
    bytes32 internal constant TAX_U1 = 0xbb4db1b707f9ca007c5962e35d90de6cac5989a453e000a699971be6fe84efbb;
    bytes32 internal constant TAX_FEE_U0 = 0x3976a1d168afd9c417152777999161aea93c3a9b08ed69169e3419ea261b9ad0;
    bytes32 internal constant TAX_FEE_U1 = 0xbc61ec11e18bb40d5cb867cac36c0eca9e7ea1ff15752c9185fefc8fbb2ebbe6;
    bytes32 internal constant TAX_FEE2_U0 = 0x06eb8a08e7854cd812ae568d9df36852a25e9f440d20eb0ba6dc10fc3916202c;
    bytes32 internal constant TAX_FEE2_U1 = 0xa0c0e125b545f74f5715a1ad2b5ff7799f7f636ffb842272618b62e8f3621631;

    /// @dev What fixes the form. PPX-0012: `shared`, the fee leg in the payment's group, on a token without the opening where
    ///      the set's bound on audited legs under one randomness (`S_AUD`) holds three; else a group of its own.
    struct Form {
        bool open;
        bool feeLeg;
        bool aud;
        bool shared;
    }

    /// @notice PPX-0011: the token's id of op 17, by the stored `hashMatrix`; 0 without a pool.
    function psid() internal view returns (bytes32) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (!l.on) return 0;
        return l.config.hashMatrix == 0 ? PqzSet.PQZH_POOL_TAX_ID_MDS : PqzSet.PQZH_POOL_TAX_ID_P2;
    }

    // ------------------------------------------------------------------ the checks (PPX-0042)

    /// @notice Steps 1 to 5 after the pool's common checks: the nullifier canonical, the class named live (feature 23 is not
    ///         read, PPX-0021), the record, the class, the account and the terms in force for the record's recipient, the
    ///         parties. Returns that recipient, the payee, and `feeB`.
    function check(PqzPoolPayWithTax calldata b) public view returns (bytes32 payee, uint64 feeB) {
        PqzPoolTyped.canonical(b.nullifier);
        ConfTaxLib.requireLive(b.taxClass);
        (payee, feeB) = _checkRecord(b);
        ConfTaxLib.PaymentTerms memory p;
        (p.taxClass, p.payee, p.taxAccount) = (b.taxClass, payee, b.taxAccount);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap);
        (p.minAmt, p.feeLeg, p.feeRateLo, p.feeFloor) = (b.minAmt, b.feePayee != 0, b.feeRateLo, b.feeFloor);
        ConfTaxLib.requireTerms(p);
        _checkParties(b, payee);
    }

    /// @dev Steps 2 and 3: the record known and unconsumed, its link landed, the relayer; no public `feeB` beside a fee leg
    ///         and the pool's rules on `feeB`. Returns the record's recipient, the payee, and `feeB`.
    function _checkRecord(PqzPoolPayWithTax calldata b) private view returns (bytes32 payee, uint64 feeB) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        if (l.spends[k].kind != 3) revert IPqzPool.PoolStepAUnknown();
        PqzPoolStore.StepA storage r = l.stepA[k];
        if (r.consumed) revert IPqzPool.PoolStepAConsumed();
        if (l.config.auditorLink && !l.links[k].linked) revert IPqzPool.PoolLinkPending();
        if (b.relayer != address(0) && msg.sender != b.relayer) revert IPqzPool.PoolNotRelayer();
        (payee, feeB) = (r.recipient, r.feeB);
        if (b.feePayee != 0 && feeB != 0) revert IPqzPool.PoolFieldForMode();
        PqzPoolWithdrawLib._feeAmounts(0, feeB, 0);
        PqzPoolWithdrawLib._feeRecipient(b.feeRecipient, feeB);
    }

    /// @dev Step 5: the parties pairwise distinct and none reserved, each with a usable current key at the version named (a
    ///         zero UA has none), none the auditor of the record's epoch, that auditor's key usable, and the statement's keys
    ///         pairwise distinct by their bytes (`KeyReused` of the later one: equal keys under one randomness cancel the masks).
    function _checkParties(PqzPoolPayWithTax calldata b, bytes32 payee) private view {
        address reg = ChainEnvCode.registry();
        if (payee == b.taxAccount && payee != 0) revert IRegulatedToken.TaxRecipientIsPayee();
        if (b.feePayee != 0 && (b.feePayee == payee || b.feePayee == b.taxAccount)) {
            revert IPqzToken.DuplicateRecipient(b.feePayee);
        }
        // PQP-0005 of a fee recipient; step A refused them as payee, the configuration as tax account (`_pool`)
        if (b.feePayee == MetaTxLib.pad(MetaTxLib.SHIELD_POOL)) revert IUALedger.ShieldPoolNotPayable();
        if (b.feePayee == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();
        bytes32[4] memory ua = [payee, b.taxAccount, b.feePayee, bytes32(0)];
        uint64[3] memory v = [b.payeeKeyVersion, b.taxKeyVersion, b.feeKeyVersion];
        bytes32[4] memory h;
        if (_form(b.feePayee).aud) {
            ua[3] = _auditor(b);
            (address ka,) = PqzCore._keyPtrV(reg, ua[3]);
            h[3] = ka.codehash;
        }
        for (uint256 j; j < 3; ++j) {
            if (j == 2 && ua[2] == 0) break; // no fee leg
            if (ua[j] == POOL_SINK) revert IPqzPool.PoolSinkReserved();
            if (h[3] != 0 && ua[j] == ua[3]) revert IPqzToken.AuditorAsParty(ua[j]);
            (address k, uint64 cur) = PqzCore._creditKey(reg, ua[j]);
            if (v[j] != cur) revert IPqzToken.StaleKeyVersion(ua[j], v[j], cur);
            h[j] = k.codehash;
        }
        for (uint256 i = 1; i < 4; ++i) {
            for (uint256 j; j < i; ++j) {
                if (h[i] != 0 && h[i] == h[j]) revert IPqzToken.KeyReused(ua[i]);
            }
        }
    }

    /// @dev The auditor of the record's epoch (PQP-0028).
    function _auditor(PqzPoolPayWithTax calldata b) private view returns (bytes32) {
        return PqzCore.auditorAt(PqzPoolStore.layout().stepA[PqzPoolDigestLib.nfKey(b.nullifier)].auditorEpoch);
    }

    function _form(bytes32 feePayee) private view returns (Form memory f) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        (f.open, f.feeLeg, f.aud) = (s.pqzOpening, feePayee != 0, s.auditorMode != ZetherTypes.AuditorMode.NONE);
        f.shared = f.feeLeg && !f.open && (!f.aud || PqzSet.S_AUD >= 3);
    }

    // ------------------------------------------------------------------ the statement (PPX-0014)

    /// @notice Step 7 and the statement (`688 + 8N·(2 + F + A + G) + 128·(2 + F)·(1 + A)` bytes): the pool's header under the
    ///         tax id, `π`, the record's `cw`, the twelve block words, the keys at the versions named (the auditor's current one),
    ///         each group's `u`, each leg's `v` and its auditor copy. Reads the record and the keys as they are: the entry's
    ///         checks came before, a view has none; an unknown record reads zero.
    function statement(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata out) public view returns (bytes memory) {
        Form memory f = _form(b.feePayee);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.StepA storage r = l.stepA[PqzPoolDigestLib.nfKey(b.nullifier)];
        bytes memory ct = _ciphertexts(out, f);
        _fields(b, out, f);
        bytes memory head =
            bytes.concat(_header(b, f), PqzPoolStmtLib._pi(l), abi.encode(r.cw), _block(b, out, f, r.recipient));
        return bytes.concat(head, _keys(b, f, r.recipient), ct);
    }

    /// @notice The view of it: the pool on, then `statement` (the face's declared forwarder calls it).
    function poolPayWithTaxStatement(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata out)
        external
        view
        returns (bytes memory)
    {
        PqzPoolStmtLib._on();
        return statement(b, out);
    }

    function _header(PqzPoolPayWithTax calldata b, Form memory f) private view returns (bytes memory) {
        bytes32 tag = !f.feeLeg
            ? (f.aud ? TAX_U1 : TAX_U0)
            : f.shared ? (f.aud ? TAX_FEE_U1 : TAX_FEE_U0) : (f.aud ? TAX_FEE2_U1 : TAX_FEE2_U0);
        return
            abi.encode(
                tag, psid(), block.chainid, address(this), ChainEnvCode.chainUid(), PqzPoolTyped.ctxOfPayWithTax(b)
            );
    }

    /// @dev PTX-0001's twelve words. The caller's of the token's state were compared with it (PTX-0009); without a fee leg the
    ///      fee words are 0 (`_fields`), whatever the floors in force.
    function _block(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata out, Form memory f, bytes32 payee)
        private
        view
        returns (bytes memory)
    {
        return bytes.concat(
            abi.encode(payee, b.taxAccount, b.feePayee, b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap),
            abi.encode(b.minAmt, b.feeRateLo, b.feeFloor, b.payId, _envHash(b, out, f, payee))
        );
    }

    function _keys(PqzPoolPayWithTax calldata b, Form memory f, bytes32 payee) private view returns (bytes memory k) {
        address reg = ChainEnvCode.registry();
        k = bytes.concat(_key(reg, payee, b.payeeKeyVersion), _key(reg, b.taxAccount, b.taxKeyVersion));
        if (f.feeLeg) k = bytes.concat(k, _key(reg, b.feePayee, b.feeKeyVersion));
        if (f.aud) {
            (, address ka,) = PqzCore._keyOf(reg, _auditor(b));
            k = bytes.concat(k, PqzPoolStmtLib._sinkKey(ka));
        }
    }

    function _key(address reg, bytes32 ua, uint64 v) private view returns (bytes memory) {
        (address p,) = PqzCore._keyAtOf(reg, ua, v);
        return PqzPoolStmtLib._sinkKey(p);
    }

    /// @dev Every part by PQP-0027's decoder: its exact length, or empty where the form lacks it (`BadPayload`), every
    ///      coefficient below `q` (`PoolNotCanonical`); then no `u` all zero.
    function _ciphertexts(PqzPoolTaxOutput calldata o, Form memory f) private pure returns (bytes memory c) {
        (uint256 pk, uint256 v, uint256 va) = (PqzCt.PK / 32, PqzCt.V / 32, f.aud ? PqzCt.V / 32 : 0);
        c = bytes.concat(
            PqzPoolStmtLib.unpack(o.uPay, pk),
            PqzPoolStmtLib.unpack(o.uFee, f.feeLeg && !f.shared ? pk : 0),
            PqzPoolStmtLib.unpack(o.vNet, v),
            PqzPoolStmtLib.unpack(o.vNetAuditor, va)
        );
        c = bytes.concat(
            c,
            PqzPoolStmtLib.unpack(o.vTax, v),
            PqzPoolStmtLib.unpack(o.vTaxAuditor, va),
            PqzPoolStmtLib.unpack(o.vFee, f.feeLeg ? v : 0),
            PqzPoolStmtLib.unpack(o.vFeeAuditor, f.feeLeg ? va : 0)
        );
        if (PqzCt.isZero(o.uPay) || (o.uFee.length != 0 && PqzCt.isZero(o.uFee))) revert IPqzToken.ZeroU();
    }

    /// @dev PPX-0041: the fee words without a fee leg 0 (`BadPayload`); the openings and `openingsHash` on an opening token
    ///      alone (`PoolFieldForMode`), each present exactly where its form has it (`BadPayload`), the hash theirs.
    function _fields(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata o, Form memory f) private pure {
        if (!f.feeLeg) {
            uint256 x = b.feeRateLo != 0 ? b.feeRateLo : b.feeFloor != 0 ? b.feeFloor : b.feeKeyVersion;
            if (x != 0) revert IPqzToken.BadPayload(x);
        }
        if (!f.open) {
            if (
                b.openingsHash != 0 || _given(o.openingPayee) || _given(o.openingTax) || _given(o.openingAuditor)
                    || _given(o.openingFee) || _given(o.openingFeeAuditor)
            ) revert IPqzPool.PoolFieldForMode();
            return;
        }
        _openings(o, f);
        _feeOpenings(o, f);
        bytes32 h =
            keccak256(abi.encode(o.openingPayee, o.openingTax, o.openingAuditor, o.openingFee, o.openingFeeAuditor));
        if (b.openingsHash != h) revert IPqzPool.PoolFieldForMode();
    }

    function _given(IPqzToken.PqzOpening calldata x) private pure returns (bool) {
        return x.mlkemCt.length != 0 || x.x25519Eph != 0 || x.sealedSeed.length != 0;
    }

    /// @dev The openings of the payment's group in the stored form.
    function _openings(PqzPoolTaxOutput calldata o, Form memory f) private pure returns (bytes memory) {
        return bytes.concat(
            PqzCore._opening(o.openingPayee, f.open),
            PqzCore._opening(o.openingTax, f.open),
            PqzCore._opening(o.openingAuditor, f.open && f.aud)
        );
    }

    function _feeOpenings(PqzPoolTaxOutput calldata o, Form memory f) private pure returns (bytes memory) {
        bool on = f.open && f.feeLeg;
        return bytes.concat(PqzCore._opening(o.openingFee, on), PqzCore._opening(o.openingFeeAuditor, on && f.aud));
    }

    /// @dev PTX-0011, PTX-0016 on this output: 0 without an envelope or a reference; nothing cryptographic is checked.
    function _envHash(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata o, Form memory f, bytes32 payee)
        private
        view
        returns (bytes32)
    {
        if (f.open) {
            if (o.envPayee.length != 0) revert IPqzToken.BadPayload(o.envPayee.length);
            if (o.envTax.length != 0) revert IPqzToken.BadPayload(o.envTax.length);
        } else if (o.sealedRef.length != 0) {
            revert IPqzToken.BadPayload(o.sealedRef.length);
        }
        if (o.envPayee.length == 0 && o.envPayeeKemVersion != 0) revert IPqzToken.BadPayload(o.envPayeeKemVersion);
        if (o.envTax.length == 0 && o.envTaxKemVersion != 0) revert IPqzToken.BadPayload(o.envTaxKemVersion);
        if (o.sealedRef.length != 0) {
            if (o.sealedRef.length != PqzTaxLib.SEALED_REF_BYTES) {
                revert IPqzTaxedPayment.PayEnvelopeLength(2, o.sealedRef.length);
            }
            if (b.payId == 0) revert IPqzTaxedPayment.PayEnvelopeWithoutPayId();
            return keccak256(abi.encodePacked(uint8(1), uint8(2), o.sealedRef));
        }
        address reg = ChainEnvCode.registry();
        bytes memory e0 = PqzTaxLib._envelope(reg, 0, payee, o.envPayee, o.envPayeeKemVersion, b.payId);
        bytes memory e1 = PqzTaxLib._envelope(reg, 1, b.taxAccount, o.envTax, o.envTaxKemVersion, b.payId);
        uint8 n = (e0.length != 0 ? 1 : 0) + (e1.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(abi.encodePacked(n, e0, e1));
    }

    // ------------------------------------------------------------------ the effects (PPX-0043, PPX-0045)

    /// @notice After the proof: the blobs, one pending slot per leg in leg order, the entry, the blobs' records, the pool's
    ///         records (consumed; `outBlob`; the spend log, event 6), `totalShielded −= feeB`, the event. The token pays `feeB`.
    function spend(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata out) public {
        Form memory f = _form(b.feePayee);
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(b.nullifier);
        PqzPoolStore.StepA storage r = l.stepA[k];
        uint64 va;
        if (f.aud) (, va) = PqzCore._keyPtrV(ChainEnvCode.registry(), _auditor(b));
        address main = SSTORE2.write(_mainBlob(b, out, f, r.recipient, va));
        address feeBlob = f.feeLeg && !f.shared ? SSTORE2.write(_feeBlob(b, out, f, va)) : address(0);
        bytes32 ref =
            keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", ChainEnvCode.chainUid(), address(this), b.nullifier));
        _credits(b, f, r.recipient, main, feeBlob, ref);
        PqzCore.PqzStorage storage c = PqzCore.$();
        c.entryPtr[ref].blob = main;
        if (f.aud) PqzCore._recordShared(ref, r.auditorEpoch, 0); // ABS-0009: the shared auditor of step A's epoch
        _records(b, out, f, r.auditorEpoch, main, feeBlob);
        (l.spends[k].outBlob, l.spends[k].auditorEpoch) = (main, c.entryAuditorMeta[ref].epoch);
        r.consumed = true;
        l.spendKey.push(k);
        l.spendEvent.push(6);
        c.totalShielded -= r.feeB;
        _paid(b, r.recipient, r.feeB, main, feeBlob);
    }

    function _paid(PqzPoolPayWithTax calldata b, bytes32 payee, uint64 feeB, address main, address feeBlob) private {
        emit IPqzPoolTax.PoolPaidWithTax(
            b.nullifier, payee, b.taxAccount, b.feePayee, feeB, b.payId, b.taxClass, main, feeBlob
        );
    }

    /// @dev PPX-0043's offsets: the payee's `v` after `salt ‖ P(u_pay)`, the tax account's and a shared fee leg's one leg
    ///      (`P(v) ‖ [P(v_a)] ‖ ua`) further each; a fee blob starts with its own `P(u_fee) ‖ P(v_F)`.
    function _credits(
        PqzPoolPayWithTax calldata b,
        Form memory f,
        bytes32 payee,
        address main,
        address feeBlob,
        bytes32 ref
    ) private {
        (uint256 v0, uint256 leg) = (16 + PqzCt.PKP, 32 + PqzCt.VP * (f.aud ? 2 : 1));
        PqzCore._credit(payee, b.payeeKeyVersion, main, 16, v0, ref);
        PqzCore._credit(b.taxAccount, b.taxKeyVersion, main, 16, v0 + leg, ref);
        if (f.shared) PqzCore._credit(b.feePayee, b.feeKeyVersion, main, 16, v0 + 2 * leg, ref);
        else if (f.feeLeg) PqzCore._credit(b.feePayee, b.feeKeyVersion, feeBlob, 0, PqzCt.PKP, ref);
    }

    /// @dev PPX-0044: the record of each blob, one word, a main and a fee blob naming each other.
    function _records(
        PqzPoolPayWithTax calldata b,
        PqzPoolTaxOutput calldata o,
        Form memory f,
        uint32 epoch,
        address main,
        address feeBlob
    ) private {
        uint8 aud = f.aud && PqzCore.$().auditorList ? PqzCore.PART_SHARED : 0; // ABS-0010
        PqzCore.TaxedBlob memory r = PqzCore.TaxedBlob(
            feeBlob,
            f.aud ? epoch : 0,
            b.taxClass,
            1 | aud | PqzCore.PART_POOL | (f.shared ? PqzCore.PART_FEE_SHARED : 0),
            f.open,
            f.aud,
            f.feeLeg,
            o.envPayee.length != 0,
            o.envTax.length != 0,
            o.sealedRef.length != 0
        );
        PqzCore.$().taxedBlobs[main].w = r;
        if (feeBlob == address(0)) return;
        (r.other, r.part) = (main, 2 | aud | PqzCore.PART_POOL);
        PqzCore.$().taxedBlobs[feeBlob].w = r;
    }

    /// @dev `R ‖ [openings] ‖ ownTag (zero) ‖ kv ‖ origin ‖ u8(n)`, `R = salt ‖ P(u_pay) ‖ legs ‖ payId ‖ terms ‖ [envelopes] ‖
    ///      [sealedRef]`: the parts as received, which are the stored form. No object of a sender.
    function _mainBlob(
        PqzPoolPayWithTax calldata b,
        PqzPoolTaxOutput calldata o,
        Form memory f,
        bytes32 payee,
        uint64 va
    ) private pure returns (bytes memory m) {
        m = bytes.concat(b.salt, o.uPay, o.vNet, o.vNetAuditor, payee);
        m = bytes.concat(m, o.vTax, o.vTaxAuditor, b.taxAccount);
        bytes memory kv = abi.encodePacked(b.payeeKeyVersion, b.taxKeyVersion);
        if (f.shared) {
            m = bytes.concat(m, o.vFee, o.vFeeAuditor, b.feePayee);
            kv = abi.encodePacked(kv, b.feeKeyVersion);
        }
        if (f.aud) kv = abi.encodePacked(kv, va);
        m = bytes.concat(m, b.payId, _terms(b));
        if (o.envPayee.length != 0) m = abi.encodePacked(m, o.envPayee, o.envPayeeKemVersion);
        if (o.envTax.length != 0) m = abi.encodePacked(m, o.envTax, o.envTaxKemVersion);
        return
            abi.encodePacked(m, o.sealedRef, _openings(o, f), bytes32(0), PqzPoolWithdrawLib._tailOf(kv, b.nullifier));
    }

    /// @dev PPX-0043: the seven words the payment landed under (44 bytes); state keeps only those in force.
    function _terms(PqzPoolPayWithTax calldata b) private pure returns (bytes memory) {
        return abi.encodePacked(b.taxRateLo, b.taxFloor, b.taxRateHi, b.taxCap, b.minAmt, b.feeRateLo, b.feeFloor);
    }

    /// @dev PTX-0034's fee blob: `P(u_fee) ‖ P(v_F) ‖ [P(v_aF)] ‖ feePayee ‖ [openings] ‖ kv ‖ origin ‖ u8(n)`.
    function _feeBlob(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata o, Form memory f, uint64 va)
        private
        pure
        returns (bytes memory)
    {
        bytes memory kv = abi.encodePacked(b.feeKeyVersion);
        if (f.aud) kv = abi.encodePacked(kv, va);
        bytes memory r = bytes.concat(o.uFee, o.vFee, o.vFeeAuditor, b.feePayee);
        return abi.encodePacked(r, _feeOpenings(o, f), PqzPoolWithdrawLib._tailOf(kv, b.nullifier));
    }

    // ------------------------------------------------------------------ the reader (PPX-0044)

    /// @notice `R` of `ref`'s main blob, its length from the record's flags, never from the blob's; empty for an entry whose
    ///         blob is no taxed pool payout's.
    function entryR(bytes32 ref) public view returns (bytes memory) {
        address p = PqzCore.$().entryPtr[ref].blob;
        PqzCore.TaxedBlob memory t = PqzCore.$().taxedBlobs[p].w;
        if (t.part & PqzCore.PART_POOL == 0) return "";
        uint256 leg = 32 + PqzCt.VP * (t.auditorOn ? 2 : 1);
        uint256 z = 16 + PqzCt.PKP + leg * (t.part & PqzCore.PART_FEE_SHARED != 0 ? 3 : 2) + 76;
        z += (PqzTaxLib.ENVELOPE_BYTES + 8) * ((t.envelope0 ? 1 : 0) + (t.envelope1 ? 1 : 0));
        return SSTORE2.read(p, 0, t.sealedRef ? z + PqzTaxLib.SEALED_REF_BYTES : z);
    }
}
