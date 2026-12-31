// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/console2.sol";
import {PqzPoolSecondAuditorKit} from "./PqzPoolSecondAuditorKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {nid} from "../../helpers/Ids.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {
    PqzPoolPayWithTaxSecondAuditor,
    PqzPoolSecondAuditorTyped,
    PqzPoolTaxSecondAuditorOutput
} from "../../../src/pqz/pool/PqzPoolSecondAuditorTypes.sol";
import {POOL_SINK, PoolNotCanonical, PqzPoolDigest} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {IConfidentialTax, IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";

/// @notice The client of the pool's taxed step B with C: the call in the shape the set gives the token, and the statement and the blobs it
///         computes itself (SAU-0028, SAU-0039). No test of its own. UNAUDITED.
abstract contract PqzPoolSecondAuditorTaxKit is PqzPoolSecondAuditorKit {
    /// The call and what it was made of in 64-bit lanes, in the statement's order: `u_1`, `u_2`, then `v`, `[v_a]` and C's `v_c` of
    /// the payee's leg, `v`, `[v_a]` of the tax leg and of the fee leg.
    struct PayC {
        PqzPoolPayWithTaxSecondAuditor b;
        PqzPoolTaxSecondAuditorOutput o;
        bytes[9] raw;
        bool split;
        bool shared;
        bytes32 payId; // step A's
    }

    string internal constant PAY_C_TYPE =
        "PqzPoolPayWithTaxSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint64 secondAuditorKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)";

    function _taxC() internal view returns (IPqzSecondAuditorTax) {
        return IPqzSecondAuditorTax(address(tok));
    }

    // ------------------------------------------------------------------ the call

    /// SAU-0028's table, from the set's name: which shape a payment of the form `(open, fee leg, auditor's copy)` has.
    function _shape(bool s, bool f, bool a_) internal pure returns (bool split, bool shared) {
        bytes32 set = keccak256(bytes(PqzSet.NAME));
        if (s) return (false, false);
        if (!a_) return (false, f);
        return (set == keccak256("n2048-kmax1024"), f && set == keccak256("n2560-kmax16384"));
    }

    function _payC(bool f, uint256 seed) internal view returns (PayC memory p) {
        (bool s, bool a_) = (_isOpen(), _hasAud());
        (p.split, p.shared) = _shape(s, f, a_);
        PqzPoolPayWithTaxSecondAuditor memory b = p.b;
        (b.chainUid, b.token, b.nullifier, b.salt) = (_uid(), address(tok), _nf(seed), bytes16(uint128(seed + 1)));
        (b.taxAccount, b.taxClass, b.taxRateLo, b.taxRateHi, b.minAmt) = (carol, 1, 80_000, 80_000, 10);
        (b.payeeKeyVersion, b.taxKeyVersion, b.secondAuditorKeyVersion) = (_ver(bob), _ver(carol), _ver(cAud));
        b.validUntilBlock = uint64(block.number + 50);
        IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory r = _second().poolStepASecondAuditor(b.nullifier);
        if (r.stepA.feeB != 0) b.feeRecipient = feeTo;
        p.payId = r.payId;
        if (f) (b.feePayee, b.feeRateLo, b.feeKeyVersion) = (feeUA, 10_000, _ver(feeUA));
        bool two = p.split || (f && !p.shared);
        for (uint256 i; i < 9; ++i) {
            bool aud_ = i == 3 || i == 6 || i == 8;
            bool on = i == 1 ? two : (!aud_ || a_) && (i < 7 || f);
            if (on) p.raw[i] = _blob(seed * 1000 + 800 + i, i < 2 ? PqzCt.PK : PqzCt.V);
        }
        _packC(p);
        if (!s) return p;
        (p.o.openingPayee, p.o.openingTax, p.o.openingSecondAuditor) =
        (_opening(seed + 20), _opening(seed + 30), _opening(seed + 70));
        if (a_) p.o.openingAuditor = _opening(seed + 40);
        if (f) p.o.openingFee = _opening(seed + 50);
        if (f && a_) p.o.openingFeeAuditor = _opening(seed + 60);
        _hashC(p);
    }

    function _packC(PayC memory p) internal pure {
        PqzPoolTaxSecondAuditorOutput memory o = p.o;
        o.uPay = _packed(p.raw[0]);
        if (p.split) o.uTax = _packed(p.raw[1]);
        else o.uFee = _packed(p.raw[1]);
        (o.vNet, o.vNetAuditor, o.vNetSecondAuditor) = (_packed(p.raw[2]), _packed(p.raw[3]), _packed(p.raw[4]));
        (o.vTax, o.vTaxAuditor) = (_packed(p.raw[5]), _packed(p.raw[6]));
        (o.vFee, o.vFeeAuditor) = (_packed(p.raw[7]), _packed(p.raw[8]));
    }

    function _hashC(PayC memory p) internal pure {
        p.b.openingsHash = keccak256(
            abi.encode(
                p.o.openingPayee,
                p.o.openingTax,
                p.o.openingAuditor,
                p.o.openingSecondAuditor,
                p.o.openingFee,
                p.o.openingFeeAuditor
            )
        );
    }

    function _envsC(PayC memory p, bool e0, bool e1) internal {
        _kem(e0 ? bob : bytes32(0), 3, keccak256("kem0"));
        _kem(e1 ? carol : bytes32(0), 4, keccak256("kem1"));
        if (e0) (p.o.envPayee, p.o.envPayeeKemVersion) = (_blob(901, 1_680), 3);
        if (e1) (p.o.envTax, p.o.envTaxKemVersion) = (_blob(902, 1_680), 4);
    }

    function _landC(PayC memory p) internal returns (bytes32) {
        IPqzToken.PqzSignedVerdict memory v =
            _verdictAt(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), _taxC().poolTaxSecondAuditorPsid());
        _taxC().mtxPoolPayWithTaxSecondAuditor(p.b, p.o, PROOF, v);
        return _entry(p.b.nullifier);
    }

    function _callC(PayC memory p) internal pure returns (bytes memory) {
        return abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, PROOF, noVerdict()));
    }

    // ------------------------------------------------------------------ the expected bytes

    function _stC(PayC memory p, bytes32 epochAud) internal view returns (bytes memory) {
        bytes32 id = pMatrix == 0 ? PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS : PqzSet.PQZH_POOL_TAX_AUD2_ID_P2;
        bytes memory b1 =
            abi.encode(bob, p.b.taxAccount, p.b.feePayee, p.b.taxRateLo, p.b.taxFloor, p.b.taxRateHi, p.b.taxCap);
        bytes memory b2 = abi.encode(p.b.minAmt, p.b.feeRateLo, p.b.feeFloor, p.payId, _envRefC(p));
        bytes memory k = bytes.concat(_keyOf(bob), _keyOf(p.b.taxAccount));
        if (p.b.feePayee != 0) k = bytes.concat(k, _keyOf(p.b.feePayee));
        if (epochAud != 0) k = bytes.concat(k, _keyOf(epochAud));
        k = bytes.concat(k, _keyOf(cAud));
        for (uint256 i; i < 9; ++i) {
            k = bytes.concat(k, p.raw[i]);
        }
        PqzPoolDigest memory cw = _second().poolStepASecondAuditor(p.b.nullifier).stepA.cw;
        return bytes.concat(
            _headRef(_tagC(p), id, vm.eip712HashStruct(PAY_C_TYPE, abi.encode(p.b))), abi.encode(cw), b1, b2, k
        );
    }

    function _tagC(PayC memory p) internal pure returns (bytes32) {
        bool f = p.b.feePayee != 0;
        string memory name = p.split
            ? (f ? "NOTE-OUT-TAX-FEE-SPLIT-AUD2" : "NOTE-OUT-TAX-SPLIT-AUD2")
            : !f ? "NOTE-OUT-TAX-AUD2" : p.shared ? "NOTE-OUT-TAX-FEE-AUD2" : "NOTE-OUT-TAX-FEE2-AUD2";
        return _tagRef2(name, p.raw[3].length == 0 ? "A0C0L0U0" : "A0C0L0U1");
    }

    function _envRefC(PayC memory p) internal pure returns (bytes32) {
        if (p.o.sealedRef.length != 0) return keccak256(bytes.concat(hex"0102", p.o.sealedRef));
        (bool e0, bool e1) = (p.o.envPayee.length != 0, p.o.envTax.length != 0);
        if (!e0 && !e1) return 0;
        return keccak256(
            bytes.concat(
                e0 && e1 ? bytes1(0x02) : bytes1(0x01),
                e0 ? bytes.concat(hex"00", p.o.envPayee, bytes8(p.o.envPayeeKemVersion)) : bytes(""),
                e1 ? bytes.concat(hex"01", p.o.envTax, bytes8(p.o.envTaxKemVersion)) : bytes("")
            )
        );
    }

    function _taxLegRef(PayC memory p) private pure returns (bytes memory) {
        return bytes.concat(p.o.vTax, p.o.vTaxAuditor, p.b.taxAccount);
    }

    function _feeLegRef(PayC memory p) private pure returns (bytes memory) {
        return p.b.feePayee == 0 ? bytes("") : bytes.concat(p.o.vFee, p.o.vFeeAuditor, p.b.feePayee);
    }

    /// SAU-0039's `R`.
    function _rC(PayC memory p) internal view returns (bytes memory r) {
        r = bytes.concat(bytes.concat(p.b.salt, p.o.uPay, p.o.vNet, p.o.vNetAuditor, p.o.vNetSecondAuditor), bob);
        if (!p.split) r = bytes.concat(r, _taxLegRef(p));
        if (p.shared) r = bytes.concat(r, _feeLegRef(p));
        return bytes.concat(
            r,
            p.payId,
            bytes.concat(bytes4(p.b.taxRateLo), bytes8(p.b.taxFloor), bytes4(p.b.taxRateHi), bytes8(p.b.taxCap)),
            bytes.concat(bytes8(p.b.minAmt), bytes4(p.b.feeRateLo), bytes8(p.b.feeFloor)),
            p.o.envPayee.length == 0 ? bytes("") : bytes.concat(p.o.envPayee, bytes8(p.o.envPayeeKemVersion)),
            p.o.envTax.length == 0 ? bytes("") : bytes.concat(p.o.envTax, bytes8(p.o.envTaxKemVersion)),
            p.o.sealedRef
        );
    }

    function _tailC(PayC memory p, bytes memory kv) private pure returns (bytes memory) {
        return bytes.concat(kv, _originC(p), bytes1(uint8(0x80 | kv.length / 8)));
    }

    function _originC(PayC memory p) private pure returns (bytes memory) {
        return abi.encodePacked(p.b.nullifier.w0, p.b.nullifier.w1, uint8(2));
    }

    function _mainC(PayC memory p, bytes32 epochAud) internal view returns (bytes memory) {
        bytes memory kv = abi.encodePacked(_ver(bob));
        if (!p.split) kv = abi.encodePacked(kv, _ver(p.b.taxAccount));
        if (p.shared) kv = abi.encodePacked(kv, _ver(p.b.feePayee));
        if (epochAud != 0) kv = abi.encodePacked(kv, _ver(epochAud));
        kv = abi.encodePacked(kv, _ver(cAud));
        bytes memory os = bytes.concat(
            _openRefOr(p.o.openingPayee),
            _openRefOr(p.o.openingTax),
            _openRefOr(p.o.openingAuditor),
            _openRefOr(p.o.openingSecondAuditor)
        );
        return bytes.concat(_rC(p), os, bytes32(0), _tailC(p, kv));
    }

    /// The second blob: a split shape's other legs, or the fee leg under its own `u`; empty where the payment is in one.
    function _otherC(PayC memory p, bytes32 epochAud) internal view returns (bytes memory) {
        if (p.raw[1].length == 0) return "";
        bytes memory kv = p.split ? abi.encodePacked(_ver(p.b.taxAccount)) : bytes("");
        if (p.b.feePayee != 0) kv = abi.encodePacked(kv, _ver(p.b.feePayee));
        if (epochAud != 0) kv = abi.encodePacked(kv, _ver(epochAud));
        return bytes.concat(
            _packed(p.raw[1]),
            p.split ? _taxLegRef(p) : bytes(""),
            _feeLegRef(p),
            bytes.concat(_openRefOr(p.o.openingFee), _openRefOr(p.o.openingFeeAuditor)),
            _tailC(p, kv)
        );
    }
}

/// @notice The pool's taxed step B with a second auditor C (spec 2026-12-27-second-auditor.md, SAU-0028, SAU-0039) on kinds 12 and
///         13: every shape the set gives a token lands with its statement and its bytes in state, and every refusal stands beside the
///         same call landing. UNAUDITED.
abstract contract PqzPoolSecondAuditorTaxBase is PqzPoolSecondAuditorTaxKit {
    // ------------------------------------------------------------------ every shape lands

    /// Without a fee leg and with one, each with every choice of envelopes or of the reference sealed, the reference step A's.
    function _everyShape(bytes32 epochAud) internal {
        bool s = _isOpen();
        for (uint256 i; i < (s ? 4 : 8); ++i) {
            bool f = i & 1 != 0;
            _stepAC(i + 1, f ? 0 : FEEB, i > 1 ? PAY_ID : bytes32(0));
            PayC memory p = _payC(f, i + 1);
            if (s && i & 2 != 0) p.o.sealedRef = _blob(77, 80);
            if (!s) _envsC(p, i & 2 != 0, i & 4 != 0);
            bytes memory st = _stC(p, epochAud);
            assertEq(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), st, "the statement");
            uint256 g = p.raw[1].length == 0 ? 1 : 2;
            (uint256 fl, uint256 a_) = (f ? 1 : 0, epochAud != 0 ? 1 : 0);
            assertEq(st.length, 688 + PqzCt.PK * (3 + fl + a_ + g) + 128 * ((2 + fl) * (1 + a_) + 1), "SAU-0028");
            _mockOp(22, 0);
            vm.mockCall(PQZ, abi.encodePacked(uint8(22), uint32(st.length), st, PROOF), abi.encode(uint256(1)));
            _landCheckedC(p, f ? 0 : FEEB, epochAud, i);
        }
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
    }

    function _landCheckedC(PayC memory p, uint64 feeB, bytes32 epochAud, uint256 index) internal {
        (uint256 total, uint256 paid) = (tok.totalShielded(), tok.balanceOf(feeToA()));
        bytes32 ref = _entry(p.b.nullifier);
        vm.expectEmit(address(tok));
        emit IPqzSecondAuditor.SecondAuditorNamed(cAud, ref, uint64(index), true);
        _landC(p);
        assertEq(tok.totalShielded(), total - feeB, "feeB alone leaves");
        assertEq(tok.balanceOf(feeToA()), paid + feeB * SCALE);
        _checkWords(p, ref, epochAud, index);
        address other = _checkBlobs(p, ref, epochAud);
        _checkSlots(p, ref, other, epochAud != 0);
        _checkLegs(p, ref, epochAud != 0);
    }

    function _checkWords(PayC memory p, bytes32 ref, bytes32 epochAud, uint256 index) private view {
        IPqzSecondAuditor.SecondAuditorRecord memory r = _second().secondAuditorOf(ref);
        assertEq(
            abi.encode(r.secondAuditorUA, r.index, r.stateCopy, r.pool, r.legs, r.form),
            abi.encode(cAud, index, epochAud != 0, true, uint8(p.b.feePayee != 0 ? 3 : 2), uint8(5)),
            "the record words"
        );
        assertEq(abi.encode(r.payId, r.keyVersion, r.landedBlock), abi.encode(p.payId, _ver(cAud), block.number));
        assertEq(_second().secondAuditorEntryAt(cAud, uint64(index)), ref);
        assertEq(uint256(_second().secondAuditorEntryCount(cAud)), index + 1);
        IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory a = _second().poolStepASecondAuditor(p.b.nullifier);
        assertTrue(a.stepA.consumed);
        assertEq(a.stepA.proofHash, keccak256(PROOF));
        assertEq(uint256(_lastSpend().spendEvent), 10);
        assertEq(uint256(_pool().poolNullifier(p.b.nullifier).kind), 4, "still a step A with C");
        if (epochAud != 0) assertEq(tok.auditorUAOf(ref), epochAud, "the auditor's record as built");
    }

    function _checkBlobs(PayC memory p, bytes32 ref, bytes32 epochAud) private view returns (address) {
        (address main, bool split, IPqzTaxedPayment.TaxedBlobView memory v,) = _taxC().secondAuditorTaxedEntry(ref);
        assertEq(_read(main), _mainC(p, epochAud), "the main blob");
        bytes memory other = _otherC(p, epochAud);
        assertEq(v.other.code, other.length == 0 ? bytes("") : bytes.concat(hex"00", other), "the second blob");
        assertEq(_second().secondAuditorEntry(ref), _rC(p), "R");
        assertTrue(split == p.split && v.pool && v.feeShared == p.shared, "the shape's flags");
        assertEq(
            abi.encode(v.taxClass, v.opening, v.auditorOn, v.feeLeg),
            abi.encode(p.b.taxClass, _isOpen(), epochAud != 0, p.b.feePayee != 0)
        );
        assertEq(
            abi.encode(v.envelope0, v.envelope1, v.sealedRef),
            abi.encode(p.o.envPayee.length != 0, p.o.envTax.length != 0, p.o.sealedRef.length != 0)
        );
        assertEq(v.auditorUA, epochAud);
        assertEq(_pool().poolNullifier(p.b.nullifier).outBlob, main, "outBlob");
        (address built,,) = _tax().taxedEntry(ref);
        assertEq(built, address(0), "no built reader has it");
        assertEq(tok.transferEntry(ref).length, 0);
        return v.other;
    }

    /// Each leg's slot names its blob, and each blob's origin leads back to `ref`.
    function _checkSlots(PayC memory p, bytes32 ref, address other, bool a_) private view {
        address main = _second().secondAuditorOf(ref).blob;
        uint256 leg = 32 + PqzCt.VP * (a_ ? 2 : 1);
        uint256 v = 16 + PqzCt.PKP;
        _slot(bob, main, 16, v);
        if (p.split) _slot(carol, other, 0, PqzCt.PKP);
        else _slot(carol, main, 16, v + leg + PqzCt.VP);
        if (p.b.feePayee != 0) {
            if (p.shared) _slot(feeUA, main, 16, v + 2 * leg + PqzCt.VP);
            else _slot(feeUA, other, 0, PqzCt.PKP + (p.split ? leg : 0));
        }
        PqzPoolDigest memory nf = p.b.nullifier;
        PqzOrigin.check(main, address(tok), _uid(), ref, 2, bytes32(nf.w0), nf.w1, false);
        if (other != address(0)) PqzOrigin.check(other, address(tok), _uid(), ref, 2, bytes32(nf.w0), nf.w1, false);
    }

    function _checkLegs(PayC memory p, bytes32 ref, bool a_) private view {
        bytes32[3] memory who = [bob, carol, feeUA];
        for (uint256 j; j < (p.b.feePayee != 0 ? 3 : 2); ++j) {
            IPqzSecondAuditor.SecondAuditorLeg memory l = _second().secondAuditorLeg(ref, j);
            bool apart = p.raw[1].length != 0 && (j == 2 || (p.split && j == 1));
            uint256 k = j == 0 ? 2 : 3 + 2 * j; // the leg's `v`, its auditor's copy the next
            assertEq(l.ua, who[j]);
            assertEq(l.u, _packed(p.raw[apart ? 1 : 0]), "the leg's group");
            assertEq(l.v, _packed(p.raw[k]));
            assertEq(l.vAuditor, a_ ? _packed(p.raw[k + 1]) : bytes(""));
            assertEq(l.vSecondAuditor, j == 0 ? _packed(p.raw[4]) : bytes(""), "C reads the payee's leg alone");
            assertEq(l.openingSecondAuditor, j == 0 ? _openRefOr(p.o.openingSecondAuditor) : bytes(""));
        }
    }

    function test_everyShape_precompile() public {
        _everyShape(aud);
    }

    function test_everyShape_noAuditor() public {
        (aMode, pMatrix) = (0, 1);
        _fresh("none");
        _everyShape(0);
    }

    function test_everyShape_offchain() public {
        _useOff(false, "off");
        _everyShape(aud);
    }

    function test_everyShape_opening() public {
        pMatrix = 1;
        _useOff(true, "open");
        _everyShape(aud);
        aMode = 0;
        _useOff(true, "open0");
        _everyShape(0);
    }

    /// Every op 22 row of the set's committed statements is one a token gives: its tag, id, length and ciphertexts' place; the rows over
    /// the set's hint count an opening token's alone.
    function test_statementView_vectors() public {
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/stmts-aud2.json"));
        uint256 seen;
        for (uint256 i; vm.keyExistsJson(j, string.concat(".rows[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".rows[", vm.toString(i), "]");
            if (vm.parseJsonUint(j, string.concat(r, ".op")) != 22) continue;
            _vecRowC(j, r);
            ++seen;
        }
        bytes32 set = keccak256(bytes(PqzSet.NAME));
        assertEq(seen, set == keccak256("n2048-kmax1024") ? 14 : set == keccak256("n2304-kmax4096") ? 10 : 12);
    }

    function _vecRowC(string memory j, string memory r) private {
        uint256 snap = vm.snapshotState();
        bytes32 rel = keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".relation"))));
        bool own = rel == keccak256("NOTE-OUT-TAX-FEE2-AUD2");
        bool f = own || rel == keccak256("NOTE-OUT-TAX-FEE-AUD2") || rel == keccak256("NOTE-OUT-TAX-FEE-SPLIT-AUD2");
        aMode = bytes(vm.parseJsonString(j, string.concat(r, ".flags")))[7] == "1" ? 2 : 0;
        pMatrix = keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".matrix")))) == keccak256("p2") ? 1 : 0;
        // a fee leg of its own without the auditor's copy, and what is over the count, is an opening token's
        if (own || vm.parseJsonBool(j, string.concat(r, ".openingOnly"))) _useOff(true, "vec");
        else _fresh("vec");
        _stepAC(1, 0, 0);
        PayC memory p = _payC(f, 1);
        bytes memory st = vm.parseJsonBytes(j, string.concat(r, ".stmt"));
        uint256 at = st.length;
        for (uint256 i = 9; i > 0; --i) {
            at -= p.raw[i - 1].length;
            p.raw[i - 1] = _slice(st, at, p.raw[i - 1].length);
        }
        _packC(p);
        bytes memory got = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        assertEq(got.length, st.length, r);
        assertEq(_slice(got, 0, 64), _slice(st, 0, 64), "tag and id");
        assertEq(_slice(got, at, st.length - at), _slice(st, at, st.length - at), "the ciphertexts");
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ `ctx`, the proof, the verdict

    /// `ctx` is the bare `hashStruct`: its typehash, and another word for each field changed.
    function test_ctx_eachFieldBound() public {
        assertEq(PqzPoolSecondAuditorTyped.PAY_WITH_TAX_TYPEHASH, keccak256(bytes(PAY_C_TYPE)));
        _stepAC(1, 0, 0);
        PayC memory p = _payC(true, 1);
        bytes memory words = abi.encode(p.b);
        bytes32 at = _wordOf(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), 5);
        assertEq(at, vm.eip712HashStruct(PAY_C_TYPE, words));
        for (uint256 i; i < words.length / 32; ++i) {
            uint256 k = 32 * i + (i == 4 ? 0 : 31); // the salt is left-aligned
            words[k] ^= 0x01;
            bytes32 h = PqzPoolSecondAuditorTyped.ctxOfPayWithTax(abi.decode(words, (PqzPoolPayWithTaxSecondAuditor)));
            assertTrue(h != at, vm.toString(i));
            assertEq(h, vm.eip712HashStruct(PAY_C_TYPE, words), vm.toString(i));
            words[k] ^= 0x01;
        }
    }

    function test_proofRejected() public {
        _stepAC(1, 0, 0);
        PayC memory p = _payC(false, 1);
        _mockOp(22, 0);
        _refusedCall(_callC(p), _err(IPqzToken.ProofRejected.selector));
        _mockOp(22, 1);
        _landC(p);
        _refusedCall(_callC(p), _err(IPqzPool.PoolStepAConsumed.selector));
    }

    /// SAU-0025: the verdict names the id of op 22; the twin's, the built pool's and the one of ops 20 and 21 are refused.
    function test_verdict_idOfTheForm() public {
        _useOff(false, "verdict");
        _stepAC(1, 0, 0);
        PayC memory p = _payC(false, 1);
        bytes memory st = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        bytes32[5] memory ids = [
            _ptax().poolTaxPsid(),
            _pool().poolPsid(),
            _second().poolSecondAuditorPsid(),
            tok.proofSystemId(),
            PqzSet.PQZH_POOL_TAX_AUD2_ID_P2
        ];
        for (uint256 i; i < 5; ++i) {
            IPqzToken.PqzSignedVerdict memory v = _signTax(st, ids[i]);
            _refusedCall(
                abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, PROOF, v)),
                abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2))
            );
        }
        _landC(p);
    }

    /// SAU-0076: a carried proof or none on a `HASH` token, the hash in state both times; a `PROOF` token refuses none.
    function test_proofHash_carriedOrNot() public {
        for (uint8 carry; carry < 2; ++carry) {
            pCarry = carry;
            _useOff(false, bytes32(uint256(0xCA00) + carry));
            _stepAC(1, 0, 0);
            PayC memory p = _payC(true, 1);
            IPqzToken.PqzSignedVerdict memory v =
                _verdictAt(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), _taxC().poolTaxSecondAuditorPsid());
            bytes memory none = abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, "", v));
            _refusedCall(
                abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, hex"0bad", v)),
                abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(4))
            );
            uint256 snap = vm.snapshotState();
            if (carry == 0) {
                _refusedCall(none, _err(IPqzToken.PqzProofMissing.selector));
            } else {
                (bool ok,) = address(tok).call(none);
                assertTrue(ok);
                assertEq(_second().poolStepASecondAuditor(_nf(1)).stepA.proofHash, keccak256(PROOF));
                console2.log(string.concat("CARRY ", PqzSet.NAME, " | taxed step B with C, calldata"), none.length);
            }
            vm.revertToState(snap);
            _landC(p);
            assertEq(_second().poolStepASecondAuditor(_nf(1)).stepA.proofHash, keccak256(PROOF));
        }
    }

    // ------------------------------------------------------------------ the record (SAU-0039)

    /// A record made with C ends in either step B with C, once, and in no built one; a built record in none with C.
    function test_kindsApart() public {
        _stepA(1, 0);
        PayC memory p = _payC(false, 1);
        _refusedCall(_callC(p), _err(IPqzPool.PoolStepAUnknown.selector));
        _landP(_pp(false, false, true, 1)); // the control: the built record's own
        _stepAC(2, 0, 0);
        _stepAC(3, 0, 0);
        Pay memory twin = _pp(false, false, true, 2);
        _refusedCall(
            abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (twin.b, twin.o, PROOF, noVerdict())),
            _err(IPqzPool.PoolStepAUnknown.selector)
        );
        p = _payC(false, 2);
        _landC(p);
        bytes memory once = _err(IPqzPool.PoolStepAConsumed.selector);
        _refusedCall(_callB(_stepBC(2)), once);
        _landB(_stepBC(3));
        _refusedCall(_callC(_payC(false, 3)), once);
    }

    function test_record_refused() public {
        _stepAC(1, FEEB, 0);
        PayC memory p = _payC(false, 1);
        p.b.token = address(1);
        _refusedCall(_callC(p), _err(IPqzPool.PoolTokenMismatch.selector));
        p.b.token = address(tok);
        p.b.validUntilBlock = uint64(block.number - 1);
        _refusedCall(_callC(p), _err(IPqzPool.PoolExpired.selector));
        p.b.validUntilBlock = uint64(block.number);
        p.b.nullifier.w0 = type(uint256).max;
        _refusedCall(_callC(p), _err(PoolNotCanonical.selector));
        p.b.nullifier = _nf(1);
        p.b.relayer = address(0xBEEF);
        _refusedCall(_callC(p), _err(IPqzPool.PoolNotRelayer.selector));
        p.b.relayer = address(this);
        p.b.feeRecipient = 0;
        _refusedCall(_callC(p), _err(IPqzPool.PoolFeeRecipient.selector));
        p.b.feeRecipient = feeTo;
        _refusedCall(_callC(_payC(true, 1)), _err(IPqzPool.PoolFieldForMode.selector)); // a fee leg beside `feeB`
        _landC(p);
    }

    /// SAU-0080 row 9: the three new slots of step B with C beside the twin's, a reference or not, without the link and with it.
    function test_slots() public {
        for (uint256 i; i < 2; ++i) {
            pLink = i == 1;
            _fresh(bytes32(0x520 + i));
            _stepA(1, 0);
            _stepAC(2, 0, 0);
            _stepAC(3, 0, PAY_ID);
            _stepAC(4, 0, 0);
            for (uint256 k = 1; pLink && k < 5; ++k) {
                _landLink(k);
            }
            _landC(_payC(false, 4)); // the list's length and the payees' counts are words already
            Pay memory p = _pp(false, false, true, 1);
            uint256 twin = _newSlots(abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, PROOF, noVerdict())));
            assertEq(_newSlots(_callC(_payC(false, 2))), twin + 3, "taxed step B");
            assertEq(_newSlots(_callC(_payC(false, 3))), twin + 3, "taxed step B with a reference");
        }
    }

    /// Where the twin keeps a fee blob of its own it writes a record word for each blob, the payment with C one word for both: the
    /// three new slots are two net. An opening token with a fee leg has that shape at every set.
    function test_slots_separateFeeBlob() public {
        _useOff(true, "feeblob");
        _stepA(1, 0);
        _stepAC(2, 0, 0);
        _stepAC(3, 0, 0);
        _landC(_payC(true, 3));
        Pay memory p = _pp(true, true, true, 1);
        PayC memory c = _payC(true, 2);
        assertTrue(p.o.uFee.length != 0 && c.o.uFee.length != 0, "control: two blobs each");
        IPqzToken.PqzSignedVerdict memory v =
            _verdictAt(_ptax().poolPayWithTaxStatement(p.b, p.o), _ptax().poolTaxPsid());
        uint256 twin = _newSlots(abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, PROOF, v)));
        v = _verdictAt(_taxC().poolPayWithTaxSecondAuditorStatement(c.b, c.o), _taxC().poolTaxSecondAuditorPsid());
        uint256 second =
            _newSlots(abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (c.b, c.o, PROOF, v)));
        console2.log("SLOTS separate fee blob: twin, with C", twin, second);
        assertEq(second, twin + 2, "one record word for the two blobs");
    }

    function test_link() public {
        pLink = true;
        _fresh("link");
        _stepAC(1, 0, 0);
        PayC memory p = _payC(true, 1);
        _refusedCall(_callC(p), _err(IPqzPool.PoolLinkPending.selector));
        _landLink(1);
        _landC(p);
    }

    /// Open under `PAUSE`, as the twin.
    function test_pause_open() public {
        _stepAC(1, 0, 0);
        _pause();
        _landC(_payC(false, 1));
    }

    // ------------------------------------------------------------------ the terms, the parties, the keys

    function test_terms_refused() public {
        _stepAC(1, 0, 0);
        PayC memory p = _payC(true, 1);
        bytes memory no = _err(IConfidentialTax.TaxTermsMismatch.selector);
        p.b.taxRateLo += 1;
        _refusedCall(_callC(p), no);
        p = _payC(true, 1);
        p.b.minAmt += 1;
        _refusedCall(_callC(p), no);
        p = _payC(true, 1);
        p.b.feeRateLo -= 1;
        _refusedCall(_callC(p), _err(IConfidentialTax.FeeFloorMismatch.selector));
        p = _payC(true, 1);
        p.b.taxAccount = feeUA;
        _refusedCall(_callC(p), abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, carol, feeUA));
        uint256 snap = vm.snapshotState();
        _retire(1);
        _refusedCall(
            _callC(_payC(true, 1)), abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(1))
        );
        _retire(2);
        _refusedCall(_callC(_payC(true, 1)), _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        vm.revertToState(snap);
        _landC(_payC(true, 1));
    }

    /// The twin's parties, and C as each of the two this step names; as the payee and the auditor step A refused it.
    function test_parties_refused() public {
        _stepAC(1, 0, 0);
        bytes32[2] memory dup = [bob, carol];
        for (uint256 i; i < 2; ++i) {
            _refusedCall(_callC(_withFee(dup[i])), _err(IPqzToken.DuplicateRecipient.selector, dup[i]));
        }
        _refusedCall(_callC(_withFee(aud)), _err(IPqzToken.AuditorAsParty.selector, aud));
        _refusedCall(_callC(_withFee(POOL_SINK)), _err(IPqzPool.PoolSinkReserved.selector));
        _refusedCall(
            _callC(_withFee(MetaTxLib.pad(MetaTxLib.SHIELD_POOL))), _err(IUALedger.ShieldPoolNotPayable.selector)
        );
        _refusedCall(_callC(_withFee(MetaTxLib.pad(MetaTxLib.UA_POOL))), _err(IUALedger.UAPoolNotPayable.selector));
        bytes memory no = _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, cAud);
        _refusedCall(_callC(_withFee(cAud)), no);
        uint256 snap = vm.snapshotState();
        bytes32 c = _uid();
        vm.prank(issuer);
        _t().setConfTaxAccount(cAud, c);
        PayC memory p = _payC(false, 1);
        p.b.taxAccount = cAud;
        _refusedCall(_callC(p), no);
        vm.prank(issuer);
        _t().setConfTaxAccount(bob, c);
        p.b.taxAccount = bob;
        _refusedCall(_callC(p), _err(IRegulatedToken.TaxRecipientIsPayee.selector));
        vm.revertToState(snap);
        _landC(_payC(true, 1));
    }

    function _withFee(bytes32 feePayee) private view returns (PayC memory p) {
        p = _payC(true, 1);
        p.b.feePayee = feePayee;
    }

    /// Any two of the five keys equal by their bytes: `KeyReused` of the later one, C the last; each version named is the current one.
    function test_keys_refused() public {
        for (uint256 s; s < 2; ++s) {
            _useOff(s == 1, bytes32(s + 7));
            _stepAC(1, 0, 0);
            PayC memory p = _payC(true, 1);
            bytes32[5] memory who = [bob, carol, feeUA, aud, cAud];
            for (uint256 i; i < 5; ++i) {
                for (uint256 j = i + 1; j < 5; ++j) {
                    bytes memory q = abi.encodeCall(IUARegistry.pqzScopedKeyOf, (who[j], address(tok)));
                    (, bytes memory own) = address(reg).staticcall(q);
                    (uint64 v, address k, bytes32 h, bool pr) = reg.pqzScopedKeyOf(who[i], address(tok));
                    vm.etch(COPY, k.code);
                    vm.mockCall(address(reg), q, abi.encode(v, COPY, h, pr));
                    _refusedCall(_callC(p), _err(IPqzToken.KeyReused.selector, who[j]));
                    vm.mockCall(address(reg), q, own);
                }
            }
            _versions(p);
            _landC(_payC(true, 1));
        }
    }

    address internal constant COPY = address(0xC0B1); // another pointer to the same key bytes

    function _versions(PayC memory p) private {
        bytes4 stale = IPqzToken.StaleKeyVersion.selector;
        p.b.payeeKeyVersion = 1;
        _refusedCall(_callC(p), abi.encodeWithSelector(stale, bob, uint64(1), uint64(0)));
        (p.b.payeeKeyVersion, p.b.taxKeyVersion) = (0, 1);
        _refusedCall(_callC(p), abi.encodeWithSelector(stale, carol, uint64(1), uint64(0)));
        (p.b.taxKeyVersion, p.b.feeKeyVersion) = (0, 1);
        _refusedCall(_callC(p), abi.encodeWithSelector(stale, feeUA, uint64(1), uint64(0)));
        (p.b.feeKeyVersion, p.b.secondAuditorKeyVersion) = (0, 1);
        _refusedCall(
            _callC(p),
            abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, uint64(1), uint64(0))
        );
    }

    /// Every key moved between the steps: the call made before is refused and consumes nothing, the one made after lands with its
    /// statement and tails at the versions then current.
    function test_between_keysMoved() public {
        for (uint256 s; s < 2; ++s) {
            _useOff(s == 1, bytes32(s + 9));
            _stepAC(1, 0, PAY_ID);
            PayC memory old = _payC(true, 1);
            bytes32[5] memory who = [bob, carol, feeUA, aud, cAud];
            for (uint256 i; i < 5; ++i) {
                for (uint256 k; k <= i; ++k) {
                    _scoped(who[i], address(tok), _spk(++keySeed), s == 1);
                }
            }
            _refusedCall(
                _callC(old),
                abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, uint64(0), uint64(5))
            );
            PayC memory p = _payC(true, 1);
            assertEq(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), _stC(p, aud), "the statement");
            _landCheckedC(p, 0, aud, 0);
        }
    }

    /// The auditor replaced between the steps, by C itself: the copies are the recorded epoch's auditor's, whose record names it.
    function test_between_auditorReplaced() public {
        audBit = true;
        _fresh("aud");
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        _stepAC(1, 0, PAY_ID);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(cAud, 1, _pqAuth(), uid);
        assertEq(tok.auditorUA(), cAud, "control: another auditor now");
        PayC memory p = _payC(true, 1);
        assertEq(_taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o), _stC(p, aud), "the statement");
        _landCheckedC(p, 0, aud, 0);
    }

    /// The seats of the twin, and C under none of them.
    function test_seats() public {
        _stepAC(1, 0, 0);
        bytes memory data = _callC(_payC(true, 1));
        bytes32[2] memory seats = [carol, feeUA];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            _freeze(seats[i]);
            _refusedCall(data, _err(IRegulatedToken.FeeRecipientFrozen.selector, seats[i]));
            vm.revertToState(snap);
            _attestDenied(seats[i]);
            _refusedCall(data, _deniedErr(seats[i]));
            vm.revertToState(snap);
        }
        _attestDenied(bob);
        _refusedCall(data, _err(IPqzPool.PoolRecipientRefused.selector, bob));
        vm.revertToState(snap);
        _freeze(bob);
        _freeze(cAud);
        _attestDenied(cAud);
        _landC(_payC(true, 1));
    }

    function test_feeB_redirected() public {
        _stepAC(1, FEEB, 0);
        _freeze(feeTo);
        PayC memory p = _payC(false, 1);
        uint256 had = IUALedger(address(tok)).balanceOfUA(bob);
        vm.expectEmit(address(tok));
        emit IPqzPool.PoolFeeRedirected(p.b.nullifier, feeTo, bob, FEEB);
        _landC(p);
        assertEq(IUALedger(address(tok)).balanceOfUA(bob), had + FEEB * SCALE);
    }

    // ------------------------------------------------------------------ the output's shape

    /// A field the token's shape does not use is `BadPayload`, a missing one too: `uFee` and `uTax` on every shape, the fee leg's parts
    /// and words without a fee leg, the reference sealed or the envelopes on the other token class.
    function test_fields_refused() public {
        for (uint256 s; s < 2; ++s) {
            if (s == 1) _useOff(true, "fields");
            _stepAC(1, 0, PAY_ID);
            for (uint256 f; f < 2; ++f) {
                PayC memory p = _payC(f == 1, 1);
                bytes memory u = _packed(_blob(5, PqzCt.PK));
                if (p.o.uFee.length == 0) {
                    p.o.uFee = u;
                    _refusedCall(_callC(p), _bad(u.length));
                } else {
                    p.o.uFee = "";
                    _refusedCall(_callC(p), _bad(0));
                }
                p = _payC(f == 1, 1);
                if (p.o.uTax.length == 0) {
                    p.o.uTax = u;
                    _refusedCall(_callC(p), _bad(u.length));
                } else {
                    p.o.uTax = "";
                    _refusedCall(_callC(p), _bad(0));
                }
                p = _payC(f == 1, 1);
                p.o.vNetSecondAuditor = "";
                _refusedCall(_callC(p), _bad(0));
            }
            _unusedFee(_payC(false, 1));
            PayC memory q = _payC(false, 1);
            if (s == 0) q.o.sealedRef = _blob(77, 80);
            else q.o.envTax = _blob(902, 1_680);
            _refusedCall(_callC(q), _bad(s == 0 ? 80 : 1_680));
            _landC(_payC(true, 1));
        }
    }

    function _unusedFee(PayC memory p) private {
        bytes memory v = _packed(_blob(6, PqzCt.V));
        p.o.vFee = v;
        _refusedCall(_callC(p), _bad(v.length));
        (p.o.vFee, p.o.vFeeAuditor) = (bytes(""), v);
        _refusedCall(_callC(p), _bad(v.length));
        (p.o.vFeeAuditor, p.b.feeRateLo) = (bytes(""), 7);
        _refusedCall(_callC(p), _bad(7));
        (p.b.feeRateLo, p.b.feeKeyVersion) = (0, 9);
        _refusedCall(_callC(p), _bad(9));
    }

    /// The openings on an opening token alone, `openingsHash` over the six in blob order, C's among them.
    function test_openings_refused() public {
        _stepAC(1, 0, 0);
        bytes memory no = _err(IPqzPool.PoolFieldForMode.selector);
        PayC memory p = _payC(false, 1);
        p.o.openingSecondAuditor = _opening(5);
        _refusedCall(_callC(p), no);
        _landC(_payC(false, 1));
        _useOff(true, "openings");
        _stepAC(1, 0, 0);
        p = _payC(false, 1);
        p.o.openingSecondAuditor = _opening(999);
        _refusedCall(_callC(p), no);
        p.o.openingSecondAuditor = p.o.openingFee; // none
        _hashC(p);
        _refusedCall(_callC(p), _bad(0));
        p = _payC(false, 1);
        p.b.openingsHash = keccak256(
            abi.encode(p.o.openingPayee, p.o.openingTax, p.o.openingAuditor, p.o.openingFee, p.o.openingFeeAuditor)
        );
        _refusedCall(_callC(p), no); // the twin's five
        _landC(_payC(false, 1));
    }

    /// A step A sent without a reference allows no envelope and no sealed reference; with one they land (`_everyShape`).
    function test_noReference_noEnvelope() public {
        _stepAC(1, 0, 0);
        PayC memory p = _payC(false, 1);
        _envsC(p, true, false);
        _refusedCall(_callC(p), _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
        _stepAC(2, 0, PAY_ID);
        p = _payC(false, 2);
        _envsC(p, true, false);
        _landC(p);
        _useOff(true, "sealed");
        _stepAC(1, 0, 0);
        p = _payC(false, 1);
        p.o.sealedRef = _blob(77, 80);
        _refusedCall(_callC(p), _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
        _landC(_payC(false, 1));
    }

    function test_batch_refused() public {
        bytes4 sel = IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector;
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        ms[0].data = abi.encodePacked(sel);
        IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, sel));
        tok.mtxBatch(ms, sigs);
    }
}

contract PqzPoolSecondAuditorTax12Test is PqzPoolSecondAuditorTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}

contract PqzPoolSecondAuditorTax13Test is PqzPoolSecondAuditorTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}
