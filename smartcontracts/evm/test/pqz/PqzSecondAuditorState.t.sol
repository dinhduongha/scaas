// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSecondAuditorStore} from "../../src/pqz/PqzSecondAuditorStore.sol";
import {PqzSecondAuditorViewLib} from "../../src/pqz/PqzSecondAuditorViewLib.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../src/pqz/PqzTaxLib.sol";
import {PqzPoolStore} from "../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolDigest, PqzPoolStepARecord} from "../../src/pqz/pool/PqzPoolTypes.sol";

/// The state of a token, written by the store's own writers, with no proof; the readers behind the calls a face makes.
contract PqzSecondAuditorToken {
    function config(bool opening, bytes32 psid, bytes32 auditorUA, uint256 fee) external {
        PqzCore.PqzStorage storage s = PqzCore.$();
        (s.pqzOpening, s.psid, s.auditorUA, s.confidentialFee) = (opening, psid, auditorUA, fee);
        s.verifierFeeRows[3].fee = 5;
    }

    function pool(bool on, uint8 hashMatrix) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        (l.on, l.config.hashMatrix) = (on, hashMatrix);
    }

    function put(bytes32 ref, bytes memory blob) external returns (address p) {
        p = SSTORE2.write(blob);
        PqzCore.$().secondAuditorPtrs[ref].blob = p;
    }

    function versions(bytes32 ref, uint16 terms, uint16 minAmt, uint16 floors, uint16 fee, bool publicFee) external {
        PqzCore.EntryPtr storage e = PqzCore.$().secondAuditorPtrs[ref];
        (e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = (terms, minAmt, floors);
        (e.verifierFeeVersion, e.publicFee) = (fee, publicFee);
    }

    function taxed(bytes32 ref, PqzCore.TaxedBlob memory t, bytes memory other) external returns (address p) {
        if (other.length != 0) p = t.other = SSTORE2.write(other);
        PqzCore.$().secondAuditorTaxedBlobs[ref] = t;
    }

    function memo(bytes32 ref, bytes calldata m) external {
        PqzCore.$().secondAuditorMemos[ref] = m;
    }

    function stateAuditor(bytes32 ref, bytes32 ua) external {
        PqzCore._recordAuditor(ref, ua, 1);
    }

    function land(bytes32 ref, bytes32 c, bool a, uint256 legs, uint256 form) external {
        PqzSecondAuditorStore.land(ref, c, a, legs, form, address(0));
    }

    /// A transfer in two blobs (SAU-0078).
    function landSplit(bytes32 ref, bytes32 c, bool a, uint256 legs, bytes memory other) external returns (address p) {
        PqzSecondAuditorStore.land(ref, c, a, legs, PqzSecondAuditorStore.TRANSFER, p = SSTORE2.write(other));
    }

    function setOther(bytes32 ref, bytes memory other) external {
        PqzCore.$().secondAuditorOther[ref] = SSTORE2.write(other);
    }

    function payId(bytes32 ref, bytes32 id) external {
        PqzSecondAuditorStore.storePayId(ref, id);
    }

    function tail(uint64[] memory kv, bytes memory origin) external pure returns (bytes memory) {
        return PqzSecondAuditorStore.tail(kv, origin);
    }

    function spend(bytes32 key, PqzPoolStore.StepASecondAuditor memory a) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.spendKey.push(key);
        l.stepASecondAuditor[key] = a;
    }

    function builtStepA(bytes32 key, PqzPoolStore.StepA memory a) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.spendKey.push(key);
        l.stepA[key] = a;
    }

    // ------------------------------------------------------------------ the readers

    function secondAuditorOf(bytes32 ref) external view returns (IPqzSecondAuditor.SecondAuditorRecord memory) {
        return PqzSecondAuditorViewLib.secondAuditorOf(ref);
    }

    function count(bytes32 c) external view returns (uint64) {
        return PqzSecondAuditorViewLib.secondAuditorEntryCount(c);
    }

    function at(bytes32 c, uint64 i) external view returns (bytes32) {
        return PqzSecondAuditorViewLib.secondAuditorEntryAt(c, i);
    }

    function page(bytes32 c, uint64 from, uint64 n) external view returns (bytes32[] memory) {
        return PqzSecondAuditorViewLib.secondAuditorEntries(c, from, n);
    }

    function entry(bytes32 ref) external view returns (bytes memory) {
        return PqzSecondAuditorViewLib.secondAuditorEntry(ref);
    }

    function hash(bytes32 ref) external view returns (bytes32) {
        return PqzSecondAuditorViewLib.secondAuditorCiphertextHash(ref);
    }

    function blob(bytes32 ref) external view returns (bytes memory, bytes memory) {
        return PqzSecondAuditorViewLib.secondAuditorEntryBlob(ref);
    }

    function leg(bytes32 ref, uint256 j) external view returns (IPqzSecondAuditor.SecondAuditorLeg memory) {
        return PqzSecondAuditorViewLib.secondAuditorLeg(ref, j);
    }

    function taxedEntry2(bytes32 ref)
        external
        view
        returns (address, bool, IPqzTaxedPayment.TaxedBlobView memory, IPqzTaxedPayment.TaxedLanding memory)
    {
        return PqzSecondAuditorViewLib.secondAuditorTaxedEntry(ref);
    }

    function spends(uint64 from, uint64 n)
        external
        view
        returns (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[] memory, uint64)
    {
        return PqzSecondAuditorViewLib.poolSecondAuditorSpends(from, n);
    }

    function stepA(PqzPoolDigest calldata nf)
        external
        view
        returns (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory)
    {
        return PqzSecondAuditorViewLib.poolStepASecondAuditor(nf);
    }

    function psids() external view returns (bytes32, bytes32, bytes32) {
        return (
            PqzSecondAuditorViewLib.secondAuditorPsid(),
            PqzSecondAuditorViewLib.poolSecondAuditorPsid(),
            PqzSecondAuditorViewLib.poolTaxSecondAuditorPsid()
        );
    }

    // ------------------------------------------------------------------ the built readers

    function builtEntry(bytes32 ref) external view returns (address ptr, uint256 memoBytes, bytes32 h) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        return (s.entryPtr[ref].blob, s.memos[ref].length, PqzCore.ciphertextHash(ref));
    }

    function taxedEntry(bytes32 ref)
        external
        view
        returns (address, IPqzTaxedPayment.TaxedBlobView memory, IPqzTaxedPayment.TaxedLanding memory)
    {
        return PqzTaxLib.entryRecord(ref);
    }

    function taxedBlob(address p) external view returns (IPqzTaxedPayment.TaxedBlobView memory) {
        return PqzTaxLib.blobRecord(p);
    }

    function disclosure(bytes32 ref, uint8 kind) external view returns (bytes memory b) {
        PqzCore.Env memory e;
        b = PqzCore.disclosureBuffer(ref, 0, 1, kind, 0, e, 0);
    }

    function entryRefOf(bytes32 chainUid, bytes32 from, uint64 counter) external view returns (bytes32) {
        return PqzCore.entryRefOf(chainUid, from, counter);
    }
}

/// @notice SAU-0034, SAU-0035, SAU-0038 on PQZ: the stored forms of a payment with a second auditor, each written here object by
///         object from the spec's own layout text and read back through the token's readers; no form is told by a length, a
///         built reader answers such a payment as unknown and reads none of its words. No proof, no precompile. The writers
///         of the payments themselves are held to the same readers where they stand. UNAUDITED.
abstract contract PqzSecondAuditorStateKit is Test {
    PqzSecondAuditorToken internal t;
    bytes32 internal constant C = keccak256("second auditor");
    bytes32 internal constant AUD = keccak256("the token's auditor");
    bytes32 internal constant UID = keccak256("chain uid");
    bytes32 internal constant PAY = keccak256("payId");

    uint256 internal constant U = PqzCt.PKP;
    uint256 internal constant V = PqzCt.VP;
    uint256 internal constant O = 1648;

    /// The form under test, as the writer of a payment has it.
    struct Case {
        uint256 form;
        uint256 m; // recipients
        bool a;
        bool s;
        bool fee; // F
        bool shared;
        bool split;
        uint256 env; // 0 none, 1 the payee's, 2 both, 3 the sealed reference
    }

    uint256 internal n; // cases so far: each its own ref

    function setUp() public virtual {
        t = new PqzSecondAuditorToken();
        t.config(false, PqzSet.PQZL_ID, AUD, 7);
    }

    // ------------------------------------------------------------------ the objects, each its own bytes

    function _x(string memory name, uint256 i, uint256 len) internal view returns (bytes memory b) {
        b = new bytes(len);
        bytes32 w = keccak256(abi.encode(name, i, n));
        assembly ("memory-safe") {
            let e := add(add(b, 32), and(len, not(31)))
            for { let p := add(b, 32) } lt(p, e) { p := add(p, 32) } {
                mstore(p, w)
                w := add(w, 1)
            }
        }
    }

    function _ua(uint256 j) internal pure returns (bytes32) {
        return keccak256(abi.encode("ua", j));
    }

    function _kv(uint256 j) internal pure returns (bytes memory) {
        return abi.encodePacked(uint64(0x1000 + j));
    }

    function _nf() internal view returns (PqzPoolDigest memory) {
        return PqzPoolDigest(n << 8 | 1, n << 8 | 2);
    }

    function _pool(Case memory c) internal pure returns (bool) {
        return c.form == 4 || c.form == 5;
    }

    function _origin(Case memory c) internal view returns (bytes memory) {
        if (!_pool(c)) return abi.encodePacked(_ua(100), uint64(n), uint8(1));
        PqzPoolDigest memory d = _nf();
        return abi.encodePacked(d.w0, d.w1, uint8(2));
    }

    /// The `ref` the built rules give the origin: a payment's from a balance, a pool payout's.
    function _ref(Case memory c) internal view returns (bytes32) {
        if (!_pool(c)) return t.entryRefOf(UID, _ua(100), uint64(n));
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", UID, address(t), _nf()));
    }

    /// `P(v_j) ‖ [P(v_aj)] ‖ [P(v_cj)] ‖ UA_j`.
    function _leg(Case memory c, uint256 j, bool copy) internal view returns (bytes memory b) {
        b = _x("v", j, V);
        if (c.a) b = bytes.concat(b, _x("va", j, V));
        if (copy) b = bytes.concat(b, _x("vc", j, V));
        b = bytes.concat(b, _ua(j));
    }

    function _groupOf(Case memory c, uint256 j) internal pure returns (uint256) {
        return c.a ? j / PqzSet.S_AUD2 : j / PqzSet.S_AUD;
    }

    /// Forms 1, 2 and 4, as the table of SAU-0038 writes them.
    function _transfer(Case memory c) internal view returns (bytes memory r, bytes memory b) {
        r = _x("salt", 0, 16);
        for (uint256 g; g <= _groupOf(c, c.m - 1); ++g) {
            r = bytes.concat(r, _x("u", g, U));
        }
        for (uint256 j; j < c.m; ++j) {
            r = bytes.concat(r, _leg(c, j, true));
        }
        b = c.split ? _firstHalf(c) : r;
        if (c.s) b = bytes.concat(b, _pool(c) ? new bytes(U) : _x("uf", 0, U));
        b = bytes.concat(b, _pool(c) ? new bytes(V) : _x("vf", 0, V));
        if (c.s) {
            b = bytes.concat(b, _x("o", 0, O));
            if (c.a) b = bytes.concat(b, _x("oa", 0, O));
            b = bytes.concat(b, _x("oc", 0, O));
        }
        b = bytes.concat(b, _x("tag", 0, 32));
        b = bytes.concat(b, _versions(c, 0, c.split ? _half(c) : c.m));
    }

    /// `kv_j … ‖ [kv_a] ‖ kv_c ‖ origin ‖ count` of the legs `j` to `j1`.
    function _versions(Case memory c, uint256 j, uint256 j1) internal view returns (bytes memory b) {
        uint256 k = j1 - j + (c.a ? 2 : 1);
        for (; j < j1; ++j) {
            b = bytes.concat(b, _kv(j));
        }
        b = bytes.concat(b, c.a ? _kv(50) : bytes(""), _kv(99), _origin(c), bytes1(uint8(0x80 | k)));
    }

    /// SAU-0078: whether a token writes form 1 in two blobs: its one-blob form, by its length alone, is over a contract's code.
    function _twoBlobs(Case memory c) internal pure returns (bool) {
        uint256 keys = c.m + (c.a ? 2 : 1);
        uint256 len = 16 + U * (_groupOf(c, c.m - 1) + 1) + c.m * (V * (c.a ? 3 : 2) + 32) + V + 32 + 8 * keys + 42;
        return len > PqzCore.PQZ_BLOB_MAX;
    }

    /// SAU-0078: the legs of the first `⌈G/2⌉` groups, and the two blobs' bytes of `R2`.
    function _half(Case memory c) internal pure returns (uint256) {
        return (_groupOf(c, c.m - 1) + 2) / 2 * (c.a ? PqzSet.S_AUD2 : PqzSet.S_AUD);
    }

    function _firstHalf(Case memory c) internal view returns (bytes memory r) {
        r = bytes.concat(_x("salt", 0, 16), _us(0, _groupOf(c, _half(c))), _legs(c, 0, _half(c)));
    }

    function _transferOther(Case memory c) internal view returns (bytes memory) {
        uint256 h = _half(c);
        return bytes.concat(_us(_groupOf(c, h), _groupOf(c, c.m - 1) + 1), _legs(c, h, c.m), _versions(c, h, c.m));
    }

    function _us(uint256 g, uint256 g1) internal view returns (bytes memory r) {
        for (; g < g1; ++g) {
            r = bytes.concat(r, _x("u", g, U));
        }
    }

    function _legs(Case memory c, uint256 j, uint256 j1) internal view returns (bytes memory r) {
        for (; j < j1; ++j) {
            r = bytes.concat(r, _leg(c, j, true));
        }
    }

    function _envelopes(Case memory c) internal view returns (bytes memory b) {
        if (c.env == 3) return _x("sealedRef", 0, 80);
        if (c.env > 0) b = _x("env", 0, 1688);
        if (c.env > 1) b = bytes.concat(b, _x("env", 1, 1688));
    }

    /// Forms 3 and 5, the main blob.
    function _taxMain(Case memory c) internal view returns (bytes memory r, bytes memory b) {
        r = bytes.concat(_x("salt", 0, 16), _x("u", 0, U), _leg(c, 0, true));
        if (!c.split) r = bytes.concat(r, _leg(c, 1, false));
        if (c.shared) r = bytes.concat(r, _leg(c, 2, false));
        r = bytes.concat(r, PAY, _pool(c) ? _x("terms", 0, 44) : bytes(""), _envelopes(c));
        b = r;
        if (!_pool(c)) b = bytes.concat(b, c.s ? _x("uf", 0, U) : bytes(""), _x("vf", 0, V));
        if (c.s) {
            b = bytes.concat(b, _x("o", 0, O), _x("o", 1, O));
            if (c.a) b = bytes.concat(b, _x("oa", 0, O));
            b = bytes.concat(b, _x("oc", 0, O));
        }
        b = bytes.concat(b, _x("tag", 0, 32), _kv(0));
        if (!c.split) b = bytes.concat(b, _kv(1));
        if (c.shared) b = bytes.concat(b, _kv(2));
        if (c.a) b = bytes.concat(b, _kv(50));
        uint256 k = (c.split ? 1 : c.shared ? 3 : 2) + (c.a ? 1 : 0) + 1;
        b = bytes.concat(b, _kv(99), _origin(c), bytes1(uint8(0x80 | k)));
    }

    /// The fee blob, or `other` of a payment in two groups.
    function _taxOther(Case memory c) internal view returns (bytes memory b) {
        b = _x("u", 1, U);
        if (c.split) b = bytes.concat(b, _leg(c, 1, false));
        if (c.fee) b = bytes.concat(b, _leg(c, 2, false));
        if (c.s) b = bytes.concat(b, _x("o", 2, O), c.a ? _x("oa", 1, O) : bytes(""));
        if (c.split) b = bytes.concat(b, _kv(1));
        if (c.fee) b = bytes.concat(b, _kv(2));
        if (c.a) b = bytes.concat(b, _kv(50));
        uint256 k = (c.split ? 1 : 0) + (c.fee ? 1 : 0) + (c.a ? 1 : 0);
        b = bytes.concat(b, _origin(c), bytes1(uint8(0x80 | k)));
    }

    function _record(Case memory c) internal pure returns (PqzCore.TaxedBlob memory r) {
        r.part = uint8(1 | (_pool(c) ? 4 : 0) | (c.shared ? 8 : 0) | (c.split ? 128 : 0));
        (r.taxClass, r.opening, r.auditorOn, r.feeLeg) = (9, c.s, c.a, c.fee);
        (r.envelope0, r.envelope1, r.sealedRef) = (c.env == 1 || c.env == 2, c.env == 2, c.env == 3);
    }

    function _taxed(Case memory c) internal pure returns (bool) {
        return c.form == 3 || c.form == 5;
    }

    /// Stores `c` as its landing does.
    function _store(Case memory c) internal returns (bytes32 ref, bytes memory r, bytes memory b, bytes memory other) {
        ++n;
        ref = _ref(c);
        t.config(c.s, PqzSet.PQZL_ID, AUD, 7);
        (r, b) = _taxed(c) ? _taxMain(c) : _transfer(c);
        t.put(ref, b);
        if (_taxed(c)) {
            if (c.split || (c.fee && !c.shared)) other = _taxOther(c);
            t.taxed(ref, _record(c), other);
        }
        if (_taxed(c)) t.versions(ref, 11, 12, 13, 3, true);
        if (c.a) t.stateAuditor(ref, AUD);
        if (c.form != 3) t.payId(ref, PAY);
        if (_taxed(c) || !c.split) {
            t.land(ref, C, c.a, _taxed(c) ? (c.fee ? 3 : 2) : c.m, c.form);
        } else {
            other = _transferOther(c);
            t.landSplit(ref, C, c.a, c.m, other);
        }
    }

    // ------------------------------------------------------------------ rows 1 and 15: every form, every view

    function _check(Case memory c) internal {
        (bytes32 ref, bytes memory r, bytes memory b, bytes memory other) = _store(c);
        string memory what = string.concat("form ", vm.toString(c.form), " case ", vm.toString(n));
        IPqzSecondAuditor.SecondAuditorRecord memory q = t.secondAuditorOf(ref);
        assertEq(q.secondAuditorUA, C, what);
        assertEq(uint256(q.index), n - 1, what);
        assertEq(q.stateCopy, c.a, what);
        assertEq(q.pool, _pool(c), what);
        assertEq(uint256(q.legs), _taxed(c) ? (c.fee ? 3 : 2) : c.m, what);
        assertEq(uint256(q.form), c.form, what);
        assertEq(uint256(q.landedBlock), block.number, what);
        assertEq(q.payId, PAY, string.concat(what, ": the reference"));
        assertEq(uint256(q.keyVersion), 0x1000 + 99, string.concat(what, ": C's version"));
        assertEq(q.blob.code, bytes.concat(hex"00", b), what);
        assertEq(t.entry(ref), r, string.concat(what, ": R2"));
        assertEq(t.hash(ref), keccak256(r), what);
        (bytes memory main, bytes memory second) = t.blob(ref);
        bool two = c.split && !_taxed(c);
        assertEq(main, b, what);
        assertEq(second, two ? other : bytes(""), what);
        assertEq(q.split, two, what);
        assertEq(q.other.code, two ? bytes.concat(hex"00", other) : bytes(""), what);
        for (uint256 j; j < q.legs; ++j) {
            _checkLeg(c, ref, j, what);
        }
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(q.legs)));
        t.leg(ref, q.legs);
        if (_taxed(c)) _checkTaxed(c, ref, other, what);
        _checkBuilt(ref, q.blob, what);
    }

    function _checkLeg(Case memory c, bytes32 ref, uint256 j, string memory what) internal view {
        IPqzSecondAuditor.SecondAuditorLeg memory l = t.leg(ref, j);
        bool tax = _taxed(c);
        bool copy = !tax || j == 0;
        uint256 g = !tax ? _groupOf(c, j) : c.split ? (j == 0 ? 0 : 1) : j == 2 && !c.shared ? 1 : 0;
        what = string.concat(what, " leg ", vm.toString(j));
        assertEq(l.ua, _ua(j), what);
        assertEq(l.u, _x("u", g, U), string.concat(what, ": u"));
        assertEq(l.v, _x("v", j, V), string.concat(what, ": v"));
        assertEq(l.vAuditor, c.a ? _x("va", j, V) : bytes(""), string.concat(what, ": va"));
        assertEq(l.vSecondAuditor, copy ? _x("vc", j, V) : bytes(""), string.concat(what, ": vc"));
        assertEq(l.opening, c.s ? _x("o", j, O) : bytes(""), string.concat(what, ": o"));
        assertEq(l.openingAuditor, c.s && c.a ? _x("oa", tax ? g : 0, O) : bytes(""), string.concat(what, ": oa"));
        assertEq(l.openingSecondAuditor, c.s && copy ? _x("oc", 0, O) : bytes(""), string.concat(what, ": oc"));
        assertEq(uint256(l.keyVersion), 0x1000 + j, string.concat(what, ": kv"));
        assertEq(uint256(l.auditorKeyVersion), c.a ? 0x1000 + 50 : 0, string.concat(what, ": kva"));
        assertEq(uint256(l.secondAuditorKeyVersion), copy ? 0x1000 + 99 : 0, string.concat(what, ": kvc"));
    }

    function _checkTaxed(Case memory c, bytes32 ref, bytes memory other, string memory what) internal view {
        (address p, bool split, IPqzTaxedPayment.TaxedBlobView memory v, IPqzTaxedPayment.TaxedLanding memory l) =
            t.taxedEntry2(ref);
        assertEq(p, t.secondAuditorOf(ref).blob, what);
        assertEq(split, c.split, what);
        assertEq(v.other.code, other.length == 0 ? bytes("") : bytes.concat(hex"00", other), what);
        assertEq(uint256(v.part), 1, what);
        assertTrue(v.pool == _pool(c) && v.feeShared == c.shared && v.feeLeg == c.fee, what);
        assertTrue(v.opening == c.s && v.auditorOn == c.a && v.taxClass == 9, what);
        assertTrue(v.envelope0 == (c.env == 1 || c.env == 2) && v.envelope1 == (c.env == 2), what);
        assertEq(v.sealedRef, c.env == 3, what);
        assertEq(v.auditorUA, c.a ? AUD : bytes32(0), what);
        assertTrue(l.termsVersion == 11 && l.minAmtVersion == 12 && l.feeFloorsVersion == 13, what);
        assertTrue(l.verifierFee == 5 && l.fee == 12, what);
    }

    /// Row 1: no built view gives an entry with C, and none reads a word of this spec.
    function _checkBuilt(bytes32 ref, address blob, string memory what) internal {
        vm.record();
        (address ptr, uint256 memoBytes, bytes32 h) = t.builtEntry(ref);
        (address p, IPqzTaxedPayment.TaxedBlobView memory v,) = t.taxedEntry(ref);
        IPqzTaxedPayment.TaxedBlobView memory w = t.taxedBlob(blob);
        (bytes32[] memory reads,) = vm.accesses(address(t));
        assertTrue(ptr == address(0) && memoBytes == 0 && h == 0 && p == address(0), what);
        assertTrue(v.part == 0 && w.part == 0, what);
        for (uint8 k; k < 3; ++k) {
            vm.expectPartialRevert(
                k == 0 || !_open() ? IPqzToken.UnknownEntry.selector : IPqzToken.OpUnsupported.selector
            );
            t.disclosure(ref, k);
        }
        uint256 root = uint256(keccak256(abi.encode(uint256(keccak256("scaas.pqz")) - 1)) & ~bytes32(uint256(0xff)));
        uint256[6] memory maps = [uint256(38), 39, 40, 42, 43, 44];
        for (uint256 i; i < reads.length; ++i) {
            for (uint256 k; k < maps.length; ++k) {
                assertTrue(reads[i] != keccak256(abi.encode(ref, root + maps[k])), string.concat(what, ": a word of C"));
            }
        }
    }

    function _open() internal view returns (bool) {
        (bytes32 id,,) = t.psids();
        return id == PqzSet.PQZL_AUD2_SPLIT_ID;
    }
}

/// The tests of the readers.
contract PqzSecondAuditorStateTest is PqzSecondAuditorStateKit {
    function test_transfer() public {
        for (uint256 m = 1; m <= 8; ++m) {
            for (uint256 a; a < 2; ++a) {
                Case memory c;
                (c.form, c.m, c.a) = (1, m, a == 1);
                c.split = _twoBlobs(c);
                _check(c);
                if (_groupOf(c, m - 1) == 0 || c.split) continue;
                c.split = true; // the readers go by the meta word alone: every shape of two groups or more in two blobs
                _check(c);
            }
        }
        assertGe(n, 16, "the cases ran");
    }

    /// SAU-0078: an entry in two blobs is read by its meta word: without `split` neither blob is this payment's, and a second blob
    /// one byte short or long, of another count or another origin, is refused by every reader that needs it.
    function test_twoBlobs_onlyTheExactForm() public {
        Case memory c;
        (c.form, c.m, c.a, c.split) = (1, 8, true, true);
        (bytes32 ref,, bytes memory b, bytes memory other) = _store(c);
        t.leg(ref, 7); // the control
        uint256 l = other.length;
        for (uint256 i; i < 5; ++i) {
            bytes memory x = bytes.concat(other);
            if (i == 0) x = _cut(x, l - 1);
            if (i == 1) x = bytes.concat(x, x[l - 1]);
            if (i == 2) x[l - 1] = bytes1(uint8(x[l - 1]) ^ 1);
            if (i == 3) x[l - 2] = bytes1(uint8(x[l - 2]) ^ 3);
            if (i == 4) x = b;
            t.setOther(ref, x);
            t.leg(ref, 0); // the main blob's own
            _refused(ref, 8, "the second blob");
            vm.expectPartialRevert(IPqzToken.BadPayload.selector);
            t.entry(ref);
            vm.expectPartialRevert(IPqzToken.BadPayload.selector);
            t.hash(ref);
        }
        t.setOther(ref, other);
        t.leg(ref, 7);
        t.land(ref, C, true, 8, 1); // the same blobs, `split` 0
        _main(ref, "split");
    }

    function test_transferOnAnOpeningTokenAndPoolPayout() public {
        for (uint256 i; i < 6; ++i) {
            Case memory c;
            (c.form, c.m, c.a, c.s) = (i < 2 ? 2 : 4, 1, i % 2 == 1, i < 2 || i > 3);
            _check(c);
        }
    }

    function test_taxedFromABalance() public {
        for (uint256 i; i < 32; ++i) {
            Case memory c;
            (c.form, c.a, c.s, c.fee) = (3, i & 1 != 0, i & 2 != 0, i & 4 != 0);
            c.env = c.s ? (i >> 3) % 2 * 3 : (i >> 3) % 3;
            _check(c);
        }
    }

    function test_taxedFromThePool() public {
        for (uint256 i; i < 48; ++i) {
            Case memory c;
            (c.form, c.a, c.s, c.fee, c.shared) = (5, i & 1 != 0, i & 2 != 0, i & 4 != 0, i & 8 != 0);
            if (c.shared && (c.s || !c.fee)) continue; // no such shape (PPX-0043)
            c.env = c.s ? (i >> 4) % 2 * 3 : i >> 4;
            _check(c);
        }
    }

    /// SAU-0024: the payment in two groups, the state's auditor on and no opening; the set decides whether a token writes it.
    function test_taxedInTwoGroups() public {
        for (uint256 i; i < 12; ++i) {
            Case memory c;
            (c.form, c.a, c.split, c.fee, c.env) = (i < 6 ? 3 : 5, true, true, i % 2 == 1, (i % 6) / 2);
            _check(c);
        }
    }

    // ------------------------------------------------------------------ row 15: nothing is told by a length

    function _refused(bytes32 ref, uint256 legs, string memory what) internal {
        vm.expectPartialRevert(IPqzToken.BadPayload.selector);
        t.leg(ref, legs - 1);
        emit log(what);
    }

    /// A stored blob one byte short or long, its count without the mark, another count, another origin's kind: refused.
    function test_onlyTheExactForm() public {
        for (uint256 i; i < 4; ++i) {
            Case memory c;
            (c.form, c.m, c.a, c.s) = (i + 1, 1, true, i == 1);
            if (c.form == 3) c.fee = true;
            (bytes32 ref,, bytes memory b,) = _store(c);
            t.leg(ref, 0); // the control
            uint256 l = b.length;
            t.put(ref, _cut(b, l - 1));
            _main(ref, "one byte short");
            t.put(ref, bytes.concat(b, b[l - 1]));
            _main(ref, "one byte long");
            for (uint256 k; k < 3; ++k) {
                bytes memory x = bytes.concat(b);
                if (k == 0) x[l - 1] = bytes1(uint8(x[l - 1]) & 0x7f);
                if (k == 1) x[l - 1] = bytes1(uint8(x[l - 1]) ^ 1);
                if (k == 2) x[l - 2] = bytes1(uint8(x[l - 2]) ^ 3);
                t.put(ref, x);
                _main(ref, "the tail's last two bytes");
            }
            t.put(ref, b);
            t.leg(ref, 0);
        }
    }

    function _main(bytes32 ref, string memory what) internal {
        bytes4 e = IPqzToken.BadPayload.selector;
        vm.expectPartialRevert(e);
        t.secondAuditorOf(ref);
        vm.expectPartialRevert(e);
        t.entry(ref);
        vm.expectPartialRevert(e);
        t.hash(ref);
        _refused(ref, 1, what);
    }

    function _cut(bytes memory b, uint256 len) internal pure returns (bytes memory r) {
        r = bytes.concat(b);
        assembly ("memory-safe") { mstore(r, len) }
    }

    /// The taxed record's flags place every object: one flipped is another length, refused; so is the second blob's.
    function test_aTaxedFlagFlippedIsRefused() public {
        for (uint256 f; f < 5; ++f) {
            Case memory c;
            (c.form, c.a, c.fee, c.env) = (5, true, true, 1);
            (bytes32 ref,,, bytes memory other) = _store(c);
            t.leg(ref, 0); // the control
            t.leg(ref, 2);
            PqzCore.TaxedBlob memory r = _record(c);
            if (f == 0) r.envelope0 = false;
            if (f == 1) r.envelope1 = true;
            if (f == 2) r.sealedRef = true;
            if (f == 3) r.part |= 8;
            if (f == 4) r.part |= 128;
            t.taxed(ref, r, other);
            _refused(ref, 1, vm.toString(f));
            t.taxed(ref, _record(c), _cut(other, other.length - 1));
            t.leg(ref, 0);
            _refused(ref, 3, "the second blob, one byte short");
        }
    }

    /// The token's auditor's copy and the token's opening flag are taken from the meta word and the token, never from a length.
    function test_theMetaWordAndTheTokenDecide() public {
        Case memory c;
        (c.form, c.m, c.a) = (1, 1, false);
        (bytes32 ref,, bytes memory b,) = _store(c);
        // the length of one payee with C alone is a built audited transfer's: no other meta word reads it
        assertEq(b.length, 16 + U + 2 * V + 32 + V + 32 + 16 + 42);
        t.land(ref, C, true, 1, 1);
        _refused(ref, 1, "stateCopy");
        t.land(ref, C, false, 2, 1);
        _refused(ref, 1, "legs");
        t.land(ref, C, false, 1, 4);
        _refused(ref, 1, "form");
        t.land(ref, C, false, 1, 1);
        t.leg(ref, 0);
        t.config(true, PqzSet.PQZL_ID, AUD, 7);
        _refused(ref, 1, "opening");
    }

    // ------------------------------------------------------------------ row 15: from a pending slot alone

    /// The last bytes of a blob a reader found by a slot or by `outBlob`: the mark, the origin, then `ref` by the built rule; the
    /// entry of that `ref` names the blob, as its op blob or as its second one.
    function _fromBlob(address p) internal view returns (bytes32 ref) {
        bytes memory b = p.code;
        uint256 l = b.length;
        assertGe(uint256(uint8(b[l - 1])), 0x81, "a blob with C is marked");
        if (uint8(b[l - 2]) == 1) {
            (bytes32 from, bytes32 k) = (_word(b, l - 42), _word(b, l - 10));
            ref = keccak256(
                abi.encode(PqzCore.TAG_ENTRY, block.chainid, UID, address(t), from, uint256(uint64(bytes8(k))))
            );
        } else {
            assertEq(uint256(uint8(b[l - 2])), 2, "the origin's kind");
            ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", UID, address(t), _word(b, l - 66), _word(b, l - 34)));
        }
        (,, IPqzTaxedPayment.TaxedBlobView memory v,) = t.taxedEntry2(ref);
        IPqzSecondAuditor.SecondAuditorRecord memory r = t.secondAuditorOf(ref);
        assertTrue(r.blob == p || r.other == p || v.other == p, "the entry names the blob");
    }

    function _word(bytes memory b, uint256 i) internal pure returns (bytes32 w) {
        assembly ("memory-safe") { w := mload(add(add(b, 32), i)) }
    }

    function test_everyReaderReachesTheEntryFromTheBlob() public {
        Case memory two;
        (two.form, two.m, two.a, two.split) = (1, 8, true, true);
        (bytes32 at,,,) = _store(two);
        assertEq(_fromBlob(t.secondAuditorOf(at).blob), at);
        assertEq(_fromBlob(t.secondAuditorOf(at).other), at, "a payee of the later groups");
        for (uint256 i; i < 8; ++i) {
            Case memory c;
            (c.form, c.m, c.a) = ([uint256(1), 2, 4, 4, 3, 3, 5, 5][i], 1, true);
            c.s = c.form == 2 || i == 3;
            c.fee = i > 3;
            c.split = i == 5 || i == 7;
            (bytes32 ref,,, bytes memory other) = _store(c);
            assertEq(_fromBlob(t.secondAuditorOf(ref).blob), ref, "the payee, the state's auditor");
            assertEq(other.length != 0, i > 3);
            if (i < 4) continue;
            (,, IPqzTaxedPayment.TaxedBlobView memory v,) = t.taxedEntry2(ref);
            assertEq(_fromBlob(v.other), ref, "the fee payee, the second group's holders");
        }
    }

    // ------------------------------------------------------------------ rows 1 and 9: an entry without C, the words, the list

    function test_anEntryWithoutCAnswersEmpty() public {
        bytes32 ref = keccak256("built");
        t.payId(ref, 0);
        assertEq(abi.encode(t.secondAuditorOf(ref)), new bytes(384));
        assertTrue(t.entry(ref).length == 0 && t.hash(ref) == 0);
        (address p, bool split, IPqzTaxedPayment.TaxedBlobView memory v,) = t.taxedEntry2(ref);
        assertTrue(p == address(0) && !split && v.part == 0);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.UnknownEntry.selector, ref));
        t.leg(ref, 0);
        // between the steps of a pool payout: the reference alone
        t.payId(ref, PAY);
        IPqzSecondAuditor.SecondAuditorRecord memory r;
        r.payId = PAY;
        assertEq(abi.encode(t.secondAuditorOf(ref)), abi.encode(r));
    }

    /// Row 9's storage diff: two record words, the list's word and its count; the reference's word only when there is one.
    function test_theWordsOfALanding() public {
        for (uint256 i; i < 2; ++i) {
            bytes32 ref = _ua(200 + i);
            vm.record();
            t.payId(ref, i == 0 ? bytes32(0) : PAY);
            t.land(ref, C, true, 3, 5);
            (, bytes32[] memory writes) = vm.accesses(address(t));
            assertEq(writes.length, 4 + i, "slots written, the list's count among them");
        }
    }

    function test_theListAndItsEvent() public {
        bytes32 d = keccak256("another");
        for (uint256 i; i < 103; ++i) {
            vm.expectEmit(true, true, true, true, address(t));
            emit IPqzSecondAuditor.SecondAuditorNamed(C, _ua(i), uint64(i), i % 2 == 1);
            t.land(_ua(i), C, false, 1, i % 2 == 1 ? 4 : 1);
        }
        t.land(_ua(500), d, false, 1, 1);
        assertEq(uint256(t.count(C)), 103);
        assertEq(uint256(t.count(d)), 1);
        assertEq(t.at(C, 102), _ua(102));
        assertEq(t.at(C, 103), 0);
        assertEq(t.at(d, 0), _ua(500));
        assertEq(t.page(C, 0, 100).length, 100);
        bytes32[] memory p = t.page(C, 100, 100);
        assertEq(p.length, 3);
        assertEq(p[2], _ua(102));
        assertEq(t.page(C, 103, 1).length, 0);
        assertEq(t.page(C, type(uint64).max, 100).length, 0);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        t.page(C, 0, 101);
    }

    /// Commit-reveal: `keccak256(R2) ‖ memo`, as `transferEntry`.
    function test_theMemo() public {
        Case memory c;
        (c.form, c.m) = (1, 1);
        (bytes32 ref, bytes memory r,,) = _store(c);
        t.memo(ref, "the memo");
        assertEq(t.entry(ref), abi.encodePacked(keccak256(r), "the memo"));
        assertEq(t.hash(ref), keccak256(r));
    }

    /// The writers' tail is the text above's.
    function test_theTail() public view {
        uint64[] memory kv = new uint64[](3);
        (kv[0], kv[1], kv[2]) = (0x1000, 0x1000 + 50, 0x1000 + 99);
        Case memory c;
        assertEq(t.tail(kv, _origin(c)), bytes.concat(_kv(0), _kv(50), _kv(99), _origin(c), hex"83"));
        c.form = 4;
        assertEq(t.tail(kv, _origin(c)), bytes.concat(_kv(0), _kv(50), _kv(99), _origin(c), hex"83"));
    }

    // ------------------------------------------------------------------ the pool's step-A records and the ids

    function test_theStepARecords() public {
        PqzPoolStore.StepASecondAuditor memory a;
        a.a = PqzPoolStore.StepA(PqzPoolDigest(1, 2), _ua(1), bytes8(uint64(3)), 4, 5, true, _ua(6));
        a.secondAuditorUA = C;
        PqzPoolDigest memory with_ = PqzPoolDigest(11, 12);
        PqzPoolDigest memory without = PqzPoolDigest(21, 22);
        bytes32 ref = _ua(300);
        t.payId(ref, PAY);
        t.builtStepA(_ua(7), a.a); // position 0, a built step A
        t.spend(keccak256(abi.encode(without)), a);
        a.entryRef = ref;
        t.spend(keccak256(abi.encode(with_)), a);
        (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[] memory r, uint64 total) = t.spends(0, 100);
        assertTrue(r.length == 3 && total == 3);
        IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord memory want;
        assertEq(abi.encode(r[0]), abi.encode(want), "a spend of another kind");
        want.stepA = PqzPoolStepARecord(PqzPoolDigest(1, 2), _ua(1), bytes8(uint64(3)), 4, 5, true, _ua(6));
        want.secondAuditorUA = C;
        assertEq(abi.encode(r[1]), abi.encode(want), "no reference");
        assertEq(abi.encode(t.stepA(without)), abi.encode(want));
        want.payId = PAY;
        assertEq(abi.encode(r[2]), abi.encode(want), "the reference, through the record's own entryRef");
        assertEq(abi.encode(t.stepA(with_)), abi.encode(want));
        (r, total) = t.spends(2, 100);
        assertTrue(r.length == 1 && total == 3 && r[0].payId == PAY);
        (r,) = t.spends(3, 1);
        assertEq(r.length, 0);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        t.spends(0, 101);
    }

    function test_theIds() public {
        (bytes32 a, bytes32 b, bytes32 c) = t.psids();
        assertTrue(a == PqzSet.PQZL_AUD2_ID && b == 0 && c == 0);
        t.config(true, PqzSet.PQZL_ID, AUD, 0);
        t.pool(true, 0);
        (a, b, c) = t.psids();
        assertTrue(a == PqzSet.PQZL_AUD2_SPLIT_ID);
        assertTrue(b == PqzSet.PQZH_POOL_AUD2_ID_MDS && c == PqzSet.PQZH_POOL_TAX_AUD2_ID_MDS);
        t.config(false, PqzSet.PQZH_ID, AUD, 0);
        t.pool(true, 1);
        (a, b, c) = t.psids();
        assertTrue(a == 0 && b == PqzSet.PQZH_POOL_AUD2_ID_P2 && c == PqzSet.PQZH_POOL_TAX_AUD2_ID_P2);
    }
}
