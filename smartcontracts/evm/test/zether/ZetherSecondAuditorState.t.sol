// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IZetherSecondAuditor} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorTaxLib} from "../../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorLib} from "../../src/zether/pool/ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolStore} from "../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";

/// The state of a token, written by the libraries' own writers, with no proof and no curve.
contract SecondAuditorState {
    function name(bytes32 ref, bytes32 c, bool a, bool pool, uint256 legs, uint256 form) external {
        ZetherSecondAuditorLib._name(ref, c, a, pool, legs, form);
    }

    function payId(bytes32 ref, bytes32 id) external {
        ZetherSecondAuditorLib._storePayId(ref, id);
    }

    function transfer(bytes32 ref, IZetherToken.ZetherMulti calldata t, IZetherToken.G1[] calldata cAud2, bool hashed)
        external
    {
        ZetherSecondAuditorLib._storeTransfer(ref, t, cAud2, hashed);
    }

    function taxed(bytes32 ref, IZetherTaxToken.ZetherTaxPay calldata t, IZetherToken.G1 calldata cAud2, bool feeLeg)
        external
    {
        ZetherSecondAuditorTaxLib._storeTaxed(ref, t, cAud2, feeLeg);
    }

    /// The origin's two words, as every transfer entry writes them (PFS-0002).
    function origin(bytes32 ref, bytes32 from, uint64 counter) external {
        ZetherLib.EntryRecord storage o = ZetherLib.$().entryRecords[ref];
        (o.fromUA, o.sendCounter) = (from, counter);
    }

    function spend(
        bytes32 nf,
        IZetherToken.G1 calldata y,
        ZetherPoolTypes.ZetherPoolCredit calldata c,
        IZetherToken.G1 calldata cWa2
    ) external {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        l.spends[l.spendCount++] = nf;
        ZetherPoolSecondAuditorLib._storeCredit(nf, y, c, cWa2);
    }

    function otherSpend(bytes32 nf) external {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        l.spends[l.spendCount++] = nf;
    }

    function config(ZetherTypes.DisclosureMode m, uint256 fee, uint32 epoch, bytes calldata key) external {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        (z.disclosureMode, z.confidentialFee) = (m, fee);
        z.auditorKeys[z.auditorEpoch] = z.auditorKey;
        (z.auditorEpoch, z.auditorKey) = (epoch, key);
    }

    // ------------------------------------------------------------------ the readers

    function secondAuditorOf(bytes32 ref) external view returns (IZetherSecondAuditor.SecondAuditorRecord memory) {
        return ZetherSecondAuditorLib.secondAuditorOf(ref);
    }

    function count(bytes32 c) external view returns (uint64) {
        return ZetherSecondAuditorLib.secondAuditorEntryCount(c);
    }

    function at(bytes32 c, uint64 i) external view returns (bytes32) {
        return ZetherSecondAuditorLib.secondAuditorEntryAt(c, i);
    }

    function page(bytes32 c, uint64 from, uint64 n) external view returns (bytes32[] memory) {
        return ZetherSecondAuditorLib.secondAuditorEntries(c, from, n);
    }

    function entry(bytes32 ref) external view returns (bytes memory) {
        return ZetherSecondAuditorLib.secondAuditorEntry(ref);
    }

    function memo(bytes32 ref) external view returns (bytes memory) {
        return ZetherSecondAuditorLib.secondAuditorMemo(ref);
    }

    function taxedEntry2(bytes32 ref) external view returns (IZetherTaxToken.TaxedEntry memory) {
        return ZetherSecondAuditorTaxLib.secondAuditorTaxedEntry(ref);
    }

    function envelope2(bytes32 ref, uint8 role) external view returns (bytes memory, uint64) {
        return ZetherSecondAuditorTaxLib.secondAuditorPayEnvelope(ref, role);
    }

    function credit2(bytes32 nf)
        external
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord memory)
    {
        return ZetherPoolSecondAuditorLib.poolCreditSecondAuditor(nf);
    }

    function credits2(uint32 from, uint32 n)
        external
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory, uint64)
    {
        return ZetherPoolSecondAuditorLib.poolCreditSecondAuditorSpends(from, n);
    }

    // ------------------------------------------------------------------ the built readers

    function taxedEntry(bytes32 ref) external view returns (IZetherTaxToken.TaxedEntry memory) {
        return ZetherTaxLib.taxedEntry(ref);
    }

    function payEnvelope(bytes32 ref, uint8 role) external view returns (bytes memory, uint64) {
        return ZetherTaxLib.payEnvelope(ref, role);
    }

    function poolCredit(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolCreditRecord memory) {
        return ZetherPoolLib.poolCredit(nf);
    }

    /// What `transferEntry` and `transferMemo` read.
    function builtEntry(bytes32 ref) external view returns (uint256 inlined, address ptr, uint256 memoBytes) {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        return (z.entries[ref].length, z.entryPtrs[ref].ptr, z.memos[ref].length);
    }
}

/// SAU-0034, SAU-0035, SAU-0038 (rows 1, 9 and 15 of SAU-0080, the Zether half): the stored forms byte for byte, the record's
/// words, C's list, the readers. The same rows run on the tokens' own entries in their suites. UNAUDITED.
contract ZetherSecondAuditorStateTest is Test {
    bytes32 private constant C = keccak256("C");
    bytes32 private constant REF = keccak256("ref");
    bytes32 private constant PAY = keccak256("payId");

    SecondAuditorState private s;

    function setUp() public {
        s = new SecondAuditorState();
        vm.roll(7_654_321);
    }

    // ------------------------------------------------------------------ the transfer's record

    function test_transferRecord_bothModes() public {
        for (uint256 m = 1; m <= 5; m += 4) {
            for (uint256 h; h < 2; ++h) {
                bytes32 ref = keccak256(abi.encode(m, h));
                (IZetherToken.ZetherMulti memory t, IZetherToken.G1[] memory c2) = _multi(m, h == 1);
                bytes memory want = abi.encodePacked(t.salt, hex"02");
                for (uint256 j; j < m; ++j) {
                    want = bytes.concat(want, _b(t.legs[j].yTo), _b(t.legs[j].cOut), _b(t.dOut));
                    want = bytes.concat(want, _b(t.legs[j].cAud), _b(t.legs[j].dAud), _b(c2[j]));
                }
                assertEq(want.length, 17 + 768 * m);
                if (h == 1) {
                    vm.expectEmit(address(s));
                    emit IZetherToken.TransferBundles(ref, want);
                }
                s.transfer(ref, t, c2, h == 1);
                assertEq(s.entry(ref), want, "R2 whole in both modes");
                assertEq(s.memo(ref), h == 1 ? bytes.concat(t.salt, t.sealedMemo) : bytes(""));
                _builtEmpty(ref);
            }
        }
    }

    /// Row 15: five legs with C are as long as six built ones without the form byte, the control; the stored form is not.
    function test_transferRecord_noBuiltLength() public {
        (IZetherToken.ZetherMulti memory t, IZetherToken.G1[] memory c2) = _multi(5, false);
        s.transfer(REF, t, c2, false);
        uint256 n = s.entry(REF).length;
        assertEq(n - 1, 16 + 640 * 6, "control: the collision without the byte");
        assertTrue((n - 16) % 640 != 0 && n % 2 == 1, "no built length");
    }

    // ------------------------------------------------------------------ the taxed payment's

    function test_taxedRecord_everyForm() public {
        s.config(ZetherTypes.DisclosureMode.COMPACT, 77, 0, "");
        for (uint256 k; k < 32; ++k) {
            bytes32 ref = keccak256(abi.encode("taxed", k));
            IZetherTaxToken.ZetherTaxPay memory t = _tax(k & 1 != 0, k & 2 != 0, k & 4 != 0, k & 8 != 0);
            if (k & 16 != 0) t.beneficiaryUA = keccak256("ben");
            IZetherToken.G1 memory c2 = _pt(900);
            bytes memory want = abi.encodePacked(t.salt, hex"03");
            want = bytes.concat(want, _leg(t.net, t.dOut), _b(c2), _leg(t.tax, t.dOut));
            if (k & 1 != 0) want = bytes.concat(want, _leg(t.relayFee, t.dOut));
            assertEq(want.length, k & 1 != 0 ? 2065 : 1425);
            s.origin(ref, keccak256("payer"), 41);
            vm.expectEmit(address(s));
            emit IZetherToken.TransferBundles(ref, want);
            s.taxed(ref, t, c2, k & 1 != 0);
            s.name(ref, C, k & 2 != 0, false, k & 1 != 0 ? 3 : 2, 3);
            assertEq(s.entry(ref), want);
            assertEq(s.memo(ref), bytes.concat(t.salt, t.sealedMemo));
            _taxedRow(ref, t, k);
            _builtEmpty(ref);
        }
    }

    function _taxedRow(bytes32 ref, IZetherTaxToken.ZetherTaxPay memory t, uint256 k) private view {
        IZetherTaxToken.TaxedEntry memory e = s.taxedEntry2(ref);
        assertEq(e.fromUA, keccak256("payer"));
        assertEq(e.sendCounter, 41);
        assertEq(e.taxClass, t.taxClass);
        assertEq(e.feeLeg, k & 1 != 0);
        assertEq(e.auditorOn, k & 2 != 0);
        assertEq(e.envelopePayee, k & 4 != 0);
        assertEq(e.envelopeTax, k & 8 != 0);
        assertEq(e.payId, t.payId);
        assertEq(e.fee, k & 16 != 0 ? 77 : 0);
        assertEq(e.envelopeData != address(0), k & 12 != 0);
        (bytes memory b, uint64 v) = s.envelope2(ref, 0);
        assertEq(b, t.envelopePayee);
        assertEq(v, t.kemVersionPayee);
        (b, v) = s.envelope2(ref, 1);
        assertEq(b, t.envelopeTax);
        assertEq(v, t.kemVersionTax);
        (b, v) = s.envelope2(ref, 2);
        assertEq(b.length + v, 0, "no third role");
        assertEq(s.secondAuditorOf(ref).payId, t.payId, "the reference from the tax record");
        // the built view: the origin alone, class 0. A reader that believes the class takes a taxed payment for a transfer;
        // the record's form says which it is
        IZetherTaxToken.TaxedEntry memory o = s.taxedEntry(ref);
        assertEq(o.fromUA, keccak256("payer"));
        assertEq(o.sendCounter, 41);
        assertEq(o.taxClass, 0);
        assertEq(uint256(o.payId) | uint160(o.envelopeData) | o.fee, 0);
        assertEq(s.secondAuditorOf(ref).form, 3);
        (b, v) = s.payEnvelope(ref, 0);
        assertEq(b.length + v, 0);
    }

    /// The tax record repeats neither the sender nor the counter: two words, one without a reference.
    function test_taxedRecord_slots() public {
        IZetherTaxToken.ZetherTaxPay memory t = _tax(false, true, false, false);
        for (uint256 k; k < 2; ++k) {
            bytes32 ref = keccak256(abi.encode("slots", k));
            t.payId = k == 0 ? bytes32(0) : PAY;
            vm.record();
            s.taxed(ref, t, _pt(9), false);
            // the pointer, the memo (its length and four words of data) and the record
            assertEq(_slots(), 1 + 5 + 1 + k);
        }
    }

    // ------------------------------------------------------------------ the pool's credit

    function test_poolCredit_bothDisclosureModes() public {
        for (uint256 k; k < 4; ++k) {
            bytes32 nf = keccak256(abi.encode("nf", k));
            bytes memory key = _b(_pt(4000 + k));
            s.config(
                k & 1 == 0 ? ZetherTypes.DisclosureMode.BUNDLE : ZetherTypes.DisclosureMode.COMPACT, 0, uint32(k), key
            );
            ZetherPoolTypes.ZetherPoolCredit memory c;
            (c.cW, c.dW, c.dWa) = (_pt(11), _pt(12), _pt(14));
            if (k & 2 != 0) c.cWa = _pt(13);
            s.spend(nf, _pt(10), c, _pt(15));
        }
        // the epoch's key, after the key moved
        s.config(ZetherTypes.DisclosureMode.BUNDLE, 0, 9, _b(_pt(5000)));
        for (uint256 k; k < 4; ++k) {
            bytes32 nf = keccak256(abi.encode("nf", k));
            IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord memory r = s.credit2(nf);
            assertEq(abi.encode(r.yRcpt, r.cW, r.dW), abi.encode(_pt(10), _pt(11), _pt(12)));
            IZetherToken.G1 memory o;
            assertEq(abi.encode(r.cWa, r.dWa, r.cWa2), abi.encode(k & 2 != 0 ? _pt(13) : o, _pt(14), _pt(15)));
            assertEq(r.keyEpoch, k);
            assertEq(r.auditorKey, k & 2 != 0 ? _b(_pt(4000 + k)) : bytes(""));
            assertEq(abi.encode(s.poolCredit(nf)).length, abi.encode(s.poolCredit(REF)).length);
            assertEq(abi.encode(s.poolCredit(nf)), abi.encode(s.poolCredit(REF)), "the built view is empty");
        }
    }

    function test_poolCredit_page() public {
        ZetherPoolTypes.ZetherPoolCredit memory c;
        (c.cW, c.dW, c.dWa) = (_pt(21), _pt(22), _pt(24));
        for (uint256 i; i < 5; ++i) {
            if (i == 2) s.otherSpend(keccak256("another kind"));
            else s.spend(keccak256(abi.encode(i)), _pt(100 + i), c, _pt(200 + i));
        }
        (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory p, uint64 n) = s.credits2(1, 3);
        assertEq(p.length, 3);
        assertEq(n, 5);
        for (uint256 i; i < 3; ++i) {
            IZetherToken.G1 memory o;
            assertEq(_b(p[i].yRcpt), i == 1 ? _b(o) : _b(_pt(101 + i)), "at its position, another kind empty");
        }
        (p,) = s.credits2(4, 100);
        assertEq(p.length, 1);
        (p, n) = s.credits2(5, 1);
        assertEq(p.length, 0);
        assertEq(n, 5);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        s.credits2(0, 101);
    }

    // ------------------------------------------------------------------ the two words, the list, the reference

    function test_name_wordsListAndEvent() public {
        bytes32 other = keccak256("another C");
        for (uint256 i; i < 6; ++i) {
            bytes32 ref = keccak256(abi.encode(i));
            bytes32 c = i % 3 == 2 ? other : C;
            uint64 index = uint64(i % 3 == 2 ? i / 3 : i - i / 3);
            bool pool = i > 3;
            uint256 form = [uint256(1), 3, 1, 3, 4, 5][i];
            vm.roll(1000 + i);
            vm.expectEmit(address(s));
            emit IZetherSecondAuditor.SecondAuditorNamed(c, ref, index, pool);
            vm.record();
            s.name(ref, c, i % 2 == 0, pool, 200 + i, form);
            assertEq(_slots(), 4, "two words, the list's entry and its count");
            assertEq(s.at(c, index), ref);
        }
        assertEq(s.count(C), 4);
        assertEq(s.count(other), 2);
        for (uint256 i; i < 6; ++i) {
            IZetherSecondAuditor.SecondAuditorRecord memory r = s.secondAuditorOf(keccak256(abi.encode(i)));
            assertEq(r.secondAuditorUA, i % 3 == 2 ? other : C);
            assertEq(r.index, i % 3 == 2 ? i / 3 : i - i / 3);
            assertEq(r.stateCopy, i % 2 == 0);
            assertEq(r.pool, i > 3);
            assertEq(r.legs, 200 + i);
            assertEq(r.landedBlock, 1000 + i, "the landing's block");
            assertEq(r.payId, 0);
        }
        assertEq(abi.encode(s.secondAuditorOf(REF)), new bytes(256), "an entry without C");
    }

    function test_list_pages() public {
        for (uint256 i; i < 103; ++i) {
            s.name(bytes32(i + 1), C, true, false, 1, 1);
        }
        bytes32[] memory p = s.page(C, 0, 100);
        assertEq(p.length, 100);
        assertEq(p[0], bytes32(uint256(1)));
        assertEq(p[99], bytes32(uint256(100)));
        p = s.page(C, 100, 100);
        assertEq(p.length, 3);
        assertEq(p[2], bytes32(uint256(103)));
        assertEq(s.page(C, 103, 1).length, 0);
        assertEq(s.page(C, type(uint64).max, 100).length, 0);
        assertEq(s.page(REF, 0, 100).length, 0);
        assertEq(s.at(C, 102), bytes32(uint256(103)));
        assertEq(s.at(C, 103), 0, "past the end");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        s.page(C, 0, 101);
    }

    /// The reference's word is written for a reference and never for 0, on a transfer and a pool payout.
    function test_payId_word() public {
        for (uint256 i; i < 2; ++i) {
            bytes32 ref = keccak256(abi.encode("pay", i));
            s.name(ref, C, false, i == 1, 1, i == 1 ? 4 : 1);
            vm.record();
            s.payId(ref, 0);
            assertEq(_slots(), 0, "no word for 0");
            assertEq(s.secondAuditorOf(ref).payId, 0);
            s.payId(ref, PAY);
            assertEq(_slots(), 1);
            assertEq(s.secondAuditorOf(ref).payId, PAY);
        }
    }

    // ------------------------------------------------------------------ helpers

    function _builtEmpty(bytes32 ref) private view {
        (uint256 inlined, address ptr, uint256 memoBytes) = s.builtEntry(ref);
        assertEq(inlined + uint160(ptr) + memoBytes, 0, "no built record");
    }

    /// The slots of `s` written since `vm.record()`.
    function _slots() private view returns (uint256) {
        (, bytes32[] memory w) = vm.accesses(address(s));
        uint256 n;
        for (uint256 i; i < w.length; ++i) {
            uint256 j;
            while (j < i && w[j] != w[i]) ++j;
            if (j == i) ++n;
        }
        return n;
    }

    function _pt(uint256 seed) private pure returns (IZetherToken.G1 memory g) {
        (g.x0, g.x1) = (keccak256(abi.encode(seed, 0)), keccak256(abi.encode(seed, 1)));
        (g.y0, g.y1) = (keccak256(abi.encode(seed, 2)), keccak256(abi.encode(seed, 3)));
    }

    function _b(IZetherToken.G1 memory g) private pure returns (bytes memory) {
        return abi.encodePacked(g.x0, g.x1, g.y0, g.y1);
    }

    function _leg(IZetherToken.ZetherLeg memory l, IZetherToken.G1 memory dOut) private pure returns (bytes memory) {
        return bytes.concat(_b(l.yTo), _b(l.cOut), _b(dOut), _b(l.cAud), _b(l.dAud));
    }

    function _multi(uint256 m, bool hashed)
        private
        pure
        returns (IZetherToken.ZetherMulti memory t, IZetherToken.G1[] memory c2)
    {
        t.salt = bytes16(keccak256("salt"));
        t.dOut = _pt(1);
        t.legs = new IZetherToken.ZetherLeg[](m);
        c2 = new IZetherToken.G1[](m);
        for (uint256 j; j < m; ++j) {
            t.legs[j] = IZetherToken.ZetherLeg(_pt(10 * j + 2), _pt(10 * j + 3), _pt(10 * j + 4), _pt(10 * j + 5));
            c2[j] = _pt(10 * j + 6);
        }
        if (hashed) t.sealedMemo = _bytes(1 + 40 * m);
    }

    function _tax(bool feeLeg, bool audited, bool toPayee, bool toTax)
        private
        pure
        returns (IZetherTaxToken.ZetherTaxPay memory t)
    {
        (t.salt, t.dOut, t.taxClass) = (bytes16(keccak256("tax salt")), _pt(1), 3);
        t.sealedMemo = _bytes(feeLeg ? 121 : 81);
        t.net = IZetherToken.ZetherLeg(_pt(2), _pt(3), _pt(4), _pt(5));
        t.tax = IZetherToken.ZetherLeg(_pt(12), _pt(13), _pt(14), _pt(15));
        if (feeLeg) t.relayFee = IZetherToken.ZetherLeg(_pt(22), _pt(23), _pt(24), _pt(25));
        if (!audited) {
            delete t.net.cAud;
            delete t.tax.cAud;
            delete t.relayFee.cAud;
        }
        if (toPayee || toTax) t.payId = PAY;
        if (toPayee) (t.envelopePayee, t.kemVersionPayee) = (_bytes(1680), 5);
        if (toTax) (t.envelopeTax, t.kemVersionTax) = (bytes.concat(_bytes(1679), hex"77"), 6);
    }

    function _bytes(uint256 n) private pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = bytes1(uint8(i * 7 + n));
        }
    }
}
