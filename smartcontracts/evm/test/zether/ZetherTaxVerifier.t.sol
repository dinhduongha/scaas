// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherVerifier, IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381, ZetherTransferVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {
    IZetherTaxVerifier,
    ZetherTaxVerifierBase,
    ZetherTaxVerifierBls12381
} from "../../src/zether/ZetherTaxVerifier.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";

/// @notice The list of ranges the verifier forms for a block's words, for `tax_ranges.json`.
contract TaxVerifierProbe is ZetherTaxVerifierBls12381 {
    constructor(IZetherTaxInnerProductVerifier ip) ZetherTaxVerifierBls12381(ip) {}

    function rangesOf(Words memory w, uint256 a)
        external
        pure
        returns (bool wide, IZetherTaxInnerProductVerifier.Range[] memory l)
    {
        return (_wide(w), _ranges(w, a));
    }

    /// The legs the decoder reads, 0 for a statement it refuses: before any transcript or equation.
    function legsOf(bytes calldata st) external pure returns (uint256 m) {
        (, m) = _decode(st);
    }

    /// The built verifier's answer within 100,000 gas: enough for its decoder, not for one equation. `done` false: it ran out,
    /// so the decoder took the statement. From here and not from the test, whose own calls run as isolated transactions.
    function decoderOf(IZetherVerifier t, bytes calldata st, bytes calldata pr)
        external
        view
        returns (bool done, bool ok)
    {
        bytes memory out;
        (done, out) = address(t).staticcall{gas: 100_000}(abi.encodeCall(t.verifyTransferMulti, (st, pr)));
        ok = done && abi.decode(out, (bool));
    }
}

/// @notice `ZetherTaxVerifier` (spec 2026-12-22-zether-taxed-payment ZTX-0010 to ZTX-0016, ZTX-0025) against the Rust
///         reference verifier's vectors: every row of `tax_proofs.json`, every negative of `tax_negative.json` and
///         `tax_wrap.json` beside its control, the list of `tax_ranges.json`. UNAUDITED code.
contract ZetherTaxVerifierTest is Test {
    using stdJson for string;

    string constant VEC = "../vectors/zether/";
    uint256 constant P = 128;
    uint256 constant R = G1Bls12381.R;
    uint256 constant BP64 = 2208;
    uint256 constant BP128 = 2464;

    IZetherInnerProductVerifier ip;
    IZetherTaxInnerProductVerifier tip;
    TaxVerifierProbe tv;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        tv = new TaxVerifierProbe(tip);
    }

    function _j(string memory file) internal view returns (string memory) {
        return vm.readFile(string.concat(VEC, file));
    }

    function _k(string memory a, uint256 i, string memory b) internal pure returns (string memory) {
        return string.concat(a, "[", vm.toString(i), "]", b);
    }

    /// The entries of the array at `path`.
    function _count(string memory j, string memory path) internal view returns (uint256 n) {
        while (vm.keyExistsJson(j, string.concat(path, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    function _pair(string memory j, string memory at) internal pure returns (bytes memory st, bytes memory pr) {
        st = j.readBytes(string.concat(at, ".statement"));
        pr = j.readBytes(string.concat(at, ".proof"));
    }

    function _cut(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[off + i];
        }
    }

    function _tail(bytes memory b, uint256 off) internal pure returns (bytes memory) {
        return _cut(b, off, b.length - off);
    }

    /// The row of `tax_proofs.json` by its id.
    function _row(string memory id) internal view returns (bytes memory st, bytes memory pr) {
        string memory j = _j("tax_proofs.json");
        for (uint256 i;; ++i) {
            string memory at = _k(".rows", i, "");
            if (keccak256(bytes(j.readString(string.concat(at, ".id")))) == keccak256(bytes(id))) return _pair(j, at);
        }
    }

    // ------------------------------------------------------------------ rows and ids

    /// tax_roundtrip (forge): every row of `tax_proofs.json` verifies; one changed byte of each refused.
    function test_tax_roundtrip() public view {
        string memory j = _j("tax_proofs.json");
        uint256 n = _count(j, ".rows");
        assertEq(n, 17, "17 rows");
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            assertTrue(tv.verifyTransferTax(st, pr), j.readString(_k(".rows", i, ".id")));
            pr[pr.length - 1] ^= 0x01;
            assertFalse(tv.verifyTransferTax(st, pr), "a changed byte");
        }
    }

    /// `st` with word `i` replaced by `v`.
    function _with(bytes memory st, uint256 i, bytes32 v) internal pure returns (bytes memory b) {
        b = bytes.concat(st);
        assembly ("memory-safe") { mstore(add(add(b, 32), mul(32, i)), v) }
    }

    /// One word at a time, beside each format's passing control: a taxed statement under the built op tag or id is refused
    /// by the taxed decoder, the built one under the taxed tag or id by the built decoder (`decoderOf`: the verdict alone
    /// would not show it, the transcript binds both words) and by the taxed verifier.
    function test_oneIdOrTagChanged_refused() public {
        string memory j = vm.readFile("test/vectors/zether/s3/transfer_multi_bls12381.json");
        (bytes memory mst, bytes memory mpr) = (j.readBytes(".statement"), j.readBytes(".proof"));
        (bytes memory st, bytes memory pr) = _row("T1 exact");
        IZetherVerifier t = IZetherVerifier(address(new ZetherTransferVerifierBls12381(ip)));
        assertTrue(t.verifyTransferMulti(mst, mpr) && tv.verifyTransferTax(st, pr), "the controls");
        assertEq(tv.legsOf(st), 2, "the decoder's control");
        (bool done, bool ok) = tv.decoderOf(t, mst, mpr);
        assertFalse(done, "the built decoder's control");
        string[2] memory word = ["op tag", "id"];
        for (uint256 i; i < 2; ++i) {
            (bytes32 taxed, bytes32 built) = (bytes32(_cut(st, 32 * i, 32)), bytes32(_cut(mst, 32 * i, 32)));
            assertTrue(taxed != built, word[i]);
            bytes memory s = _with(st, i, built);
            assertEq(tv.legsOf(s), 0, string.concat("the decoder takes the built ", word[i]));
            assertFalse(tv.verifyTransferTax(s, pr), word[i]);
            s = _with(mst, i, taxed);
            (done, ok) = tv.decoderOf(t, s, mpr);
            assertTrue(done && !ok, string.concat("the built decoder takes the taxed ", word[i]));
            assertFalse(t.verifyTransferMulti(s, mpr), string.concat("the built verifier, the taxed ", word[i]));
            assertFalse(tv.verifyTransferTax(s, mpr), string.concat("the taxed verifier, a built statement, ", word[i]));
        }
    }

    /// The ids and tags of ZTX-0010 apart from every built one; a built multi-recipient statement is refused; the role
    /// view, and no pool role.
    function test_idsAndTagsApart() public {
        assertEq(tv.proofSystemIdTax(), 0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534, "id");
        assertEq(
            keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH"),
            0x4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea,
            "op tag"
        );
        string memory ids = _j("tax_ids.json");
        assertEq(ids.readBytes32(".proofSystemIdTax"), tv.proofSystemIdTax(), "the vector's id");
        assertEq(ids.readBytes32(".opTag"), keccak256(bytes(ids.readString(".opTagLabel"))), "the vector's op tag");
        assertEq(ids.readString(".opTagLabel"), "SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH", "its label");
        assertTrue(tv.proofSystemIdTax() != tv.proofSystemId() && tv.proofSystemIdTax() != tv.proofSystemIdMulti());
        assertEq(tv.proofSystemId(), ip.proofSystemId(), "the curve's id");
        assertTrue(tv.taxRoleBalance(), "the balance route's role");
        (bool ok,) = address(tv).staticcall(abi.encodeWithSignature("taxRolePool()"));
        assertFalse(ok, "no pool role");
        string memory m = vm.readFile("test/vectors/zether/s3/transfer_multi_bls12381.json");
        assertFalse(tv.verifyTransferTax(m.readBytes(".statement"), m.readBytes(".proof")), "a built statement");
        IZetherVerifier t = IZetherVerifier(address(new ZetherTransferVerifierBls12381(ip)));
        (bytes memory st, bytes memory pr) = _row("T1 exact");
        assertFalse(t.verifyTransferMulti(st, pr), "the built verifier refuses a taxed statement");
    }

    // ------------------------------------------------------------------ the negatives

    /// Each `bad` refused, its control accepted: `section` a list of `{id, bad, control}`.
    function _pairs(string memory section) internal view returns (uint256 n) {
        string memory j = _j("tax_negative.json");
        n = _count(j, section);
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(section, i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(section, i, ".control"));
            assertTrue(tv.verifyTransferTax(st, pr), string.concat(id, ": its control"));
            (st, pr) = _pair(j, _k(section, i, ".bad"));
            assertFalse(tv.verifyTransferTax(st, pr), string.concat(id, ": ACCEPTED"));
        }
    }

    /// Each `bad` refused; `controls` checked once, each row's `control` an index into them.
    function _shared(string memory section) internal view returns (uint256 n) {
        string memory j = _j("tax_negative.json");
        uint256 c = _count(j, string.concat(section, ".controls"));
        for (uint256 i; i < c; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(string.concat(section, ".controls"), i, ""));
            assertTrue(tv.verifyTransferTax(st, pr), "a control");
        }
        string memory rows = string.concat(section, ".rows");
        n = _count(j, rows);
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(rows, i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(rows, i, ".bad"));
            assertFalse(tv.verifyTransferTax(st, pr), string.concat(id, ": ACCEPTED"));
        }
    }

    /// ZTX-0011's decoder with the consistent fixtures of Task Z4: every word out of its range, the op tag, the id, the
    /// length; each beside its control at the word's top.
    function test_blockWordOutOfRange_refused() public view {
        assertEq(_pairs(".decoder"), 15, "15 decoder rows");
    }

    /// ZTX-0015: each line of the rule one unit outside, by a proof over it (the range proof of its row refuses).
    function test_ruleLines_refused() public view {
        assertEq(_pairs(".rule"), 7, "7 rule rows");
    }

    /// ZTX-0016: each pair of the four parties' keys equal (the mutant's control recovers `N − T`: tax_negative.rs).
    function test_equalKeys_eachPair() public view {
        assertEq(_shared(".equalKeys"), 6, "6 pairs");
    }

    /// ZTX-0012: E1, E2, E4, E5 and E3, E6, E6′ on each leg, each by a statement proven over the one wrong value it ties.
    function test_sigmaEquations_eachHasAFixture() public view {
        assertEq(_shared(".sigma"), 4 + 3 * 3, "13 sigma rows");
    }

    /// The rows of `shape` whose check is one of `checks`, each refused; the section's controls accepted.
    function _shape(string[2] memory checks) internal view returns (uint256 n) {
        string memory j = _j("tax_negative.json");
        uint256 c = _count(j, ".shape.controls");
        for (uint256 i; i < c; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".shape.controls", i, ""));
            assertTrue(tv.verifyTransferTax(st, pr), "a control");
        }
        uint256 rows = _count(j, ".shape.rows");
        for (uint256 i; i < rows; ++i) {
            bytes32 check = keccak256(bytes(j.readString(_k(".shape.rows", i, ".check"))));
            if (check != keccak256(bytes(checks[0])) && check != keccak256(bytes(checks[1]))) continue;
            (bytes memory st, bytes memory pr) = _pair(j, _k(".shape.rows", i, ".bad"));
            assertFalse(
                tv.verifyTransferTax(st, pr), string.concat(j.readString(_k(".shape.rows", i, ".id")), ": ACCEPTED")
            );
            ++n;
        }
    }

    /// ZTX-0016, CTR-ZTH-0037: `D_out = O`.
    function test_dOutZero_refused() public view {
        assertEq(_shape(["dOutZero", ""]), 1);
    }

    /// `Y_f` and each `Y_j` = O, each `D_aud_j` = O with the auditor.
    function test_zeroKeys_refused() public view {
        assertEq(_shape(["keyZero", "dAudZero"]), 4 + 3);
    }

    /// An auditor copy two legs share: each of the three pairs, `C_aud` and `D_aud`.
    function test_auditorCopiesDistinct_tax() public view {
        assertEq(_shape(["sharedCopy", ""]), 6);
    }

    /// Without the auditor each of `C_aud_j`, `D_aud_j`, `A_aud_j`, `A_Daud_j`, `z_tj` of each leg not `O` or 0, a proof
    /// made for the junk it carries.
    function test_auditorOffLegFieldsRefused_tax() public view {
        assertEq(_shape(["copyWithoutAuditor", "proofWithoutAuditor"]), 6 + 9);
    }

    /// ZTX-0013: a proof made for the commitment without its shift where the list has the shift (`V_1` for `V_1 − [T_lo]G`,
    /// `V_0` for `V_0 − [minAmt]G`, `V_2` for `V_2 − [F_lo]G`).
    function test_shiftApplied() public view {
        assertEq(_pairs(".shift"), 3, "3 shift rows");
    }

    /// ZTX-0015: the wraparound rows, the verifier called directly on a fabricated statement.
    function test_taxWrapRows() public view {
        string memory j = _j("tax_wrap.json");
        uint256 n = _count(j, ".rows");
        assertEq(n, 3, "T*, F*, N*");
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(".rows", i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ".control"));
            assertTrue(tv.verifyTransferTax(st, pr), string.concat(id, ": its control"));
            (st, pr) = _pair(j, _k(".rows", i, ".bad"));
            assertFalse(tv.verifyTransferTax(st, pr), string.concat(id, ": ACCEPTED"));
        }
    }

    // ------------------------------------------------------------------ widths and the list

    /// A 64-bit proof in the place of a 128-bit one and the reverse: refused.
    function test_widthBound() public view {
        (bytes memory st, bytes memory pr) = _row("T2 without an upper rate"); // rows 1 2 4 at 64, row 5 at 128
        bytes memory head = _cut(pr, 0, pr.length - BP128);
        bytes memory bp64 = _cut(pr, head.length - BP64, BP64);
        assertTrue(tv.verifyTransferTax(st, pr), "the control");
        assertFalse(tv.verifyTransferTax(st, bytes.concat(head, bp64)), "a 64-bit proof for row 5");
        (bytes memory st1, bytes memory pr1) = _row("T1 exact"); // rows 5 and 6 at 64
        bytes memory bp128 = _tail(pr, pr.length - BP128);
        assertTrue(tv.verifyTransferTax(st1, pr1), "the control");
        assertFalse(
            tv.verifyTransferTax(st1, bytes.concat(_cut(pr1, 0, pr1.length - BP64), bp128)), "a 128-bit proof for row 6"
        );
    }

    /// Each of proofs 5 to 7 left out of a statement that needs it: refused by length.
    function test_boundProofDropped() public view {
        (bytes memory st, bytes memory pr) = _row("T2 within bounds, fee (d)"); // rows 5, 6, 7, each at 128
        assertTrue(tv.verifyTransferTax(st, pr), "the control");
        uint256 at = pr.length - 3 * BP128;
        for (uint256 k; k < 3; ++k) {
            bytes memory dropped = bytes.concat(_cut(pr, 0, at + k * BP128), _tail(pr, at + (k + 1) * BP128));
            assertFalse(tv.verifyTransferTax(st, dropped), "a bound proof left out");
        }
    }

    /// The list of every block of `tax_ranges.json` (generated from the predicates) against the verifier's: rows' widths,
    /// and each commitment's scalars on `V_0`, `V_1`, `V_2`, `V_b`, `G`; whether the fold is wide.
    function test_rangeList_againstVectors() public view {
        string memory j = _j("tax_ranges.json");
        uint256 n = _count(j, ".rows");
        uint256 a = 1000; // the slot of V_b, any
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".rows", i, "");
            ZetherTaxVerifierBase.Words memory w = _words(j, string.concat(at, ".words"));
            (bool wide, IZetherTaxInnerProductVerifier.Range[] memory l) = tv.rangesOf(w, a);
            string memory id = j.readString(string.concat(at, ".id"));
            assertEq(wide, j.readBool(string.concat(at, ".wide")), id);
            uint256 m = _count(j, string.concat(at, ".ranges"));
            assertEq(l.length, m, id);
            for (uint256 k; k < m; ++k) {
                string memory rk = _k(string.concat(at, ".ranges"), k, "");
                assertEq(l[k].width, j.readUint(string.concat(rk, ".width")), id);
                bytes32[] memory want = j.readBytes32Array(string.concat(rk, ".scalars"));
                uint256[5] memory got = _onSlots(l[k], a);
                for (uint256 t; t < 5; ++t) {
                    assertEq(got[t], uint256(want[t]), string.concat(id, ": a coefficient"));
                }
            }
        }
    }

    function _onSlots(IZetherTaxInnerProductVerifier.Range memory g, uint256 a)
        internal
        pure
        returns (uint256[5] memory on)
    {
        for (uint256 t; t < g.slots.length; ++t) {
            uint256 s = g.slots[t];
            uint256 i = s == a + 6 ? 0 : s == a + 11 ? 1 : s == a + 16 ? 2 : s == a ? 3 : s == 0 ? 4 : 5;
            require(i < 5, "a slot of no commitment");
            on[i] = addmod(on[i], g.coeffs[t], R);
        }
    }

    function _words(string memory j, string memory at) internal pure returns (ZetherTaxVerifierBase.Words memory w) {
        w.rateLo = vm.parseUint(j.readString(string.concat(at, ".taxRateLo")));
        w.floor = vm.parseUint(j.readString(string.concat(at, ".taxFloor")));
        w.rateHi = vm.parseUint(j.readString(string.concat(at, ".taxRateHi")));
        w.cap = vm.parseUint(j.readString(string.concat(at, ".taxCap")));
        w.minAmt = vm.parseUint(j.readString(string.concat(at, ".minAmt")));
        w.feeRateLo = vm.parseUint(j.readString(string.concat(at, ".feeRateLo")));
        w.feeFloor = vm.parseUint(j.readString(string.concat(at, ".feeFloor")));
        w.feeLeg = j.readBytes32(string.concat(at, ".feePayee")) != bytes32(0);
    }

    /// CTR-ZTH-0053: a response, and a range proof's `b`, written as itself plus `r`: every equation holds, refused.
    function test_nonCanonicalScalarRejected_tax() public view {
        (bytes memory st, bytes memory pr) = _row("T1 exact");
        assertTrue(tv.verifyTransferTax(st, pr), "the control");
        uint256[2] memory at = [(6 + 5 * 2) * P, pr.length - 32]; // z_x, the last proof's b
        for (uint256 i; i < 2; ++i) {
            bytes32 z = bytes32(uint256(bytes32(_cut(pr, at[i], 32))) + R);
            bytes memory bad = bytes.concat(_cut(pr, 0, at[i]), z, _tail(pr, at[i] + 32));
            assertFalse(tv.verifyTransferTax(st, bad), "a scalar not below r");
        }
    }

    // ------------------------------------------------------------------ points

    /// A point outside the subgroup in the statement is `BadPoint` (the curve's MSM).
    function test_badPoint_reverts() public {
        (bytes memory st, bytes memory pr) = _row("T1 exact");
        bytes memory bad = st;
        // C_acc := the order-3 point (0, 2), on the curve, outside the subgroup
        uint256 at = 928 + 2 * P;
        for (uint256 i; i < P; ++i) {
            bad[at + i] = 0;
        }
        bad[at + P - 1] = 0x02;
        vm.expectRevert(G1Bls12381.BadPoint.selector);
        tv.verifyTransferTax(bad, pr);
    }
}
