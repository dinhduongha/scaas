// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTaxVerifierBls12381} from "../../src/zether/ZetherTaxVerifier.sol";
import {ZetherTranscript as T} from "../../src/zether/ZetherTranscript.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";
import {TaxFoldProbe, ZetherTaxReference} from "./helpers/ZetherTaxReference.sol";

/// @notice The taxed verifier's merged check (spec 2026-12-22-zether-taxed-payment ZTX-0014, CTR-ZTH-0053's five requirements
///         for this form): every point in the one MSM with its scalar; the fold the `ρ`-weighted sum of the unmerged
///         reference's residuals, each equation its own power; each equation broken alone shows only its own; shared slots
///         added mod `r`; low-order points refused across equations; `ρ` from the fork of `tax_transcript.json`.
///         UNAUDITED code.
contract ZetherTaxMsmTest is Test {
    using stdJson for string;

    string constant VEC = "../vectors/zether/";
    uint256 constant P = 128;
    uint256 constant R = G1Bls12381.R;
    uint256 constant GAS = 200_000_000; // a failing precompile burns all it is sent

    IZetherInnerProductVerifier ip;
    IZetherTaxInnerProductVerifier tip;
    ZetherTaxVerifierBls12381 tv;
    ZetherTaxVerifierBls12381 pv; // over the probe
    ZetherTaxReference ref;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        tv = new ZetherTaxVerifierBls12381(tip);
        pv = new ZetherTaxVerifierBls12381(new TaxFoldProbe(ip));
        ref = new ZetherTaxReference(tip);
    }

    // ------------------------------------------------------------------ helpers

    function _j(string memory f) internal view returns (string memory) {
        return vm.readFile(string.concat(VEC, f));
    }

    function _k(string memory a, uint256 i, string memory b) internal pure returns (string memory) {
        return string.concat(a, "[", vm.toString(i), "]", b);
    }

    function _count(string memory j, string memory path) internal view returns (uint256 n) {
        while (vm.keyExistsJson(j, string.concat(path, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    function _pair(string memory j, string memory at) internal pure returns (bytes memory st, bytes memory pr) {
        st = j.readBytes(string.concat(at, ".statement"));
        pr = j.readBytes(string.concat(at, ".proof"));
    }

    function _row(string memory id) internal view returns (bytes memory st, bytes memory pr) {
        string memory j = _j("tax_proofs.json");
        for (uint256 i;; ++i) {
            string memory at = _k(".rows", i, "");
            if (keccak256(bytes(j.readString(string.concat(at, ".id")))) == keccak256(bytes(id))) return _pair(j, at);
        }
    }

    function _pt(bytes memory b, uint256 off) internal pure returns (bytes memory out) {
        out = new bytes(P);
        for (uint256 i; i < P; ++i) {
            out[i] = b[off + i];
        }
    }

    function probe_(bytes calldata st, bytes calldata pr) external view {
        pv.verifyTransferTax(st, pr);
    }

    /// The merged MSM's sum, points and scalars, through the probe.
    function _fold(bytes memory st, bytes memory pr)
        internal
        view
        returns (bytes memory sum, bytes memory pts, uint256[] memory sc)
    {
        try this.probe_(st, pr) {
            revert("no fold");
        } catch (bytes memory e) {
            require(bytes4(e) == TaxFoldProbe.Folded.selector, "not a fold");
            bytes memory args = new bytes(e.length - 4);
            for (uint256 i; i < args.length; ++i) {
                args[i] = e[4 + i];
            }
            (sum, pts, sc) = abi.decode(args, (bytes, bytes, uint256[]));
        }
    }

    /// `Σ ρ^e · res_e`.
    function _weighted(uint256 rho, bytes[] memory res) internal view returns (bytes memory) {
        bytes memory pts;
        uint256[] memory sc = new uint256[](res.length);
        uint256 w = 1;
        for (uint256 e; e < res.length; ++e) {
            pts = bytes.concat(pts, res[e]);
            sc[e] = w;
            w = mulmod(w, rho, R);
        }
        return G1Bls12381.msm(pts, sc);
    }

    /// The fold of `(st, pr)` is the weighted sum of the reference's residuals; the indices of the residuals that are not `O`.
    function _check(bytes memory st, bytes memory pr) internal view returns (uint256[] memory broken) {
        (bool ok, uint256 rho, bytes[] memory res) = ref.residuals(st, pr);
        assertTrue(ok, "the reference decodes it");
        (bytes memory sum,,) = _fold(st, pr);
        assertEq(sum, _weighted(rho, res), "the fold is the rho-weighted sum of the residuals");
        uint256 n;
        broken = new uint256[](res.length);
        for (uint256 e; e < res.length; ++e) {
            if (!G1Bls12381.isIdentity(res[e])) broken[n++] = e;
        }
        assembly ("memory-safe") { mstore(broken, n) }
    }

    // ------------------------------------------------------------------ requirement 1: every point in the MSM

    /// Every point of the statement and of the proof (Σ commitments, every range proof's A S T1 T2 L R) is in the one MSM at
    /// its slot, with its scalar, a zero scalar too (the auditor-off `O` points); the fold's generators first. Both paths
    /// of controller call 1.
    function test_everyTaxPointReachesTheMsm() public view {
        string[2] memory rows = ["T1 exact, no auditor copies, a public fee", "T2 within bounds, fee (d)"];
        uint256[2] memory n = [uint256(64), 128];
        uint256[2] memory m = [uint256(2), 3];
        for (uint256 i; i < 2; ++i) {
            (bytes memory st, bytes memory pr) = _row(rows[i]);
            (bytes memory sum, bytes memory pts, uint256[] memory sc) = _fold(st, pr);
            assertEq(sum, new bytes(P), "honest: O");
            uint256 ext = 3 + 2 * n[i];
            assertEq(_cutAt(pts, 0, ext * P), tip.foldGenerators(n[i]), "the generators");
            uint256 sigma = (6 + 5 * m[i]) * P;
            assertEq(_cutAt(pts, ext * P, sigma), _cutAt(pr, 0, sigma), "the sigma points");
            uint256 stPts = st.length - 928;
            assertEq(_cutAt(pts, ext * P + sigma, stPts), _cutAt(st, 928, stPts), "the statement's points");
            // the range proofs' points, from the end of the Σ scalars, each proof's (4 + 2k) points
            uint256 at = ext * P + sigma + stPts;
            uint256 off = sigma + (4 + 3 * m[i]) * 32;
            uint256 count = ext + sigma / P + stPts / P;
            while (off < pr.length) {
                uint256 k = _rounds(pr, off, st);
                assertEq(_cutAt(pts, at, (4 + 2 * k) * P), _cutAt(pr, off, (4 + 2 * k) * P), "a range proof's points");
                at += (4 + 2 * k) * P;
                off += (4 + 2 * k) * P + 160;
                count += 4 + 2 * k;
            }
            assertEq(sc.length, count, "one scalar a point");
            assertEq(pts.length, count * P, "every point in");
        }
    }

    /// The rounds of the range proof at `off`: the bound proofs at 128 bits in "T2 within bounds, fee (d)", else 6.
    function _rounds(bytes memory pr, uint256 off, bytes memory st) internal pure returns (uint256) {
        bool feeLeg = st.length == 928 + (6 + 4 * 3) * P;
        uint256 prefix = (6 + 5 * 3) * P + (4 + 9) * 32 + 4 * 2208;
        return feeLeg && off >= prefix && pr.length == prefix + 3 * 2464 ? 7 : 6;
    }

    function _cutAt(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[off + i];
        }
    }

    // ------------------------------------------------------------------ requirement 2: each equation its own weight

    /// Every row of `tax_proofs.json`: every residual `O`, the fold `O`.
    function test_foldIsTheWeightedSum_rows() public view {
        string memory j = _j("tax_proofs.json");
        uint256 n = _count(j, ".rows");
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            assertEq(_check(st, pr).length, 0, j.readString(_k(".rows", i, ".id")));
        }
    }

    /// The Σ fixtures (ZTX-0012): each breaks exactly the one equation it names, and the fold shows that equation under its
    /// own power of `ρ` and nothing else. Order with the auditor, `M = 3`: E1 E2, (E3 E6 E6′ E7)_j, E4 E5 E8.
    function test_sigmaEquationsAloneRefused_tax() public view {
        string memory j = _j("tax_negative.json");
        uint256 n = _count(j, ".sigma.rows");
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(".sigma.rows", i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(".sigma.rows", i, ".bad"));
            uint256[] memory broken = _check(st, pr);
            assertEq(broken.length, 1, string.concat(id, ": one equation"));
            assertEq(broken[0], _sigmaIndex(id), string.concat(id, ": its own"));
            assertFalse(tv.verifyTransferTax(st, pr), id);
        }
    }

    /// E7_j and E8 own a response each (`z_gvj`, `z_gb`): that response changed breaks its equation alone. "T1 exact", the
    /// auditor on, `M = 2`: E7_0 is equation 5, E8 equation 12.
    function test_ownResponseEquationsAloneRefused_tax() public view {
        uint256 zAt = (6 + 5 * 2) * P; // the Σ scalars: z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j
        uint256[2] memory word = [uint256(3), 5]; // z_gb, z_gv0
        uint256[2] memory eq = [uint256(12), 5];
        for (uint256 i; i < 2; ++i) {
            (bytes memory st, bytes memory pr) = _row("T1 exact");
            pr[zAt + 32 * word[i] + 31] ^= 0x01;
            uint256[] memory broken = _check(st, pr);
            assertEq(broken.length, 1, "one equation");
            assertEq(broken[0], eq[i], "E8, then E7_0");
            assertFalse(tv.verifyTransferTax(st, pr));
        }
    }

    function _sigmaIndex(string memory id) internal pure returns (uint256) {
        bytes32 h = keccak256(bytes(id));
        if (h == keccak256("E1")) return 0;
        if (h == keccak256("E2")) return 1;
        if (h == keccak256("E4")) return 14;
        if (h == keccak256("E5")) return 15;
        for (uint256 j; j < 3; ++j) {
            string memory s = vm.toString(j);
            if (h == keccak256(bytes(string.concat("E3_", s)))) return 2 + 4 * j;
            if (h == keccak256(bytes(string.concat("E6_", s)))) return 3 + 4 * j;
            if (h == keccak256(bytes(string.concat("E6Prime_", s)))) return 4 + 4 * j;
        }
        revert(string.concat("an id of no equation: ", id));
    }

    /// test_rangeEquationsAloneRefused_tax: each rule row's proof (the range proof of one line made over a value outside
    /// it) breaks the BP-1 of that one proof alone; μ of the last proof changed breaks its BP-2 alone (μ is absorbed after
    /// BP-1's challenges, before `bp.w` and the IPA's, which BP-2 alone reads; a proof after it would draw others). `a` is
    /// absorbed by no range proof's transcript: changed at each position of the seven-proof layout, it breaks that proof's
    /// BP-2 alone. Each refused, its residual under its own power.
    function test_rangeEquationsAloneRefused_tax() public view {
        string memory j = _j("tax_negative.json");
        uint256 n = _count(j, ".rule");
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(".rule", i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rule", i, ".bad"));
            uint256[] memory broken = _check(st, pr);
            uint256 eqs = _sigmaCount(st);
            assertEq(broken.length, 1, string.concat(id, ": one equation"));
            assertTrue(broken[0] >= eqs && (broken[0] - eqs) % 2 == 0, string.concat(id, ": a BP-1"));
            assertFalse(tv.verifyTransferTax(st, pr), id);
        }
        string[3] memory rows = ["T1 exact", "T2 without an upper rate", "T2 within bounds, fee (d)"];
        for (uint256 i; i < 3; ++i) {
            (bytes memory st, bytes memory pr) = _row(rows[i]);
            uint256 len = _lastLen(pr, st);
            pr[pr.length - len + _sOff(len) + 32 + 31] ^= 0x01; // μ's low byte
            uint256[] memory broken = _check(st, pr);
            (,, bytes[] memory res) = ref.residuals(st, pr);
            assertEq(broken.length, 1, string.concat(rows[i], ": mu, one equation"));
            assertEq(broken[0], res.length - 1, string.concat(rows[i], ": the last BP-2"));
            assertFalse(tv.verifyTransferTax(st, pr), rows[i]);
        }
        (bytes memory s7, bytes memory p7) = _row(rows[2]);
        uint256 off = (6 + 5 * 3) * P + (4 + 3 * 3) * 32;
        uint256 k;
        for (; off < p7.length; ++k) {
            off += (4 + 2 * _rounds(p7, off, s7)) * P + 160;
            uint256 at = off - 64 + 31; // the low byte of `a`
            p7[at] ^= 0x01;
            uint256[] memory broken = _check(s7, p7);
            string memory what = string.concat("BP-2 of proof ", vm.toString(k));
            assertEq(broken.length, 1, string.concat(what, ": one equation"));
            assertEq(broken[0], _sigmaCount(s7) + 2 * k + 1, what);
            assertFalse(tv.verifyTransferTax(s7, p7), what);
            p7[at] ^= 0x01;
        }
        assertEq(k, 7, "seven range proofs");
        assertTrue(tv.verifyTransferTax(s7, p7), "the control");
    }

    function _sigmaCount(bytes memory st) internal pure returns (uint256) {
        uint256 m = st.length == 928 + (6 + 4 * 3) * P ? 3 : 2;
        bool aud = keccak256(_cutAt(st, 928 + P, P)) != keccak256(new bytes(P));
        return 5 + m * (aud ? 4 : 2);
    }

    /// The last range proof's length: a 128-bit one when the proof ends in one (`T2` rows), else 2,208.
    function _lastLen(bytes memory pr, bytes memory st) internal pure returns (uint256) {
        uint256 m = st.length == 928 + (6 + 4 * 3) * P ? 3 : 2;
        uint256 base = (6 + 5 * m) * P + (4 + 3 * m) * 32 + (m + 1) * 2208;
        uint256 rest = pr.length - base;
        return rest > 0 && rest % 2464 == 0 ? 2464 : 2208;
    }

    function _sOff(uint256 len) internal pure returns (uint256) {
        return len - 160;
    }

    // ------------------------------------------------------------------ requirements 3 to 5

    /// Shared slots add mod `r`: a commitment's terms given as two coefficients whose sum wraps past `r` on one slot, and a
    /// coefficient given as itself plus `r`, fold as the one coefficient; a caller's slot scalar plus `r` too.
    function test_sharedSlotsAddModR_tax() public view {
        (bytes memory st, bytes memory pr) = _row("T2 without an upper rate");
        (bool ok, IZetherTaxInnerProductVerifier.TaxFold memory f, bytes32 s0, bytes memory proofs) = _taxFold(st, pr);
        assertTrue(ok && tip.verifyFold(s0, f, proofs), "the control");
        // row 5 (index 3): [10^6]V_1 − [ρ_lo]V_0 + [g]G; split −ρ_lo on V_0 into (r − 1) and (2 − ρ_lo + r ... ) mod r
        IZetherTaxInnerProductVerifier.Range memory g = f.ranges[3];
        uint256 c0 = g.coeffs[0];
        uint256[] memory slots = new uint256[](g.slots.length + 1);
        uint256[] memory coeffs = new uint256[](g.slots.length + 1);
        for (uint256 i; i < g.slots.length; ++i) {
            (slots[i], coeffs[i]) = (g.slots[i], g.coeffs[i]);
        }
        (slots[g.slots.length], coeffs[0], coeffs[g.slots.length]) = (g.slots[0], R - 1, addmod(c0, 1, R));
        assertTrue(coeffs[0] + coeffs[g.slots.length] > R, "the two wrap past r");
        f.ranges[3] = IZetherTaxInnerProductVerifier.Range(g.width, slots, coeffs);
        assertTrue(tip.verifyFold(s0, f, proofs), "two terms on one slot, wrapped");
        f.ranges[3].coeffs[g.slots.length] = addmod(c0, 2, R);
        assertFalse(tip.verifyFold(s0, f, proofs), "one off");
        f.ranges[3].coeffs[g.slots.length] = addmod(c0, 1, R) + R;
        assertTrue(tip.verifyFold(s0, f, proofs), "a coefficient plus r");
    }

    /// The range proofs of "T2 without an upper rate" alone (the Σ side 0, weight 1) as the inner-product verifier takes
    /// them: rows 1, 2, 4 at 64 bits, row 5 at 128 on its terms; the state after `sigma.c`.
    function _taxFold(bytes memory st, bytes memory pr)
        internal
        view
        returns (bool ok, IZetherTaxInnerProductVerifier.TaxFold memory f, bytes32 s0, bytes memory proofs)
    {
        uint256 sigma = (6 + 5 * 2) * P;
        s0 = T.absorb(T.absorb(T.init(), "statement", st), "sigma.commit", _cutAt(pr, 0, sigma));
        (s0,) = T.challenge(s0, "sigma.c", R);
        f.rho = 0x5EED;
        f.weight = 1;
        f.points = bytes.concat(_cutAt(pr, 0, sigma), _cutAt(st, 928, st.length - 928));
        f.scalars = new uint256[](259 + f.points.length / P);
        f.ranges = new IZetherTaxInnerProductVerifier.Range[](4);
        f.ranges[0] = _r1(259 + 6);
        f.ranges[1] = _r1(259 + 11);
        f.ranges[2] = _r1(259);
        uint256[] memory s3 = new uint256[](3);
        uint256[] memory c3 = new uint256[](3);
        (s3[0], s3[1], s3[2]) = (259 + 6, 259 + 11, 0);
        (c3[0], c3[1], c3[2]) = (R - 80_000, 1_000_000, 999_999);
        f.ranges[3] = IZetherTaxInnerProductVerifier.Range(128, s3, c3);
        uint256 rangeAt = sigma + (4 + 3 * 2) * 32;
        proofs = _cutAt(pr, rangeAt, pr.length - rangeAt);
        ok = true;
    }

    function _r1(uint256 slot) internal pure returns (IZetherTaxInnerProductVerifier.Range memory g) {
        g.width = 64;
        g.slots = new uint256[](1);
        g.coeffs = new uint256[](1);
        (g.slots[0], g.coeffs[0]) = (slot, 1);
    }

    function call_(bytes calldata st, bytes calldata pr) external view returns (bool) {
        return tv.verifyTransferTax(st, pr);
    }

    /// Requirement 4: a low-order pair across equations, the order-3 point `(0, 2)` in one leg's `C_aud` and its negative in
    /// another's, which would cancel under equal weights: `BadPoint` (the subgroup check of G1MSM), never accepted.
    function test_lowOrderPairAcrossEquationsRefused_tax() public view {
        (bytes memory st, bytes memory pr) = _row("T2 within bounds, fee (d)");
        bytes memory low = new bytes(P);
        low[P - 1] = 0x02; // (0, 2)
        bytes memory neg = G1Bls12381.neg(low);
        for (uint256 i; i < P; ++i) {
            st[928 + (6 + 2) * P + i] = low[i]; // C_aud_0
            st[928 + (6 + 4 + 2) * P + i] = neg[i]; // C_aud_1
        }
        try this.call_{gas: GAS}(st, pr) returns (bool ok) {
            assertFalse(ok, "a low-order pair accepted");
        } catch (bytes memory e) {
            assertEq(bytes4(e), G1Bls12381.BadPoint.selector, "BadPoint");
        }
    }

    /// Requirement 5: `ρ` from the fork after `c` that absorbs the whole proof, against `tax_transcript.json`.
    function test_foldRho_againstVectors() public view {
        string memory j = _j("tax_transcript.json");
        uint256 n = _count(j, ".rows");
        assertEq(n, 4, "one row a form");
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _row(j.readString(_k(".rows", i, ".of")));
            (bool ok, uint256 rho,) = ref.residuals(st, pr);
            assertTrue(ok);
            assertEq(rho, j.readUint(_k(".rows", i, ".foldRho")), "foldRho");
            _challenges(j, _k(".rows", i, ".challenges"), st, pr);
        }
    }

    /// ZTX-0014: every recorded challenge's label, state and value, by the transcript over the row's bytes.
    function _challenges(string memory j, string memory at, bytes memory st, bytes memory pr) internal view {
        uint256 m = st.length == 928 + (6 + 4 * 3) * P ? 3 : 2;
        uint256 sigma = (6 + 5 * m) * P;
        bytes32 s = T.absorb(T.absorb(T.init(), "statement", st), "sigma.commit", _cutAt(pr, 0, sigma));
        s = _isChallenge(j, at, 0, s, "sigma.c");
        uint256 k = 1;
        uint256 off = sigma + (4 + 3 * m) * 32;
        while (off < pr.length) {
            // a proof's width is the one whose label sequence the row records: 6 or 7 `ipa.u`
            uint256 n = 6;
            if (keccak256(bytes(_label(j, at, k + 10))) == keccak256("ipa.u")) n = 7;
            uint256 sc = off + (4 + 2 * n) * P;
            s = T.absorb(s, "bp.AS", abi.encodePacked(uint32(1 << n), _cutAt(pr, off, 2 * P)));
            s = _isChallenge(j, at, k++, s, "bp.y");
            s = _isChallenge(j, at, k++, s, "bp.z");
            s = _isChallenge(j, at, k++, T.absorb(s, "bp.T", _cutAt(pr, off + 2 * P, 2 * P)), "bp.x");
            s = _isChallenge(j, at, k++, T.absorb(s, "bp.t", _cutAt(pr, sc, 96)), "bp.w");
            for (uint256 i; i < n; ++i) {
                s = T.absorb(s, "ipa.LR", _cutAt(pr, off + (4 + 2 * i) * P, 2 * P));
                s = _isChallenge(j, at, k++, s, "ipa.u");
            }
            off = sc + 160;
        }
        assertEq(k, _count(j, at), "every recorded challenge");
    }

    function _label(string memory j, string memory at, uint256 k) internal view returns (string memory) {
        string memory p = _k(at, k, ".label");
        return vm.keyExistsJson(j, p) ? j.readString(p) : "";
    }

    function _isChallenge(string memory j, string memory at, uint256 k, bytes32 s, string memory label)
        internal
        view
        returns (bytes32 next)
    {
        uint256 c;
        (next, c) = T.challenge(s, label, R);
        assertEq(_label(j, at, k), label, "a label");
        assertEq(j.readBytes32(_k(at, k, ".state")), next, "a state");
        assertEq(j.readUint(_k(at, k, ".value")), c, "a value");
    }
}
