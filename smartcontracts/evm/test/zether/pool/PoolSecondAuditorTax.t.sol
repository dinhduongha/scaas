// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherInnerProductVerifierBls12381} from "../../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../../src/zether/ZetherTaxInnerProduct.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";
import {ZetherTaxRanges} from "../../../src/zether/ZetherTaxRanges.sol";
import {ZetherTranscript} from "../../../src/zether/ZetherTranscript.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPoolTaxVerifier, ZetherPoolTaxVerifier} from "../../../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {ZetherPoolLib as L} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes as T} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherPoolSecondAuditorTypes as S} from "../../../src/zether/pool/ZetherPoolSecondAuditorTypes.sol";
import {ZetherPoolSecondAuditorTaxVerifier as V} from "../../../src/zether/pool/ZetherPoolSecondAuditorTaxVerifier.sol";
import {PoolSigmaHarness} from "./harness/PoolSigmaHarness.sol";
import {PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";
import {TaxSigmaProbe} from "../helpers/TaxSigmaProbe.sol";
import {Aud2Vectors} from "../helpers/Aud2Vectors.sol";

/// @notice `Z_POOL_OUT_TAX2` (spec 2026-12-27-second-auditor SAU-0014, SAU-0033; plan Z4) against every row of
///         `aud2_tax_proofs.json`, `aud2_tax_transcript.json` and `aud2_tax_negative.json` of the pool: each negative is shown to
///         break the one line or rule it names, by the lines, the rules and the range proofs worked out here apart from the
///         verifier. UNAUDITED code.
contract PoolSecondAuditorTaxTest is Aud2Vectors {
    using stdJson for string;

    string constant DIR = "../vectors/zether-pool/";
    string constant PROOFS = "aud2_tax_proofs.json";
    string constant TRANSCRIPT = "aud2_tax_transcript.json";
    string constant NEGATIVE = "aud2_tax_negative.json";

    struct Row {
        IZetherPoolTaxVerifier.TaxLinkStatement s;
        IZetherToken.G1 yC;
        bytes32 ua;
        S.ZetherPoolTaxCreditSecondAuditor c;
        S.ZetherPoolTaxSigmaSecondAuditor z;
        bytes ranges;
    }

    IZetherTaxInnerProductVerifier tip;
    IZetherTaxInnerProductVerifier probe;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        probe = IZetherTaxInnerProductVerifier(address(new TaxSigmaProbe(tip.generatorStore())));
    }

    // ------------------------------------------------------------------ the rows

    /// `at + k` of `j` as bytes, the copy of the file a read makes dropped.
    function _b(string memory j, string memory at, string memory k) internal pure returns (bytes memory r) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        bytes memory v = vm.parseJsonBytes(j, string.concat(at, k));
        assembly ("memory-safe") {
            let n := and(add(mload(v), 63), not(31))
            mcopy(free, v, n)
            r := free
            mstore(0x40, add(free, n))
        }
    }

    function _u(string memory j, string memory at, string memory k) internal pure returns (uint256 v) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        v = vm.parseJsonUint(j, string.concat(at, k));
        assembly ("memory-safe") { mstore(0x40, free) }
    }

    function _w(string memory j, string memory at, string memory k) internal pure returns (bytes32) {
        return bytes32(_u(j, at, k));
    }

    function _g(string memory j, string memory at, string memory k) internal pure returns (IZetherToken.G1 memory) {
        return _g1(_b(j, at, k));
    }

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory) {
        require(b.length == P, "G1");
        return abi.decode(b, (IZetherToken.G1));
    }

    /// Row `i` of `file`, in a call of its own.
    function load(string memory file, uint256 i) public view returns (Row memory r) {
        string memory j = vm.readFile(string.concat(DIR, file));
        string memory at = _k(".rows", i, "");
        bool proofs = _same(file, PROOFS);
        _statement(r.s, j, proofs ? at : "", at, string.concat(at, proofs ? ".args" : ".words"));
        L.Bases memory b = proofs
            ? _bases(uint8(_u(j, at, ".circuitId")), 0)
            : L.Bases(_g(j, "", ".bases[0]"), _g(j, "", ".bases[1]"), _g(j, "", ".bases[2]"));
        (r.s.b1, r.s.b2, r.s.b3) = (b.b1, b.b2, b.b3);
        _credit(r.c, j, string.concat(at, ".credit"), r.s.feePayee != 0);
        if (_audited(j, at, proofs)) r.s.yA = _g(j, at, ".auditorKey");
        r.yC = _g(j, at, ".secondAuditorKey");
        r.ua = _w(j, at, proofs ? ".args.secondAuditorUA" : ".secondAuditorUA");
        _sigma(r.z, j, string.concat(at, ".sigma"), r.s.feePayee != 0);
        r.ranges = _b(j, at, ".rangeProofs");
    }

    /// Whether the statement names the state's auditor: the row's own word, never read off the credit.
    function _audited(string memory j, string memory at, bool proofs) internal pure returns (bool) {
        if (proofs) return j.readBool(string.concat(at, ".creditCopies"));
        return vm.parseJson(j, string.concat(at, ".auditorKey")).length > 64; // null: no key
    }

    function _statement(
        IZetherPoolTaxVerifier.TaxLinkStatement memory s,
        string memory j,
        string memory top,
        string memory at,
        string memory w
    ) private pure {
        s.chainUid = _w(j, top, ".domain.chainUid");
        s.chainId = _u(j, top, ".domain.chainId");
        s.token = vm.parseJsonAddress(j, string.concat(top, ".domain.token"));
        s.digest = _w(j, top, ".digest");
        s.keyEpoch = uint64(_u(j, at, ".keyEpoch"));
        (s.payee, s.taxAccount, s.feePayee) = (_w(j, w, ".payee"), _w(j, w, ".taxAccount"), _w(j, w, ".feePayee"));
        s.taxRateLo = _u(j, w, ".taxRateLo");
        s.taxFloor = _u(j, w, ".taxFloor");
        s.taxRateHi = _u(j, w, ".taxRateHi");
        s.taxCap = _u(j, w, ".taxCap");
        s.minAmt = _u(j, w, ".minAmt");
        s.feeRateLo = _u(j, w, ".feeRateLo");
        s.feeFloor = _u(j, w, ".feeFloor");
        (s.yPayee, s.yTax) = (_g(j, at, ".keys[0]"), _g(j, at, ".keys[1]"));
        if (s.feePayee != 0) s.yFee = _g(j, at, ".keys[2]");
    }

    function _credit(S.ZetherPoolTaxCreditSecondAuditor memory c, string memory j, string memory at, bool fee)
        private
        pure
    {
        (c.dW, c.cCpW) = (_g(j, at, ".dW"), _g(j, at, ".cCpW"));
        T.ZetherPoolTaxCreditLeg memory l = _creditLeg(j, string.concat(at, ".legs[0]"));
        (c.net.c, c.net.cA, c.net.dA, c.net.v) = (l.c, l.cA, l.dA, l.v);
        c.net.cA2 = _g(j, at, ".legs[0].cA2");
        c.tax = _creditLeg(j, string.concat(at, ".legs[1]"));
        if (fee) c.relayFee = _creditLeg(j, string.concat(at, ".legs[2]"));
    }

    function _creditLeg(string memory j, string memory at) private pure returns (T.ZetherPoolTaxCreditLeg memory) {
        return T.ZetherPoolTaxCreditLeg(_g(j, at, ".c"), _g(j, at, ".cA"), _g(j, at, ".dA"), _g(j, at, ".V"));
    }

    function _sigma(S.ZetherPoolTaxSigmaSecondAuditor memory z, string memory j, string memory at, bool fee)
        private
        pure
    {
        (z.a1, z.a5, z.a7) = (_g(j, at, ".a1"), _g(j, at, ".a5"), _g(j, at, ".a7"));
        (z.net, z.tax) = (_sigmaLeg(j, string.concat(at, ".legs[0]")), _sigmaLeg(j, string.concat(at, ".legs[1]")));
        if (fee) z.relayFee = _sigmaLeg(j, string.concat(at, ".legs[2]"));
        (z.zS, z.zR0, z.zR1) = (_u(j, at, ".zS"), _u(j, at, ".zR0"), _u(j, at, ".zR1"));
    }

    function _sigmaLeg(string memory j, string memory at) private pure returns (T.ZetherPoolTaxSigmaLeg memory z) {
        (z.a2, z.a3, z.a4, z.a6) = (_g(j, at, ".a2"), _g(j, at, ".a3"), _g(j, at, ".a4"), _g(j, at, ".a6"));
        (z.zV, z.zT, z.zG) = (_u(j, at, ".zV"), _u(j, at, ".zT"), _u(j, at, ".zG"));
    }

    /// Column `col` of circuit `id`'s committed values, from its key row: its own base, then the shared two.
    function _bases(uint8 id, uint256 col) internal view returns (L.Bases memory b) {
        bytes memory x = vm.readFile(string.concat(DIR, "keys.json")).readBytes(_k(".rows", id, ".bases"));
        uint256 n = _word(x, 0) >> 224;
        require(col < n, "column");
        b.b1 = _g1(_cut(x, 4 + 133 * col + 5, P));
        b.b2 = _g1(_cut(x, 4 + 133 * n, P));
        b.b3 = _g1(_cut(x, 4 + 133 * n + P, P));
    }

    // ------------------------------------------------------------------ the verifier

    function verify(IZetherTaxInnerProductVerifier v, Row memory r) public view returns (bool) {
        return V.verifyTaxLink(v, r.s, r.yC, r.ua, r.c, r.z, r.ranges);
    }

    function _accepts(Row memory r) internal view returns (bool) {
        return this.verify(tip, r);
    }

    function _fold(Row memory r)
        internal
        view
        returns (bool reached, bytes32 s, IZetherTaxInnerProductVerifier.TaxFold memory f)
    {
        uint256 len;
        try this.verify(probe, r) returns (bool ok) {
            assertFalse(ok, "accepted without a fold");
        } catch (bytes memory e) {
            assertEq(bytes4(e), TaxSigmaProbe.Folded.selector, "not a fold");
            (s, f, len) = abi.decode(_args(e), (bytes32, IZetherTaxInnerProductVerifier.TaxFold, uint256));
            assertEq(len, r.ranges.length, "the range proofs");
            reached = true;
        }
    }

    function _ext(IZetherTaxInnerProductVerifier.TaxFold memory f) internal pure returns (uint256) {
        return f.scalars.length - f.points.length / P;
    }

    // ------------------------------------------------------------------ the relation, apart from the verifier

    struct Leg {
        bytes32 ua;
        bytes y;
        bytes c;
        bytes cA;
        bytes dA;
        bytes v;
        bytes a2;
        bytes a3;
        bytes a4;
        bytes a6;
        uint256 zV;
        uint256 zT;
        uint256 zG;
    }

    function _legsOf(Row memory r) internal pure returns (Leg[] memory l) {
        l = new Leg[](r.s.feePayee != 0 ? 3 : 2);
        S.ZetherPoolTaxCreditLegSecondAuditor memory n = r.c.net;
        l[0] = _legOf(r.s.payee, r.s.yPayee, T.ZetherPoolTaxCreditLeg(n.c, n.cA, n.dA, n.v), r.z.net);
        l[1] = _legOf(r.s.taxAccount, r.s.yTax, r.c.tax, r.z.tax);
        if (l.length == 3) l[2] = _legOf(r.s.feePayee, r.s.yFee, r.c.relayFee, r.z.relayFee);
    }

    function _legOf(
        bytes32 ua,
        IZetherToken.G1 memory y,
        T.ZetherPoolTaxCreditLeg memory c,
        T.ZetherPoolTaxSigmaLeg memory z
    ) internal pure returns (Leg memory l) {
        (l.ua, l.y, l.c, l.cA, l.dA) = (ua, abi.encode(y), abi.encode(c.c), abi.encode(c.cA), abi.encode(c.dA));
        (l.v, l.a2, l.a3) = (abi.encode(c.v), abi.encode(z.a2), abi.encode(z.a3));
        (l.a4, l.a6) = (abi.encode(z.a4), abi.encode(z.a6));
        (l.zV, l.zT, l.zG) = (z.zV, z.zT, z.zG);
    }

    /// The state before `e`, SAU-0014's list.
    function _transcript(Row memory r, Leg[] memory l) internal view returns (bytes32 st) {
        st = keccak256("SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1");
        st = _ab(st, "chainUid", abi.encode(r.s.chainUid));
        st = _ab(st, "chainid", abi.encode(r.s.chainId));
        st = _ab(st, "token", abi.encodePacked(r.s.token));
        st = _ab(st, "stmt", abi.encode(r.s.digest));
        st = _ab(st, "G", G1Bls12381.generator());
        st = _ab(st, "Hb", _hb());
        st = _ab(st, "M", abi.encodePacked(uint8(l.length)));
        for (uint256 j; j < l.length; ++j) {
            st = _ab(st, _n("Y", j), l[j].y);
            st = _ab(st, _n("ua", j), abi.encode(l[j].ua));
        }
        st = _ab(st, "Y_a", abi.encode(r.s.yA));
        st = _ab(st, "keyEpoch", abi.encodePacked(r.s.keyEpoch));
        st = _ab(st, "Y_c", abi.encode(r.yC));
        st = _ab(st, "secondAuditorUA", abi.encode(r.ua));
        st = _ab(st, "B1", abi.encode(r.s.b1));
        st = _ab(st, "B2", abi.encode(r.s.b2));
        st = _ab(st, "B3", abi.encode(r.s.b3));
        st = _ab(st, "dW", abi.encode(r.c.dW));
        for (uint256 j; j < l.length; ++j) {
            st = _ab(st, _n("c", j), l[j].c);
            st = _ab(st, _n("cA", j), l[j].cA);
            st = _ab(st, _n("dA", j), l[j].dA);
            if (j == 0) st = _ab(st, "cA2_0", abi.encode(r.c.net.cA2));
            st = _ab(st, _n("V", j), l[j].v);
        }
        st = _ab(st, "cCpW", abi.encode(r.c.cCpW));
        st = _ab(st, "a1", abi.encode(r.z.a1));
        for (uint256 j; j < l.length; ++j) {
            st = _ab(st, _n("a2", j), l[j].a2);
            st = _ab(st, _n("a3", j), l[j].a3);
            st = _ab(st, _n("a4", j), l[j].a4);
            if (j == 0) st = _ab(st, "a7", abi.encode(r.z.a7));
            st = _ab(st, _n("a6", j), l[j].a6);
        }
        st = _ab(st, "a5", abi.encode(r.z.a5));
    }

    function _ab(bytes32 st, string memory label, bytes memory data) internal pure returns (bytes32) {
        return ZetherTranscript.absorb(st, label, data);
    }

    function _n(string memory name, uint256 j) internal pure returns (string memory) {
        return string.concat(name, vm.toString(j));
    }

    /// Into `names`, `left`, `rules`: the lines and the rules of `r` one by one; `ranges` the range proofs that fail.
    function _relation(Row memory r) internal returns (uint256 ranges) {
        delete names;
        delete left;
        delete rules;
        Leg[] memory l = _legsOf(r);
        (bytes32 st, uint256 e) = ZetherTranscript.challenge(_transcript(r, l), "e", R);
        bytes memory g = G1Bls12381.generator();
        _line("L1", [g, new bytes(P)], [r.z.zS, 0], abi.encode(r.c.dW), e, abi.encode(r.z.a1));
        uint256 zw;
        for (uint256 j; j < l.length; ++j) {
            _legLines(r, l[j], j, e);
            zw = addmod(zw, l[j].zV, R);
        }
        bytes memory a5 = G1Bls12381.sub(abi.encode(r.z.a5), _mul(abi.encode(r.s.b3), r.z.zR1));
        _line("L5", [abi.encode(r.s.b1), abi.encode(r.s.b2)], [zw, r.z.zR0], abi.encode(r.c.cCpW), e, a5);
        _rulesOf(r, l);
        return _brokenRanges(r, l, st);
    }

    function _legLines(Row memory r, Leg memory l, uint256 j, uint256 e) internal {
        bytes memory g = G1Bls12381.generator();
        bytes memory ya = abi.encode(r.s.yA);
        bool aud = !_isO(ya);
        _line(_leg("L2", j), [g, l.y], [l.zV, r.z.zS], l.c, e, l.a2);
        if (aud || j == 0) _line(_leg("L3", j), [g, new bytes(P)], [l.zT, 0], l.dA, e, l.a3);
        if (aud) _line(_leg("L4", j), [g, ya], [l.zV, l.zT], l.cA, e, l.a4);
        if (j == 0) _line("L7_0", [g, abi.encode(r.yC)], [l.zV, l.zT], abi.encode(r.c.net.cA2), e, abi.encode(r.z.a7));
        _line(_leg("L6", j), [g, _hb()], [l.zV, l.zG], l.v, e, l.a6);
    }

    /// The rules beside the lines, by the file's names.
    function _rulesOf(Row memory r, Leg[] memory l) internal {
        bytes memory yc = abi.encode(r.yC);
        bool aud = !_isO(abi.encode(r.s.yA));
        bool second = _isO(yc) || _eq(yc, abi.encode(r.s.yA)) || ZetherTypes.UA.unwrap(ZetherTypes.toUA(yc)) != r.ua;
        for (uint256 j; j < l.length; ++j) {
            second = second || _eq(yc, l[j].y);
            _rule(_isO(l[j].cA) == aud, "CAPresence");
            _rule(_isO(l[j].a4) == aud, "A4Presence");
            bool own = aud || j == 0;
            _rule(_isO(l[j].dA) == own, own ? "DAZero" : "DAPresence");
            _rule(_isO(l[j].a3) == own, own ? "A3Zero" : "A3Presence");
            _rule(!own && l[j].zT != 0, "ZTPresence");
        }
        _rule(second, "SecondKey");
        _rule(_isO(abi.encode(r.c.net.cA2)), "CA2Zero");
        _rule(_isO(abi.encode(r.z.a7)), "A7Zero");
    }

    /// The range proofs of the list that fail, each verified alone on the running transcript.
    function _brokenRanges(Row memory r, Leg[] memory l, bytes32 st) internal view returns (uint256 n) {
        ZetherTaxRanges.Words memory w = ZetherTaxRanges.Words(
            r.s.taxRateLo,
            r.s.taxFloor,
            r.s.taxRateHi,
            r.s.taxCap,
            r.s.minAmt,
            r.s.feeRateLo,
            r.s.feeFloor,
            l.length == 3
        );
        IZetherTaxInnerProductVerifier.Range[] memory list = ZetherTaxRanges.list(w, [uint256(1), 2, 3, 0], false);
        uint256 at;
        for (uint256 i; i < list.length; ++i) {
            bool ok;
            uint256 size = list[i].width == 64 ? 2208 : 2464;
            (ok, st) = tip.verifyRange(st, list[i].width, _commitment(list[i], l), _cut(r.ranges, at, size));
            if (!ok) ++n;
            at += size;
        }
        assertEq(at, r.ranges.length, "every range proof");
    }

    function _commitment(IZetherTaxInnerProductVerifier.Range memory g, Leg[] memory l)
        internal
        view
        returns (bytes memory)
    {
        bytes memory pts;
        for (uint256 k; k < g.slots.length; ++k) {
            pts = bytes.concat(pts, g.slots[k] == 0 ? G1Bls12381.generator() : l[g.slots[k] - 1].v);
        }
        return G1Bls12381.msm(pts, g.coeffs);
    }

    // ------------------------------------------------------------------ the positives

    /// Every payment of `aud2_tax_proofs.json` as its entry will check it: the digest from the named fields, the built proof
    /// verifier under that `ctx`, the taxed link, the built opening proof; with the link on, the auditor link and its proof.
    function test_aud2PoolTax_everyPaymentVerifies() public {
        PoolVerifierTwin plonk = new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f));
        PoolSigmaHarness built = new PoolSigmaHarness();
        string memory j = vm.readFile(string.concat(DIR, PROOFS));
        assertEq(_count(j, ".rows"), 5, "the file's rows");
        for (uint256 i; i < 5; ++i) {
            Row memory r = this.load(PROOFS, i);
            string memory at = _k(".rows", i, "");
            string memory id = j.readString(string.concat(at, ".id"));
            assertEq(this.digest(i, r), r.s.digest, string.concat(id, ": SAU-0033's digest"));
            assertTrue(_accepts(r), id);
            assertEq(_relation(r) + rules.length + _broken().length, 0, "a positive breaks nothing");
            _others(plonk, built, j, at, r);
            r.ranges[r.ranges.length - 1] ^= 0x01;
            assertFalse(_accepts(r), string.concat(id, ": a changed byte"));
            r.ranges[r.ranges.length - 1] ^= 0x01;
            r.s.digest ^= bytes32(uint256(1));
            assertFalse(_accepts(r), string.concat(id, ": another entry's digest"));
        }
    }

    function _others(PoolVerifierTwin plonk, PoolSigmaHarness built, string memory j, string memory at, Row memory r)
        internal
        view
    {
        bool on = _u(j, at, ".circuitId") & 1 == 1;
        bytes memory proof = _b(j, at, ".proof");
        _note(plonk, j, at, r, proof);
        built.verifyPok(
            _dom(r),
            r.s.digest,
            2,
            keccak256(proof),
            L.Bases(r.s.b1, r.s.b2, r.s.b3),
            r.c.cCpW,
            _pok(j, string.concat(at, ".pok"))
        );
        if (on) _auditorLink(built, j, at, r, keccak256(proof));
    }

    function _dom(Row memory r) internal pure returns (L.Dom memory) {
        return L.Dom(r.s.chainUid, r.s.chainId, r.s.token);
    }

    /// The note's proof under the built key, with `ctx` this digest's.
    function _note(PoolVerifierTwin plonk, string memory j, string memory at, Row memory r, bytes memory proof)
        internal
        view
    {
        uint8 id = uint8(_u(j, at, ".circuitId"));
        bytes32[] memory p = j.readBytes32Array(string.concat(at, ".public"));
        uint256[] memory x = new uint256[](p.length);
        for (uint256 k; k < p.length; ++k) {
            x[k] = uint256(p[k]);
        }
        assertEq(x[5], uint256(r.s.digest) % R, "the circuit's ctx");
        IZetherToken.G1[] memory cols = new IZetherToken.G1[](id & 1 == 1 ? 2 : 1);
        cols[0] = r.c.cCpW;
        if (cols.length == 2) cols[1] = _g(j, at, ".auditorLink.cCp");
        plonk.verify(id, x, cols, proof);
    }

    function _auditorLink(PoolSigmaHarness built, string memory j, string memory at, Row memory r, bytes32 proofHash)
        internal
        view
    {
        T.ZetherPoolAuditorLink memory l;
        string memory k = string.concat(at, ".auditorLink");
        (l.cA, l.dA, l.cCp) = (_g(j, k, ".cA"), _g(j, k, ".dA"), _g(j, k, ".cCp"));
        (l.a1, l.a2, l.a3) = (_g(j, k, ".a1"), _g(j, k, ".a2"), _g(j, k, ".a3"));
        (l.zL, l.zT, l.zR0, l.zR1) = (_u(j, k, ".zL"), _u(j, k, ".zT"), _u(j, k, ".zR0"), _u(j, k, ".zR1"));
        l.pok = _pok(j, string.concat(k, ".pok"));
        L.Bases memory b = _bases(uint8(_u(j, at, ".circuitId")), 1);
        built.verifyAudit(_dom(r), r.s.digest, _g(j, at, ".auditorKey"), r.s.keyEpoch, b, l);
        built.verifyPok(_dom(r), r.s.digest, 3, proofHash, b, l.cCp, l.pok);
    }

    function _pok(string memory j, string memory at) internal pure returns (T.ZetherPoolOpeningPok memory) {
        return T.ZetherPoolOpeningPok(_g(j, at, ".a"), _u(j, at, ".zV"), _u(j, at, ".zR0"), _u(j, at, ".zR1"));
    }

    /// The statement digest of payment `i` from its named fields, under the token's domain.
    function digest(uint256 i, Row memory r) public view returns (bytes32) {
        string memory j = vm.readFile(string.concat(DIR, PROOFS));
        string memory at = _k(".rows", i, "");
        string memory a = string.concat(at, ".args");
        S.ZetherPoolPayWithTaxSecondAuditor memory p;
        p.chainUid = r.s.chainUid;
        (p.root, p.aspRoot, p.nullifier) = (_w(j, a, ".root"), _w(j, a, ".aspRoot"), _w(j, a, ".nullifier"));
        (p.changeLeaf, p.wMemo, p.relayer) = (_w(j, a, ".changeLeaf"), _w(j, a, ".wMemo"), _w(j, a, ".relayer"));
        (p.fee, p.validUntilBlock) = (uint64(_u(j, a, ".fee")), uint64(_u(j, a, ".validUntilBlock")));
        (p.payee, p.taxAccount, p.feePayee) = (r.s.payee, r.s.taxAccount, r.s.feePayee);
        (p.taxRateLo, p.taxFloor) = (uint32(r.s.taxRateLo), uint64(r.s.taxFloor));
        (p.taxRateHi, p.taxCap) = (uint32(r.s.taxRateHi), uint64(r.s.taxCap));
        (p.minAmt, p.feeRateLo, p.feeFloor) = (uint64(r.s.minAmt), uint32(r.s.feeRateLo), uint64(r.s.feeFloor));
        p.payId = _w(j, a, ".payId");
        (p.kemVersionPayee, p.kemVersionTax) =
        (uint64(_u(j, a, ".kemVersionPayee")), uint64(_u(j, a, ".kemVersionTax")));
        (p.taxClass, p.secondAuditorUA) = (uint8(_u(j, a, ".taxClass")), r.ua);
        bytes32 link;
        if (_u(j, at, ".circuitId") & 1 == 1) {
            string memory l = string.concat(at, ".auditorLink");
            link = keccak256(abi.encode(_g(j, l, ".cA"), _g(j, l, ".dA"), _g(j, l, ".cCp")));
        }
        return V.payWithTaxDigest(
            _separator(r), p, _envHash(j, at), r.c, keccak256(_b(j, at, ".splitMemo")), _w(j, at, ".deliveryHash"), link
        );
    }

    /// The built hash of the envelopes: their number, then each one's role, bytes and version.
    function _envHash(string memory j, string memory at) internal view returns (bytes32) {
        string memory e = string.concat(at, ".envelopes");
        uint256 n = _count(j, e);
        bytes memory b = abi.encodePacked(uint8(n));
        for (uint256 i; i < n; ++i) {
            b = bytes.concat(
                b,
                abi.encodePacked(uint8(_u(j, _k(e, i, ""), ".role"))),
                _b(j, _k(e, i, ""), ".bytes"),
                abi.encodePacked(uint64(_u(j, _k(e, i, ""), ".kemVersion")))
            );
        }
        return n == 0 ? bytes32(0) : keccak256(b);
    }

    function _separator(Row memory r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256("SCaaS ZetherToken"),
                keccak256("1"),
                r.s.chainId,
                r.s.token,
                r.s.chainUid
            )
        );
    }

    /// `aud2_tax_transcript.json`: the state, `ρ` and each line's weight in its order (read off the line's own commitment, which no
    /// other line has), in both forms; the lines present take consecutive powers.
    function test_aud2PoolTax_transcriptAndWeights() public {
        string memory j = vm.readFile(string.concat(DIR, TRANSCRIPT));
        assertEq(_count(j, ".rows"), 4, "the file's rows");
        for (uint256 i; i < 4; ++i) {
            string memory at = _k(".rows", i, "");
            Row memory r = this.load(TRANSCRIPT, i);
            assertEq(j.readString(string.concat(at, ".transcript.init")), "SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1");
            assertTrue(_accepts(r), "verifies");
            assertEq(_relation(r) + rules.length + _broken().length, 0, "breaks nothing");
            (bool reached, bytes32 s, IZetherTaxInnerProductVerifier.TaxFold memory f) = _fold(r);
            assertTrue(reached, "a fold");
            assertEq(s, _w(j, at, ".transcript.stAfterChallenge"), "the state after e");
            assertEq(f.rho, _u(j, at, ".foldRho"), "rho");
            _weights(j, string.concat(at, ".foldWeights"), f, _u(j, at, ".M"));
        }
    }

    function _weights(string memory j, string memory at, IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 m)
        internal
        view
    {
        uint256 n = _count(j, at);
        assertEq(n, names.length, "the lines present");
        uint256 w = 1;
        for (uint256 e; e < n; ++e) {
            string memory eq = j.readString(_k(at, e, ".eq"));
            uint256 leg = _u(j, _k(at, e, ""), ".leg");
            bool whole = _same(eq, "L1") || _same(eq, "L5");
            assertEq(whole ? eq : _leg(eq, leg), names[e], "the file's order");
            assertEq(_u(j, _k(at, e, ""), ".weight"), w, "consecutive powers");
            assertEq(f.scalars[_ext(f) + _commitmentOf(eq, leg, m)], R - w, eq);
            w = mulmod(w, f.rho, R);
        }
        assertEq(f.weight, w, "the range proofs go on");
    }

    /// The index among the caller's points of a line's commitment.
    function _commitmentOf(string memory eq, uint256 j, uint256 m) internal pure returns (uint256) {
        if (_same(eq, "L1")) return 6 + 5 * m;
        if (_same(eq, "L5")) return 7 + 5 * m;
        if (_same(eq, "L7")) return 8 + 9 * m + 2;
        string[4] memory leg = ["L2", "L3", "L4", "L6"];
        for (uint256 i; i < 4; ++i) {
            if (_same(eq, leg[i])) return 6 + 5 * j + 1 + i;
        }
        revert("no such line");
    }

    // ------------------------------------------------------------------ the negatives

    /// Every row of `aud2_tax_negative.json`: the three controls accepted and breaking nothing; each other row refused, by the one
    /// line or rule it names with every other line, rule and range proof holding.
    function test_aud2PoolTax_negatives() public {
        string memory j = vm.readFile(string.concat(DIR, NEGATIVE));
        uint256 n = _count(j, ".rows");
        assertEq(n, 37, "the file's rows");
        uint256 controls;
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".rows", i, "");
            string memory id = j.readString(string.concat(at, ".id"));
            Row memory r = this.load(NEGATIVE, i);
            uint256 ranges = _relation(r);
            if (!vm.keyExistsJson(j, string.concat(at, ".of"))) {
                assertTrue(_accepts(r), id);
                assertEq(ranges + rules.length + _broken().length, 0, "a control breaks nothing");
                ++controls;
                continue;
            }
            assertFalse(_accepts(r), string.concat(id, ": ACCEPTED"));
            if (!j.readBool(string.concat(at, ".isolated"))) continue; // a changed byte moves the challenge
            assertEq(ranges, 0, string.concat(id, ": every range proof holds"));
            _negative(j, at, id, r);
        }
        assertEq(controls, 3, "controls");
    }

    function _negative(string memory j, string memory at, string memory id, Row memory r) internal view {
        uint256[] memory b = _broken();
        bool reached = _reaches(r);
        if (vm.keyExistsJson(j, string.concat(at, ".refusedAt"))) {
            assertTrue(reached, id);
            assertEq(rules.length, 0, string.concat(id, ": no rule"));
            assertEq(b.length, 1, string.concat(id, ": one line"));
            string memory eq = j.readString(string.concat(at, ".refusedAt"));
            assertEq(string(_cut2(bytes(names[b[0]]))), eq, id);
            for (uint256 l; l < 3; ++l) {
                if (_same(id, string.concat(eq, ", leg ", vm.toString(l)))) assertEq(names[b[0]], _leg(eq, l), id);
            }
            return;
        }
        string memory rule = j.readString(string.concat(at, ".refusedRule"));
        if (_same(rule, "L7OwnWeight")) {
            assertTrue(reached, id);
            assertEq(rules.length, 0, string.concat(id, ": no rule"));
            assertEq(b.length, 2, string.concat(id, ": two lines"));
            assertEq(names[b[1]], "L7_0", id);
            assertEq(b[1], b[0] + 1, string.concat(id, ": neighbours"));
            assertEq(G1Bls12381.add(left[b[0]], left[b[1]]), new bytes(P), string.concat(id, ": they cancel"));
            return;
        }
        assertFalse(reached, string.concat(id, ": refused before the fold"));
        assertEq(b.length, 0, string.concat(id, ": every line holds"));
        assertEq(rules.length, 1, string.concat(id, ": one rule"));
        assertEq(rules[0], rule, id);
    }

    /// The fold's known answer on the same rows: what the verifier hands over sums to each broken line under its own weight.
    function test_aud2PoolTax_negativesFold() public {
        string memory j = vm.readFile(string.concat(DIR, NEGATIVE));
        uint256 n = _count(j, ".rows");
        uint256 folds;
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".rows", i, "");
            if (!vm.keyExistsJson(j, string.concat(at, ".of")) || !j.readBool(string.concat(at, ".isolated"))) {
                continue;
            }
            Row memory r = this.load(NEGATIVE, i);
            (bool reached,, IZetherTaxInnerProductVerifier.TaxFold memory f) = _fold(r);
            if (!reached) continue;
            _relation(r);
            bytes memory sum = G1Bls12381.msm(bytes.concat(tip.foldGenerators((_ext(f) - 3) / 2), f.points), f.scalars);
            string memory id = j.readString(string.concat(at, ".id"));
            assertEq(sum, _weighted(f.rho), string.concat(id, ": the fold holds each line under its weight"));
            ++folds;
        }
        assertEq(folds, 13, "rows of a line");
    }

    /// A point outside the group in the place of `cA2_0`, which no refusal by the bytes names: the one MSM reverts.
    function test_aud2PoolTax_pointsOutsideTheGroup() public {
        Row memory r = this.load(TRANSCRIPT, 3);
        for (uint256 y = 1; y < 3; ++y) {
            r.c.net.cA2 = _g1(_outside(y));
            assertTrue(_reaches(r), "no refusal before");
            vm.expectRevert(G1Bls12381.BadPoint.selector);
            this.verify(tip, r);
        }
    }

    /// A line's name without its leg.
    function _cut2(bytes memory a) internal pure returns (bytes memory b) {
        b = new bytes(2);
        (b[0], b[1]) = (a[0], a[1]);
    }

    // ------------------------------------------------------------------ the built refusals, bounds, gas

    /// The refusals the file has no row for: `O` in each other point the link needs, a copy missing with the state's auditor, two
    /// equal keys, one `cA` or `dA` on two legs, a word out of its range, a fee leg's part without one, `z + r`. Each is refused
    /// before the fold; the same place holding another point reaches it, so the refusal is the rule's.
    function test_aud2PoolTax_builtRefusals() public view {
        IZetherToken.G1 memory o;
        IZetherToken.G1 memory other = _g1(G1Bls12381.mulBase(7));
        for (uint256 i = 2; i < 4; ++i) {
            Row memory r = this.load(TRANSCRIPT, i); // three legs, without the state's copies and with them
            bool aud = i == 3;
            IZetherToken.G1[19] memory p = [
                r.c.cCpW,
                r.c.dW,
                r.z.a1,
                r.z.a5,
                r.c.net.v,
                r.c.net.c,
                r.z.net.a2,
                r.z.net.a6,
                r.c.relayFee.v,
                r.c.relayFee.c,
                r.z.relayFee.a2,
                r.z.relayFee.a6,
                r.s.yPayee,
                r.c.net.cA,
                r.z.net.a4,
                r.c.tax.dA,
                r.z.tax.a3,
                r.c.relayFee.cA,
                r.z.relayFee.a4
            ];
            for (uint256 k; k < p.length; ++k) {
                if (!aud && k > 12) break; // there they are `O`, and the file's Presence rows
                bytes memory was = abi.encode(p[k]);
                _set(p[k], o);
                assertFalse(_reaches(r), vm.toString(k));
                _set(p[k], other);
                assertTrue(_reaches(r), "another point");
                _set(p[k], _g1(was));
            }
            _twice(r, r.s.yTax, r.s.yFee, "two keys");
            _secondKey(r);
            if (aud) {
                _twice(r, r.c.net.cA, r.c.relayFee.cA, "one cA");
                _twice(r, r.c.tax.dA, r.c.relayFee.dA, "one dA");
            }
            _wordsAndScalars(r);
        }
        Row memory t = this.load(TRANSCRIPT, 1); // two legs
        t.z.relayFee.zG = 1;
        assertFalse(_reaches(t), "a fee leg's response without one");
        t.z.relayFee.zG = 0;
        t.s.yFee = other;
        assertFalse(_reaches(t), "a fee key without a fee leg");
        t.s.yFee = o;
        t.s.feeFloor = 1;
        assertFalse(_reaches(t), "a fee word without a fee leg");
        t.s.feeFloor = 0;
        assertTrue(_reaches(t), "as it was");
    }

    /// `Y_c` is its word's key and a point other than `O`.
    function _secondKey(Row memory r) internal view {
        (IZetherToken.G1 memory y, bytes32 ua) = (r.yC, r.ua);
        r.ua ^= bytes32(uint256(1));
        assertFalse(_reaches(r), "another UA than Y_c's");
        r.yC = IZetherToken.G1(0, 0, 0, 0);
        r.ua = ZetherTypes.UA.unwrap(ZetherTypes.toUA(abi.encode(r.yC)));
        assertFalse(_reaches(r), "Y_c is O");
        r.yC = _g1(G1Bls12381.mulBase(7));
        r.ua = ZetherTypes.UA.unwrap(ZetherTypes.toUA(abi.encode(r.yC)));
        assertTrue(_reaches(r), "another key under its own UA");
        (r.yC, r.ua) = (y, ua);
    }

    function _wordsAndScalars(Row memory r) internal view {
        assertTrue(_reaches(r), "the control");
        r.z.zS += R;
        assertFalse(_reaches(r), "zS + r");
        r.z.zS -= R;
        r.z.relayFee.zG += R;
        assertFalse(_reaches(r), "zG + r");
        r.z.relayFee.zG -= R;
        r.z.zR1 += R;
        assertFalse(_reaches(r), "zR1 + r");
        r.z.zR1 -= R;
        uint256 was = r.s.minAmt;
        r.s.minAmt = 1 << 64;
        assertFalse(_reaches(r), "minAmt");
        r.s.minAmt = was;
        r.ranges = bytes.concat(r.ranges, hex"00");
        assertFalse(_reaches(r), "a byte more");
        r.ranges = _cut(r.ranges, 0, r.ranges.length - 1 - 32);
        assertFalse(_reaches(r), "a word less");
    }

    /// The words' part of the check is the built verifier's: on the words of every payment of `tax_proofs.json`, the 128-bit lists
    /// among them, both reach the fold with the same generators and the same list.
    function test_aud2PoolTax_rangeListIsTheBuiltVerifiers() public {
        ZetherPoolTaxVerifier twin = new ZetherPoolTaxVerifier(tip);
        vm.etch(address(tip), address(probe).code); // the built verifier's constructor takes no probe
        string memory j = vm.readFile(string.concat(DIR, "tax_proofs.json"));
        uint256 n = _count(j, ".rows");
        assertEq(n, 24, "the built file's rows");
        uint256 wide;
        for (uint256 i; i < n; ++i) {
            string memory w = _k(".rows", i, ".args");
            Row memory r = this.load(TRANSCRIPT, _w(j, w, ".feePayee") != 0 ? 3 : 1); // with the state's copies
            r.s.taxRateLo = _u(j, w, ".taxRateLo");
            r.s.taxFloor = _u(j, w, ".taxFloor");
            r.s.taxRateHi = _u(j, w, ".taxRateHi");
            r.s.taxCap = _u(j, w, ".taxCap");
            r.s.minAmt = _u(j, w, ".minAmt");
            r.s.feeRateLo = _u(j, w, ".feeRateLo");
            r.s.feeFloor = _u(j, w, ".feeFloor");
            r.ranges = _b(j, _k(".rows", i, ""), ".rangeProofs"); // their length is the list's; the probe reads no more
            (bool reached,, IZetherTaxInnerProductVerifier.TaxFold memory f) = _fold(r);
            assertTrue(reached, "a fold");
            IZetherTaxInnerProductVerifier.TaxFold memory g = _builtFold(twin, r);
            assertEq(_ext(f), _ext(g), "the generators");
            assertEq(abi.encode(f.ranges), abi.encode(g.ranges), "the list");
            if (_ext(f) == 259) ++wide;
        }
        assertGt(wide, 0, "a 128-bit list among them");
        assertLt(wide, n, "and one without");
    }

    /// The built verifier's fold of the same payment without the second auditor.
    function _builtFold(ZetherPoolTaxVerifier twin, Row memory r)
        internal
        view
        returns (IZetherTaxInnerProductVerifier.TaxFold memory f)
    {
        S.ZetherPoolTaxCreditLegSecondAuditor memory n = r.c.net;
        T.ZetherPoolTaxCredit memory c = T.ZetherPoolTaxCredit(
            r.c.dW, r.c.cCpW, T.ZetherPoolTaxCreditLeg(n.c, n.cA, n.dA, n.v), r.c.tax, r.c.relayFee
        );
        T.ZetherPoolTaxSigma memory z =
            T.ZetherPoolTaxSigma(r.z.a1, r.z.a5, r.z.net, r.z.tax, r.z.relayFee, r.z.zS, r.z.zR0, r.z.zR1, r.z.pok);
        try twin.verifyTaxLink(r.s, c, z, r.ranges) returns (bool) {
            revert("no fold");
        } catch (bytes memory e) {
            assertEq(bytes4(e), TaxSigmaProbe.Folded.selector, "not a fold");
            (, f,) = abi.decode(_args(e), (bytes32, IZetherTaxInnerProductVerifier.TaxFold, uint256));
        }
    }

    /// `b` made equal to `a`, refused; then as it was.
    function _twice(Row memory r, IZetherToken.G1 memory a, IZetherToken.G1 memory b, string memory what)
        internal
        view
    {
        bytes memory was = abi.encode(b);
        _set(b, a);
        assertFalse(_reaches(r), what);
        _set(b, _g1(was));
        assertTrue(_reaches(r), "as it was");
    }

    function _reaches(Row memory r) internal view returns (bool ok) {
        (ok,,) = _fold(r);
    }

    function _set(IZetherToken.G1 memory p, IZetherToken.G1 memory q) internal pure {
        (p.x0, p.x1, p.y0, p.y1) = (q.x0, q.x1, q.y0, q.y1);
    }

    /// The link and its range proofs alone, per form.
    function test_aud2PoolTax_gas() public {
        string memory j = vm.readFile(string.concat(DIR, PROOFS));
        for (uint256 i; i < 5; ++i) {
            Row memory r = this.load(PROOFS, i);
            vm.cool(address(tip));
            uint256 g = gasleft();
            bool ok = V.verifyTaxLink(tip, r.s, r.yC, r.ua, r.c, r.z, r.ranges);
            g -= gasleft();
            assertTrue(ok);
            emit log_named_uint(j.readString(_k(".rows", i, ".id")), g);
        }
    }
}
