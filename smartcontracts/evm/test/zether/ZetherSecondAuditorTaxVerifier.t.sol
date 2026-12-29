// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {IZetherTaxVerifier, ZetherTaxVerifierBls12381} from "../../src/zether/ZetherTaxVerifier.sol";
import {ZetherSecondAuditorVerifier} from "../../src/zether/ZetherSecondAuditorVerifier.sol";
import {ZetherTaxRanges} from "../../src/zether/ZetherTaxRanges.sol";
import {ZetherTranscript as T} from "../../src/zether/ZetherTranscript.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";
import {Aud2Vectors} from "./helpers/Aud2Vectors.sol";
import {TaxSigmaProbe} from "./helpers/TaxSigmaProbe.sol";

/// @notice The library called as a token calls it, and the range list it uses.
contract Aud2TaxCaller {
    function verify(IZetherTaxInnerProductVerifier ip, bytes calldata st, bytes calldata pr)
        external
        view
        returns (bool)
    {
        return ZetherSecondAuditorVerifier.verifyTransferTax(ip, st, pr);
    }

    function verifyTransfer(IZetherInnerProductVerifier ip, bytes calldata st, bytes calldata pr)
        external
        view
        returns (bool)
    {
        return ZetherSecondAuditorVerifier.verifyTransfer(ip, st, pr);
    }

    function list(ZetherTaxRanges.Words memory w, uint256[4] memory v, bool balance)
        external
        pure
        returns (bool wide, IZetherTaxInnerProductVerifier.Range[] memory)
    {
        return (ZetherTaxRanges.wide(w), ZetherTaxRanges.list(w, v, balance));
    }
}

/// @notice The built rule, which the library's list is held to.
contract BuiltRanges is ZetherTaxVerifierBls12381 {
    constructor(IZetherTaxInnerProductVerifier ip) ZetherTaxVerifierBls12381(ip) {}

    function list(ZetherTaxRanges.Words memory v, uint256 a)
        external
        pure
        returns (bool, IZetherTaxInnerProductVerifier.Range[] memory)
    {
        Words memory w = Words(0, v.rateLo, v.floor, v.rateHi, v.cap, v.minAmt, v.feeRateLo, v.feeFloor, v.feeLeg);
        return (_wide(w), _ranges(w, a));
    }
}

/// @notice `Z_TX_TAX2` (spec 2026-12-27-second-auditor SAU-0011, SAU-0012; SAU-0080 rows 2, 3, 17) against the Rust reference
///         verifier's vectors: every row of `aud2_tax.json` and `aud2_tax_negative.json`, each negative refused by its own rule
///         (`ZetherSecondAuditorVerifier.t.sol`'s way). UNAUDITED code.
contract ZetherSecondAuditorTaxVerifierTest is Aud2Vectors {
    using stdJson for string;

    string constant POS = "../vectors/zether/aud2_tax.json";
    string constant NEG = "../vectors/zether/aud2_tax_negative.json";
    uint256 constant PTS = 928; // the statement's first point

    IZetherTaxInnerProductVerifier tip;
    IZetherTaxInnerProductVerifier probe;
    BuiltRanges built;
    Aud2TaxCaller caller;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        probe = IZetherTaxInnerProductVerifier(address(new TaxSigmaProbe(tip.generatorStore())));
        built = new BuiltRanges(tip);
        caller = new Aud2TaxCaller();
    }

    // ------------------------------------------------------------------ the relation, apart from the verifier

    function _m(bytes memory st) internal pure returns (uint256) {
        return _word(st, 512 + 64) != 0 ? 3 : 2;
    }

    /// Point `k` of leg `j`: Y C_out C_aud D_aud, C_aud2 on leg 0.
    function _lp(bytes memory st, uint256 j, uint256 k) internal pure returns (bytes memory) {
        return _cut(st, PTS + ((j == 0 ? 7 : 8 + 4 * j) + k) * P, P);
    }

    function _sp(bytes memory st, uint256 i) internal pure returns (bytes memory) {
        return _cut(st, PTS + i * P, P);
    }

    /// The index of leg `j`'s first proof point.
    function _pl(uint256 j) internal pure returns (uint256) {
        return j == 0 ? 6 : 7 + 5 * j;
    }

    function _z(bytes memory pr, uint256 m, uint256 i) internal pure returns (uint256) {
        return _word(pr, _pl(m) * P + 32 * i);
    }

    function _lines(bytes memory st, bytes memory pr) internal {
        delete names;
        delete left;
        uint256 m = _m(st);
        bytes32 s = T.absorb(T.absorb(T.init(), "statement", st), "sigma.commit", _cut(pr, 0, _pl(m) * P));
        (, uint256 c) = T.challenge(s, "sigma.c", R);
        bytes memory g = G1Bls12381.generator();
        bytes memory o = new bytes(P);
        _line("E1", [g, o], [_z(pr, m, 0), 0], _sp(st, 0), c, _pp(pr, 1));
        _line("E2", [g, o], [_z(pr, m, 1), 0], _sp(st, 5), c, _pp(pr, 2));
        uint256 sum;
        for (uint256 j; j < m; ++j) {
            sum = addmod(sum, _z(pr, m, 4 + 3 * j), R);
            _legLines(st, pr, j, c);
        }
        _line("E4", [g, _sp(st, 0)], [sum, _z(pr, m, 1)], _sp(st, 6), c, _pp(pr, 3));
        _balanceLines(st, pr, c);
    }

    function _balanceLines(bytes memory st, bytes memory pr, uint256 c) internal {
        uint256 m = _m(st);
        bytes memory g = G1Bls12381.generator();
        uint256 zb = addmod(_z(pr, m, 2), mulmod(c, _word(st, 288), R), R);
        bytes memory d = G1Bls12381.sub(_sp(st, 4), _sp(st, 5));
        _line("E5", [g, d], [zb, _z(pr, m, 0)], G1Bls12381.sub(_sp(st, 3), _sp(st, 6)), c, _pp(pr, 4));
        _line("E8", [g, _hb()], [_z(pr, m, 2), _z(pr, m, 3)], _pp(pr, 0), c, _pp(pr, 5));
    }

    function _legLines(bytes memory st, bytes memory pr, uint256 j, uint256 c) internal {
        (uint256 m, uint256 a) = (_m(st), _pl(j));
        bytes memory g = G1Bls12381.generator();
        uint256 zv = _z(pr, m, 4 + 3 * j);
        _line(_leg("E3", j), [g, _lp(st, j, 0)], [zv, _z(pr, m, 1)], _lp(st, j, 1), c, _pp(pr, a + 1));
        _copyLines(st, pr, j, c);
        _line(_leg("E7", j), [g, _hb()], [zv, _z(pr, m, 5 + 3 * j)], _pp(pr, a), c, _pp(pr, a + (j == 0 ? 5 : 4)));
    }

    function _copyLines(bytes memory st, bytes memory pr, uint256 j, uint256 c) internal {
        bytes memory g = G1Bls12381.generator();
        uint256[2] memory z = [_z(pr, _m(st), 4 + 3 * j), _z(pr, _m(st), 6 + 3 * j)];
        uint256 a = _pl(j);
        bool aud = !_isO(_sp(st, 1));
        if (aud) _line(_leg("E6", j), [g, _sp(st, 1)], z, _lp(st, j, 2), c, _pp(pr, a + 2));
        if (aud || j == 0) _line(_leg("E6'", j), [g, new bytes(P)], [z[1], 0], _lp(st, j, 3), c, _pp(pr, a + 3));
        if (j == 0) _line("E6''_0", [g, _sp(st, 2)], z, _lp(st, 0, 4), c, _pp(pr, a + 4));
    }

    /// The rules the bytes break apart from the lines and the range proofs, by the file's names, into `rules`.
    function _refusals(bytes memory st, bytes memory pr) internal {
        delete rules;
        string memory j = vm.readFile(POS);
        _rule(_word(st, 0) != uint256(j.readBytes32(".opTag.tag")), "opTag");
        _rule(_word(st, 32) != uint256(j.readBytes32(".proofSystemIdTaxAud2")), "proofSystemId");
        _rule(st.length != PTS + (8 + 4 * _m(st)) * P, "length");
        _rule(_word(st, 288) >> 64 != 0, "fee");
        string[7] memory word = ["taxRateLo", "taxFloor", "taxRateHi", "taxCap", "minAmt", "feeRateLo", "feeFloor"];
        for (uint256 i; i < 7; ++i) {
            bool rate = i == 0 || i == 2 || i == 5;
            _rule(_word(st, 608 + 32 * i) > (rate ? 1_000_000 : type(uint64).max), word[i]);
        }
        _rule(_m(st) == 2 && (_word(st, 768) != 0 || _word(st, 800) != 0), "feeWords");
        _rule(_word(st, 896) == 0 || _word(st, 896) > 16, "taxClass");
        _keyRules(st);
        _copyRules(st, pr);
    }

    function _keyRules(bytes memory st) internal {
        uint256 m = _m(st);
        bytes memory yc = _sp(st, 2);
        bytes[] memory key = new bytes[](m + 1);
        key[0] = _sp(st, 0);
        bool second = _isO(yc) || _eq(yc, _sp(st, 1));
        for (uint256 i; i <= m; ++i) {
            if (i != 0) key[i] = _lp(st, i - 1, 0);
            _rule(_isO(key[i]), "keyZero");
            second = second || _eq(yc, key[i]);
            for (uint256 k; k < i; ++k) {
                _rule(_eq(key[i], key[k]), "equalKeys");
            }
        }
        _rule(second, "secondKey");
        _rule(_isO(_sp(st, 5)), "dOutZero");
    }

    function _copyRules(bytes memory st, bytes memory pr) internal {
        bool aud = !_isO(_sp(st, 1));
        _rule(_isO(_lp(st, 0, 4)), "secondCopyZero");
        for (uint256 j; j < _m(st); ++j) {
            bool copy = aud || j == 0;
            _rule(copy && _isO(_lp(st, j, 3)), "dAudZero");
            _rule(!aud && !_isO(_lp(st, j, 2)), "copyWithoutAuditor");
            _rule(!copy && !_isO(_lp(st, j, 3)), "copyWithoutAuditor");
            _rule(!aud && !_isO(_pp(pr, _pl(j) + 2)), "proofWithoutAuditor");
            _rule(!copy && !_isO(_pp(pr, _pl(j) + 3)), "proofWithoutAuditor");
            _rule(!copy && _z(pr, _m(st), 6 + 3 * j) != 0, "proofWithoutAuditor");
            for (uint256 k; aud && k < j; ++k) {
                _rule(_eq(_lp(st, j, 2), _lp(st, k, 2)) || _eq(_lp(st, j, 3), _lp(st, k, 3)), "sharedCopy");
            }
        }
    }

    // ------------------------------------------------------------------ the verifier's fold

    function _fold(bytes memory st, bytes memory pr)
        internal
        view
        returns (bool reached, bytes32 s, IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 rangeBytes)
    {
        try caller.verify(probe, st, pr) returns (bool ok) {
            assertFalse(ok, "accepted without a fold");
        } catch (bytes memory e) {
            assertEq(bytes4(e), TaxSigmaProbe.Folded.selector, "not a fold");
            (s, f, rangeBytes) = abi.decode(_args(e), (bytes32, IZetherTaxInnerProductVerifier.TaxFold, uint256));
            reached = true;
        }
    }

    /// The generators before the caller's points.
    function _ext(IZetherTaxInnerProductVerifier.TaxFold memory f) internal pure returns (uint256) {
        return f.scalars.length - f.points.length / P;
    }

    function _sum(IZetherTaxInnerProductVerifier.TaxFold memory f) internal view returns (bytes memory) {
        return G1Bls12381.msm(bytes.concat(tip.foldGenerators((_ext(f) - 3) / 2), f.points), f.scalars);
    }

    /// The commitment of range `g` as a point.
    function _commitment(IZetherTaxInnerProductVerifier.TaxFold memory f, IZetherTaxInnerProductVerifier.Range memory g)
        internal
        view
        returns (bytes memory)
    {
        bytes memory pts;
        for (uint256 i; i < g.slots.length; ++i) {
            pts = bytes.concat(
                pts, g.slots[i] == 0 ? G1Bls12381.generator() : _cut(f.points, (g.slots[i] - _ext(f)) * P, P)
            );
        }
        return G1Bls12381.msm(pts, g.coeffs);
    }

    /// The rows (1 to 7, ZTX-0013) of the range proofs that fail, each verified alone on the running transcript.
    function _brokenRanges(bytes memory st, bytes memory pr) internal view returns (uint256 row, uint256 n) {
        (, bytes32 s, IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 len) = _fold(st, pr);
        uint256 at = pr.length - len;
        for (uint256 i; i < f.ranges.length; ++i) {
            bool ok;
            uint256 size = f.ranges[i].width == 64 ? 2208 : 2464;
            (ok, s) = _rangeHolds(f, i, s, _cut(pr, at, size));
            if (!ok) (row, n) = (_rows(st)[i], n + 1);
            at += size;
        }
        assertEq(at, pr.length, "every range proof");
    }

    function _rangeHolds(IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 i, bytes32 s, bytes memory proof)
        internal
        view
        returns (bool, bytes32)
    {
        return tip.verifyRange(s, f.ranges[i].width, _commitment(f, f.ranges[i]), proof);
    }

    /// The rows present, in order.
    function _rows(bytes memory st) internal pure returns (uint8[7] memory r) {
        bool fee = _m(st) == 3;
        bool[7] memory on = [
            true,
            true,
            fee,
            true,
            _word(st, 608) != 0,
            !(_word(st, 672) == 1_000_000 && _word(st, 704) == type(uint64).max),
            fee && _word(st, 768) != 0
        ];
        uint256 n;
        for (uint8 i; i < 7; ++i) {
            if (on[i]) r[n++] = i + 1;
        }
    }

    // ------------------------------------------------------------------ the positives

    /// Every row of `aud2_tax.json` verifies; its last byte changed, refused; no other form's verifier takes it.
    function test_aud2Tax_everyRowVerifies() public view {
        string memory j = vm.readFile(POS);
        uint256 n = _count(j, ".rows");
        assertEq(n, 6, "6 rows");
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(".rows", i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            assertTrue(caller.verify(tip, st, pr), id);
            assertFalse(built.verifyTransferTax(st, pr), string.concat(id, ": the built verifier"));
            assertFalse(caller.verifyTransfer(ip, st, pr), string.concat(id, ": the other form's entry"));
            pr[pr.length - 1] ^= 0x01;
            assertFalse(caller.verify(tip, st, pr), string.concat(id, ": a changed byte"));
        }
    }

    /// The id and op tag of the file; a built taxed proof and a proof of `Z_TX2` are refused.
    function test_aud2Tax_idsAndTags() public view {
        string memory j = vm.readFile(POS);
        assertEq(j.readBytes32(".proofSystemIdTaxAud2"), keccak256(bytes(j.readString(".proofSystemIdLabel"))), "id");
        assertEq(j.readBytes32(".opTag.tag"), keccak256(bytes(j.readString(".opTag.label"))), "op tag");
        (bytes memory st, bytes memory pr) = _pair(vm.readFile("../vectors/zether/tax_proofs.json"), ".rows[0]");
        assertTrue(built.verifyTransferTax(st, pr), "the control");
        assertFalse(caller.verify(tip, st, pr), "a built taxed proof");
        (st, pr) = _pair(vm.readFile("../vectors/zether/aud2_transfer.json"), ".rows[0]");
        assertTrue(caller.verifyTransfer(ip, st, pr), "the control");
        assertFalse(caller.verify(tip, st, pr), "a proof of Z_TX2");
    }

    /// The verifier's fold is the file's (`ZetherSecondAuditorVerifier.t.sol`'s `test_aud2_foldWeights`).
    function test_aud2Tax_foldWeights() public view {
        string memory j = vm.readFile(POS);
        for (uint256 i; i < 6; ++i) {
            _foldOf(j, _k(".rows", i, ""));
        }
    }

    function _foldOf(string memory j, string memory at) internal view {
        (bytes memory st, bytes memory pr) = _pair(j, at);
        (bool reached, bytes32 s, IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 len) = _fold(st, pr);
        assertTrue(reached, "a fold");
        assertEq(s, j.readBytes32(string.concat(at, ".challenges[0].state")), "the state");
        assertEq(f.rho, j.readUint(string.concat(at, ".foldRho")), "rho");
        uint256 m = _m(st);
        assertEq(len, pr.length - _pl(m) * P - (4 + 3 * m) * 32, "the range proofs");
        assertEq(f.points, bytes.concat(_cut(pr, 0, _pl(m) * P), _cut(st, PTS, st.length - PTS)), "every point");
        uint256 lines = _weights(j, string.concat(at, ".foldWeights"), f, m);
        assertEq(lines, _isO(_sp(st, 1)) ? 7 + 2 * m : 6 + 4 * m, "the lines present");
    }

    function _weights(string memory j, string memory at, IZetherTaxInnerProductVerifier.TaxFold memory f, uint256 m)
        internal
        view
        returns (uint256 lines)
    {
        lines = _count(j, at);
        uint256 w = 1;
        for (uint256 e; e < lines; ++e) {
            string memory line = j.readString(_k(at, e, ".line"));
            assertEq(j.readUint(_k(at, e, ".weight")), w, "consecutive powers");
            assertEq(f.scalars[_ext(f) + _commitmentOf(line, m)], R - w, line);
            w = mulmod(w, f.rho, R);
        }
        assertEq(f.weight, w, "the range proofs go on");
    }

    function _commitmentOf(string memory line, uint256 m) internal pure returns (uint256) {
        string[6] memory whole = ["", "E1", "E2", "E4", "E5", "E8"];
        for (uint256 i = 1; i < 6; ++i) {
            if (_same(line, whole[i])) return i;
        }
        string[6] memory leg = ["", "E3", "E6", "E6'", "E6''", "E7"];
        for (uint256 j; j < m; ++j) {
            for (uint256 i = 1; i < 6; ++i) {
                if (_same(line, _leg(leg[i], j))) return _pl(j) + (i == 5 && j != 0 ? 4 : i);
            }
        }
        revert("no such line");
    }

    /// The statement is the file's fields in SAU-0012's order.
    function test_aud2Tax_statementOrder() public view {
        string memory j = vm.readFile(POS);
        string[7] memory whole = ["yFrom", "yAuditor", "ySecondAuditor", "accC", "accD", "dOut", "cDeb"];
        string[5] memory leg = ["yTo", "cOut", "cAud", "dAud", "cAud2"];
        for (uint256 i; i < 6; ++i) {
            string memory at = _k(".rows", i, ".");
            bytes memory st = j.readBytes(string.concat(at, "statement"));
            assertEq(_word(st, 896), j.readUint(string.concat(at, "taxClass")), "taxClass");
            assertEq(_m(st), j.readBool(string.concat(at, "feeLeg")) ? 3 : 2, "M");
            assertEq(!_isO(_sp(st, 1)), j.readBool(string.concat(at, "auditorOn")), "auditorOn");
            for (uint256 f; f < 7; ++f) {
                assertEq(_sp(st, f), j.readBytes(string.concat(at, whole[f])), whole[f]);
            }
            for (uint256 l; l < _m(st); ++l) {
                for (uint256 f; f < 5; ++f) {
                    bytes memory want = j.readBytes(string.concat(_k(string.concat(at, "legs"), l, "."), leg[f]));
                    assertEq(f == 4 && l != 0 ? new bytes(P) : _lp(st, l, f), want, leg[f]);
                }
            }
        }
    }

    // ------------------------------------------------------------------ the negatives

    function test_aud2Tax_negatives_second() public {
        assertEq(_section("second"), 21);
    }

    function test_aud2Tax_negatives_shape() public {
        assertEq(_section("shape"), 26);
    }

    function test_aud2Tax_negatives_sigma() public {
        assertEq(_section("sigma"), 13);
    }

    function test_aud2Tax_negatives_words() public {
        assertEq(_section("decoder"), 12);
        assertEq(_section("domain"), 3);
        assertEq(_section("equalKeys"), 6);
    }

    function test_aud2Tax_negatives_ranges() public {
        assertEq(_section("rule"), 7);
        assertEq(_section("shift"), 3);
        assertEq(_section("wrap"), 3);
    }

    /// Each row of a section refused by its own rule, each control accepted and breaking nothing.
    function _section(string memory name) internal returns (uint256 n) {
        string memory j = vm.readFile(NEG);
        string memory at = string.concat(".", name, ".controls");
        n = _count(j, at);
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(at, i, ""));
            assertTrue(caller.verify(tip, st, pr), "a control");
            _refusals(st, pr);
            _lines(st, pr);
            (, uint256 broken) = _brokenRanges(st, pr);
            assertEq(rules.length + _broken().length + broken, 0, "a control breaks nothing");
        }
        at = string.concat(".", name, ".rows");
        n = _count(j, at);
        for (uint256 i; i < n; ++i) {
            _negative(j, _k(at, i, ""));
        }
    }

    function _negative(string memory j, string memory at) internal {
        string memory id = j.readString(string.concat(at, ".id"));
        string memory check = j.readString(string.concat(at, ".check"));
        assertTrue(j.readBool(string.concat(at, ".isolated")), id);
        (bytes memory st, bytes memory pr) = _pair(j, string.concat(at, ".bad"));
        assertFalse(caller.verify(tip, st, pr), string.concat(id, ": ACCEPTED"));
        (bool reached,,,) = _fold(st, pr);
        _refusals(st, pr);
        _lines(st, pr);
        uint256[] memory b = _broken();
        if (!reached) {
            assertGt(rules.length, 0, string.concat(id, ": refused without a rule"));
            for (uint256 i; i < rules.length; ++i) {
                assertEq(rules[i], check, string.concat(id, ": its rule alone"));
            }
            assertEq(b.length, 0, string.concat(id, ": every line holds"));
            return;
        }
        assertEq(rules.length, 0, string.concat(id, ": breaks no rule of the bytes"));
        (uint256 row, uint256 n) = _brokenRanges(st, pr);
        if (_starts(check, "range ") || _starts(check, "shift ")) {
            assertEq(b.length, 0, string.concat(id, ": every line holds"));
            assertEq(n, 1, string.concat(id, ": one range proof"));
            assertEq(vm.toString(row), string(_tail(bytes(check), 6)), id);
            return;
        }
        assertEq(n, 0, string.concat(id, ": every range proof holds"));
        if (_same(check, "secondWeight")) {
            assertEq(b.length, 2, id);
            assertEq(string.concat(names[b[0]], names[b[1]]), "E6'_0E6''_0", id);
            assertEq(G1Bls12381.add(left[b[0]], left[b[1]]), new bytes(P), string.concat(id, ": they cancel"));
            return;
        }
        assertEq(b.length, 1, string.concat(id, ": one line"));
        assertEq(names[b[0]], _lineOf(check, id), id);
    }

    /// The fold's known answer on the same rows: what the verifier hands over sums to each broken line under its own weight.
    function test_aud2Tax_negativesFold() public {
        string memory j = vm.readFile(NEG);
        string[5] memory section = ["second", "sigma", "rule", "shift", "wrap"];
        uint256 folds;
        for (uint256 s; s < 5; ++s) {
            string memory at = string.concat(".", section[s], ".rows");
            uint256 n = _count(j, at);
            for (uint256 i; i < n; ++i) {
                (bytes memory st, bytes memory pr) = _pair(j, _k(at, i, ".bad"));
                (bool reached,, IZetherTaxInnerProductVerifier.TaxFold memory f,) = _fold(st, pr);
                if (!reached) continue;
                _lines(st, pr);
                string memory id = j.readString(_k(at, i, ".id"));
                assertEq(_sum(f), _weighted(f.rho), string.concat(id, ": the fold holds each line under its weight"));
                ++folds;
            }
        }
        assertGt(folds, 26, "every row of sigma, rule, shift and wrap, and more of second");
    }

    /// A point outside the group in the place of `C_aud2_0`, which no refusal by the bytes names: the one MSM reverts.
    function test_aud2Tax_pointsOutsideTheGroup() public {
        (bytes memory st, bytes memory pr) = _pair(vm.readFile(POS), ".rows[0]");
        assertEq(_lp(st, 0, 4), vm.readFile(POS).readBytes(".rows[0].legs[0].cAud2"), "C_aud2_0");
        for (uint256 y = 1; y < 3; ++y) {
            bytes memory bad = _put(st, PTS + 11 * P, _outside(y));
            assertEq(_lp(bad, 0, 4), _outside(y), "in its place");
            (bool reached,,,) = _fold(bad, pr);
            assertTrue(reached, "no refusal before");
            vm.expectRevert(G1Bls12381.BadPoint.selector);
            caller.verify(tip, bad, pr);
        }
    }

    /// The line `sigma <Equation>` names, with the leg `id` gives.
    function _lineOf(string memory check, string memory id) internal pure returns (string memory) {
        string memory e = string(_tail(bytes(check), 6));
        if (_same(e, "E6Second")) return "E6''_0";
        bytes memory i = bytes(id);
        string memory name = _same(e, "E6Prime") ? "E6'" : e;
        if (_same(e, id)) return name;
        uint256 at = bytes(e).length; // `<Equation>_<leg>…`
        assertEq(uint8(i[at]), uint8(bytes1("_")), id);
        return string.concat(name, "_", string(abi.encodePacked(i[at + 1])));
    }

    function _starts(string memory a, string memory b) internal pure returns (bool) {
        uint256 n = bytes(b).length;
        return bytes(a).length >= n && _same(string.concat(b, string(_tail(bytes(a), n))), a);
    }

    function _tail(bytes memory a, uint256 at) internal pure returns (bytes memory b) {
        b = new bytes(a.length - at);
        for (uint256 i; i < b.length; ++i) {
            b[i] = a[at + i];
        }
    }

    // ------------------------------------------------------------------ the range list, bounds, gas

    /// The library's list is the built rule's on every block of `tax_ranges.json`, and without the balance row the pool's.
    function test_aud2Tax_rangeListIsTheBuiltRule() public view {
        string memory j = vm.readFile("../vectors/zether/tax_ranges.json");
        uint256 n = _count(j, ".rows");
        assertGt(n, 0);
        uint256[4] memory v = [uint256(1006), 1011, 1016, 1000];
        for (uint256 i; i < n; ++i) {
            ZetherTaxRanges.Words memory w = _words(j, _k(".rows", i, ".words"));
            (bool wide, IZetherTaxInnerProductVerifier.Range[] memory l) = caller.list(w, v, true);
            (bool want, IZetherTaxInnerProductVerifier.Range[] memory r) = built.list(w, 1000);
            assertEq(wide, want, "wide");
            assertEq(abi.encode(l), abi.encode(r), j.readString(_k(".rows", i, ".id")));
            (, l) = caller.list(w, v, false);
            uint256 b = w.feeLeg ? 3 : 2; // the balance row
            assertEq(l.length, r.length - 1);
            for (uint256 k; k < l.length; ++k) {
                assertEq(abi.encode(l[k]), abi.encode(r[k < b ? k : k + 1]), "without the balance row");
            }
        }
    }

    function _words(string memory j, string memory at) internal pure returns (ZetherTaxRanges.Words memory w) {
        w.rateLo = vm.parseUint(j.readString(string.concat(at, ".taxRateLo")));
        w.floor = vm.parseUint(j.readString(string.concat(at, ".taxFloor")));
        w.rateHi = vm.parseUint(j.readString(string.concat(at, ".taxRateHi")));
        w.cap = vm.parseUint(j.readString(string.concat(at, ".taxCap")));
        w.minAmt = vm.parseUint(j.readString(string.concat(at, ".minAmt")));
        w.feeRateLo = vm.parseUint(j.readString(string.concat(at, ".feeRateLo")));
        w.feeFloor = vm.parseUint(j.readString(string.concat(at, ".feeFloor")));
        w.feeLeg = j.readBytes32(string.concat(at, ".feePayee")) != bytes32(0);
    }

    /// A response written as itself plus `r`, a byte short or long, no statement: refused.
    function test_aud2Tax_encodings() public view {
        (bytes memory st, bytes memory pr) = _pair(vm.readFile(POS), ".rows[0]");
        for (uint256 i; i < 10; ++i) {
            uint256 at = _pl(2) * P + 32 * i;
            assertFalse(caller.verify(tip, st, _put(pr, at, abi.encode(_word(pr, at) + R))), "z + r");
        }
        (bool reached,,,) = _fold(st, bytes.concat(pr, hex"00"));
        assertFalse(reached, "a byte more");
        (reached,,,) = _fold(st, _cut(pr, 0, pr.length - 32));
        assertFalse(reached, "a word less");
        assertFalse(caller.verify(tip, "", pr), "no statement");
    }

    /// The verifier alone, per form: `forge test --match-test test_aud2Tax_gas -vv` prints the table.
    function test_aud2Tax_gas() public {
        string memory j = vm.readFile(POS);
        for (uint256 i; i < 6; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            vm.cool(address(tip));
            uint256 g = gasleft();
            bool ok = caller.verify(tip, st, pr);
            g -= gasleft();
            assertTrue(ok);
            console2.log(j.readString(_k(".rows", i, ".id")), g);
        }
    }
}
