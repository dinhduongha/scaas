// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherVerifier, IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381, ZetherTransferVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {ZetherSecondAuditorVerifier} from "../../src/zether/ZetherSecondAuditorVerifier.sol";
import {ZetherFold} from "../../src/zether/ZetherFold.sol";
import {ZetherTranscript as T} from "../../src/zether/ZetherTranscript.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";
import {Aud2Vectors} from "./helpers/Aud2Vectors.sol";

/// @notice In place of the inner-product verifier: answers with the Σ side it was given.
contract SigmaProbe {
    error Folded(bytes32 st, IZetherInnerProductVerifier.SigmaFold sigma, uint256 rangeBytes);

    function verifyFold(bytes32 st, IZetherInnerProductVerifier.SigmaFold calldata sigma, bytes calldata ranges)
        external
        pure
        returns (bool)
    {
        revert Folded(st, sigma, ranges.length);
    }
}

/// @notice The library called as a token calls it.
contract Aud2TransferCaller {
    function verify(IZetherInnerProductVerifier ip, bytes calldata st, bytes calldata pr) external view returns (bool) {
        return ZetherSecondAuditorVerifier.verifyTransfer(ip, st, pr);
    }
}

/// @notice `Z_TX2` (spec 2026-12-27-second-auditor SAU-0010, SAU-0011; SAU-0080 rows 2, 3, 17) against the Rust reference
///         verifier's vectors: every row of `aud2_transfer.json` and `aud2_transfer_negative.json`. A negative is refused by its
///         own rule: the lines and the statement's rules are worked out here apart from the verifier, and the row breaks exactly
///         the one it names. UNAUDITED code.
contract ZetherSecondAuditorVerifierTest is Aud2Vectors {
    using stdJson for string;

    string constant POS = "../vectors/zether/aud2_transfer.json";
    string constant NEG = "../vectors/zether/aud2_transfer_negative.json";
    uint256 constant PTS = 544; // the statement's first point
    uint256 constant LEGS = PTS + 7 * P + 32;

    IZetherInnerProductVerifier probe;
    Aud2TransferCaller caller;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        probe = IZetherInnerProductVerifier(address(new SigmaProbe()));
        caller = new Aud2TransferCaller();
    }

    // ------------------------------------------------------------------ the relation, apart from the verifier

    function _sp(bytes memory st, uint256 i) internal pure returns (bytes memory) {
        return _cut(st, PTS + i * P, P);
    }

    /// Point `k` of leg `j`: Y_t C_out C_aud D_aud C_aud2.
    function _lp(bytes memory st, uint256 j, uint256 k) internal pure returns (bytes memory) {
        return _cut(st, LEGS + (5 * j + k) * P, P);
    }

    function _m(bytes memory st) internal pure returns (uint256) {
        return _word(st, LEGS - 32);
    }

    function _z(bytes memory pr, uint256 m, uint256 i) internal pure returns (uint256) {
        return _word(pr, (6 + 6 * m) * P + 32 * i);
    }

    function _challenge(bytes memory st, bytes memory pr) internal pure returns (bytes32 s, uint256 c) {
        s = T.absorb(T.init(), "statement", st);
        s = T.absorb(s, "sigma.commit", _cut(pr, 0, (6 + 6 * _m(st)) * P));
        return T.challenge(s, "sigma.c", R);
    }

    /// Every line of SAU-0010 in its order, into `names` and `left`.
    function _lines(bytes memory st, bytes memory pr) internal {
        delete names;
        delete left;
        (, uint256 c) = _challenge(st, pr);
        uint256 m = _m(st);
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
        // E5  [z_b + c·fee]G + [z_x](D_acc − D_out) − [c](C_acc − C_deb) − A_bal
        uint256 zb = addmod(_z(pr, m, 2), mulmod(c, _word(st, 288), R), R);
        _line(
            "E5",
            [g, G1Bls12381.sub(_sp(st, 4), _sp(st, 5))],
            [zb, _z(pr, m, 0)],
            G1Bls12381.sub(_sp(st, 3), _sp(st, 6)),
            c,
            _pp(pr, 4)
        );
        _line("E8", [g, _hb()], [_z(pr, m, 2), _z(pr, m, 3)], _pp(pr, 0), c, _pp(pr, 5));
    }

    function _legLines(bytes memory st, bytes memory pr, uint256 j, uint256 c) internal {
        uint256 m = _m(st);
        bytes memory g = G1Bls12381.generator();
        (uint256 zv, uint256 zt) = (_z(pr, m, 4 + 3 * j), _z(pr, m, 6 + 3 * j));
        uint256 a = 6 + 6 * j;
        _line(_leg("E3", j), [g, _lp(st, j, 0)], [zv, _z(pr, m, 1)], _lp(st, j, 1), c, _pp(pr, a + 1));
        if (!_isO(_sp(st, 1))) {
            _line(_leg("E6", j), [g, _sp(st, 1)], [zv, zt], _lp(st, j, 2), c, _pp(pr, a + 2));
        }
        _line(_leg("E6'", j), [g, new bytes(P)], [zt, 0], _lp(st, j, 3), c, _pp(pr, a + 3));
        _line(_leg("E6''", j), [g, _sp(st, 2)], [zv, zt], _lp(st, j, 4), c, _pp(pr, a + 4));
        _line(_leg("E7", j), [g, _hb()], [zv, _z(pr, m, 5 + 3 * j)], _pp(pr, a), c, _pp(pr, a + 5));
    }

    /// The rules of SAU-0011 (and the built form's) the statement breaks, by the reference verifier's names, into `rules`.
    function _refusals(bytes memory st) internal {
        delete rules;
        uint256 m = _m(st);
        bool aud = !_isO(_sp(st, 1));
        bytes memory yc = _sp(st, 2);
        bool party = _eq(yc, _sp(st, 0));
        bool auditorParty = aud && _eq(_sp(st, 1), _sp(st, 0));
        for (uint256 j; j < m; ++j) {
            party = party || _eq(yc, _lp(st, j, 0));
            auditorParty = auditorParty || (aud && _eq(_sp(st, 1), _lp(st, j, 0)));
            _rule(_isO(_lp(st, j, 0)) || _eq(_lp(st, j, 0), _sp(st, 0)), "Y_to = O or Y_from");
            _rule(!aud && !_isO(_lp(st, j, 2)), "auditor off but C_aud or D_aud != O");
            _rule(_isO(_lp(st, j, 3)), "D_aud = O");
            _rule(_isO(_lp(st, j, 4)), "C_aud2 = O");
            for (uint256 k; k < j; ++k) {
                bool shared = _eq(_lp(st, j, 3), _lp(st, k, 3)) || (aud && _eq(_lp(st, j, 2), _lp(st, k, 2)));
                _rule(shared, "two legs share C_aud or D_aud");
                _rule(_eq(_lp(st, j, 4), _lp(st, k, 4)), "two legs share C_aud2");
            }
        }
        _rule(_isO(_sp(st, 0)) || _isO(_sp(st, 5)), "Y_f or D_out = O");
        _rule(_isO(yc), "Y_c = O");
        _rule(party, "SecondAuditorAsParty: Y_c is the sender's or a recipient's key");
        _rule(aud && _eq(yc, _sp(st, 1)), "SecondAuditorAsParty: Y_c = Y_a");
        _rule(auditorParty, "AuditorKeyAsParty: the auditor key is the sender or a recipient");
    }

    // ------------------------------------------------------------------ the verifier's fold

    /// The Σ side the verifier hands over; `reached` false when it refused before.
    function _fold(bytes memory st, bytes memory pr)
        internal
        view
        returns (bool reached, bytes32 s, IZetherInnerProductVerifier.SigmaFold memory f, uint256 rangeBytes)
    {
        try caller.verify(probe, st, pr) returns (bool ok) {
            assertFalse(ok, "accepted without a fold");
        } catch (bytes memory e) {
            assertEq(bytes4(e), SigmaProbe.Folded.selector, "not a fold");
            (s, f, rangeBytes) = abi.decode(_args(e), (bytes32, IZetherInnerProductVerifier.SigmaFold, uint256));
            reached = true;
        }
    }

    /// What the Σ side alone sums to: `Σ_e weight_e · line_e`.
    function _sum(IZetherInnerProductVerifier.SigmaFold memory f) internal view returns (bytes memory) {
        return G1Bls12381.msm(bytes.concat(G1Bls12381.generator(), ip.generators(), f.points), f.scalars);
    }

    // ------------------------------------------------------------------ the positives

    /// Every row of `aud2_transfer.json` verifies; its last byte changed, refused; the built verifier takes none.
    function test_aud2_everyRowVerifies() public {
        string memory j = vm.readFile(POS);
        uint256 n = _count(j, ".rows");
        assertEq(n, 14, "14 rows");
        IZetherVerifier built = IZetherVerifier(address(new ZetherTransferVerifierBls12381(ip)));
        for (uint256 i; i < n; ++i) {
            string memory id = j.readString(_k(".rows", i, ".id"));
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            assertTrue(caller.verify(ip, st, pr), id);
            assertFalse(built.verifyTransferMulti(st, pr), string.concat(id, ": the built verifier"));
            pr[pr.length - 1] ^= 0x01;
            assertFalse(caller.verify(ip, st, pr), string.concat(id, ": a changed byte"));
        }
    }

    /// The ids, the op tags and the direct binding word of the file; a built proof is refused.
    function test_aud2_idsAndTags() public {
        string memory j = vm.readFile(POS);
        assertEq(j.readBytes32(".proofSystemIdAud2"), keccak256(bytes(j.readString(".proofSystemIdLabel"))), "the id");
        string[2] memory mode = ["HASH", "BUNDLE"];
        for (uint256 i; i < 2; ++i) {
            string memory at = string.concat(".opTag.", mode[i]);
            assertEq(
                j.readBytes32(string.concat(at, ".tag")),
                keccak256(bytes(j.readString(string.concat(at, ".label")))),
                mode[i]
            );
        }
        uint256 n = _count(j, ".rows");
        for (uint256 i; i < n; ++i) {
            bytes memory st = j.readBytes(_k(".rows", i, ".statement"));
            assertEq(bytes32(_word(st, 32)), j.readBytes32(".proofSystemIdAud2"), "the row's id");
            string memory at = string.concat(".opTag.", j.readString(_k(".rows", i, ".recordMode")), ".tag");
            assertEq(bytes32(_word(st, 0)), j.readBytes32(at), "the row's op tag");
        }
        n = _count(j, ".directBinding.rows");
        assertEq(n, 4, "4 binding rows");
        bytes32 tag = keccak256(bytes(j.readString(".directBinding.tag")));
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".directBinding.rows", i, "");
            bytes32 ua = j.readBytes32(string.concat(at, ".auditorUA"));
            uint256 check = j.readUint(string.concat(at, ".auditorCheck"));
            assertEq(keccak256(abi.encode(tag, ua, check)), j.readBytes32(string.concat(at, ".binding")), "binding");
        }
        string memory b = vm.readFile("test/vectors/zether/s3/transfer_multi_bls12381.json");
        assertFalse(caller.verify(ip, b.readBytes(".statement"), b.readBytes(".proof")), "a built proof");
    }

    /// The verifier's fold is the file's: the state after `c`, `ρ`, every line's weight in its order (read off the line's own
    /// commitment, which no other line has), the next power for the range proofs, every point in the MSM.
    function test_aud2_foldWeights() public view {
        string memory j = vm.readFile(POS);
        uint256 n = _count(j, ".rows");
        for (uint256 i; i < n; ++i) {
            _foldOf(j, _k(".rows", i, ""));
        }
    }

    function _foldOf(string memory j, string memory at) internal view {
        (bytes memory st, bytes memory pr) = _pair(j, at);
        (bool reached, bytes32 s, IZetherInnerProductVerifier.SigmaFold memory f, uint256 len) = _fold(st, pr);
        assertTrue(reached, "a fold");
        assertEq(j.readString(string.concat(at, ".challenges[0].label")), "sigma.c");
        assertEq(s, j.readBytes32(string.concat(at, ".challenges[0].state")), "the state");
        assertEq(f.rho, j.readUint(string.concat(at, ".foldRho")), "rho");
        uint256 m = _m(st);
        assertEq(len, (m + 1) * 2208, "the range proofs");
        assertEq(f.points, bytes.concat(_cut(pr, 0, (6 + 6 * m) * P), _stPoints(st)), "every point");
        assertEq(f.commitments.length, m + 1);
        assertEq(f.commitments[m], 131, "V_b");
        for (uint256 l; l < m; ++l) {
            assertEq(f.commitments[l], 131 + 6 + 6 * l, "V_v");
        }
        uint256 lines = _weights(j, string.concat(at, ".foldWeights"), f, m);
        assertEq(lines, 5 + m * (_isO(_sp(st, 1)) ? 4 : 5), "the lines present");
    }

    function _weights(string memory j, string memory at, IZetherInnerProductVerifier.SigmaFold memory f, uint256 m)
        internal
        view
        returns (uint256 lines)
    {
        lines = _count(j, at);
        uint256 w = 1;
        for (uint256 e; e < lines; ++e) {
            string memory line = j.readString(_k(at, e, ".line"));
            assertEq(j.readUint(_k(at, e, ".weight")), w, "consecutive powers");
            assertEq(f.scalars[131 + _commitmentOf(line, m)], R - w, line);
            w = mulmod(w, f.rho, R);
        }
        assertEq(f.weight, w, "the range proofs go on");
    }

    function _stPoints(bytes memory st) internal pure returns (bytes memory) {
        return bytes.concat(_cut(st, PTS, 7 * P), _cut(st, LEGS, st.length - LEGS));
    }

    /// The index among the proof's points of the commitment of `line`.
    function _commitmentOf(string memory line, uint256 m) internal pure returns (uint256) {
        string[6] memory whole = ["", "E1", "E2", "E4", "E5", "E8"];
        for (uint256 i = 1; i < 6; ++i) {
            if (_same(line, whole[i])) return i;
        }
        string[6] memory leg = ["", "E3", "E6", "E6'", "E6''", "E7"];
        for (uint256 j; j < m; ++j) {
            for (uint256 i = 1; i < 6; ++i) {
                if (_same(line, _leg(leg[i], j))) return 6 + 6 * j + i;
            }
        }
        revert("no such line");
    }

    /// The statement is the file's fields in SAU-0010's order.
    function test_aud2_statementOrder() public view {
        string memory j = vm.readFile(POS);
        uint256 n = _count(j, ".rows");
        string[7] memory whole = ["yFrom", "yAuditor", "ySecondAuditor", "accC", "accD", "dOut", "cDeb"];
        string[5] memory leg = ["yTo", "cOut", "cAud", "dAud", "cAud2"];
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".rows", i, ".");
            bytes memory st = j.readBytes(string.concat(at, "statement"));
            assertEq(bytes32(_word(st, 512)), j.readBytes32(string.concat(at, "payId")), "payId");
            for (uint256 f; f < 7; ++f) {
                assertEq(_sp(st, f), j.readBytes(string.concat(at, whole[f])), whole[f]);
            }
            uint256 m = j.readUint(string.concat(at, "M"));
            assertEq(_m(st), m, "M");
            assertEq(!_isO(_sp(st, 1)), j.readBool(string.concat(at, "auditorOn")), "auditorOn");
            for (uint256 l; l < m; ++l) {
                for (uint256 f; f < 5; ++f) {
                    string memory key = string.concat(_k(string.concat(at, "legs"), l, "."), leg[f]);
                    assertEq(_lp(st, l, f), j.readBytes(key), key);
                }
            }
        }
    }

    // ------------------------------------------------------------------ the negatives

    /// Every row of `aud2_transfer_negative.json` refused, by the rule it names and by no other.
    function test_aud2_negatives() public {
        string memory j = vm.readFile(NEG);
        for (uint256 i; i < 2; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".controls", i, ""));
            assertTrue(caller.verify(ip, st, pr), "a control");
            _refusals(st);
            _lines(st, pr);
            assertEq(rules.length + _broken().length, 0, "a control breaks nothing");
        }
        uint256 n = _count(j, ".rows");
        assertEq(n, 60, "60 rows");
        for (uint256 i; i < n; ++i) {
            _negative(j, _k(".rows", i, ""));
        }
    }

    function _negative(string memory j, string memory at) internal {
        string memory id = j.readString(string.concat(at, ".id"));
        string memory by = j.readString(string.concat(at, ".by"));
        string memory refusal = j.readString(string.concat(at, ".refusal"));
        assertTrue(j.readBool(string.concat(at, ".isolated")), id);
        (bytes memory st, bytes memory pr) = _pair(j, at);
        assertFalse(caller.verify(ip, st, pr), string.concat(id, ": ACCEPTED"));
        (bool reached,,,) = _fold(st, pr);
        _refusals(st);
        _lines(st, pr);
        uint256[] memory b = _broken();
        if (_same(by, "statement")) {
            assertFalse(reached, string.concat(id, ": refused by its points"));
            assertEq(rules.length, 1, string.concat(id, ": one rule"));
            assertEq(rules[0], refusal, id);
            assertEq(b.length, 0, string.concat(id, ": every line holds"));
            return;
        }
        assertEq(rules.length, 0, string.concat(id, ": the statement breaks no rule"));
        uint256 leg = j.readUint(string.concat(at, ".leg"));
        if (_same(refusal, "auditor off but A_aud != O")) {
            assertFalse(reached, string.concat(id, ": refused by the proof's point"));
            assertFalse(_isO(_pp(pr, 6 + 6 * leg + 2)), id);
            assertEq(b.length, 0, string.concat(id, ": no line reads it"));
            return;
        }
        assertTrue(reached, string.concat(id, ": only the merged check refuses it"));
        bytes1 e = bytes(refusal)[1];
        bool whole = e < "3" || e == "4" || e == "5" || e == "8";
        assertEq(names[b[0]], whole ? refusal : _leg(refusal, leg), id);
        if (_same(by, "ownWeight")) {
            assertEq(b.length, 2, id);
            assertEq(names[b[1]], _leg("E6''", leg), id);
            assertEq(G1Bls12381.add(left[b[0]], left[b[1]]), new bytes(P), string.concat(id, ": they cancel"));
        } else {
            assertEq(by, "line", id);
            assertEq(b.length, 1, string.concat(id, ": one line"));
        }
    }

    /// The fold's known answer on the same rows: what the verifier hands over sums to each broken line under its own weight.
    function test_aud2_negativesFold() public {
        string memory j = vm.readFile(NEG);
        uint256 n = _count(j, ".rows");
        uint256 folds;
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            (bool reached,, IZetherInnerProductVerifier.SigmaFold memory f,) = _fold(st, pr);
            if (!reached) continue;
            _lines(st, pr);
            string memory id = j.readString(_k(".rows", i, ".id"));
            assertEq(_sum(f), _weighted(f.rho), string.concat(id, ": the fold holds the line under its weight"));
            ++folds;
        }
        assertEq(folds, 32, "rows of a line");
    }

    /// A point outside the group in the place of `C_aud2_0`, which no refusal by the bytes names: the one MSM reverts.
    function test_aud2_pointsOutsideTheGroup() public {
        (bytes memory st, bytes memory pr) = _pair(vm.readFile(NEG), ".controls[1]");
        for (uint256 y = 1; y < 3; ++y) {
            bytes memory bad = _put(st, LEGS + 4 * P, _outside(y));
            assertTrue(_reaches(bad, pr), "no refusal before");
            vm.expectRevert(G1Bls12381.BadPoint.selector);
            caller.verify(ip, bad, pr);
        }
    }

    /// The rows of `domain`: refused by the decoder, before a transcript.
    function test_aud2_domain() public {
        string memory j = vm.readFile(NEG);
        uint256 n = _count(j, ".domain");
        assertEq(n, 8, "8 rows");
        for (uint256 i; i < n; ++i) {
            string memory at = _k(".domain", i, "");
            string memory id = j.readString(string.concat(at, ".id"));
            assertEq(j.readString(string.concat(at, ".by")), "decoder", id);
            (bytes memory st, bytes memory pr) = _pair(j, at);
            assertFalse(caller.verify(ip, st, pr), string.concat(id, ": ACCEPTED"));
            (bool reached,,,) = _fold(st, pr);
            assertFalse(reached, id);
            _refusals(st);
            _lines(st, pr);
            assertEq(rules.length + _broken().length, 0, string.concat(id, ": nothing else is wrong"));
        }
    }

    // ------------------------------------------------------------------ bounds, constants, gas

    /// A response `r` above its canonical value, `M` of 0 and of 17, a byte short or long: refused.
    function test_aud2_encodings() public view {
        (bytes memory st, bytes memory pr) = _pair(vm.readFile(POS), ".rows[0]");
        uint256 at = 12 * P;
        for (uint256 i; i < 7; ++i) {
            bytes memory bad = bytes.concat(pr);
            uint256 z = _word(bad, at + 32 * i) + R;
            assembly ("memory-safe") { mstore(add(add(bad, 32), add(at, mul(i, 32))), z) }
            assertFalse(caller.verify(ip, st, bad), "z + r");
        }
        assertFalse(_reaches(st, bytes.concat(pr, hex"00")), "a byte more");
        assertFalse(_reaches(st, _cut(pr, 0, pr.length - 32)), "a word less");
        assertFalse(_reaches(_withLegs(st, 0), _proofOf(0)), "M = 0");
        assertFalse(_reaches("", pr), "no statement");
    }

    /// `M` = 16 reaches the fold, and the same statement with a leg more, its points no other leg's, does not.
    function test_aud2_mostRecipients() public view {
        (bytes memory st,) = _pair(vm.readFile(POS), ".rows[8]");
        assertEq(_m(st), 16);
        assertTrue(_reaches(st, _proofOf(16)), "M = 16");
        bytes memory legs = _cut(st, LEGS, 16 * 5 * P);
        for (uint256 i; i < 5; ++i) {
            legs = bytes.concat(legs, G1Bls12381.mulBase(7 + i));
        }
        assertFalse(_reaches(bytes.concat(_cut(st, 0, LEGS - 32), bytes32(uint256(17)), legs), _proofOf(17)), "M = 17");
    }

    /// The refusals no row of the file has, the built form's among them: one point of an accepted statement replaced, refused
    /// before a fold; the control, `C_out_0` replaced, reaches it.
    function test_aud2_builtRefusals() public view {
        (bytes memory st, bytes memory pr) = _pair(vm.readFile(NEG), ".controls[1]");
        assertEq(_m(st), 2);
        assertTrue(_reaches(_put(st, LEGS + P, _sp(st, 3)), pr), "the control");
        assertFalse(_reaches(_put(st, PTS, new bytes(P)), pr), "Y_f = O");
        assertFalse(_reaches(_put(st, PTS + 5 * P, new bytes(P)), pr), "D_out = O");
        for (uint256 l; l < 2; ++l) {
            uint256 at = LEGS + 5 * P * l;
            assertFalse(_reaches(_put(st, at, new bytes(P)), pr), "Y_t = O");
            assertFalse(_reaches(_put(st, at, _sp(st, 0)), pr), "Y_t = Y_f");
        }
        assertFalse(_reaches(_put(st, LEGS + 5 * P, _lp(st, 0, 0)), pr), "two legs to one key");
        assertFalse(_reaches(_put(st, LEGS + 7 * P, _lp(st, 0, 2)), pr), "one C_aud on two legs");
    }

    function _reaches(bytes memory st, bytes memory pr) internal view returns (bool reached) {
        (reached,,,) = _fold(st, pr);
    }

    function _withLegs(bytes memory st, uint256 m) internal pure returns (bytes memory) {
        return bytes.concat(_cut(st, 0, LEGS - 32), bytes32(m), new bytes(5 * P * m));
    }

    function _proofOf(uint256 m) internal pure returns (bytes memory) {
        return new bytes((6 + 6 * m) * P + (4 + 3 * m) * 32 + (m + 1) * 2208);
    }

    function test_foldIdentityDigest() public pure {
        assertEq(ZetherFold.O, keccak256(new bytes(128)));
    }

    /// The verifier alone, per `M` and form: `forge test --match-test test_aud2_gas -vv` prints the table.
    function test_aud2_gas() public {
        string memory j = vm.readFile(POS);
        uint256 n = _count(j, ".rows");
        for (uint256 i; i < n; ++i) {
            (bytes memory st, bytes memory pr) = _pair(j, _k(".rows", i, ""));
            vm.cool(address(ip));
            uint256 g = gasleft();
            bool ok = caller.verify(ip, st, pr);
            g -= gasleft();
            assertTrue(ok);
            console2.log(j.readString(_k(".rows", i, ".id")), g);
        }
    }
}
