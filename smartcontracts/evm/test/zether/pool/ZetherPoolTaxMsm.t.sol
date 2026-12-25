// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTranscript} from "../../../src/zether/ZetherTranscript.sol";
import {IZetherTaxInnerProductVerifier} from "../../../src/zether/ZetherTaxInnerProduct.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";
import {ZetherPoolTaxVerifier} from "../../../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {ZetherPoolTypes as T} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolTaxFixture} from "./harness/PoolTaxFixture.sol";

/// Stands where the inner-product verifier is and reverts with what it is handed. Test tree only.
contract FoldSpy {
    error Seen(bytes32 st, IZetherTaxInnerProductVerifier.TaxFold fold);

    bytes32 public immutable proofSystemId;
    address public immutable generatorStore;

    constructor(IZetherTaxInnerProductVerifier ip) {
        (proofSystemId, generatorStore) = (ip.proofSystemId(), ip.generatorStore());
    }

    function verifyFold(bytes32 st, IZetherTaxInnerProductVerifier.TaxFold calldata fold, bytes calldata)
        external
        pure
        returns (bool)
    {
        revert Seen(st, fold);
    }
}

/// @notice The pool's taxed link in the one merged check (ZPX-0005, CTR-ZTH-0053's requirements for this form): every point
///         handed over with its scalar, each equation under its own power of `ρ` and broken alone shown as itself, shared
///         slots added mod `r`, a low-order pair refused, `ρ` and the transcript those of `tax_pool_transcript.json`. The
///         range equations' own weights and slots are `ZetherTaxMsm.t.sol`'s. UNAUDITED code.
contract ZetherPoolTaxMsmTest is PoolTaxFixture {
    using stdJson for string;

    ZetherPoolTaxVerifier spied;

    function setUp() public override {
        super.setUp();
        spied = new ZetherPoolTaxVerifier(IZetherTaxInnerProductVerifier(address(new FoldSpy(tip))));
    }

    function _seen(Row memory r) internal view returns (bytes32 st, IZetherTaxInnerProductVerifier.TaxFold memory f) {
        (bool ok, bytes memory e) = address(spied).staticcall(_call(r));
        require(!ok && bytes4(e) == FoldSpy.Seen.selector, "no fold");
        return abi.decode(_cut(e, 4, e.length - 4), (bytes32, IZetherTaxInnerProductVerifier.TaxFold));
    }

    /// The generators' width of a fold.
    function _n(IZetherTaxInnerProductVerifier.TaxFold memory f) internal pure returns (uint256) {
        return (f.scalars.length - f.points.length / 128 - 3) / 2;
    }

    /// The link's side of the merged check alone, `O` when L1 to L6 hold.
    function _sum(IZetherTaxInnerProductVerifier.TaxFold memory f) internal view returns (bytes memory) {
        return G1Bls12381.msm(bytes.concat(tip.foldGenerators(_n(f)), f.points), f.scalars);
    }

    function _pow(uint256 x, uint256 n) internal pure returns (uint256 y) {
        y = 1;
        for (uint256 i; i < n; ++i) {
            y = mulmod(y, x, R);
        }
    }

    function _absorbed(string memory j, string memory at) private pure returns (bytes32 st) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        st = j.readBytes32(at);
        assembly ("memory-safe") { mstore(0x40, free) }
    }

    /// The state after each absorb rebuilt from its label and data; the verifier's state after `e` and its fold weight are
    /// the row's. An implementation that absorbs `a5` before the legs fails the state, one that absorbs the responses in
    /// the struct's order the weight.
    function test_transcript_rows() public view {
        for (uint256 i; i < 4; ++i) {
            Row memory r = this.load(TRANSCRIPT, i);
            assertTrue(_accepts(r), "the row verifies");
            (bytes32 st, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(r);
            this.checkTranscript(i, st, f.rho);
        }
    }

    function checkTranscript(uint256 i, bytes32 st, uint256 rho) external view {
        string memory j = vm.readFile(string.concat(DIR, TRANSCRIPT));
        string memory at = string.concat(".rows[", vm.toString(i), "]");
        string memory t = string.concat(at, ".transcript");
        bytes32 s = keccak256(bytes(j.readString(string.concat(t, ".init"))));
        uint256 n = 16 + 10 * j.readUint(string.concat(at, ".M"));
        for (uint256 k; k < n; ++k) {
            string memory a = string.concat(t, ".absorbs[", vm.toString(k), "]");
            s = ZetherTranscript.absorb(
                s, j.readString(string.concat(a, ".label")), j.readBytes(string.concat(a, ".data"))
            );
            assertEq(s, _absorbed(j, string.concat(a, ".st")), "a state");
        }
        assertFalse(j.keyExists(string.concat(t, ".absorbs[", vm.toString(n), "]")), "every absorb");
        uint256 e;
        (s, e) = ZetherTranscript.challenge(s, "e", R);
        assertEq(e, uint256(_absorbed(j, string.concat(t, ".e"))), "e");
        assertEq(s, _absorbed(j, string.concat(t, ".stAfterChallenge")), "the state after e");
        assertEq(st, s, "the verifier's state");
        assertEq(rho, uint256(_absorbed(j, string.concat(at, ".foldRho"))), "foldRho");
    }

    // ------------------------------------------------------------------ requirement 1: every point

    /// Every point of the keys, the bases, the credit and the link is handed to the MSM with a scalar, `O` ones too, and the
    /// ranges stand on the slots of the `V_j`.
    function test_everyTaxPointReachesTheMsm() public view {
        for (uint256 i; i < 4; ++i) {
            Row memory r = this.load(TRANSCRIPT, i);
            (, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(r);
            bytes memory want = abi.encode(r.c.cCpW, r.c.dW, r.s.b1, r.s.b2, r.s.b3, r.s.yA);
            want = bytes.concat(want, _legA(r.c.net, r.z.net), _legA(r.c.tax, r.z.tax));
            bool three = i > 1;
            if (three) want = bytes.concat(want, _legA(r.c.relayFee, r.z.relayFee));
            want = bytes.concat(want, abi.encode(r.z.a1, r.z.a5));
            want = bytes.concat(want, _legS(r.s.yPayee, r.c.net), _legS(r.s.yTax, r.c.tax));
            if (three) want = bytes.concat(want, _legS(r.s.yFee, r.c.relayFee));
            assertEq(f.points, want, "the points");
            assertEq(f.points.length / 128, three ? 35 : 26, "every one: 8 and 9 a leg");
            assertEq(_n(f), 64, "one scalar a point, over 64 generators");
            uint256 at = 3 + 2 * 64;
            assertEq(f.ranges[0].slots[0], at + 6, "V_0");
            assertEq(f.ranges[1].slots[0], at + 11, "V_1");
            if (three) assertEq(f.ranges[2].slots[0], at + 16, "V_2");
            assertEq(_cut(f.points, 6 * 128, 128), abi.encode(r.c.net.v), "V_0's slot");
            assertEq(_cut(f.points, 11 * 128, 128), abi.encode(r.c.tax.v), "V_1's slot");
        }
    }

    function _legA(T.ZetherPoolTaxCreditLeg memory c, T.ZetherPoolTaxSigmaLeg memory z)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(c.v, z.a2, z.a3, z.a4, z.a6);
    }

    function _legS(IZetherToken.G1 memory y, T.ZetherPoolTaxCreditLeg memory c) private pure returns (bytes memory) {
        return abi.encode(y, c.c, c.cA, c.dA);
    }

    /// Every point, scalar and word of the statement, the credit and the link changed alone: refused. The opening proof's
    /// seven words are the entry's to check and move nothing here.
    function test_everyWordIsBound() public view {
        Row memory r = _row(PROOFS, "T2 bounded, fee (d), with copies");
        bytes memory data = _call(r);
        assertTrue(_accepts(data), "the control");
        uint256 words = 43 + 56 + 75; // the statement, the credit, the link
        bytes memory other = G1Bls12381.mulBase(7);
        uint256 points;
        for (uint256 w; w < words;) {
            bool point = _isPoint(w);
            uint256 len = point ? 128 : 32;
            bytes memory was = _cut(data, 4 + 32 * w, len);
            _write(data, 4 + 32 * w, point ? other : abi.encode(uint256(bytes32(was)) + 1));
            assertEq(_accepts(data), w >= words - 7, string.concat("word ", vm.toString(w)));
            _write(data, 4 + 32 * w, was);
            w += len / 32;
            if (point) ++points;
        }
        assertEq(points, 7 + 14 + 14 + 1, "every point");
        assertTrue(_accepts(data), "restored");
    }

    /// CTR-ZTH-0053: `zS` written as itself plus `r`: every equation holds, refused.
    function test_nonCanonicalResponseRejected() public view {
        Row memory r = this.load(TRANSCRIPT, 0);
        assertTrue(_accepts(r), "the control");
        r.z.zS += R;
        assertFalse(_accepts(r), "a response not below r");
    }

    /// Whether a point starts at word `w` of the arguments: the keys and `Y_a`, the bases, the credit's 14, `a1`, `a5` and
    /// four a leg, the opening proof's.
    function _isPoint(uint256 w) private pure returns (bool) {
        if (w < 43) return (w >= 7 && w < 23) || (w >= 24 && w < 36);
        if (w < 43 + 56 + 8) return true;
        w -= 43 + 56 + 8;
        return w < 57 ? w % 19 < 16 : w == 60;
    }

    function _write(bytes memory b, uint256 at, bytes memory v) private pure {
        for (uint256 i; i < v.length; ++i) {
            b[at + i] = v[i];
        }
    }

    // ------------------------------------------------------------------ requirement 2: each equation its own weight

    /// Each fixture breaks one equation by a known multiple of `G` or `B1`, and the fold is that multiple under that
    /// equation's own power of `ρ`: L1; (L2 L3 L4 L6)_j; L5. An equation left out leaves `O`.
    function test_linkEquationsAloneRefused() public view {
        string[7] memory ids = [
            "L1",
            "L2, leg 0",
            "L3, leg 1",
            "L4, leg 2",
            "L6, leg 1",
            "L5: the legs sum to w - 1",
            "L5: leg 0 alone is w"
        ];
        uint256[7] memory at = [uint256(0), 1, 6, 11, 8, 13, 13];
        for (uint256 i; i < 7; ++i) {
            Row memory r = _row(NEGATIVE, ids[i]);
            assertFalse(_accepts(r), string.concat(ids[i], ": ACCEPTED"));
            (bytes32 st, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(r);
            uint256 k = i == 6 ? addmod(r.z.tax.zV, r.z.relayFee.zV, R) : R - ZetherTranscript.hashToScalar(st, R); // the value one off: −[e]
            bytes memory base = i > 4 ? abi.encode(r.s.b1) : G1Bls12381.generator();
            assertEq(_sum(f), G1Bls12381.mul(base, mulmod(k, _pow(f.rho, at[i]), R)), ids[i]);
        }
    }

    /// The range equations: the link of each row holds, and the weight handed over is the first power of `ρ` no link
    /// equation has, so the proof of the one line outside is what refuses it.
    function test_rangeEquationsAloneRefused() public view {
        string[7] memory ids = [
            "N below minAmt",
            "T below its rate",
            "T above its rate",
            "F below its rate",
            "T is r - 5",
            "N is r - 5",
            "F is r - 5"
        ];
        for (uint256 i; i < 7; ++i) {
            Row memory r = _row(NEGATIVE, ids[i]);
            assertFalse(_accepts(r), string.concat(ids[i], ": ACCEPTED"));
            (, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(r);
            assertEq(_sum(f), new bytes(128), string.concat(ids[i], ": the link holds"));
            assertEq(f.weight, _pow(f.rho, r.s.feePayee == 0 ? 10 : 14), ids[i]);
        }
        for (uint256 i; i < 4; ++i) {
            (, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(this.load(TRANSCRIPT, i));
            assertEq(_sum(f), new bytes(128), "an honest link");
            assertEq(f.weight, _pow(f.rho, [6, 10, 8, 14][i]), "2 + M(2 or 4) equations");
        }
    }

    // ------------------------------------------------------------------ requirements 3 and 4

    /// The slots several equations share hold their sum mod `r`: `G`, `Hb` and `Y_a`, computed here from the responses.
    function test_sharedSlotsAddModR() public view {
        Row memory r = this.load(TRANSCRIPT, 3);
        (, IZetherTaxInnerProductVerifier.TaxFold memory f) = _seen(r);
        T.ZetherPoolTaxSigmaLeg[3] memory l = [r.z.net, r.z.tax, r.z.relayFee];
        (uint256 g, uint256 h, uint256 y) = (r.z.zS, 0, 0);
        for (uint256 j; j < 3; ++j) {
            uint256 w = _pow(f.rho, 1 + 4 * j); // L2_j, then L3_j, L4_j, L6_j
            uint256 w4 = mulmod(w, _pow(f.rho, 2), R);
            uint256 w6 = mulmod(w4, f.rho, R);
            g = addmod(g, mulmod(l[j].zV, addmod(addmod(w, w4, R), w6, R), R), R);
            g = addmod(g, mulmod(l[j].zT, mulmod(w, f.rho, R), R), R);
            h = addmod(h, mulmod(l[j].zG, w6, R), R);
            y = addmod(y, mulmod(l[j].zT, w4, R), R);
        }
        assertEq(f.scalars[0], g, "G");
        assertEq(f.scalars[1], h, "Hb");
        assertEq(f.scalars[3 + 2 * 64 + 5], y, "Y_a");
    }

    /// The order-3 point `(0, 2)` in one leg's auditor copy and its negative in another's, which would cancel under equal
    /// weights: `BadPoint`.
    function test_lowOrderPairAcrossEquationsRefused() public view {
        Row memory r = this.load(TRANSCRIPT, 3);
        bytes memory low = new bytes(128);
        low[127] = 0x02;
        r.c.net.cA = _g1(low);
        r.c.tax.cA = _g1(G1Bls12381.neg(low));
        (bool ok, bytes memory e) = address(tv).staticcall{gas: GAS}(_call(r));
        assertTrue(!ok && bytes4(e) == G1Bls12381.BadPoint.selector, "BadPoint");
    }
}
