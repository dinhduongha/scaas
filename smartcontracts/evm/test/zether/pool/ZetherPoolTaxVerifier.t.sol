// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";
import {ZetherTaxVerifierBls12381} from "../../../src/zether/ZetherTaxVerifier.sol";
import {ZetherPoolTypes as T} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolTaxFixture} from "./harness/PoolTaxFixture.sol";

/// @notice `ZetherPoolTaxVerifier` (spec 2026-12-22-zether-pool-taxed-payment ZPX-0004, ZPX-0005, ZPX-0007) against the Rust
///         reference verifier's vectors: every row of `tax_proofs.json` and of `tax_negative.json`. UNAUDITED code.
contract ZetherPoolTaxVerifierTest is PoolTaxFixture {
    /// ZTX-0025: the shared id, this route's role and not the other's, and the reverse on the balance route's verifier.
    function test_idAndRole() public {
        assertEq(tv.proofSystemIdTax(), 0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534, "id");
        assertTrue(tv.taxRolePool(), "the pool route's role");
        (bool ok,) = address(tv).staticcall(abi.encodeWithSignature("taxRoleBalance()"));
        assertFalse(ok, "no balance role");
        ZetherTaxVerifierBls12381 balance = new ZetherTaxVerifierBls12381(tip);
        assertEq(balance.proofSystemIdTax(), tv.proofSystemIdTax(), "one id");
        assertTrue(balance.taxRoleBalance());
        (ok,) = address(balance).staticcall(abi.encodeWithSignature("taxRolePool()"));
        assertFalse(ok, "no pool role on the balance route's");
    }

    /// Every form `(F, A)` of every mode verifies; a changed byte of its range proofs and a changed digest are refused.
    function test_taxProofs_everyRow() public view {
        for (uint256 i; i < 24; ++i) {
            Row memory r = this.load(PROOFS, i);
            assertTrue(_accepts(r), r.id);
            r.ranges[r.ranges.length - 1] ^= 0x01;
            assertFalse(_accepts(r), string.concat(r.id, ": a changed byte"));
            r.ranges[r.ranges.length - 1] ^= 0x01;
            r.s.digest ^= bytes32(uint256(1));
            assertFalse(_accepts(r), string.concat(r.id, ": another entry's digest"));
        }
    }

    /// Every row of `tax_negative.json` answered as the reference verifier: 4 positives, 31 refused.
    function test_taxNegative_everyRow() public view {
        uint256 bad;
        for (uint256 i; i < 35; ++i) {
            Row memory r = this.load(NEGATIVE, i);
            bool positive = bytes(r.control).length == 0;
            assertEq(_accepts(r), positive, r.id);
            if (!positive) ++bad;
        }
        assertEq(bad, 31);
    }

    /// ZPX-0005: each word out of its range, by a proof made over it; each beside its passing control.
    function test_blockWordOutOfRange_refused() public view {
        string[8] memory ids = [
            "taxRateLo above 10^6",
            "taxFloor is 2^64",
            "taxRateHi above 10^6",
            "taxCap is 2^64",
            "minAmt is 2^64",
            "feeRateLo above 10^6",
            "feeFloor is 2^64",
            "a fee word without a fee leg"
        ];
        for (uint256 i; i < 8; ++i) {
            _refused(ids[i]);
        }
    }

    /// ZPX-0007: each pair of the legs' keys equal under one `s`. The row is what the refusal is for: the two credits'
    /// difference is the amounts' (1,000, 100 and 10).
    function test_equalKeys_eachPair() public view {
        T.ZetherPoolTaxCredit memory c = _refused("equal keys: payee and tax account").c;
        _difference(c.net.c, c.tax.c, 900);
        c = _refused("equal keys: payee and fee payee").c;
        _difference(c.net.c, c.relayFee.c, 990);
        c = _refused("equal keys: tax account and fee payee").c;
        _difference(c.tax.c, c.relayFee.c, 90);
    }

    function _difference(IZetherToken.G1 memory a, IZetherToken.G1 memory b, uint256 v) private view {
        assertEq(G1Bls12381.sub(abi.encode(a), abi.encode(b)), G1Bls12381.mulBase(v), "[v_i - v_j]G in public");
    }

    // ------------------------------------------------------------------ the points' bytes (ZAP-0036)

    /// Whether the verifier refuses `r` by its words and its points' bytes alone: `false` within 1,000,000 gas, which neither
    /// the transcript nor an equation leaves. A row it takes runs out of it, so an equation that fails is no refusal here.
    function _refusedEarly(Row memory r) private view returns (bool) {
        (bool done, bytes memory out) = address(tv).staticcall{gas: 1_000_000}(_call(r));
        return done && !abi.decode(out, (bool));
    }

    /// Point `f` of `V a2 a3 a4 a6 Y c cA dA` of leg `j`, by reference.
    function _legPoint(Row memory r, uint256 j, uint256 f) private pure returns (IZetherToken.G1 memory) {
        T.ZetherPoolTaxCreditLeg memory c = j == 0 ? r.c.net : j == 1 ? r.c.tax : r.c.relayFee;
        T.ZetherPoolTaxSigmaLeg memory z = j == 0 ? r.z.net : j == 1 ? r.z.tax : r.z.relayFee;
        if (f < 5) return f == 0 ? c.v : f == 1 ? z.a2 : f == 2 ? z.a3 : f == 3 ? z.a4 : z.a6;
        if (f == 5) return j == 0 ? r.s.yPayee : j == 1 ? r.s.yTax : r.s.yFee;
        return f == 6 ? c.c : f == 7 ? c.cA : c.dA;
    }

    /// `p` as `q`, the row refused early or taken as `refused` says, `p` as it was.
    function _swapped(
        Row memory r,
        IZetherToken.G1 memory p,
        IZetherToken.G1 memory q,
        bool refused,
        string memory what
    ) private view {
        (bytes32 x0, bytes32 x1, bytes32 y0, bytes32 y1) = (p.x0, p.x1, p.y0, p.y1);
        (p.x0, p.x1, p.y0, p.y1) = (q.x0, q.x1, q.y0, q.y1);
        assertEq(_refusedEarly(r), refused, string.concat(r.id, ": ", what));
        (p.x0, p.x1, p.y0, p.y1) = (x0, x1, y0, y1);
    }

    /// ZAP-0036: `O` in the place of each point the link needs, with the auditor copies and without, on two legs and on
    /// three; beside each the same point as another one, which only an equation refuses.
    function test_identityPoint_eachFieldRefused() public view {
        string[4] memory ids = [
            "T1 exact, no fee leg, with copies",
            "T1 exact, fee (c), with copies",
            "T1 exact, no fee leg, no copies",
            "T1 exact, fee (c), no copies"
        ];
        string[9] memory names = ["V", "a2", "a3", "a4", "a6", "Y", "c", "cA", "dA"];
        IZetherToken.G1 memory o;
        IZetherToken.G1 memory other = _g1(G1Bls12381.mulBase(7));
        uint256 n;
        for (uint256 i; i < 4; ++i) {
            Row memory r = _row(PROOFS, ids[i]);
            assertTrue(_accepts(r) && !_refusedEarly(r), string.concat(r.id, ": the control"));
            IZetherToken.G1[4] memory one = [r.c.cCpW, r.c.dW, r.z.a1, r.z.a5];
            for (uint256 k; k < 4; ++k) {
                string memory name = ["cCpW", "dW", "a1", "a5"][k];
                _swapped(r, one[k], o, true, string.concat(name, " is O"));
                _swapped(r, one[k], other, false, name);
                ++n;
            }
            for (uint256 j; j < (i % 2 == 0 ? 2 : 3); ++j) {
                for (uint256 f; f < 9; ++f) {
                    string memory name = string.concat(names[f], vm.toString(j));
                    bool copy = f == 2 || f == 3 || f > 6;
                    // without the copies the four are `O` in the row, and another point is what is refused
                    if (i < 2 || !copy) _swapped(r, _legPoint(r, j, f), o, true, string.concat(name, " is O"));
                    _swapped(r, _legPoint(r, j, f), other, i > 1 && copy, name);
                    ++n;
                }
            }
            assertTrue(_accepts(r), string.concat(r.id, ": as it was"));
        }
        assertEq(n, 4 * 4 + 2 * (2 + 3) * 9);
    }

    /// ZPX-0004: two legs of one `cA` under two `dA`, and of one `dA` under two `cA`: each comparison refuses alone.
    function test_auditorCopiesDistinct_eachAlone() public view {
        Row memory r = _row(PROOFS, "T1 exact, fee (c), with copies");
        assertFalse(_refusedEarly(r), "the control");
        for (uint256 j = 1; j < 3; ++j) {
            for (uint256 k; k < j; ++k) {
                string memory legs = string.concat(vm.toString(k), " and ", vm.toString(j));
                _swapped(r, _legPoint(r, j, 7), _legPoint(r, k, 7), true, string.concat("one cA on legs ", legs));
                _swapped(r, _legPoint(r, j, 8), _legPoint(r, k, 8), true, string.concat("one dA on legs ", legs));
            }
        }
    }

    /// The row `id` refused, then its positive accepted.
    function _refused(string memory id) private view returns (Row memory r) {
        r = _row(NEGATIVE, id);
        assertFalse(_accepts(r), string.concat(id, ": ACCEPTED"));
        assertTrue(_accepts(_row(NEGATIVE, r.control)), string.concat(id, ": its control"));
    }

    // ------------------------------------------------------------------ the list

    /// Without a fee leg every word of its key, its credit and its part of the link is `O` or 0.
    function test_unusedFeeLeg_refused() public view {
        Row memory r = _row(PROOFS, "T1 exact, no fee leg, with copies");
        assertTrue(_accepts(r), "the control");
        IZetherToken.G1 memory p = r.s.yPayee;
        r.s.yFee = p;
        assertFalse(_accepts(r), "a key");
        delete r.s.yFee;
        r.c.relayFee.v = p;
        assertFalse(_accepts(r), "a credit point");
        delete r.c.relayFee;
        r.z.relayFee.zG = 1;
        assertFalse(_accepts(r), "a response");
    }

    /// A 64-bit proof in the place of a 128-bit one and the reverse: refused.
    function test_widthBound() public view {
        Row memory a = _row(PROOFS, "T2 without a cap, no fee leg, no copies"); // rows 1 2 at 64, row 5 at 128
        Row memory b = _row(PROOFS, "T1 exact, no fee leg, no copies"); // rows 1 2 5 6 at 64
        assertEq(a.ranges.length, 2 * BP64 + BP128);
        assertEq(b.ranges.length, 4 * BP64);
        assertTrue(_accepts(a) && _accepts(b), "the controls");
        bytes memory wide = _cut(a.ranges, 2 * BP64, BP128);
        a.ranges = bytes.concat(_cut(a.ranges, 0, 2 * BP64), _cut(b.ranges, 2 * BP64, BP64));
        assertFalse(_accepts(a), "a 64-bit proof for row 5");
        b.ranges = bytes.concat(_cut(b.ranges, 0, 3 * BP64), wide);
        assertFalse(_accepts(b), "a 128-bit proof for row 6");
        // the fee's bound is at 128 bits always (ZPX-0005), beside an exact tax at 64
        Row memory d = _row(PROOFS, "T1 exact, fee (d), no copies");
        assertEq(d.ranges.length, 5 * BP64 + BP128, "row 7 at 128");
        assertTrue(_accepts(d));
    }

    /// Each of proofs 5 to 7 left out of words that need it: refused.
    function test_boundProofDropped() public view {
        Row memory r = _row(PROOFS, "T2 bounded, fee (d), with copies");
        assertEq(r.ranges.length, 3 * BP64 + 3 * BP128);
        assertTrue(_accepts(r), "the control");
        for (uint256 k; k < 3; ++k) {
            _dropped(r, 3 * BP64 + k * BP128, BP128);
        }
    }

    function _dropped(Row memory r, uint256 at, uint256 len) private view {
        bytes memory all = r.ranges;
        r.ranges = bytes.concat(_cut(all, 0, at), _cut(all, at + len, all.length - at - len));
        assertFalse(_accepts(r), string.concat(r.id, ", its proof left out: ACCEPTED"));
        r.ranges = all;
    }

    /// ZPX-0006: a leg of `r − 5` beside one of `w + 5`, its own proof the last of the list and left out; then each leg's
    /// proof left out of a true payment. (`N` at `r − 5` is refused by its proof in `test_taxNegative_everyRow`.)
    function test_legProofDropped() public view {
        Row memory r = _row(NEGATIVE, "T is r - 5");
        assertEq(r.ranges.length, 2 * BP64);
        _dropped(r, BP64, BP64);
        r = _row(NEGATIVE, "F is r - 5");
        assertEq(r.ranges.length, 3 * BP64);
        _dropped(r, 2 * BP64, BP64);
        r = _row(NEGATIVE, "T3, three legs, copies");
        assertTrue(_accepts(r), "the control");
        for (uint256 k; k < 3; ++k) {
            _dropped(r, k * BP64, BP64);
        }
    }

    /// ZTX-0013: each proof is checked on the commitment its words shift: the words' own floor, cap and minimum pass, one
    /// more or one less does not.
    function test_shiftApplied() public view {
        Row memory r = _row(PROOFS, "T3, fee (c), with copies"); // rows 1, 2, 3 shifted by minAmt 100, T_lo 5, F_lo 3
        assertTrue(_accepts(r), "the control");
        r.s.minAmt -= 1;
        assertFalse(_accepts(r), "minAmt");
        r.s.minAmt += 1;
        r.s.taxFloor = 0;
        assertFalse(_accepts(r), "T_lo");
        r.s.taxFloor = 5;
        r.s.feeFloor = 0;
        assertFalse(_accepts(r), "F_lo");
        r = _row(PROOFS, "T2 bounded, no fee leg, with copies"); // rows 5 and 6: floor 3, cap 7
        assertTrue(_accepts(r), "the control");
        r.s.taxFloor -= 1;
        assertFalse(_accepts(r), "the floor in row 5");
        r.s.taxFloor += 1;
        r.s.taxCap += 1;
        assertFalse(_accepts(r), "the cap in row 6");
    }
}
