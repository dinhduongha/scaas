// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";
import {ZetherTranscript as T} from "../ZetherTranscript.sol";
import {ZetherBls12381Curve} from "../ZetherVerifier.sol";
import {IZetherTaxInnerProductVerifier} from "../ZetherTaxInnerProduct.sol";
import {IZetherTaxVerifierCommon, ZetherTaxRules} from "../ZetherTaxVerifier.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The verifier of a taxed withdraw's link and range proofs (spec 2026-12-22-zether-pool-taxed-payment ZPX-0004,
///        ZPX-0005, ZPX-0007; ZTX-0025's position 6).
interface IZetherPoolTaxVerifier is IZetherTaxVerifierCommon {
    /// @notice What the link is made over beside the credit: the chain words (ZAP-0070), the entry's unreduced digest
    ///         (ZPX-0003), the parties with their keys, the auditor key (`O` exactly when the credit carries no copies) with
    ///         its epoch, the bases of `cCpW` from the circuit's key, and the block's numeric words.
    struct TaxLinkStatement {
        bytes32 chainUid;
        uint256 chainId;
        address token;
        bytes32 digest;
        bytes32 payee;
        bytes32 taxAccount;
        bytes32 feePayee; // 0: no fee leg
        IZetherToken.G1 yPayee;
        IZetherToken.G1 yTax;
        IZetherToken.G1 yFee; // `O` without a fee leg
        IZetherToken.G1 yA;
        uint64 keyEpoch;
        IZetherToken.G1 b1;
        IZetherToken.G1 b2;
        IZetherToken.G1 b3;
        uint256 taxRateLo;
        uint256 taxFloor;
        uint256 taxRateHi;
        uint256 taxCap;
        uint256 minAmt;
        uint256 feeRateLo;
        uint256 feeFloor;
    }

    /// @notice The role of the pool route's taxed verifier (ZTX-0025): a one-word view that the balance route's does not
    ///         declare.
    function taxRolePool() external pure returns (bool);

    /// @notice The word ranges, the refusals by the points' bytes, then the link L1 to L6 and every range proof in one
    ///         merged check (ZPX-0005). A point outside the subgroup reverts `BadPoint` (the curve's MSM).
    /// @dev What the entry keeps itself is no refusal here: each key is its UA's (`keyOf`, which holds no `O`), the words
    ///      are the state's, the PLONK proof and the opening proof `sigma.pok`, which is not read.
    function verifyTaxLink(
        TaxLinkStatement calldata s,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs
    ) external view returns (bool);
}

/// @title The pool's taxed verifier over BLS12-381, the pool's one curve.
/// @notice **UNAUDITED.** Stateless; the range list, the fold and the inner-product verifier are part 1's
///         (`ZetherTaxRules`). Nothing here has a gas, block or width condition. The caller's points, in slot order from
///         `a`: `cCpW dW B1 B2 B3 Y_a (V_j a2_j a3_j a4_j a6_j)_j a1 a5 (Y_j c_j cA_j dA_j)_j`.
contract ZetherPoolTaxVerifier is ZetherTaxRules, ZetherBls12381Curve, IZetherPoolTaxVerifier {
    bytes32 private constant INIT = keccak256("SCAAS-ZETHER-POOL-TAXCREDIT-V1");
    uint256 private constant P = 128;
    // the points' indices: the six fixed ones, then `LEGS + 5j`
    uint256 private constant CCP_W = 0;
    uint256 private constant D_W = 1;
    uint256 private constant B1 = 2;
    uint256 private constant Y_A = 5;
    uint256 private constant LEGS = 6;

    constructor(IZetherTaxInnerProductVerifier ip) ZetherTaxRules(ip) {}

    function taxRolePool() external pure returns (bool) {
        return true;
    }

    /// @inheritdoc IZetherPoolTaxVerifier
    function verifyTaxLink(
        TaxLinkStatement calldata s,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs
    ) external view returns (bool) {
        Words memory w = _words(s);
        if (!_inRange(w) || (!w.feeLeg && !_noFeeLeg(s, credit, sigma))) return false;
        Ctx memory x;
        x.m = w.feeLeg ? 3 : 2;
        x.r = _order();
        x.a = 3 + 2 * (_wide(w) ? BP128 : BP64);
        x.s = x.a + LEGS + 5 * x.m;
        x.f = new uint256[](x.s + 2 + 4 * x.m);
        bytes memory pts = _points(s, credit, sigma, x.m);
        x.aud = !_isZero(_at(pts, Y_A));
        if (!_responses(x, sigma) || !_refusals(x, pts)) return false;
        IZetherTaxInnerProductVerifier.Range[] memory l = _poolRanges(w, x);
        uint256 len;
        for (uint256 i; i < l.length; ++i) {
            len += _bpLen(l[i].width);
        }
        if (rangeProofs.length != len || !_transcript(x, s, pts, rangeProofs)) return false;
        _link(x);
        return
            innerProduct.verifyFold(x.st, IZetherTaxInnerProductVerifier.TaxFold(x.rho, x.w, pts, x.f, l), rangeProofs);
    }

    // ------------------------------------------------------------------ the words and the list

    function _words(TaxLinkStatement calldata s) private pure returns (Words memory w) {
        w.rateLo = s.taxRateLo;
        w.floor = s.taxFloor;
        w.rateHi = s.taxRateHi;
        w.cap = s.taxCap;
        w.minAmt = s.minAmt;
        w.feeRateLo = s.feeRateLo;
        w.feeFloor = s.feeFloor;
        w.feeLeg = s.feePayee != 0;
    }

    /// @dev The ranges the integer argument of ZPX-0006 uses, checked before a scalar is formed (ZPX-0005): rates `≤ 10^6`,
    ///      floors, cap and minimum `< 2^64`, no fee word without a fee leg.
    function _inRange(Words memory w) private pure returns (bool) {
        if (w.rateLo > PPM || w.rateHi > PPM || w.feeRateLo > PPM) return false;
        if (w.floor >= W64 || w.cap >= W64 || w.minAmt >= W64 || w.feeFloor >= W64) return false;
        return w.feeLeg || (w.feeRateLo == 0 && w.feeFloor == 0);
    }

    /// @dev Part 1's list without the balance row, the one after the legs' (ZPX-0005: the circuit ranges the change).
    function _poolRanges(Words memory w, Ctx memory x)
        private
        pure
        returns (IZetherTaxInnerProductVerifier.Range[] memory l)
    {
        l = _ranges(w, x.a);
        uint256 n = l.length - 1;
        for (uint256 i = x.m; i < n; ++i) {
            l[i] = l[i + 1];
        }
        assembly ("memory-safe") { mstore(l, n) }
    }

    // ------------------------------------------------------------------ the points and the refusals

    /// @dev Without a fee leg its key, its credit and its part of the link are all `O` and 0.
    function _noFeeLeg(
        TaxLinkStatement calldata s,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata c,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata z
    ) private pure returns (bool) {
        return _isZero(bytes.concat(abi.encode(s.yFee), abi.encode(c.relayFee), abi.encode(z.relayFee)));
    }

    function _points(
        TaxLinkStatement calldata s,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata c,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata z,
        uint256 m
    ) private pure returns (bytes memory) {
        bytes memory a = bytes.concat(
            abi.encode(c.cCpW, c.dW, s.b1, s.b2, s.b3, s.yA), _legA(c.net, z.net), _legA(c.tax, z.tax)
        );
        bytes memory b = bytes.concat(abi.encode(z.a1, z.a5), _legS(s.yPayee, c.net), _legS(s.yTax, c.tax));
        return
            m == 3 ? bytes.concat(a, _legA(c.relayFee, z.relayFee), b, _legS(s.yFee, c.relayFee)) : bytes.concat(a, b);
    }

    function _legA(ZetherPoolTypes.ZetherPoolTaxCreditLeg calldata c, ZetherPoolTypes.ZetherPoolTaxSigmaLeg calldata z)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(c.v, z.a2, z.a3, z.a4, z.a6);
    }

    function _legS(IZetherToken.G1 calldata y, ZetherPoolTypes.ZetherPoolTaxCreditLeg calldata c)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(y, c.c, c.cA, c.dA);
    }

    function _at(bytes memory pts, uint256 i) private pure returns (bytes memory) {
        return _slice(pts, i * P, P);
    }

    /// @dev The index of leg `j`'s `V a2 a3 a4 a6`, and of its `Y c cA dA`.
    function _ia(uint256 j) private pure returns (uint256) {
        return LEGS + 5 * j;
    }

    function _is(uint256 m, uint256 j) private pure returns (uint256) {
        return LEGS + 5 * m + 2 + 4 * j;
    }

    /// @dev By the points' bytes (ZPX-0004, ZPX-0007, ZAP-0036): `O` in any point the link needs (`cCpW`, `dW`, `a1`, `a5`,
    ///      each leg's `V a2 a6 Y c`), two equal keys among the legs'; with the copies also `O` in any `a3 a4 cA dA` and one
    ///      `cA` or `dA` on two legs; without them any of those four not `O`, or a `zT_j` not 0 (no equation reads these).
    function _refusals(Ctx memory x, bytes memory pts) private pure returns (bool) {
        uint256 a1 = LEGS + 5 * x.m;
        if (_o(pts, CCP_W) || _o(pts, D_W) || _o(pts, a1) || _o(pts, a1 + 1)) return false;
        for (uint256 j; j < x.m; ++j) {
            (uint256 v, uint256 i) = (_ia(j), _is(x.m, j));
            if (_o(pts, v) || _o(pts, v + 1) || _o(pts, v + 4) || _o(pts, i) || _o(pts, i + 1)) return false;
            bool on = x.aud;
            if (_o(pts, v + 2) == on || _o(pts, v + 3) == on || _o(pts, i + 2) == on || _o(pts, i + 3) == on) {
                return false;
            }
            if (!on && x.z[2 + 3 * j] != 0) return false;
            for (uint256 k; k < j; ++k) {
                uint256 o = _is(x.m, k);
                if (_same(pts, i, o) || (on && (_same(pts, i + 2, o + 2) || _same(pts, i + 3, o + 3)))) return false;
            }
        }
        return true;
    }

    function _o(bytes memory pts, uint256 i) private pure returns (bool) {
        return _isZero(_at(pts, i));
    }

    function _same(bytes memory pts, uint256 i, uint256 k) private pure returns (bool) {
        return keccak256(_at(pts, i)) == keccak256(_at(pts, k));
    }

    // ------------------------------------------------------------------ the transcript (ZPX-0004, ZPX-0005)

    /// @dev `x.z`: `zS (zV_j zT_j zG_j)_j zR0 zR1`, the sequence `ρ`'s fork absorbs, not the struct's; each `< r`.
    function _responses(Ctx memory x, ZetherPoolTypes.ZetherPoolTaxSigma calldata s) private pure returns (bool) {
        uint256 n = 3 + 3 * x.m;
        x.z = new uint256[](n);
        x.z[0] = s.zS;
        (x.z[1], x.z[2], x.z[3]) = (s.net.zV, s.net.zT, s.net.zG);
        (x.z[4], x.z[5], x.z[6]) = (s.tax.zV, s.tax.zT, s.tax.zG);
        if (x.m == 3) (x.z[7], x.z[8], x.z[9]) = (s.relayFee.zV, s.relayFee.zT, s.relayFee.zG);
        (x.z[n - 2], x.z[n - 1]) = (s.zR0, s.zR1);
        for (uint256 i; i < n; ++i) {
            if (x.z[i] >= x.r) return false;
        }
        return true;
    }

    /// @dev ZPX-0004's sequence, `a5` last, then `e`, refused at 0; `ρ` from a fork after `e` that absorbs the responses in
    ///      `x.z`'s sequence and every range proof.
    function _transcript(Ctx memory x, TaxLinkStatement calldata s, bytes memory pts, bytes calldata rangeProofs)
        private
        view
        returns (bool)
    {
        bytes32 st = _head(x, s, pts);
        st = _absorbLegs(st, pts, _is(x.m, 0) + 1, 4, x.m, ["c", "cA", "dA"], _ia(0), "V");
        st = _pt(st, "cCpW", pts, CCP_W);
        uint256 a1 = LEGS + 5 * x.m;
        st = _pt(st, "a1", pts, a1);
        st = _absorbLegs(st, pts, _ia(0) + 1, 5, x.m, ["a2", "a3", "a4"], _ia(0) + 4, "a6");
        st = _pt(st, "a5", pts, a1 + 1);
        (x.st, x.c) = T.challenge(st, "e", x.r);
        x.rho = _rho(x.st, bytes.concat(abi.encodePacked(x.z), rangeProofs));
        x.w = 1;
        return x.c != 0;
    }

    function _head(Ctx memory x, TaxLinkStatement calldata s, bytes memory pts) private view returns (bytes32 st) {
        st = T.absorb(INIT, "chainUid", abi.encode(s.chainUid));
        st = T.absorb(st, "chainid", abi.encode(s.chainId));
        st = T.absorb(st, "token", abi.encodePacked(s.token));
        st = T.absorb(st, "stmt", abi.encode(s.digest));
        st = T.absorb(st, "G", _base());
        st = T.absorb(st, "Hb", _hb());
        st = T.absorb(st, "M", abi.encodePacked(uint8(x.m)));
        bytes32[3] memory ua = [s.payee, s.taxAccount, s.feePayee];
        for (uint256 j; j < x.m; ++j) {
            st = _pt(st, _label("Y", j), pts, _is(x.m, j));
            st = T.absorb(st, _label("ua", j), abi.encode(ua[j]));
        }
        st = _pt(st, "Y_a", pts, Y_A);
        st = T.absorb(st, "keyEpoch", abi.encodePacked(s.keyEpoch));
        st = _pt(st, "B1", pts, B1);
        st = _pt(st, "B2", pts, B1 + 1);
        st = _pt(st, "B3", pts, B1 + 2);
        st = _pt(st, "dW", pts, D_W);
    }

    /// @dev Per leg the three points from index `at + step·j` under `l`, then the one at `last + 5j` under `l4`.
    function _absorbLegs(
        bytes32 st,
        bytes memory pts,
        uint256 at,
        uint256 step,
        uint256 m,
        string[3] memory l,
        uint256 last,
        string memory l4
    ) private pure returns (bytes32) {
        for (uint256 j; j < m; ++j) {
            for (uint256 k; k < 3; ++k) {
                st = _pt(st, _label(l[k], j), pts, at + step * j + k);
            }
            st = _pt(st, _label(l4, j), pts, last + 5 * j);
        }
        return st;
    }

    function _pt(bytes32 st, string memory label, bytes memory pts, uint256 i) private pure returns (bytes32) {
        return T.absorb(st, label, _at(pts, i));
    }

    /// @dev A leg's label carries its index: `c0`, `c1`, `c2`.
    function _label(string memory l, uint256 j) private pure returns (string memory) {
        return string(abi.encodePacked(l, uint8(48 + j)));
    }

    /// @dev `Hb`, the store's first point.
    function _hb() private view returns (bytes memory h) {
        address store = _store();
        h = new bytes(P);
        assembly ("memory-safe") { extcodecopy(store, add(h, 32), 1, 128) }
    }

    // ------------------------------------------------------------------ the link in the fold (ZPX-0005)

    /// @dev L1; per leg L2_j, with the copies L3_j and L4_j, L6_j; L5. Each `Σ z·P − a − [e]X`, under its own power of `ρ`.
    function _link(Ctx memory x) private pure {
        (uint256 ne, uint256 r1) = (x.r - x.c, x.r - 1);
        // L1  [zS]G − a1 − [e]dW
        _eq(x, [SLOT_G, x.s, x.a + D_W, 0], [x.z[0], r1, ne, 0], 3);
        uint256 zw;
        for (uint256 j; j < x.m; ++j) {
            uint256 i = x.a + _ia(j); // V a2 a3 a4 a6
            uint256 y = x.a + _is(x.m, j); // Y c cA dA
            (uint256 zv, uint256 zt) = (x.z[1 + 3 * j], x.z[2 + 3 * j]);
            // L2_j  [zV_j]G + [zS]Y_j − a2_j − [e]c_j
            _eq(x, [SLOT_G, y, i + 1, y + 1], [zv, x.z[0], r1, ne], 4);
            if (x.aud) {
                // L3_j  [zT_j]G − a3_j − [e]dA_j        L4_j  [zV_j]G + [zT_j]Y_a − a4_j − [e]cA_j
                _eq(x, [SLOT_G, i + 2, y + 3, 0], [zt, r1, ne, 0], 3);
                _eq(x, [SLOT_G, x.a + Y_A, i + 3, y + 2], [zv, zt, r1, ne], 4);
            }
            // L6_j  [zV_j]G + [zG_j]Hb − a6_j − [e]V_j
            _eq(x, [SLOT_G, SLOT_HB, i + 4, i], [zv, x.z[3 + 3 * j], r1, ne], 4);
            zw = addmod(zw, zv, x.r);
        }
        // L5  [Σ zV_j]B1 + [zR0]B2 + [zR1]B3 − a5 − [e]cCpW
        uint256 n = x.z.length;
        _term(x.f, x.a + CCP_W, x.w, ne, x.r);
        _eq(x, [x.a + B1, x.a + B1 + 1, x.a + B1 + 2, x.s + 1], [zw, x.z[n - 2], x.z[n - 1], r1], 4);
    }
}
