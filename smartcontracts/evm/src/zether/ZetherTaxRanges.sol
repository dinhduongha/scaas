// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherTaxInnerProductVerifier} from "./ZetherTaxInnerProduct.sol";
import {ZetherFold as F} from "./ZetherFold.sol";

/// @title The taxed payment's words and range list (spec 2026-12-22-zether-taxed-payment ZTX-0011, ZTX-0013) for the
///        verifiers that are linked libraries.
/// @notice **UNAUDITED.** The rule of `ZetherTaxRules`, which a library cannot inherit; the tests hold this list equal to that
///         one and to `tax_ranges.json`, on every block of the file.
library ZetherTaxRanges {
    uint256 internal constant PPM = 1_000_000;
    uint256 internal constant W64 = 1 << 64;

    struct Words {
        uint256 rateLo;
        uint256 floor;
        uint256 rateHi;
        uint256 cap;
        uint256 minAmt;
        uint256 feeRateLo;
        uint256 feeFloor;
        bool feeLeg;
    }

    /// @dev Rates `≤ 10^6`, the other words `< 2^64`, no fee word without a fee leg: the integer argument of ZTX-0015 rests
    ///      on it.
    function inRange(Words memory w) internal pure returns (bool) {
        if (w.rateLo > PPM || w.rateHi > PPM || w.feeRateLo > PPM) return false;
        if (w.floor >= W64 || w.cap >= W64 || w.minAmt >= W64 || w.feeFloor >= W64) return false;
        return w.feeLeg || (w.feeRateLo == 0 && w.feeFloor == 0);
    }

    function _exact(Words memory w) private pure returns (bool) {
        return w.rateLo == w.rateHi && w.floor == w.cap;
    }

    function _upperFree(Words memory w) private pure returns (bool) {
        return w.rateHi == PPM && w.cap == W64 - 1;
    }

    /// @dev Whether a 128-bit proof is in the list, so the fold's generators are the 128-wide ones: the words alone tell.
    function wide(Words memory w) internal pure returns (bool) {
        return (!_exact(w) && (w.rateLo != 0 || !_upperFree(w))) || (w.feeLeg && w.feeRateLo != 0);
    }

    /// @dev ZTX-0013's list in wire order: `V_0 − [minAmt]G`; `V_1`, `− [T_lo]G` when its rate is 0; with a fee leg `V_2`,
    ///      `− [F_lo]G` when its rate is 0; `V_b` when `balance`; then the bounds a rate needs: `Y`, `Z`, `X`. `v`: the slots
    ///      of `V_0 V_1 V_2 V_b`.
    function list(Words memory w, uint256[4] memory v, bool balance)
        internal
        pure
        returns (IZetherTaxInnerProductVerifier.Range[] memory l)
    {
        l = new IZetherTaxInnerProductVerifier.Range[](7);
        uint256 n;
        l[n++] = _shifted(v[0], w.minAmt);
        l[n++] = _shifted(v[1], w.rateLo == 0 ? w.floor : 0);
        if (w.feeLeg) l[n++] = _shifted(v[2], w.feeRateLo == 0 ? w.feeFloor : 0);
        if (balance) l[n++] = _alone(v[3]);
        uint256 width = _exact(w) ? 64 : 128;
        // Y = 10^6·V_1 − ρ_lo·V_0 + [10^6 − 1 − 10^6·T_lo]G
        if (w.rateLo != 0) l[n++] = _lower(width, v[0], v[1], w.rateLo, w.floor);
        // Z = ρ_hi·V_0 − 10^6·V_1 + [10^6·T_hi]G
        if (!_upperFree(w)) l[n++] = _bound(width, [v[0], v[1]], [w.rateHi, F.R - PPM, PPM * w.cap]);
        // X = 10^6·V_2 − p_lo·V_0 + [10^6 − 1 − 10^6·F_lo]G
        if (w.feeLeg && w.feeRateLo != 0) l[n++] = _lower(128, v[0], v[2], w.feeRateLo, w.feeFloor);
        assembly ("memory-safe") { mstore(l, n) }
    }

    /// @dev The range proofs' bytes: `(4 + 2k)P + 160` each, `k` = 6 at 64 bits, 7 at 128.
    function proofBytes(IZetherTaxInnerProductVerifier.Range[] memory l) internal pure returns (uint256 len) {
        for (uint256 i; i < l.length; ++i) {
            len += (4 + 2 * (l[i].width == 64 ? 6 : 7)) * F.P + 160;
        }
    }

    function _alone(uint256 v) private pure returns (IZetherTaxInnerProductVerifier.Range memory g) {
        g.width = 64;
        (g.slots, g.coeffs) = (new uint256[](1), new uint256[](1));
        (g.slots[0], g.coeffs[0]) = (v, 1);
    }

    /// @dev `V − [by]G` at 64 bits.
    function _shifted(uint256 v, uint256 by) private pure returns (IZetherTaxInnerProductVerifier.Range memory g) {
        g.width = 64;
        (g.slots, g.coeffs) = (new uint256[](2), new uint256[](2));
        (g.slots[0], g.slots[1]) = (v, F.SLOT_G);
        (g.coeffs[0], g.coeffs[1]) = (1, by == 0 ? 0 : F.R - by);
    }

    function _lower(uint256 width, uint256 v0, uint256 v, uint256 rate, uint256 floor)
        private
        pure
        returns (IZetherTaxInnerProductVerifier.Range memory)
    {
        uint256 c = addmod(PPM - 1, F.R - PPM * floor, F.R); // `floor < 2^64`
        return _bound(width, [v0, v], [F.R - rate, PPM, c]);
    }

    function _bound(uint256 width, uint256[2] memory v, uint256[3] memory c)
        private
        pure
        returns (IZetherTaxInnerProductVerifier.Range memory g)
    {
        g.width = width;
        (g.slots, g.coeffs) = (new uint256[](3), new uint256[](3));
        (g.slots[0], g.slots[1], g.slots[2]) = (v[0], v[1], F.SLOT_G);
        (g.coeffs[0], g.coeffs[1], g.coeffs[2]) = (c[0], c[1], c[2]);
    }
}
