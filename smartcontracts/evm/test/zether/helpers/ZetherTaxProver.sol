// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherProver} from "./ZetherProver.sol";
import {IZetherVerifier} from "../../../src/zether/IZetherVerifier.sol";
import {IZetherTaxInnerProductVerifier} from "../../../src/zether/ZetherTaxInnerProduct.sol";

/// @notice TEST ONLY: `Z_TX_TAX` (spec 2026-12-22-zether-taxed-payment ZTX-0012, ZTX-0013) on the test prover's parts: its
///         multi-recipient Σ over the taxed statement, then the list's range proofs in order. It checks no witness, so a
///         false one gives a proof that the verifier refuses.
contract ZetherTaxProver is ZetherProver {
    uint256 internal constant PTS_AT = 928;
    uint256 internal constant PPM = 1_000_000;

    /// The rule's words of the statement's block.
    struct Rule {
        uint256 rateLo;
        uint256 floor;
        uint256 rateHi;
        uint256 cap;
        uint256 minAmt;
        uint256 feeRateLo;
        uint256 feeFloor;
    }

    function _sp(Env memory e, bytes memory s, uint256 i) internal pure virtual override returns (bytes memory) {
        return _slice(s, PTS_AT + i * e.p, e.p);
    }

    function _lp(Env memory e, bytes memory s, uint256 j) internal pure virtual override returns (bytes memory) {
        return _slice(s, PTS_AT + (6 + 4 * j) * e.p, e.p);
    }

    struct Run {
        bytes32 st;
        bytes out;
        bytes wide; // the generators of a 128-bit proof, `Hb U G_0 … G_127 H_0 … H_127`
    }

    /// @notice `w.v` = `(N, T)` or `(N, T, F)`; `v` gives the group, `ip` the generators of a 128-bit proof.
    function proveTax(
        IZetherVerifier v,
        IZetherTaxInnerProductVerifier ip,
        bytes calldata statement,
        MultiWitness calldata w,
        Rule calldata q
    ) external view returns (bytes memory) {
        Env memory e = _env(v, w.seed);
        Run memory x;
        (x.out, x.st) = _multiSigma(e, statement, w);
        bytes memory g = ip.foldGenerators(128);
        x.wide = _slice(g, e.p, g.length - e.p);
        e.rid = 200;
        _row(e, x, w, 64, [int256(1), 0, 0], -int256(q.minAmt));
        _row(e, x, w, 64, [int256(0), 1, 0], q.rateLo == 0 ? -int256(q.floor) : int256(0));
        if (w.v.length == 3) _row(e, x, w, 64, [int256(0), 0, 1], q.feeRateLo == 0 ? -int256(q.feeFloor) : int256(0));
        e.rid = 64;
        bytes memory bp;
        (bp, x.st) = _proveRange(e, x.st, 64, w.bPrime, w.gammaB);
        x.out = bytes.concat(x.out, bp);
        e.rid = 300;
        _bounds(e, x, w, q);
        return x.out;
    }

    function _bounds(Env memory e, Run memory x, MultiWitness calldata w, Rule calldata q) internal view {
        int256 m = int256(PPM);
        uint256 n = q.rateLo == q.rateHi && q.floor == q.cap ? 64 : 128;
        if (q.rateLo != 0) _row(e, x, w, n, [-int256(q.rateLo), m, 0], m - 1 - m * int256(q.floor));
        if (q.rateHi != PPM || q.cap != type(uint64).max) {
            _row(e, x, w, n, [int256(q.rateHi), -m, 0], m * int256(q.cap));
        }
        if (w.v.length == 3 && q.feeRateLo != 0) {
            _row(e, x, w, 128, [-int256(q.feeRateLo), 0, m], m - 1 - m * int256(q.feeFloor));
        }
    }

    /// @dev One proof of `n` bits of `Σ k_j·V_j + c·G`.
    function _row(Env memory e, Run memory x, MultiWitness calldata w, uint256 n, int256[3] memory k, int256 c)
        internal
        view
    {
        uint256 value = _mod(c, e.r);
        uint256 gamma;
        for (uint256 j; j < w.v.length; ++j) {
            uint256 kj = _mod(k[j], e.r);
            value = addmod(value, mulmod(kj, w.v[j], e.r), e.r);
            gamma = addmod(gamma, mulmod(kj, w.gammaV[j], e.r), e.r);
        }
        ++e.rid;
        bytes memory built = e.gens;
        if (n == 128) e.gens = x.wide;
        bytes memory bp;
        (bp, x.st) = _proveRange(e, x.st, n, value, gamma);
        e.gens = built;
        x.out = bytes.concat(x.out, bp);
    }

    function _mod(int256 a, uint256 r) internal pure returns (uint256) {
        return a >= 0 ? uint256(a) % r : r - (uint256(-a) % r);
    }
}
