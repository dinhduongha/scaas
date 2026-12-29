// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherInnerProductVerifier} from "../../../src/zether/IZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTaxVerifierBls12381} from "../../../src/zether/ZetherTaxVerifier.sol";
import {ZetherTranscript as T} from "../../../src/zether/ZetherTranscript.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";
import {ZetherCurve, ZetherBls12381Curve} from "../../../src/zether/ZetherVerifier.sol";

/// @notice The taxed inner-product verifier with its one MSM reported instead of judged: reverts with the sum, the points and
///         the scalars. Test tree only.
contract TaxFoldProbe is ZetherTaxInnerProductVerifierBls12381 {
    error Folded(bytes sum, bytes pts, uint256[] scalars);

    constructor(IZetherInnerProductVerifier ip) ZetherTaxInnerProductVerifierBls12381(ip) {}

    function _msm(bytes memory pts, uint256[] memory sc)
        internal
        view
        override(ZetherCurve, ZetherBls12381Curve)
        returns (bytes memory)
    {
        revert Folded(super._msm(pts, sc), pts, sc);
    }
}

/// @notice The unmerged reference of `Z_TX_TAX` (spec 2026-12-22-zether-taxed-payment ZTX-0014; plan Task Z9): the
///         verifier's decoder, refusals, range list and transcript, then every equation as an MSM of its own, in the
///         merged check's order (`E1 E2, (E3_j E6_j E6′_j E7_j)_j, E4 E5 E8`, then BP-1 and BP-2 of each range proof).
///         Each answer is the equation's residual point, `O` when it holds. Test tree only.
contract ZetherTaxReference is ZetherTaxVerifierBls12381 {
    constructor(IZetherTaxInnerProductVerifier ip) ZetherTaxVerifierBls12381(ip) {}

    struct Q {
        Ctx x;
        bytes all; // the slots: the fold's generators, the proof's Σ points, the statement's points
        uint256 n; // the generators' width
        bytes[] res;
        uint256 e;
    }

    /// @notice `ok` false: refused before any equation (decoder, refusals, length, a scalar or a challenge). Else `ρ` and
    ///         the residuals in the merged check's order.
    function residuals(bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool ok, uint256 rho, bytes[] memory res)
    {
        (Words memory w, uint256 m) = _decode(statement);
        if (m == 0 || !_refusals(statement, m)) return (false, 0, res);
        Q memory q;
        q.n = _wide(w) ? BP128 : BP64;
        IZetherTaxInnerProductVerifier.Range[] memory l = _ranges(w, 3 + 2 * q.n);
        uint256 rangeAt = (6 + 5 * m) * _pointBytes() + (4 + 3 * m) * 32;
        uint256 len = rangeAt;
        for (uint256 i; i < l.length; ++i) {
            len += _bpLen(l[i].width);
        }
        if (proof.length != len) return (false, 0, res);
        (q.x.m, q.x.a, q.x.s) = (m, 3 + 2 * q.n, 3 + 2 * q.n + 6 + 5 * m);
        if (!_transcript(q.x, statement, proof)) return (false, 0, res);
        q.all = bytes.concat(innerProduct.foldGenerators(q.n), proof[0:(6 + 5 * m) * _pointBytes()], statement[PTS_AT:]);
        q.res = new bytes[](5 + m * (q.x.aud ? 4 : 2) + 2 * l.length);
        if (!_sigmaRef(q, proof, w.fee) || !_rangesRef(q, l, proof[rangeAt:])) return (false, 0, res);
        return (true, q.x.rho, q.res);
    }

    // ------------------------------------------------------------------ the Σ part

    /// @dev One equation of `k` terms on slots of `q.all`, its own MSM.
    function _r(Q memory q, uint256[6] memory slots, uint256[6] memory sc, uint256 k) private view {
        uint256 p = _pointBytes();
        bytes memory pts = new bytes(k * p);
        uint256[] memory s = new uint256[](k);
        for (uint256 i; i < k; ++i) {
            _copy(pts, i * p, q.all, slots[i] * p, p);
            s[i] = sc[i];
        }
        q.res[q.e++] = G1Bls12381.msm(pts, s);
    }

    function _sigmaRef(Q memory q, bytes calldata proof, uint256 fee) private view returns (bool) {
        Ctx memory x = q.x;
        (uint256 r, uint256 a, uint256 s) = (x.r, x.a, x.s);
        uint256 nc = r - x.c;
        _r(q, [SLOT_G, s, a + 1, 0, 0, 0], [x.z[0], nc, r - 1, 0, 0, 0], 3); // E1
        _r(q, [SLOT_G, s + 4, a + 2, 0, 0, 0], [x.z[1], nc, r - 1, 0, 0, 0], 3); // E2
        uint256 zv;
        for (uint256 j; j < x.m; ++j) {
            if (!_legRef(q, proof, j)) return false;
            zv = addmod(zv, x.z[4 + 3 * j], r);
        }
        _r(q, [SLOT_G, s, s + 5, a + 3, 0, 0], [zv, x.z[1], nc, r - 1, 0, 0], 4); // E4
        _r(
            q,
            [SLOT_G, s + 3, s + 4, s + 2, s + 5, a + 4],
            [addmod(x.z[2], mulmod(x.c, fee, r), r), x.z[0], _negS(x.z[0], r), nc, x.c, r - 1],
            6
        ); // E5
        _r(q, [SLOT_G, SLOT_HB, a, a + 5, 0, 0], [x.z[2], x.z[3], nc, r - 1, 0, 0], 4); // E8
        return true;
    }

    function _legRef(Q memory q, bytes calldata proof, uint256 j) private view returns (bool) {
        Ctx memory x = q.x;
        uint256 nc = x.r - x.c;
        uint256 l = x.a + 6 + 5 * j;
        uint256 t = x.s + 6 + 4 * j;
        (uint256 zv, uint256 zt) = (x.z[4 + 3 * j], x.z[6 + 3 * j]);
        _r(q, [SLOT_G, t, t + 1, l + 1, 0, 0], [zv, x.z[1], nc, x.r - 1, 0, 0], 4); // E3_j
        if (x.aud) {
            _r(q, [SLOT_G, x.s + 1, t + 2, l + 2, 0, 0], [zv, zt, nc, x.r - 1, 0, 0], 4); // E6_j
            _r(q, [SLOT_G, t + 3, l + 3, 0, 0, 0], [zt, nc, x.r - 1, 0, 0, 0], 3); // E6′_j
        } else if (zt != 0 || !_zero(_pf(proof, 6 + 5 * j + 2)) || !_zero(_pf(proof, 6 + 5 * j + 3))) {
            return false;
        }
        _r(q, [SLOT_G, SLOT_HB, l, l + 4, 0, 0], [zv, x.z[5 + 3 * j], nc, x.r - 1, 0, 0], 4); // E7_j
        return true;
    }

    // ------------------------------------------------------------------ the range proofs

    struct B {
        uint256 n;
        uint256 k;
        uint256 sOff;
        uint256[5] sc; // τ_x μ t̂ a b
        uint256 y;
        uint256 z;
        uint256 x;
        uint256 w;
        uint256[] u;
        bytes pr;
    }

    function _rangesRef(Q memory q, IZetherTaxInnerProductVerifier.Range[] memory l, bytes calldata proofs)
        private
        view
        returns (bool ok)
    {
        bytes32 st = q.x.st;
        uint256 off;
        for (uint256 i; i < l.length; ++i) {
            B memory b;
            b.n = l[i].width;
            b.k = b.n == BP64 ? 6 : 7;
            b.sOff = (4 + 2 * b.k) * _pointBytes();
            b.pr = proofs[off:off + b.sOff + 160];
            (ok, st) = _bpT(st, b, q.x.r);
            if (!ok) return false;
            q.res[q.e++] = _bp1Ref(q, b, l[i]);
            q.res[q.e++] = _bp2Ref(q, b);
            off += b.sOff + 160;
        }
        return true;
    }

    /// @dev zether.md §9's transcript of one range proof, `be4(n)` in `"bp.AS"`.
    function _bpT(bytes32 st, B memory b, uint256 r) private pure returns (bool, bytes32) {
        uint256 p = _pointBytes();
        for (uint256 i; i < 5; ++i) {
            b.sc[i] = _word(b.pr, b.sOff + 32 * i);
            if (b.sc[i] >= r) return (false, st);
        }
        st = T.absorb(st, "bp.AS", abi.encodePacked(uint32(b.n), _slice(b.pr, 0, 2 * p)));
        (st, b.y) = T.challenge(st, "bp.y", r);
        (st, b.z) = T.challenge(st, "bp.z", r);
        st = T.absorb(st, "bp.T", _slice(b.pr, 2 * p, 2 * p));
        (st, b.x) = T.challenge(st, "bp.x", r);
        st = T.absorb(st, "bp.t", _slice(b.pr, b.sOff, 96));
        (st, b.w) = T.challenge(st, "bp.w", r);
        if (b.y == 0 || b.z == 0 || b.x == 0 || b.w == 0) return (false, st);
        b.u = new uint256[](b.k);
        for (uint256 j; j < b.k; ++j) {
            st = T.absorb(st, "ipa.LR", _slice(b.pr, (4 + 2 * j) * p, 2 * p));
            (st, b.u[j]) = T.challenge(st, "ipa.u", r);
            if (b.u[j] == 0) return (false, st);
        }
        return (true, st);
    }

    /// @dev BP-1 alone: [t̂ − δ]G + [τ_x]Hb − [z²]V − [x]T1 − [x²]T2, `V` as its terms on the slots.
    function _bp1Ref(Q memory q, B memory b, IZetherTaxInnerProductVerifier.Range memory g)
        private
        view
        returns (bytes memory)
    {
        uint256 r = q.x.r;
        uint256 t = g.slots.length;
        bytes memory pts = new bytes((4 + t) * 128);
        uint256[] memory s = new uint256[](4 + t);
        _copy(pts, 0, q.all, SLOT_G * 128, 128);
        _copy(pts, 128, q.all, SLOT_HB * 128, 128);
        (s[0], s[1]) = (addmod(b.sc[2], r - _delta(b, r), r), b.sc[0]);
        uint256 nz2 = _negS(mulmod(b.z, b.z, r), r);
        for (uint256 i; i < t; ++i) {
            _copy(pts, (2 + i) * 128, q.all, g.slots[i] * 128, 128);
            s[2 + i] = mulmod(nz2, g.coeffs[i] % r, r);
        }
        _copy(pts, (2 + t) * 128, b.pr, 256, 256); // T1 T2
        (s[2 + t], s[3 + t]) = (_negS(b.x, r), _negS(mulmod(b.x, b.x, r), r));
        return G1Bls12381.msm(pts, s);
    }

    /// @dev δ = (z − z²)·Σy^i − z³·(2^n − 1).
    function _delta(B memory b, uint256 r) private pure returns (uint256) {
        uint256 z2 = mulmod(b.z, b.z, r);
        uint256 sumY;
        uint256 yi = 1;
        for (uint256 i; i < b.n; ++i) {
            sumY = addmod(sumY, yi, r);
            yi = mulmod(yi, b.y, r);
        }
        return
            addmod(mulmod(addmod(b.z, r - z2, r), sumY, r), r - mulmod(mulmod(z2, b.z, r), ((1 << b.n) - 1) % r, r), r);
    }

    /// @dev BP-2 alone: A + [x]S + Σ[−z − a·s_i]G_i + Σ[z + y^{-i}(z²2^i − b·s_{n−1−i})]H_i − [μ]Hb + [w(t̂ − ab)]U
    ///      + Σ[u_j²]L_j + Σ[u_j⁻²]R_j, `G_i` and `H_i` the first `n` of the fold's list.
    function _bp2Ref(Q memory q, B memory b) private view returns (bytes memory) {
        uint256 r = q.x.r;
        uint256 cnt = 2 * b.n + 4 + 2 * b.k;
        bytes memory pts = new bytes(cnt * 128);
        uint256[] memory sc = new uint256[](cnt);
        _copy(pts, 0, b.pr, 0, 256); // A S
        (sc[0], sc[1]) = (1, b.x);
        uint256[] memory uInv = new uint256[](b.k);
        for (uint256 j; j < b.k; ++j) {
            uInv[j] = _inv(b.u[j], r);
        }
        _bp2Vectors(q, b, uInv, pts, sc);
        uint256 at = 2 + 2 * b.n;
        _copy(pts, at * 128, q.all, SLOT_HB * 128, 128);
        _copy(pts, (at + 1) * 128, q.all, SLOT_U * 128, 128);
        (sc[at], sc[at + 1]) = (_negS(b.sc[1], r), mulmod(b.w, addmod(b.sc[2], r - mulmod(b.sc[3], b.sc[4], r), r), r));
        _copy(pts, (at + 2) * 128, b.pr, 512, 2 * b.k * 128); // L_1 R_1 …
        for (uint256 j; j < b.k; ++j) {
            sc[at + 2 + 2 * j] = mulmod(b.u[j], b.u[j], r);
            sc[at + 3 + 2 * j] = mulmod(uInv[j], uInv[j], r);
        }
        return G1Bls12381.msm(pts, sc);
    }

    /// @dev The `G_i` and `H_i` terms of BP-2 alone. `v` = [r, z², y⁻¹, y⁻ⁱ, 2ⁱ].
    function _bp2Vectors(Q memory q, B memory b, uint256[] memory uInv, bytes memory pts, uint256[] memory sc)
        private
        view
    {
        uint256[] memory s = _sv(b, uInv, q.x.r);
        uint256[5] memory v = [q.x.r, mulmod(b.z, b.z, q.x.r), _inv(b.y, q.x.r), 1, 1];
        for (uint256 i; i < b.n; ++i) {
            _copy(pts, (2 + i) * 128, q.all, (SLOT_GI + i) * 128, 128);
            sc[2 + i] = _negS(addmod(b.z, mulmod(b.sc[3], s[i], v[0]), v[0]), v[0]);
            _copy(pts, (2 + b.n + i) * 128, q.all, (3 + q.n + i) * 128, 128);
            uint256 h = addmod(mulmod(v[1], v[4], v[0]), v[0] - mulmod(b.sc[4], s[b.n - 1 - i], v[0]), v[0]);
            sc[2 + b.n + i] = addmod(b.z, mulmod(v[3], h, v[0]), v[0]);
            v[3] = mulmod(v[3], v[2], v[0]);
            v[4] = addmod(v[4], v[4], v[0]);
        }
    }

    /// @dev s_0 = Π u_j⁻¹, s_i = s_{i − 2^lg} · u_{k−1−lg}².
    function _sv(B memory b, uint256[] memory uInv, uint256 r) private pure returns (uint256[] memory s) {
        s = new uint256[](b.n);
        s[0] = 1;
        for (uint256 j; j < b.k; ++j) {
            s[0] = mulmod(s[0], uInv[j], r);
        }
        for (uint256 i = 1; i < b.n; ++i) {
            uint256 lg = _log2(i);
            uint256 uj = b.u[b.k - 1 - lg];
            s[i] = mulmod(s[i - (1 << lg)], mulmod(uj, uj, r), r);
        }
    }
}
