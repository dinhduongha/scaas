// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {IZetherVerifierCommon, IZetherInnerProductVerifier} from "./IZetherVerifier.sol";
import {ZetherTranscript as T} from "./ZetherTranscript.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {ZetherCurve, ZetherBls12381Curve} from "./ZetherVerifier.sol";

/// @title The inner-product verifier of the taxed payment (spec 2026-12-22-zether-taxed-payment ZTX-0013, ZTX-0014,
///        ZTX-0025): range proofs of 64 or 128 bits, each on a commitment given as terms on the fold's slots, and the one
///        MSM of the merged check.
/// @notice **UNAUDITED.** A new stateless instance beside the built one, which it reads and never edits: the built store
///         (`h ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63`) unchanged, and a second store of its own, `blob_ext() = G_64 … G_127 ‖
///         H_64 … H_127`. Both stores' keccak-256 are pinned and checked once, at construction.
interface IZetherTaxInnerProductVerifier is IZetherVerifierCommon {
    /// @notice One range proof of the list: its width (64 or 128) and its commitment `V = Σ coeffs[i]·slot[slots[i]]`,
    ///         slots of the caller's part of the fold (`G` at 0, its points from `3 + 2n`). A constant on `G` is a term on
    ///         slot 0. `V` is never formed as a point.
    struct Range {
        uint256 width;
        uint256[] slots;
        uint256[] coeffs;
    }

    /// @notice The caller's side of the merged check, as `IZetherInnerProductVerifier.SigmaFold`. A fold slot is a position
    ///         of `G ‖ Hb ‖ U ‖ G_0 … G_{n−1} ‖ H_0 … H_{n−1} ‖ points`, `n` = 128 when a range is 128 bits wide, else 64
    ///         (the plan's controller call 1: a list with no 128-bit proof does not read the second store).
    /// @param rho the fold challenge, `≢ 0` mod `r`.
    /// @param weight the weight of the first range-proof equation, `≢ 0` mod `r`.
    /// @param points the caller's points, concatenated, slots from `3 + 2n`.
    /// @param scalars the caller's weighted sum per slot, `3 + 2n + points` entries.
    /// @param ranges the range proofs in wire order.
    struct TaxFold {
        uint256 rho;
        uint256 weight;
        bytes points;
        uint256[] scalars;
        Range[] ranges;
    }

    /// @notice The built store, read unchanged.
    function generatorStore() external view returns (address);

    /// @notice The second store: `0x00 ‖ blob_ext()`.
    function generatorStoreExt() external view returns (address);

    /// @notice `blob_ext() = G_64 … G_127 ‖ H_64 … H_127` (128 points).
    function generatorsExt() external view returns (bytes memory);

    /// @notice The fold's generator slots for `n` = 64 or 128: `G ‖ Hb ‖ U ‖ G_0 … G_{n−1} ‖ H_0 … H_{n−1}`, read from the
    ///         two stores in ZTX-0013's order.
    function foldGenerators(uint256 n) external view returns (bytes memory);

    /// @notice One range proof of `width` bits of the point `V` on the running transcript `st`, its two equations folded
    ///         alone under a `ρ` that hashes `V ‖ proof`; the verdict and the new state.
    /// @dev Precondition: `st` binds `V` (as `IZetherInnerProductVerifier.verifyRange`).
    function verifyRange(bytes32 st, uint256 width, bytes calldata V, bytes calldata proof)
        external
        view
        returns (bool, bytes32);

    /// @notice The merged check: `rangeProofs` (the list's proofs concatenated) on the running transcript `st`, their
    ///         equations added to `fold`, and one MSM that must equal `O`.
    /// @dev A pure function of its inputs; the caller owns the soundness of `fold` (as `verifyFold` of the built one).
    function verifyFold(bytes32 st, TaxFold calldata fold, bytes calldata rangeProofs) external view returns (bool);
}

/// @title The curve-independent part of the taxed inner-product verifier.
abstract contract ZetherTaxInnerProductBase is ZetherCurve, IZetherTaxInnerProductVerifier {
    uint256 internal constant N64 = 64;
    uint256 internal constant N128 = 128;

    /// @notice The built inner-product verifier whose store this one reads.
    IZetherInnerProductVerifier public immutable innerProduct;
    address public immutable generatorStore;
    address public immutable generatorStoreExt;

    error InnerProductMismatch(address innerProduct);
    error GeneratorsMismatch();
    error GeneratorStoreFailed();

    /// @dev keccak-256 of the built blob and of `blob_ext()`, pinned by the curve.
    function _blobKeccak() internal pure virtual returns (bytes32);
    function _blobExtKeccak() internal pure virtual returns (bytes32);

    constructor(IZetherInnerProductVerifier innerProduct_) {
        if (!SigCheck.isContract(address(innerProduct_)) || innerProduct_.proofSystemId() != proofSystemId()) {
            revert InnerProductMismatch(address(innerProduct_));
        }
        innerProduct = innerProduct_;
        generatorStore = innerProduct_.generatorStore();
        if (keccak256(generators()) != _blobKeccak()) revert GeneratorsMismatch();
        uint256 p = _pointBytes();
        bytes memory blob = new bytes(N128 * p);
        for (uint32 i = 0; i < 64; ++i) {
            _put(blob, i, _gen("G", 64 + i), p);
            _put(blob, 64 + i, _gen("H", 64 + i), p);
        }
        if (keccak256(blob) != _blobExtKeccak()) revert GeneratorsMismatch();
        // SSTORE2, as the built store: runtime = 0x00 (STOP) ‖ blob
        bytes memory init = abi.encodePacked(hex"61", uint16(blob.length + 1), hex"80600c6000396000f3", hex"00", blob);
        address store;
        assembly ("memory-safe") { store := create(0, add(init, 32), mload(init)) }
        if (store == address(0)) revert GeneratorStoreFailed();
        generatorStoreExt = store;
    }

    function _store() internal view override returns (address) {
        return generatorStore;
    }

    function generatorsExt() public view returns (bytes memory blob) {
        uint256 len = N128 * _pointBytes();
        address store = generatorStoreExt;
        blob = new bytes(len);
        assembly ("memory-safe") { extcodecopy(store, add(blob, 32), 1, len) }
    }

    function foldGenerators(uint256 n) public view returns (bytes memory pts) {
        uint256 p = _pointBytes();
        pts = new bytes((3 + 2 * n) * p);
        bytes memory b = generators();
        _put(pts, 0, _base(), p);
        _copy(pts, p, b, 0, 66 * p); // Hb U G_0 … G_63: slots 1 to 66
        if (n == N64) {
            _copy(pts, 67 * p, b, 66 * p, 64 * p); // H_0 … H_63: slots 67 to 130
        } else if (n == N128) {
            bytes memory e = generatorsExt();
            _copy(pts, 67 * p, e, 0, 64 * p); // G_64 … G_127: slots 67 to 130
            _copy(pts, 131 * p, b, 66 * p, 64 * p); // H_0 … H_63: slots 131 to 194
            _copy(pts, 195 * p, e, 64 * p, 64 * p); // H_64 … H_127: slots 195 to 258
        } else {
            return "";
        }
    }

    function verifyRange(bytes32 st, uint256 width, bytes calldata V, bytes calldata proof)
        external
        view
        returns (bool, bytes32)
    {
        if (V.length != _pointBytes() || (width != N64 && width != N128)) return (false, st);
        uint256 ext = 3 + 2 * width;
        Range[] memory ranges = new Range[](1);
        ranges[0] = Range(width, new uint256[](1), new uint256[](1));
        (ranges[0].slots[0], ranges[0].coeffs[0]) = (ext, 1);
        TaxFold memory fold = TaxFold(_rho(st, bytes.concat(V, proof)), 1, V, new uint256[](ext + 1), ranges);
        return _fold(st, fold, proof);
    }

    function verifyFold(bytes32 st, TaxFold calldata fold, bytes calldata rangeProofs) external view returns (bool ok) {
        (ok,) = _fold(st, fold, rangeProofs);
    }

    struct BP {
        uint256 p;
        uint256 r;
        uint256 n; // this proof's width
        uint256 k; // its rounds
        uint256 hi; // the slot of H_0
        uint256 sOff;
        uint256 rho;
        uint256 wt; // the weight of the next equation
        uint256 at; // the slot of this proof's `A`
        uint256[] f; // the fold, one scalar per slot
        bytes pr; // this proof
        uint256[5] sc; // τ_x μ t̂ a b
        uint256 y;
        uint256 z;
        uint256 x;
        uint256 w;
        uint256[] u;
        uint256[] uInv;
    }

    function _rounds(uint256 width) internal pure returns (uint256) {
        return width == N64 ? 6 : 7;
    }

    function _len(uint256 width, uint256 p) internal pure returns (uint256) {
        return (4 + 2 * _rounds(width)) * p + 160;
    }

    /// @dev `n` of the fold (128 when a range is 128 bits wide, else 64) and the proofs' total length; `n` 0 when a width
    ///      is neither or a commitment's terms are malformed.
    function _shape(TaxFold memory fold, uint256 p) private pure returns (uint256 n, uint256 total) {
        n = N64;
        for (uint256 i; i < fold.ranges.length; ++i) {
            Range memory g = fold.ranges[i];
            if (g.width == N128) n = N128;
            else if (g.width != N64) return (0, 0);
            if (g.slots.length != g.coeffs.length) return (0, 0);
            for (uint256 t; t < g.slots.length; ++t) {
                if (g.slots[t] >= fold.scalars.length) return (0, 0);
            }
            total += _len(g.width, p);
        }
    }

    /// @dev `pts` = the fold's generators ‖ the caller's points ‖ `(A S T1 T2 (L_j R_j)_j)` per proof, one MSM. Every point
    ///      stays in `pts` with its scalar, 0 too: G1MSM's subgroup check is what admits it.
    function _fold(bytes32 st, TaxFold memory fold, bytes memory proofs) internal view returns (bool ok, bytes32) {
        BP memory b;
        b.p = _pointBytes();
        b.r = _order();
        (uint256 n, uint256 total) = _shape(fold, b.p);
        b.rho = fold.rho % b.r;
        b.wt = fold.weight % b.r;
        b.at = fold.scalars.length;
        if (
            n == 0 || b.rho == 0 || b.wt == 0 || proofs.length != total
                || fold.points.length + (3 + 2 * n) * b.p != b.at * b.p
        ) {
            return (false, st);
        }
        b.hi = 3 + n;
        uint256 more;
        for (uint256 i; i < fold.ranges.length; ++i) {
            more += 4 + 2 * _rounds(fold.ranges[i].width);
        }
        b.f = new uint256[](b.at + more);
        for (uint256 i; i < b.at; ++i) {
            b.f[i] = fold.scalars[i];
        }
        bytes memory pts = new bytes(b.f.length * b.p);
        _copy(pts, 0, foldGenerators(n), 0, (3 + 2 * n) * b.p);
        _copy(pts, (3 + 2 * n) * b.p, fold.points, 0, fold.points.length);
        uint256 off;
        for (uint256 i; i < fold.ranges.length; ++i) {
            b.n = fold.ranges[i].width;
            b.k = _rounds(b.n);
            b.sOff = (4 + 2 * b.k) * b.p;
            uint256 len = b.sOff + 160;
            b.pr = _slice(proofs, off, len);
            (ok, st) = _bpTranscript(st, b);
            if (!ok) return (false, st);
            _copy(pts, b.at * b.p, b.pr, 0, b.sOff);
            _bp1(b, fold.ranges[i]);
            _bp2(b);
            b.at += 4 + 2 * b.k;
            off += len;
        }
        return (_isZero(_msm(pts, b.f)), st);
    }

    /// @dev Reads the scalars of `b.pr` and draws its challenges (zether.md §9): every scalar `< r`, every challenge `≠ 0`;
    ///      `be4(n)` in `"bp.AS"`, so a 64-bit and a 128-bit proof never stand in for each other.
    function _bpTranscript(bytes32 st, BP memory b) private pure returns (bool, bytes32) {
        bytes memory pr = b.pr;
        for (uint256 i; i < 5; ++i) {
            b.sc[i] = _word(pr, b.sOff + 32 * i); // τ_x μ t̂ a b
            if (b.sc[i] >= b.r) return (false, st);
        }
        st = T.absorb(st, "bp.AS", abi.encodePacked(uint32(b.n), _slice(pr, 0, 2 * b.p)));
        (st, b.y) = T.challenge(st, "bp.y", b.r);
        (st, b.z) = T.challenge(st, "bp.z", b.r);
        st = T.absorb(st, "bp.T", _slice(pr, 2 * b.p, 2 * b.p));
        (st, b.x) = T.challenge(st, "bp.x", b.r);
        st = T.absorb(st, "bp.t", _slice(pr, b.sOff, 96));
        (st, b.w) = T.challenge(st, "bp.w", b.r);
        if (b.y == 0 || b.z == 0 || b.x == 0 || b.w == 0) return (false, st);
        b.u = new uint256[](b.k);
        for (uint256 j; j < b.k; ++j) {
            st = T.absorb(st, "ipa.LR", _slice(pr, (4 + 2 * j) * b.p, 2 * b.p));
            (st, b.u[j]) = T.challenge(st, "ipa.u", b.r);
            if (b.u[j] == 0) return (false, st);
        }
        return (true, st);
    }

    /// @dev BP-1 into the fold: [t̂ − δ]G + [τ_x]Hb − [z²]V − [x]T1 − [x²]T2, with `−[z²]V` as its terms on the
    ///      commitment's slots (ZTX-0013: the verifier never forms the combination as a point).
    function _bp1(BP memory b, Range memory g) private pure {
        uint256 r = b.r;
        uint256 w = b.wt;
        uint256 z2 = mulmod(b.z, b.z, r);
        uint256 sumY;
        uint256 yi = 1;
        for (uint256 i; i < b.n; ++i) {
            sumY = addmod(sumY, yi, r);
            yi = mulmod(yi, b.y, r);
        }
        // δ = (z − z²)·Σy^i − z³·(2^n − 1)
        uint256 delta =
            addmod(mulmod(addmod(b.z, r - z2, r), sumY, r), r - mulmod(mulmod(z2, b.z, r), ((1 << b.n) - 1) % r, r), r);
        _term(b.f, SLOT_G, w, addmod(b.sc[2], r - delta, r), r);
        _term(b.f, SLOT_HB, w, b.sc[0], r);
        uint256 nz2 = _negS(z2, r);
        for (uint256 t; t < g.slots.length; ++t) {
            _term(b.f, g.slots[t], w, mulmod(nz2, g.coeffs[t] % r, r), r);
        }
        _term(b.f, b.at + 2, w, _negS(b.x, r), r);
        _term(b.f, b.at + 3, w, _negS(mulmod(b.x, b.x, r), r), r);
        b.wt = mulmod(w, b.rho, r);
    }

    /// @dev BP-2 into the fold (zether.md §9): A + [x]S + Σ[−z − a·s_i]G_i + Σ[z + y^{-i}(z²2^i − b·s_i⁻¹)]H_i − [μ]Hb
    ///        + [w(t̂ − ab)]U + Σ[u_j²]L_j + Σ[u_j⁻²]R_j
    function _bp2(BP memory b) private view {
        uint256 r = b.r;
        uint256 w = b.wt;
        uint256 a = b.at;
        _term(b.f, a, w, 1, r);
        _term(b.f, a + 1, w, b.x, r);
        _bpVectorScalars(b);
        _term(b.f, SLOT_HB, w, _negS(b.sc[1], r), r);
        _term(b.f, SLOT_U, w, mulmod(b.w, addmod(b.sc[2], r - mulmod(b.sc[3], b.sc[4], r), r), r), r);
        for (uint256 j; j < b.k; ++j) {
            _term(b.f, a + 4 + 2 * j, w, mulmod(b.u[j], b.u[j], r), r);
            _term(b.f, a + 5 + 2 * j, w, mulmod(b.uInv[j], b.uInv[j], r), r);
        }
        b.wt = mulmod(w, b.rho, r);
    }

    /// @dev The `G_i` and `H_i` terms of BP-2: `G_i` from slot 3, `H_i` from `b.hi`, the first `n` of each.
    function _bpVectorScalars(BP memory b) private view {
        uint256 r = b.r;
        uint256 n = b.n;
        uint256[] memory s = _sVector(b);
        uint256 z2 = mulmod(b.z, b.z, r);
        uint256 yInv = _inv(b.y, r);
        uint256 yInvI = 1;
        uint256 twoI = 1;
        for (uint256 i; i < n; ++i) {
            uint256 t = addmod(b.z, mulmod(b.sc[3], s[i], r), r);
            _term(b.f, SLOT_GI + i, b.wt, _negS(t, r), r);
            // s_i⁻¹ = s_{n−1−i}
            t = addmod(mulmod(z2, twoI, r), r - mulmod(b.sc[4], s[n - 1 - i], r), r);
            t = addmod(b.z, mulmod(yInvI, t, r), r);
            _term(b.f, b.hi + i, b.wt, t, r);
            yInvI = mulmod(yInvI, yInv, r);
            twoI = addmod(twoI, twoI, r);
        }
    }

    /// @dev s_0 = Π u_j⁻¹, s_i = s_{i − 2^lg} · u_{k−1−lg}² (lg the top bit of i). Writes `b.uInv`.
    function _sVector(BP memory b) private view returns (uint256[] memory s) {
        uint256 r = b.r;
        s = new uint256[](b.n);
        b.uInv = new uint256[](b.k);
        s[0] = 1;
        for (uint256 j; j < b.k; ++j) {
            b.uInv[j] = _inv(b.u[j], r);
            s[0] = mulmod(s[0], b.uInv[j], r);
        }
        for (uint256 i = 1; i < b.n; ++i) {
            uint256 lg = _log2(i);
            uint256 uj = b.u[b.k - 1 - lg];
            s[i] = mulmod(s[i - (1 << lg)], mulmod(uj, uj, r), r);
        }
    }
}

/// @title The BLS12-381 taxed inner-product verifier (ZTX-0025).
contract ZetherTaxInnerProductVerifierBls12381 is ZetherTaxInnerProductBase, ZetherBls12381Curve {
    constructor(IZetherInnerProductVerifier ip) ZetherTaxInnerProductBase(ip) {}

    /// @dev `generators_bls12381.json` `blobKeccak` and `generators_ext_bls12381.json` `blobExtKeccak`.
    function _blobKeccak() internal pure override returns (bytes32) {
        return 0x092c963ae2d7fb947435cdd0a51d5bb581eb870ae4c1070683c6908b0d2c1708;
    }

    function _blobExtKeccak() internal pure override returns (bytes32) {
        return 0x486c723b8581893925021b13a152f47a2d40159981970362a56fefb0ef6b07af;
    }
}
