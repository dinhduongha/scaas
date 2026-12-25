// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {IZetherVerifierCommon} from "./IZetherVerifier.sol";
import {ZetherTranscript as T} from "./ZetherTranscript.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {ZetherCurve, ZetherBls12381Curve} from "./ZetherVerifier.sol";
import {IZetherTaxInnerProductVerifier} from "./ZetherTaxInnerProduct.sol";

/// @notice What the taxed verifiers of both routes answer alike (ZTX-0010, ZTX-0025).
interface IZetherTaxVerifierCommon is IZetherVerifierCommon {
    /// @notice `keccak256(label ‖ "/tax")` over the curve's built label (ZTX-0010).
    function proofSystemIdTax() external pure returns (bytes32);

    /// @notice The taxed inner-product verifier this one folds its range proofs into, fixed at construction.
    function innerProduct() external view returns (IZetherTaxInnerProductVerifier);
}

/// @title The verifier of `Z_TX_TAX`, the taxed payment from the confidential balance (spec
///        2026-12-22-zether-taxed-payment ZTX-0010 to ZTX-0016, ZTX-0025).
interface IZetherTaxVerifier is IZetherTaxVerifierCommon {
    /// @notice The role of the balance route's taxed verifier (ZTX-0025): a one-word view that the pool route's does not
    ///         declare.
    function taxRoleBalance() external pure returns (bool);

    /// @notice ZTX-0011's decoder, ZTX-0016's refusals, then the one merged check of ZTX-0014. A point outside the
    ///         subgroup reverts `BadPoint` (the curve's MSM).
    /// @dev What the token keeps itself (the party words are their keys' UAs, a direct call's binding word: the digest of
    ///      the auditor's UA and flag with the copies (ABS-0011), 0 without them; `memoHash`, a fee's beneficiary, `amount`
    ///      and `recipient`, the auditor's key as a party) is no refusal here, as in the Rust reference verifier
    ///      (`TaxStatement::token_rules`).
    function verifyTransferTax(bytes calldata statement, bytes calldata proof) external view returns (bool);
}

/// @title What the taxed verifiers of the two routes share: the id, the inner-product verifier, the block's words,
///        the range list (ZTX-0013) and the fold's equations (ZTX-0014). One list for both routes: the
///        pool's (ZPX-0005) is this one without the balance row.
/// @notice **UNAUDITED.** The slots of a caller: `V_b` at `a`, `V_j` at `a + 6 + 5j`.
abstract contract ZetherTaxRules is ZetherCurve, IZetherTaxVerifierCommon {
    uint256 internal constant PPM = 1_000_000;
    uint256 internal constant W64 = 1 << 64;
    uint256 internal constant BP64 = 64;
    uint256 internal constant BP128 = 128;

    IZetherTaxInnerProductVerifier public immutable innerProduct;
    address public immutable generatorStore;

    error InnerProductMismatch(address innerProduct);

    constructor(IZetherTaxInnerProductVerifier innerProduct_) {
        if (!SigCheck.isContract(address(innerProduct_)) || innerProduct_.proofSystemId() != proofSystemId()) {
            revert InnerProductMismatch(address(innerProduct_));
        }
        innerProduct = innerProduct_;
        generatorStore = innerProduct_.generatorStore();
    }

    function _store() internal view override returns (address) {
        return generatorStore;
    }

    function proofSystemIdTax() public pure returns (bytes32) {
        return keccak256(abi.encodePacked(_psidLabel(), "/tax"));
    }

    /// @dev The block's numeric words and the header's fee, as the decoder reads them.
    struct Words {
        uint256 fee;
        uint256 rateLo;
        uint256 floor;
        uint256 rateHi;
        uint256 cap;
        uint256 minAmt;
        uint256 feeRateLo;
        uint256 feeFloor;
        bool feeLeg;
    }

    function _zero(bytes calldata a) internal pure returns (bool) {
        return keccak256(a) == keccak256(new bytes(a.length));
    }

    // ------------------------------------------------------------------ the range list (ZTX-0013)

    /// @dev A signed integer as a scalar: a negative one is `r −` its magnitude.
    function _signed(int256 v) private pure returns (uint256) {
        return v >= 0 ? uint256(v) : _order() - uint256(-v);
    }

    function _range(uint256 width, uint256[] memory slots, int256[] memory coeffs)
        private
        pure
        returns (IZetherTaxInnerProductVerifier.Range memory g)
    {
        g.width = width;
        g.slots = slots;
        g.coeffs = new uint256[](coeffs.length);
        for (uint256 i; i < coeffs.length; ++i) {
            g.coeffs[i] = _signed(coeffs[i]);
        }
    }

    function _two(uint256 a, uint256 b) private pure returns (uint256[] memory x) {
        x = new uint256[](2);
        (x[0], x[1]) = (a, b);
    }

    function _three(uint256 a, uint256 b, uint256 c) private pure returns (uint256[] memory x) {
        x = new uint256[](3);
        (x[0], x[1], x[2]) = (a, b, c);
    }

    function _twoI(int256 a, int256 b) private pure returns (int256[] memory x) {
        x = new int256[](2);
        (x[0], x[1]) = (a, b);
    }

    function _threeI(int256 a, int256 b, int256 c) private pure returns (int256[] memory x) {
        x = new int256[](3);
        (x[0], x[1], x[2]) = (a, b, c);
    }

    /// @dev Whether the list folds over the 128-wide generators: a 128-bit proof is in it (the plan's controller call 1),
    ///      a function of the words alone.
    function _wide(Words memory w) internal pure returns (bool) {
        bool exact = w.rateLo == w.rateHi && w.floor == w.cap;
        bool lowerByShift = w.rateLo == 0;
        bool upperFree = w.rateHi == PPM && w.cap == W64 - 1;
        bool feeByShift = w.feeRateLo == 0;
        return (!exact && (!lowerByShift || !upperFree)) || (w.feeLeg && !feeByShift);
    }

    /// @dev ZTX-0013's list in wire order, each commitment as terms on `G` (slot 0) and the slots of `V_0`, `V_1`, `V_2`,
    ///      `V_b` (`a` = the slot of `V_b`, `V_j` at `a + 6 + 5j`).
    function _ranges(Words memory w, uint256 a)
        internal
        pure
        returns (IZetherTaxInnerProductVerifier.Range[] memory l)
    {
        l = new IZetherTaxInnerProductVerifier.Range[](7);
        uint256 n = _boundRanges(w, a, l, _legRanges(w, a, l));
        assembly ("memory-safe") { mstore(l, n) }
    }

    /// @dev Rows 1 to 4: `V_0 − [minAmt]G`, `V_1` (`− [T_lo]G` when `ρ_lo = 0`), with a fee leg `V_2` (`− [F_lo]G` when
    ///      `p_lo = 0`), `V_b`.
    function _legRanges(Words memory w, uint256 a, IZetherTaxInnerProductVerifier.Range[] memory l)
        private
        pure
        returns (uint256 n)
    {
        l[n++] = _range(BP64, _two(a + 6, SLOT_G), _twoI(1, -int256(w.minAmt)));
        l[n++] = _range(BP64, _two(a + 11, SLOT_G), _twoI(1, w.rateLo == 0 ? -int256(w.floor) : int256(0)));
        if (w.feeLeg) {
            l[n++] = _range(BP64, _two(a + 16, SLOT_G), _twoI(1, w.feeRateLo == 0 ? -int256(w.feeFloor) : int256(0)));
        }
        uint256[] memory vb = new uint256[](1);
        int256[] memory one = new int256[](1);
        (vb[0], one[0]) = (a, 1);
        l[n++] = _range(BP64, vb, one);
    }

    /// @dev Rows 5 to 7: `Y` unless `lowerByShift`, `Z` unless `upperFree`, both at `w`; `X` at 128 with a fee leg unless
    ///      `feeByShift`.
    function _boundRanges(Words memory w, uint256 a, IZetherTaxInnerProductVerifier.Range[] memory l, uint256 n)
        private
        pure
        returns (uint256)
    {
        int256 ppm = int256(PPM);
        uint256 width = w.rateLo == w.rateHi && w.floor == w.cap ? BP64 : BP128;
        if (w.rateLo != 0) {
            l[n++] = _range(
                width, _three(a + 6, a + 11, SLOT_G), _threeI(-int256(w.rateLo), ppm, ppm - 1 - ppm * int256(w.floor))
            );
        }
        if (!(w.rateHi == PPM && w.cap == W64 - 1)) {
            l[n++] = _range(width, _three(a + 6, a + 11, SLOT_G), _threeI(int256(w.rateHi), -ppm, ppm * int256(w.cap)));
        }
        if (w.feeLeg && w.feeRateLo != 0) {
            l[n++] = _range(
                BP128,
                _three(a + 6, a + 16, SLOT_G),
                _threeI(-int256(w.feeRateLo), ppm, ppm - 1 - ppm * int256(w.feeFloor))
            );
        }
        return n;
    }

    /// @dev The bound proofs' bytes: 2,208 at 64 bits, 2,464 at 128 (BLS12-381), `(4 + 2k)P + 160`.
    function _bpLen(uint256 width) internal pure returns (uint256) {
        return (4 + 2 * (width == BP64 ? 6 : 7)) * _pointBytes() + 160;
    }

    struct Ctx {
        uint256 r;
        uint256 c;
        bytes32 st;
        uint256 rho;
        uint256 w; // the weight of the next equation
        uint256 a; // the slot of the proof's first point; `V_j` at `a + 6 + 5j`
        uint256 s; // the slot after the legs' points
        uint256 m;
        bool aud;
        uint256[] z; // z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j
        uint256[] f; // the fold, one scalar per slot
    }

    /// @dev One equation, `Σ [s_i] at_i`, into the fold under the next power of `ρ`.
    function _eq(Ctx memory x, uint256[4] memory slots, uint256[4] memory s, uint256 k) internal pure {
        for (uint256 i; i < k; ++i) {
            _term(x.f, slots[i], x.w, s[i], x.r);
        }
        x.w = mulmod(x.w, x.rho, x.r);
    }
}

/// @title The curve-independent part of the taxed verifier.
/// @notice **UNAUDITED.** Statement (ZTX-0011): the 16-word header, the 12-word rule block, `taxClass`, then
///         `Y_f Y_a C_acc D_acc D_out C_deb (Y_j C_out_j C_aud_j D_aud_j)_j` with `M = 2`, or 3 when the block's
///         `feePayee` is non-zero. Proof: the multi-recipient proof at `M` (Σ points, Σ scalars, `BP64(v_j)_j`, `BP64(b′)`),
///         then the bound proofs, rows 5 to 7 of ZTX-0013's list. Nothing here has a gas, block or width condition.
abstract contract ZetherTaxVerifierBase is ZetherTaxRules, IZetherTaxVerifier {
    bytes32 internal constant OP_TAX = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH");
    uint256 internal constant HEADER = 512;
    uint256 internal constant FEE_AT = 288;
    uint256 internal constant CLASS_AT = 896; // header ‖ block
    uint256 internal constant PTS_AT = 928;
    uint256 internal constant W96 = 1 << 96;
    uint256 internal constant MAX_CLASS = 16;

    function taxRoleBalance() external pure returns (bool) {
        return true;
    }

    // ------------------------------------------------------------------ the decoder (ZTX-0011)

    /// @dev ZTX-0011's order: op tag, id, `M` from `feePayee`, the length, the header's fee, the block's ranges, `taxClass`.
    ///      Every numeric word at `2^96` or above is refused first. `m` 0 when refused.
    function _decode(bytes calldata s) internal pure returns (Words memory w, uint256 m) {
        if (s.length < PTS_AT) return (w, 0);
        if (bytes32(s[0:32]) != OP_TAX || bytes32(s[32:64]) != proofSystemIdTax()) return (w, 0);
        w.feeLeg = bytes32(s[HEADER + 64:HEADER + 96]) != 0;
        uint256 legs = w.feeLeg ? 3 : 2;
        if (s.length != PTS_AT + (6 + 4 * legs) * _pointBytes()) return (w, 0);
        bool ok;
        (w.fee, ok) = _num(s, FEE_AT);
        if (!ok || w.fee >= W64) return (w, 0);
        uint256[7] memory v;
        for (uint256 i; i < 7; ++i) {
            (v[i], ok) = _num(s, HEADER + 96 + 32 * i);
            if (!ok) return (w, 0);
        }
        w.rateLo = v[0];
        w.floor = v[1];
        w.rateHi = v[2];
        w.cap = v[3];
        w.minAmt = v[4];
        w.feeRateLo = v[5];
        w.feeFloor = v[6];
        if (w.rateLo > PPM || w.rateHi > PPM || w.feeRateLo > PPM) return (w, 0);
        if (w.floor >= W64 || w.cap >= W64 || w.minAmt >= W64 || w.feeFloor >= W64) return (w, 0);
        if (!w.feeLeg && (w.feeRateLo != 0 || w.feeFloor != 0)) return (w, 0);
        uint256 cls = uint256(bytes32(s[CLASS_AT:CLASS_AT + 32]));
        if (cls == 0 || cls > MAX_CLASS) return (w, 0);
        m = legs;
    }

    function _num(bytes calldata s, uint256 at) private pure returns (uint256 v, bool ok) {
        v = uint256(bytes32(s[at:at + 32]));
        ok = v < W96;
    }

    // ------------------------------------------------------------------ the refusals (ZTX-0016)

    /// @dev Statement point `i` (from `Y_f`).
    function _sp(bytes calldata s, uint256 i) internal pure returns (bytes calldata) {
        uint256 p = _pointBytes();
        return s[PTS_AT + i * p:PTS_AT + (i + 1) * p];
    }

    /// @dev Point `k` (`Y_j`, `C_out_j`, `C_aud_j`, `D_aud_j`) of leg `j`.
    function _lp(bytes calldata s, uint256 j, uint256 k) internal pure returns (bytes calldata) {
        return _sp(s, 6 + 4 * j + k);
    }

    /// @dev By the points' bytes: `D_out = O`, a key `O`, two equal keys among `Y_f` and the legs'; without the auditor
    ///      (`Y_a = O`) every `C_aud_j`, `D_aud_j` is `O`; with it every `D_aud_j ≠ O` and no two legs share `C_aud` or
    ///      `D_aud`.
    function _refusals(bytes calldata s, uint256 m) internal pure returns (bool) {
        if (_zero(_sp(s, 4))) return false;
        bytes32[] memory keys = new bytes32[](m + 1);
        keys[0] = keccak256(_sp(s, 0));
        if (_zero(_sp(s, 0))) return false;
        for (uint256 j; j < m; ++j) {
            if (_zero(_lp(s, j, 0))) return false;
            keys[j + 1] = keccak256(_lp(s, j, 0));
        }
        for (uint256 i = 1; i <= m; ++i) {
            for (uint256 k; k < i; ++k) {
                if (keys[i] == keys[k]) return false;
            }
        }
        bool aud = !_zero(_sp(s, 1));
        for (uint256 j; j < m; ++j) {
            if (!aud) {
                if (!_zero(_lp(s, j, 2)) || !_zero(_lp(s, j, 3))) return false;
                continue;
            }
            if (_zero(_lp(s, j, 3))) return false;
            for (uint256 k; k < j; ++k) {
                if (keccak256(_lp(s, k, 2)) == keccak256(_lp(s, j, 2))) return false;
                if (keccak256(_lp(s, k, 3)) == keccak256(_lp(s, j, 3))) return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ the merged check (ZTX-0014)

    function verifyTransferTax(bytes calldata statement, bytes calldata proof) external view returns (bool) {
        (Words memory w, uint256 m) = _decode(statement);
        if (m == 0 || !_refusals(statement, m)) return false;
        uint256 ext = 3 + 2 * (_wide(w) ? BP128 : BP64);
        IZetherTaxInnerProductVerifier.Range[] memory l = _ranges(w, ext);
        uint256 rangeAt = (6 + 5 * m) * _pointBytes() + (4 + 3 * m) * 32;
        uint256 len = rangeAt;
        for (uint256 i; i < l.length; ++i) {
            len += _bpLen(l[i].width);
        }
        if (proof.length != len) return false;
        Ctx memory x;
        x.m = m;
        x.a = ext;
        x.s = ext + 6 + 5 * m;
        if (!_transcript(x, statement, proof) || !_sigma(x, proof, w.fee)) return false;
        bytes memory pts = bytes.concat(proof[0:(6 + 5 * m) * _pointBytes()], statement[PTS_AT:]);
        return
            innerProduct.verifyFold(
                x.st, IZetherTaxInnerProductVerifier.TaxFold(x.rho, x.w, pts, x.f, l), proof[rangeAt:]
            );
    }

    /// @dev The statement, the Σ commitments, `c`, then `ρ` from a fork that absorbs the whole proof (ZTX-0014); the Σ
    ///      responses, each `< r`; the fold's scalars, one per slot.
    function _transcript(Ctx memory x, bytes calldata statement, bytes calldata proof) internal pure returns (bool) {
        uint256 p = _pointBytes();
        uint256 sigma = (6 + 5 * x.m) * p;
        x.r = _order();
        x.aud = !_zero(_sp(statement, 1));
        x.st = T.absorb(T.init(), "statement", statement);
        x.st = T.absorb(x.st, "sigma.commit", proof[0:sigma]);
        (x.st, x.c) = T.challenge(x.st, "sigma.c", x.r);
        if (x.c == 0) return false;
        x.rho = _rho(x.st, proof);
        x.w = 1;
        x.z = new uint256[](4 + 3 * x.m);
        for (uint256 i; i < x.z.length; ++i) {
            x.z[i] = uint256(bytes32(proof[sigma + 32 * i:sigma + 32 * i + 32]));
            if (x.z[i] >= x.r) return false;
        }
        x.f = new uint256[](x.s + (6 + 4 * x.m));
        return true;
    }

    /// @dev The Σ part in ZTX-0014's order: E1 E2, (E3_j E6_j E6′_j E7_j)_j, E4 E5 E8. Proof points: `V_b A_y A_D A_deb
    ///      A_bal A_Vb (V_vj A_out_j A_aud_j A_Daud_j A_Vvj)_j`; statement points `Y_f Y_a C_acc D_acc D_out C_deb (Y_j
    ///      C_out_j C_aud_j D_aud_j)_j`. Without the auditor every `A_aud_j`, `A_Daud_j` is `O` and every `z_tj` 0, else
    ///      refused: no equation reads them.
    function _sigma(Ctx memory x, bytes calldata proof, uint256 fee) private pure returns (bool) {
        uint256 r = x.r;
        uint256 nc = r - x.c;
        uint256 r1 = r - 1;
        (uint256 a, uint256 s) = (x.a, x.s);
        // E1  [z_x]G − [c]Y_f − A_y
        _eq(x, [SLOT_G, s, a + 1, 0], [x.z[0], nc, r1, 0], 3);
        // E2  [z_s]G − [c]D_out − A_D
        _eq(x, [SLOT_G, s + 4, a + 2, 0], [x.z[1], nc, r1, 0], 3);
        uint256 zv;
        for (uint256 j; j < x.m; ++j) {
            if (!_leg(x, proof, j)) return false;
            zv = addmod(zv, x.z[4 + 3 * j], r);
        }
        // E4  [Σz_vj]G + [z_s]Y_f − [c]C_deb − A_deb
        _eq(x, [SLOT_G, s, s + 5, a + 3], [zv, x.z[1], nc, r1], 4);
        _e5(x, fee);
        // E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
        _eq(x, [SLOT_G, SLOT_HB, a, a + 5], [x.z[2], x.z[3], nc, r1], 4);
        return true;
    }

    /// @dev E5  [z_b + c·fee]G + [z_x]D_acc − [z_x]D_out − [c]C_acc + [c]C_deb − A_bal
    function _e5(Ctx memory x, uint256 fee) private pure {
        uint256 r = x.r;
        _term(x.f, SLOT_G, x.w, addmod(x.z[2], mulmod(x.c, fee, r), r), r);
        _term(x.f, x.s + 3, x.w, x.z[0], r);
        _term(x.f, x.s + 4, x.w, _negS(x.z[0], r), r);
        _term(x.f, x.s + 2, x.w, r - x.c, r);
        _term(x.f, x.s + 5, x.w, x.c, r);
        _term(x.f, x.a + 4, x.w, r - 1, r);
        x.w = mulmod(x.w, x.rho, r);
    }

    /// @dev Leg `j`: E3_j, with the auditor E6_j and E6′_j, E7_j.
    function _leg(Ctx memory x, bytes calldata proof, uint256 j) private pure returns (bool) {
        uint256 nc = x.r - x.c;
        uint256 l = x.a + 6 + 5 * j; // V_vj
        uint256 t = x.s + 6 + 4 * j; // Y_j
        uint256 zvj = x.z[4 + 3 * j];
        uint256 ztj = x.z[6 + 3 * j];
        // E3_j  [z_vj]G + [z_s]Y_j − [c]C_out_j − A_out_j
        _eq(x, [SLOT_G, t, t + 1, l + 1], [zvj, x.z[1], nc, x.r - 1], 4);
        if (x.aud) {
            // E6_j  [z_vj]G + [z_tj]Y_a − [c]C_aud_j − A_aud_j        E6′_j  [z_tj]G − [c]D_aud_j − A_Daud_j
            _eq(x, [SLOT_G, x.s + 1, t + 2, l + 2], [zvj, ztj, nc, x.r - 1], 4);
            _eq(x, [SLOT_G, t + 3, l + 3, 0], [ztj, nc, x.r - 1, 0], 3);
        } else if (ztj != 0 || !_zero(_pf(proof, 6 + 5 * j + 2)) || !_zero(_pf(proof, 6 + 5 * j + 3))) {
            return false;
        }
        // E7_j  [z_vj]G + [z_gvj]Hb − [c]V_vj − A_Vvj
        _eq(x, [SLOT_G, SLOT_HB, l, l + 4], [zvj, x.z[5 + 3 * j], nc, x.r - 1], 4);
        return true;
    }

    /// @dev Proof point `i`.
    function _pf(bytes calldata proof, uint256 i) internal pure returns (bytes calldata) {
        uint256 p = _pointBytes();
        return proof[i * p:(i + 1) * p];
    }
}

/// @title The BLS12-381 taxed verifier (ZTX-0025): an env dependency of the release beside the transfer and burn verifiers.
contract ZetherTaxVerifierBls12381 is ZetherTaxVerifierBase, ZetherBls12381Curve {
    constructor(IZetherTaxInnerProductVerifier ip) ZetherTaxRules(ip) {}
}
