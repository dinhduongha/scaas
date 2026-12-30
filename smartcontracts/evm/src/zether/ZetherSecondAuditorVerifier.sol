// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherInnerProductVerifier} from "./IZetherVerifier.sol";
import {IZetherTaxInnerProductVerifier} from "./ZetherTaxInnerProduct.sol";
import {ZetherTranscript as T} from "./ZetherTranscript.sol";
import {ZetherFold as F} from "./ZetherFold.sol";
import {ZetherTaxRanges as L} from "./ZetherTaxRanges.sol";

/// @title The verifiers of `Z_TX2`, the transfer to `M` recipients whose every leg carries a second auditor's copy, and of
///        `Z_TX_TAX2`, the taxed payment with one on the payee's leg (spec 2026-12-27-second-auditor SAU-0010 to SAU-0012).
/// @notice **UNAUDITED.** A linked library with no state: it reads neither storage, `this` nor `msg.sender`, so its verdict is the
///         same called or delegate-called. The range proofs and the one MSM are the built inner-product verifiers', given by
///         the caller. Each entry takes its own op tag and id and no other form's. Points in slot order: the proof's Σ
///         points, then the statement's.
library ZetherSecondAuditorVerifier {
    bytes32 internal constant ID = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/aud2");
    bytes32 internal constant ID_TAX = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/tax/aud2");
    bytes32 internal constant OP_HASH = keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH");
    bytes32 internal constant OP_BUNDLE = keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE");
    bytes32 internal constant OP_TAX = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1/HASH");
    uint256 private constant P = 128;
    uint256 private constant MAX_RECIPIENTS = 16;
    uint256 private constant MAX_CLASS = 16;
    uint256 private constant FEE_AT = 288; // the header's fee word
    uint256 private constant POINTS = 544; // the header's 16 words, then `payId`
    uint256 private constant M_AT = POINTS + 7 * P; // be32(M), not a point: left out of the slots
    uint256 private constant BLOCK_AT = 512; // the rule block's 12 words
    uint256 private constant TAX_POINTS = 928; // header ‖ block ‖ taxClass
    uint256 private constant EXT = 131; // the slot of the first proof point: `G`, then the generators' blob
    // the statement's points in both forms: Y_f Y_a Y_c C_acc D_acc D_out C_deb, then the legs (`_y`)
    uint256 private constant Y_A = 1;
    uint256 private constant Y_C = 2;
    uint256 private constant C_ACC = 3;
    uint256 private constant D_ACC = 4;
    uint256 private constant D_OUT = 5;
    uint256 private constant C_DEB = 6;

    struct Ctx {
        bool tax; // the second auditor's copy on leg 0 alone, else on every leg
        uint256 m;
        uint256 a; // the slot of the proof's first point
        uint256 s; // the slot of the statement's first point
        bool aud; // the state's copies, from the statement's `Y_a` alone
        uint256 fee;
        uint256[] z; // z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j
        bytes32[] h; // the digests of the statement's points
        bytes pts; // the points the slots from `a` name: the proof's, then the statement's
        F.Fold x;
    }

    // ------------------------------------------------------------------ Z_TX2

    /// @notice Whether `proof` proves `statement` (SAU-0010), the refusals by its points (SAU-0011) and a fee of
    ///         2^64 or more included. A point outside the group reverts `BadPoint`, as the built form.
    /// @dev The token's, not refused here: the amount and the recipient word 0, the memo hash there exactly in `HASH` mode,
    ///      without a beneficiary the fee a multiple of `M`; the binding's tag and word (SAU-0031); the header's integer words
    ///      below 2^64, the deadline's among them, and the salt's 16 bytes, which the reference decoder refuses; `Y_c` the key of
    ///      the C the call names, whose UA the statement does not hold.
    /// @param ip The built inner-product verifier. It decides the answer: a token passes its own immutable, never a caller's value.
    function verifyTransfer(IZetherInnerProductVerifier ip, bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool)
    {
        Ctx memory k;
        k.m = _legs(statement, proof);
        if (k.m == 0) return false;
        k.a = EXT;
        if (!_sigma(k, statement, bytes.concat(statement[POINTS:M_AT], statement[M_AT + 32:]), proof)) return false;
        uint256[] memory v = new uint256[](k.m + 1); // V_v1 … V_vM V_b
        for (uint256 j; j < k.m; ++j) {
            v[j] = k.a + _p(k, j);
        }
        v[k.m] = k.a;
        return ip.verifyFold(
            k.x.st, IZetherInnerProductVerifier.SigmaFold(k.x.rho, k.x.w, k.pts, k.x.f, v), proof[_sigmaBytes(k):]
        );
    }

    /// @dev `M` of a statement and a proof of this form's op tag, id and lengths, the fee `< 2^64` (E5 reads it mod `r`), else 0.
    function _legs(bytes calldata st, bytes calldata pr) private pure returns (uint256 m) {
        if (st.length < M_AT + 32) return 0;
        m = uint256(bytes32(st[M_AT:]));
        if (m == 0 || m > MAX_RECIPIENTS || st.length != M_AT + 32 + 5 * P * m) return 0;
        bytes32 op = bytes32(st);
        if ((op != OP_HASH && op != OP_BUNDLE) || bytes32(st[32:]) != ID) return 0;
        if (_num(st, FEE_AT) >= L.W64) return 0;
        // Σ (6 + 6M)P + (4 + 3M)·32, then BP(v_1) … BP(v_M) and BP(b'), each 16P + 160
        if (pr.length != (6 + 6 * m) * P + (4 + 3 * m) * 32 + (m + 1) * (16 * P + 160)) return 0;
    }

    // ------------------------------------------------------------------ Z_TX_TAX2

    /// @notice Whether `proof` proves the taxed `statement` (SAU-0012), its words' ranges and refusals included. A point
    ///         outside the group reverts `BadPoint`.
    /// @dev What the token keeps itself is no refusal here, as on the built form (`IZetherTaxVerifier`), `Y_a` a party's key
    ///      among it, and as in `verifyTransfer` the binding, the header's other words and `Y_c` the key of the C the call names.
    /// @param ip The built taxed inner-product verifier. It decides the answer: a token passes its own immutable, never a caller's
    ///        value.
    function verifyTransferTax(IZetherTaxInnerProductVerifier ip, bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (L.Words memory w, bool ok) = _decode(statement);
        if (!ok) return false;
        Ctx memory k;
        k.tax = true;
        k.m = w.feeLeg ? 3 : 2;
        k.a = 3 + 2 * (L.wide(w) ? uint256(128) : 64);
        IZetherTaxInnerProductVerifier.Range[] memory l =
            L.list(w, [k.a + _p(k, 0), k.a + _p(k, 1), k.a + _p(k, 2), k.a], true);
        if (proof.length != _sigmaBytes(k) + L.proofBytes(l)) return false;
        if (!_sigma(k, statement, statement[TAX_POINTS:], proof)) return false;
        return ip.verifyFold(
            k.x.st, IZetherTaxInnerProductVerifier.TaxFold(k.x.rho, k.x.w, k.pts, k.x.f, l), proof[_sigmaBytes(k):]
        );
    }

    /// @dev ZTX-0011's decoder under this form's op tag, id and length `928 + 8P + 4P·M`: the block's words in range
    ///      (`feePayee` 0 exactly when `M` = 2), the header's fee `< 2^64`, `taxClass` in 1 to 16.
    function _decode(bytes calldata s) private pure returns (L.Words memory w, bool) {
        if (s.length < TAX_POINTS || bytes32(s) != OP_TAX || bytes32(s[32:]) != ID_TAX) return (w, false);
        w.feeLeg = _num(s, BLOCK_AT + 64) != 0;
        if (s.length != TAX_POINTS + (8 + 4 * (w.feeLeg ? 3 : 2)) * P) return (w, false);
        w.rateLo = _num(s, BLOCK_AT + 96);
        w.floor = _num(s, BLOCK_AT + 128);
        w.rateHi = _num(s, BLOCK_AT + 160);
        w.cap = _num(s, BLOCK_AT + 192);
        w.minAmt = _num(s, BLOCK_AT + 224);
        w.feeRateLo = _num(s, BLOCK_AT + 256);
        w.feeFloor = _num(s, BLOCK_AT + 288);
        uint256 class_ = _num(s, TAX_POINTS - 32);
        return (w, L.inRange(w) && _num(s, FEE_AT) < L.W64 && class_ != 0 && class_ <= MAX_CLASS);
    }

    function _num(bytes calldata s, uint256 at) private pure returns (uint256) {
        return uint256(bytes32(s[at:]));
    }

    // ------------------------------------------------------------------ the layout

    /// @dev Whether leg `j` carries the second auditor's copy.
    function _second(Ctx memory k, uint256 j) private pure returns (bool) {
        return !k.tax || j == 0;
    }

    /// @dev Leg `j`'s first point in the proof: `V_vj A_out_j A_aud_j A_Daud_j [A_aud2_j] A_Vvj` after `V_b A_y A_D A_deb A_bal
    ///      A_Vb`, `A_aud2_j` where the leg has the copy.
    function _p(Ctx memory k, uint256 j) private pure returns (uint256) {
        return k.tax && j != 0 ? 7 + 5 * j : 6 + 6 * j;
    }

    /// @dev Leg `j`'s first point in the statement: `Y_tj C_out_j C_aud_j D_aud_j [C_aud2_j]`.
    function _y(Ctx memory k, uint256 j) private pure returns (uint256) {
        return k.tax && j != 0 ? 8 + 4 * j : 7 + 5 * j;
    }

    /// @dev The bytes of the proof's Σ part: its points, then `4 + 3M` responses.
    function _sigmaBytes(Ctx memory k) private pure returns (uint256) {
        return _p(k, k.m) * P + (4 + 3 * k.m) * 32;
    }

    // ------------------------------------------------------------------ the refusals and the lines, both forms

    /// @dev The Σ side of the merged check over the statement's points `own`, into `k.x` and `k.pts`: the refusals, the
    ///      transcript, the lines. False: refused.
    function _sigma(Ctx memory k, bytes calldata statement, bytes memory own, bytes calldata proof)
        private
        pure
        returns (bool ok)
    {
        k.h = F.digests(own);
        k.aud = k.h[Y_A] != F.O;
        k.s = k.a + _p(k, k.m);
        uint256 n = _p(k, k.m) * P;
        (k.z, ok) = F.scalars(proof, n, 4 + 3 * k.m);
        if (!ok || !_statementHolds(k) || !_copiesAbsent(k, proof)) return false;
        k.fee = _num(statement, FEE_AT);
        k.pts = bytes.concat(proof[:n], own);
        k.x.f = new uint256[](k.a + k.pts.length / P);
        bytes32 st = T.absorb(T.absorb(T.init(), "statement", statement), "sigma.commit", proof[:n]);
        ok = F.open(k.x, st, "sigma.c", proof);
        if (ok) _lines(k.x, k);
    }

    /// @dev SAU-0011 and the built refusals: `Y_f`, `D_out`, `Y_c` and every `Y_tj` a point other than `O`; no two keys equal
    ///      among `Y_f`, `Y_c` and the `Y_tj`, and `Y_c` not `Y_a`; then each leg's copies (`_copies`). Two legs to one key are
    ///      refused here in both forms, as by the reference verifiers; the built transfer verifier leaves them to its token.
    ///      `Y_a` the key of a party is refused in the transfer; in the taxed form it is the token's, as the reference has it.
    function _statementHolds(Ctx memory k) private pure returns (bool) {
        bytes32[] memory h = k.h;
        (bytes32 yf, bytes32 yc) = (h[0], h[Y_C]);
        if (yf == F.O || h[D_OUT] == F.O || yc == F.O || yc == yf || yc == h[Y_A]) return false;
        bytes32 ya = k.tax ? F.O : h[Y_A]; // `O`, no party's key, where this form does not compare it
        if (yf == ya) return false;
        for (uint256 j; j < k.m; ++j) {
            bytes32 y = h[_y(k, j)];
            if (y == F.O || y == yf || y == yc || y == ya) return false;
            for (uint256 o; o < j; ++o) {
                if (h[_y(k, o)] == y) return false;
            }
            if (!_copies(k, j)) return false;
        }
        return true;
    }

    /// @dev Leg `j`'s copies. `D_aud_j` serves both auditors' copies: with either it is a point other than `O` and no other leg's;
    ///      with neither it is `O`. `C_aud_j` is `O` without the state's copies, and with them no other leg's. `C_aud2_j`,
    ///      where the leg has it, is a point other than `O` and no other leg's.
    function _copies(Ctx memory k, uint256 j) private pure returns (bool) {
        bytes32[] memory h = k.h;
        uint256 i = _y(k, j);
        bool second = _second(k, j);
        if (!k.aud && h[i + 2] != F.O) return false;
        if ((h[i + 3] != F.O) != (k.aud || second)) return false;
        if (second && h[i + 4] == F.O) return false;
        for (uint256 o; o < j; ++o) {
            uint256 e = _y(k, o);
            if (k.aud && h[e + 2] == h[i + 2]) return false;
            if (h[e + 3] == h[i + 3] && h[i + 3] != F.O) return false;
            if (second && h[e + 4] == h[i + 4]) return false;
        }
        return true;
    }

    /// @dev What no equation reads is not of the prover's choice: without the state's copies `A_aud_j` is `O`; on a leg with no
    ///      copy at all `A_Daud_j` is `O` and `z_tj` 0 too.
    function _copiesAbsent(Ctx memory k, bytes calldata proof) private pure returns (bool) {
        if (k.aud) return true;
        for (uint256 j; j < k.m; ++j) {
            uint256 at = (_p(k, j) + 2) * P;
            if (keccak256(proof[at:at + P]) != F.O) return false;
            if (_second(k, j)) continue;
            if (keccak256(proof[at + P:at + 2 * P]) != F.O || k.z[6 + 3 * j] != 0) return false;
        }
        return true;
    }

    /// @dev The lines, each `Σ z·P − [c]X − A` under its own power of `ρ`: E1 E2, the legs', E4 E5 E8.
    function _lines(F.Fold memory x, Ctx memory k) private pure {
        (uint256 nc, uint256 r1, uint256 a, uint256 s) = (F.R - x.c, F.R - 1, k.a, k.s);
        uint256[] memory z = k.z;
        // E1  [z_x]G − [c]Y_f − A_y        E2  [z_s]G − [c]D_out − A_D
        F.eq(x, [F.SLOT_G, s, a + 1, 0], [z[0], nc, r1, 0], 3);
        F.eq(x, [F.SLOT_G, s + D_OUT, a + 2, 0], [z[1], nc, r1, 0], 3);
        uint256 zv;
        for (uint256 j; j < k.m; ++j) {
            zv = addmod(zv, z[4 + 3 * j], F.R);
            _leg(x, k, j);
        }
        // E4  [Σz_vj]G + [z_s]Y_f − [c]C_deb − A_deb
        F.eq(x, [F.SLOT_G, s, s + C_DEB, a + 3], [zv, z[1], nc, r1], 4);
        // E5  [z_b + c·fee]G + [z_x]D_acc − [z_x]D_out − [c]C_acc + [c]C_deb − A_bal
        F.term(x, s + C_DEB, x.c);
        F.term(x, a + 4, r1);
        uint256 zb = addmod(z[2], mulmod(x.c, k.fee, F.R), F.R);
        F.eq(x, [F.SLOT_G, s + D_ACC, s + D_OUT, s + C_ACC], [zb, z[0], F.R - z[0], nc], 4);
        // E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
        F.eq(x, [F.SLOT_G, F.SLOT_HB, a, a + 5], [z[2], z[3], nc, r1], 4);
    }

    /// @dev Leg `j`: E3; E6 with the state's copies; E6′ with either auditor's; E6″ where the leg has the second's; E7. A line
    ///      left out leaves no gap in the powers.
    function _leg(F.Fold memory x, Ctx memory k, uint256 j) private pure {
        (uint256 nc, uint256 r1) = (F.R - x.c, F.R - 1);
        (uint256 a, uint256 y) = (k.a + _p(k, j), k.s + _y(k, j));
        (uint256 zv, uint256 zt) = (k.z[4 + 3 * j], k.z[6 + 3 * j]);
        bool second = _second(k, j);
        // E3_j  [z_vj]G + [z_s]Y_tj − [c]C_out_j − A_out_j
        F.eq(x, [F.SLOT_G, y, y + 1, a + 1], [zv, k.z[1], nc, r1], 4);
        // E6_j  [z_vj]G + [z_tj]Y_a − [c]C_aud_j − A_aud_j
        if (k.aud) F.eq(x, [F.SLOT_G, k.s + Y_A, y + 2, a + 2], [zv, zt, nc, r1], 4);
        // E6′_j  [z_tj]G − [c]D_aud_j − A_Daud_j        E6″_j  [z_vj]G + [z_tj]Y_c − [c]C_aud2_j − A_aud2_j
        if (k.aud || second) F.eq(x, [F.SLOT_G, y + 3, a + 3, 0], [zt, nc, r1, 0], 3);
        if (second) _legSecond(x, k, j);
        // E7_j  [z_vj]G + [z_gvj]Hb − [c]V_vj − A_Vvj
        F.eq(x, [F.SLOT_G, F.SLOT_HB, a, a + (second ? 5 : 4)], [zv, k.z[5 + 3 * j], nc, r1], 4);
    }

    /// @dev E6″_j; apart from `_leg`, whose stack is full in via-IR code generation.
    function _legSecond(F.Fold memory x, Ctx memory k, uint256 j) private pure {
        (uint256 a, uint256 y) = (k.a + _p(k, j), k.s + _y(k, j));
        F.eq(x, [F.SLOT_G, k.s + Y_C, y + 4, a + 4], [k.z[4 + 3 * j], k.z[6 + 3 * j], F.R - x.c, F.R - 1], 4);
    }
}
