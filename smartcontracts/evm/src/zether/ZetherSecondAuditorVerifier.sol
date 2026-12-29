// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherInnerProductVerifier} from "./IZetherVerifier.sol";
import {ZetherTranscript as T} from "./ZetherTranscript.sol";
import {ZetherFold as F} from "./ZetherFold.sol";

/// @title The verifier of `Z_TX2`: the transfer to `M` recipients whose every leg carries a second auditor's copy
///        (spec 2026-12-27-second-auditor SAU-0010, SAU-0011).
/// @notice **UNAUDITED.** A linked library with no state: it reads neither storage, `this` nor `msg.sender`, so its verdict is the
///         same called or delegate-called. The range proofs and the one MSM are the built inner-product verifier's, given by
///         the caller. Points in slot order: the proof's Σ points, then the statement's.
library ZetherSecondAuditorVerifier {
    bytes32 internal constant ID = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/aud2");
    bytes32 internal constant OP_HASH = keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH");
    bytes32 internal constant OP_BUNDLE = keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE");
    uint256 private constant P = 128;
    uint256 private constant MAX_RECIPIENTS = 16;
    uint256 private constant FEE_AT = 288; // the header's fee word
    uint256 private constant POINTS = 544; // the header's 16 words, then `payId`
    uint256 private constant M_AT = POINTS + 7 * P; // be32(M), not a point: left out of the slots
    uint256 private constant A = 131; // the slot of the first proof point: `G`, then the generators' blob
    // the statement's points: Y_f Y_a Y_c C_acc D_acc D_out C_deb (Y_tj C_out_j C_aud_j D_aud_j C_aud2_j)_j
    uint256 private constant Y_A = 1;
    uint256 private constant Y_C = 2;
    uint256 private constant C_ACC = 3;
    uint256 private constant D_ACC = 4;
    uint256 private constant D_OUT = 5;
    uint256 private constant C_DEB = 6;
    uint256 private constant LEGS = 7;

    struct Ctx {
        uint256 m;
        uint256 s; // the slot of the statement's first point
        bool aud; // the state's copies, from the statement's `Y_a` alone
        uint256 fee;
        uint256[] z; // z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j
        bytes32[] h; // the digests of the statement's points
    }

    /// @notice Whether `proof` proves `statement` (SAU-0010), the statement's refusals included (SAU-0011). `ip`: the built
    ///         inner-product verifier the caller trusts. A point outside the group reverts `BadPoint`, as the built form.
    function verifyTransfer(IZetherInnerProductVerifier ip, bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool)
    {
        Ctx memory k;
        k.m = _legs(statement, proof);
        if (k.m == 0) return false;
        uint256 sigma = (6 + 6 * k.m) * P;
        bytes memory pts = bytes.concat(statement[POINTS:M_AT], statement[M_AT + 32:]);
        k.h = F.digests(pts);
        k.aud = k.h[Y_A] != F.O;
        if (!_statementHolds(k) || !_copiesAbsent(k, proof)) return false;
        bool ok;
        (k.z, ok) = F.scalars(proof, sigma, 4 + 3 * k.m);
        if (!ok) return false;
        k.s = A + sigma / P;
        k.fee = uint256(bytes32(statement[FEE_AT:]));
        F.Fold memory x;
        x.f = new uint256[](k.s + k.h.length);
        bytes32 st = T.absorb(T.absorb(T.init(), "statement", statement), "sigma.commit", proof[:sigma]);
        if (!F.open(x, st, "sigma.c", proof)) return false;
        _lines(x, k);
        return ip.verifyFold(x.st, _sigma(x, k.m, bytes.concat(proof[:sigma], pts)), proof[sigma + 32 * k.z.length:]);
    }

    /// @dev `M` of a statement and a proof of this form's op tag, id and lengths, else 0.
    function _legs(bytes calldata st, bytes calldata pr) private pure returns (uint256 m) {
        if (st.length < M_AT + 32) return 0;
        m = uint256(bytes32(st[M_AT:]));
        if (m == 0 || m > MAX_RECIPIENTS || st.length != M_AT + 32 + 5 * P * m) return 0;
        bytes32 op = bytes32(st);
        if ((op != OP_HASH && op != OP_BUNDLE) || bytes32(st[32:]) != ID) return 0;
        // Σ (6 + 6M)P + (4 + 3M)·32, then BP(v_1) … BP(v_M) and BP(b'), each 16P + 160
        if (pr.length != (6 + 6 * m) * P + (4 + 3 * m) * 32 + (m + 1) * (16 * P + 160)) return 0;
    }

    /// @dev SAU-0011 and the built refusals: `Y_f`, `D_out`, `Y_c` and every `Y_tj`, `D_aud_j`, `C_aud2_j` a point other than
    ///      `O`; no two keys equal among `Y_f`, `Y_c` and the `Y_tj`, and `Y_c` not `Y_a`; no `D_aud` or `C_aud2` on two legs,
    ///      no `C_aud` with the state's copies; every `C_aud_j` is `O` without them. Two legs to one key are refused here as by
    ///      the reference verifier; the built verifier leaves them to its token.
    function _statementHolds(Ctx memory k) private pure returns (bool) {
        bytes32[] memory h = k.h;
        (bytes32 yf, bytes32 yc) = (h[0], h[Y_C]);
        if (yf == F.O || h[D_OUT] == F.O || yc == F.O || yc == yf || yc == h[Y_A]) return false;
        for (uint256 i = LEGS; i < h.length; i += 5) {
            if (h[i] == F.O || h[i] == yf || h[i] == yc) return false;
            if (h[i + 3] == F.O || h[i + 4] == F.O) return false;
            if (!k.aud && h[i + 2] != F.O) return false;
            for (uint256 o = LEGS; o < i; o += 5) {
                if (h[o] == h[i]) return false;
                if (h[o + 3] == h[i + 3] || h[o + 4] == h[i + 4] || (k.aud && h[o + 2] == h[i + 2])) return false;
            }
        }
        return true;
    }

    /// @dev Without the state's copies no equation reads `A_aud_j`: it is `O`, not a byte of the prover's choice.
    function _copiesAbsent(Ctx memory k, bytes calldata proof) private pure returns (bool) {
        if (k.aud) return true;
        for (uint256 j; j < k.m; ++j) {
            uint256 at = (6 + 6 * j + 2) * P;
            if (keccak256(proof[at:at + P]) != F.O) return false;
        }
        return true;
    }

    /// @dev SAU-0010's lines, each `Σ z·P − [c]X − A` under its own power of `ρ`. The proof's points: `V_b A_y A_D A_deb A_bal
    ///      A_Vb (V_vj A_out_j A_aud_j A_Daud_j A_aud2_j A_Vvj)_j`.
    function _lines(F.Fold memory x, Ctx memory k) private pure {
        (uint256 nc, uint256 r1, uint256 s) = (F.R - x.c, F.R - 1, k.s);
        uint256[] memory z = k.z;
        // E1  [z_x]G − [c]Y_f − A_y        E2  [z_s]G − [c]D_out − A_D
        F.eq(x, [F.SLOT_G, s, A + 1, 0], [z[0], nc, r1, 0], 3);
        F.eq(x, [F.SLOT_G, s + D_OUT, A + 2, 0], [z[1], nc, r1, 0], 3);
        uint256 zv;
        for (uint256 j; j < k.m; ++j) {
            zv = addmod(zv, z[4 + 3 * j], F.R);
            _leg(x, k, j);
        }
        // E4  [Σz_vj]G + [z_s]Y_f − [c]C_deb − A_deb
        F.eq(x, [F.SLOT_G, s, s + C_DEB, A + 3], [zv, z[1], nc, r1], 4);
        // E5  [z_b + c·fee]G + [z_x]D_acc − [z_x]D_out − [c]C_acc + [c]C_deb − A_bal
        F.term(x, s + C_DEB, x.c);
        F.term(x, A + 4, r1);
        F.eq(
            x,
            [F.SLOT_G, s + D_ACC, s + D_OUT, s + C_ACC],
            [addmod(z[2], mulmod(x.c, k.fee, F.R), F.R), z[0], F.R - z[0], nc],
            4
        );
        // E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
        F.eq(x, [F.SLOT_G, F.SLOT_HB, A, A + 5], [z[2], z[3], nc, r1], 4);
    }

    /// @dev Leg `j`: E3, E6 with the state's copies (left out it leaves no gap), E6′ and E6″ in both forms, E7.
    function _leg(F.Fold memory x, Ctx memory k, uint256 j) private pure {
        (uint256 nc, uint256 r1) = (F.R - x.c, F.R - 1);
        uint256 a = A + 6 + 6 * j; // V_v A_out A_aud A_Daud A_aud2 A_Vv
        uint256 y = k.s + LEGS + 5 * j; // Y_t C_out C_aud D_aud C_aud2
        (uint256 zv, uint256 zt) = (k.z[4 + 3 * j], k.z[6 + 3 * j]);
        // E3_j  [z_vj]G + [z_s]Y_tj − [c]C_out_j − A_out_j
        F.eq(x, [F.SLOT_G, y, y + 1, a + 1], [zv, k.z[1], nc, r1], 4);
        // E6_j  [z_vj]G + [z_tj]Y_a − [c]C_aud_j − A_aud_j
        if (k.aud) F.eq(x, [F.SLOT_G, k.s + Y_A, y + 2, a + 2], [zv, zt, nc, r1], 4);
        // E6′_j  [z_tj]G − [c]D_aud_j − A_Daud_j        E6″_j  [z_vj]G + [z_tj]Y_c − [c]C_aud2_j − A_aud2_j
        F.eq(x, [F.SLOT_G, y + 3, a + 3, 0], [zt, nc, r1, 0], 3);
        F.eq(x, [F.SLOT_G, k.s + Y_C, y + 4, a + 4], [zv, zt, nc, r1], 4);
        // E7_j  [z_vj]G + [z_gvj]Hb − [c]V_vj − A_Vvj
        F.eq(x, [F.SLOT_G, F.SLOT_HB, a, a + 5], [zv, k.z[5 + 3 * j], nc, r1], 4);
    }

    /// @dev The fold with the slots of the range proofs' commitments, in wire order: `V_v1 … V_vM V_b`.
    function _sigma(F.Fold memory x, uint256 m, bytes memory pts)
        private
        pure
        returns (IZetherInnerProductVerifier.SigmaFold memory)
    {
        uint256[] memory v = new uint256[](m + 1);
        for (uint256 j; j < m; ++j) {
            v[j] = A + 6 + 6 * j;
        }
        v[m] = A;
        return IZetherInnerProductVerifier.SigmaFold(x.rho, x.w, pts, x.f, v);
    }
}
