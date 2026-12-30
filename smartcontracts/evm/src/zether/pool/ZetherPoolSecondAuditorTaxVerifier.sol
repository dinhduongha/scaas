// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {G1Bls12381} from "../ZetherCurves.sol";
import {ZetherFold as F} from "../ZetherFold.sol";
import {ZetherTaxRanges as Rg} from "../ZetherTaxRanges.sol";
import {ZetherTranscript as T} from "../ZetherTranscript.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherTaxInnerProductVerifier} from "../ZetherTaxInnerProduct.sol";
import {IZetherPoolTaxVerifier} from "./ZetherPoolTaxVerifier.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";
import {ZetherPoolSecondAuditorTypes as S} from "./ZetherPoolSecondAuditorTypes.sol";

/// @title The verifier of a taxed withdraw's link and range proofs with a second auditor C on the payee's leg (spec
///        2026-12-27-second-auditor SAU-0014): ZPX-0004's with `cA2_0`, `a7` and L7. One release's bytecode, linked.
/// @notice **UNAUDITED.** Stateless: no storage, no `this`, no `msg.sender`. The caller's points, in slot order from `a`:
///         `cCpW dW B1 B2 B3 Y_a (V_j a2_j a3_j a4_j a6_j)_j a1 a5 (Y_j c_j cA_j dA_j)_j`, the built verifier's, then `Y_c cA2_0
///         a7`.
library ZetherPoolSecondAuditorTaxVerifier {
    bytes32 private constant INIT = keccak256("SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1");
    // the points' indices: the six fixed ones, then `LEGS + 5j`
    uint256 private constant CCP_W = 0;
    uint256 private constant D_W = 1;
    uint256 private constant B1 = 2;
    uint256 private constant Y_A = 5;
    uint256 private constant LEGS = 6;

    bytes32 internal constant TH_PAY = keccak256(
        "ZetherPoolPayWithTaxSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass,bytes32 secondAuditorUA)"
    );
    bytes32 internal constant TH_CTX = keccak256(
        "ZetherPoolPayWithTaxSecondAuditorCtx(ZetherPoolPayWithTaxSecondAuditor p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)"
        "ZetherPoolPayWithTaxSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass,bytes32 secondAuditorUA)"
    );

    struct Ctx {
        uint256 m;
        uint256 a; // the slot of the first point
        bool aud; // the state's copies, from the statement's `Y_a` alone
        uint256[] z; // zS (zV_j zT_j zG_j)_j zR0 zR1, the sequence the fold's fork absorbs
        bytes pts;
        bytes32[] h; // their digests
        bytes32 ua; // the second auditor's
        IZetherTaxInnerProductVerifier.Range[] l;
        F.Fold x;
    }

    /// @notice The word ranges, the refusals by the points' bytes, then L1 to L7 and every range proof in one merged check. A
    ///         point outside the group reverts `BadPoint`.
    /// @dev What the entry keeps itself is no refusal here, as on the built verifier: the parties' keys are their UAs', the words
    ///      are the state's, the note's proof, and the opening proof `sigma.pok`, which is not read. `Y_c` is held to its UA here.
    ///      `Y_a` a leg's key and the range of `taxClass`, which is in the digest alone, are the entry's too.
    ///      Before the call the entry checks `dW`, `cCpW`, `dA_0` and `cA2_0` for `O`, to name `BadCredit`: here each is false.
    /// @param ip The built taxed inner-product verifier. It decides the answer: a token passes its own immutable, never a caller's
    ///        value.
    /// @param s The built statement: `digest` this entry's (`payWithTaxDigest`), `yA` `O` exactly without the state's copies.
    /// @param yC The second auditor's key, `secondAuditorUA` its UA.
    function verifyTaxLink(
        IZetherTaxInnerProductVerifier ip,
        IZetherPoolTaxVerifier.TaxLinkStatement calldata s,
        IZetherToken.G1 calldata yC,
        bytes32 secondAuditorUA,
        S.ZetherPoolTaxCreditSecondAuditor calldata credit,
        S.ZetherPoolTaxSigmaSecondAuditor calldata sigma,
        bytes calldata rangeProofs
    ) external view returns (bool) {
        Ctx memory k;
        k.ua = secondAuditorUA;
        return _opened(k, s, yC, credit, sigma) && _verified(k, ip, s, rangeProofs);
    }

    /// @dev The words, the points and every refusal by their bytes, into `k`.
    function _opened(
        Ctx memory k,
        IZetherPoolTaxVerifier.TaxLinkStatement calldata s,
        IZetherToken.G1 calldata yC,
        S.ZetherPoolTaxCreditSecondAuditor calldata credit,
        S.ZetherPoolTaxSigmaSecondAuditor calldata sigma
    ) private pure returns (bool) {
        Rg.Words memory w = _words(s);
        if (!Rg.inRange(w) || (!w.feeLeg && !_noFeeLeg(s, credit, sigma))) return false;
        k.m = w.feeLeg ? 3 : 2;
        k.a = 3 + 2 * (Rg.wide(w) ? uint256(128) : 64);
        k.pts = bytes.concat(_points(s, credit, sigma, k.m), abi.encode(yC, credit.net.cA2, sigma.a7));
        k.h = F.digests(k.pts);
        k.aud = k.h[Y_A] != F.O;
        k.l = Rg.list(w, [k.a + _ia(0), k.a + _ia(1), k.a + _ia(2), 0], false);
        return _responses(k, sigma) && _refusals(k) && _secondHolds(k);
    }

    /// @dev The transcript, the link in the fold, the merged check with the range proofs.
    function _verified(
        Ctx memory k,
        IZetherTaxInnerProductVerifier ip,
        IZetherPoolTaxVerifier.TaxLinkStatement calldata s,
        bytes calldata rangeProofs
    ) private view returns (bool) {
        if (rangeProofs.length != Rg.proofBytes(k.l)) return false;
        bytes32 st = _legs(k, _head(k, ip, s));
        if (!F.open(k.x, st, "e", bytes.concat(abi.encodePacked(k.z), rangeProofs))) return false;
        k.x.f = new uint256[](k.a + k.h.length);
        _link(k);
        return
            ip.verifyFold(
                k.x.st, IZetherTaxInnerProductVerifier.TaxFold(k.x.rho, k.x.w, k.pts, k.x.f, k.l), rangeProofs
            );
    }

    // ------------------------------------------------------------------ the words and the points

    function _words(IZetherPoolTaxVerifier.TaxLinkStatement calldata s) private pure returns (Rg.Words memory w) {
        w.rateLo = s.taxRateLo;
        w.floor = s.taxFloor;
        w.rateHi = s.taxRateHi;
        w.cap = s.taxCap;
        w.minAmt = s.minAmt;
        w.feeRateLo = s.feeRateLo;
        w.feeFloor = s.feeFloor;
        w.feeLeg = s.feePayee != 0;
    }

    /// @dev Without a fee leg its key, its credit and its part of the link are all `O` and 0.
    function _noFeeLeg(
        IZetherPoolTaxVerifier.TaxLinkStatement calldata s,
        S.ZetherPoolTaxCreditSecondAuditor calldata c,
        S.ZetherPoolTaxSigmaSecondAuditor calldata z
    ) private pure returns (bool) {
        bytes memory b = abi.encode(s.yFee, c.relayFee, z.relayFee);
        return keccak256(b) == keccak256(new bytes(b.length));
    }

    function _points(
        IZetherPoolTaxVerifier.TaxLinkStatement calldata s,
        S.ZetherPoolTaxCreditSecondAuditor calldata c,
        S.ZetherPoolTaxSigmaSecondAuditor calldata z,
        uint256 m
    ) private pure returns (bytes memory) {
        bytes memory a = bytes.concat(
            abi.encode(c.cCpW, c.dW, s.b1, s.b2, s.b3, s.yA), _legA(c.net.v, z.net), _legA(c.tax.v, z.tax)
        );
        bytes memory b = bytes.concat(
            abi.encode(z.a1, z.a5), abi.encode(s.yPayee, c.net.c, c.net.cA, c.net.dA), _legS(s.yTax, c.tax)
        );
        return
            m == 3 ? bytes.concat(a, _legA(c.relayFee.v, z.relayFee), b, _legS(s.yFee, c.relayFee)) : bytes.concat(a, b);
    }

    function _legA(IZetherToken.G1 calldata v, ZetherPoolTypes.ZetherPoolTaxSigmaLeg calldata z)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(v, z.a2, z.a3, z.a4, z.a6);
    }

    function _legS(IZetherToken.G1 calldata y, ZetherPoolTypes.ZetherPoolTaxCreditLeg calldata c)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(y, c.c, c.cA, c.dA);
    }

    /// @dev The index of leg `j`'s `V a2 a3 a4 a6`; of `a1 a5`; of leg `j`'s `Y c cA dA`; of `Y_c cA2_0 a7`.
    function _ia(uint256 j) private pure returns (uint256) {
        return LEGS + 5 * j;
    }

    function _i1(uint256 m) private pure returns (uint256) {
        return LEGS + 5 * m;
    }

    function _is(uint256 m, uint256 j) private pure returns (uint256) {
        return LEGS + 5 * m + 2 + 4 * j;
    }

    function _i2(uint256 m) private pure returns (uint256) {
        return LEGS + 9 * m + 2;
    }

    // ------------------------------------------------------------------ the refusals

    function _responses(Ctx memory k, S.ZetherPoolTaxSigmaSecondAuditor calldata s) private pure returns (bool) {
        uint256 n = 3 + 3 * k.m;
        uint256[] memory z = new uint256[](n);
        k.z = z;
        z[0] = s.zS;
        (z[1], z[2], z[3]) = (s.net.zV, s.net.zT, s.net.zG);
        (z[4], z[5], z[6]) = (s.tax.zV, s.tax.zT, s.tax.zG);
        if (k.m == 3) (z[7], z[8], z[9]) = (s.relayFee.zV, s.relayFee.zT, s.relayFee.zG);
        (z[n - 2], z[n - 1]) = (s.zR0, s.zR1);
        for (uint256 i; i < n; ++i) {
            if (z[i] >= F.R) return false;
        }
        return true;
    }

    /// @dev The built refusals by the points' bytes, with what C's copy moves on leg 0: `dA_0` and `a3_0` are points other than
    ///      `O` with the state's copies and without them, for L3_0 stands in both forms. Without the state's copies every other
    ///      `cA dA a3 a4` is `O` and `zT_1`, `zT_2` are 0, which no equation reads; with them each of the four is a point other
    ///      than `O`, and no two legs share a `cA` or a `dA`.
    function _refusals(Ctx memory k) private pure returns (bool) {
        bytes32[] memory h = k.h;
        uint256 a1 = _i1(k.m);
        if (h[CCP_W] == F.O || h[D_W] == F.O || h[a1] == F.O || h[a1 + 1] == F.O) return false;
        for (uint256 j; j < k.m; ++j) {
            (uint256 v, uint256 i) = (_ia(j), _is(k.m, j));
            if (h[v] == F.O || h[v + 1] == F.O || h[v + 4] == F.O || h[i] == F.O || h[i + 1] == F.O) return false;
            bool own = k.aud || j == 0; // the leg has a `t_j`
            if ((h[v + 2] != F.O) != own || (h[i + 3] != F.O) != own) return false;
            if ((h[v + 3] != F.O) != k.aud || (h[i + 2] != F.O) != k.aud) return false;
            if (!own && k.z[2 + 3 * j] != 0) return false;
            for (uint256 o; o < j; ++o) {
                uint256 e = _is(k.m, o);
                if (h[i] == h[e] || (k.aud && (h[i + 2] == h[e + 2] || h[i + 3] == h[e + 3]))) return false;
            }
        }
        return true;
    }

    /// @dev SAU-0011 for the pool's payment: `Y_c`, `cA2_0`, `a7` not `O`; `Y_c` its UA's key, and none of the legs' keys nor
    ///      `Y_a`.
    function _secondHolds(Ctx memory k) private pure returns (bool) {
        uint256 i = _i2(k.m);
        bytes32 c = k.h[i];
        if (c == F.O || k.h[i + 1] == F.O || k.h[i + 2] == F.O || c == k.h[Y_A]) return false;
        for (uint256 j; j < k.m; ++j) {
            if (c == k.h[_is(k.m, j)]) return false;
        }
        return ZetherTypes.UA.unwrap(ZetherTypes.toUA(_at(k, i))) == k.ua;
    }

    // ------------------------------------------------------------------ the transcript

    /// @dev The init string to `dW`.
    function _head(Ctx memory k, IZetherTaxInnerProductVerifier ip, IZetherPoolTaxVerifier.TaxLinkStatement calldata s)
        private
        view
        returns (bytes32 st)
    {
        st = T.absorb(INIT, "chainUid", abi.encode(s.chainUid));
        st = T.absorb(st, "chainid", abi.encode(s.chainId));
        st = T.absorb(st, "token", abi.encodePacked(s.token));
        st = T.absorb(st, "stmt", abi.encode(s.digest));
        st = T.absorb(st, "G", G1Bls12381.generator());
        st = T.absorb(st, "Hb", _hb(ip));
        st = T.absorb(st, "M", abi.encodePacked(uint8(k.m)));
        bytes32[3] memory ua = [s.payee, s.taxAccount, s.feePayee];
        for (uint256 j; j < k.m; ++j) {
            st = _pt(st, _label("Y", j), k, _is(k.m, j));
            st = T.absorb(st, _label("ua", j), abi.encode(ua[j]));
        }
        st = _pt(st, "Y_a", k, Y_A);
        st = T.absorb(st, "keyEpoch", abi.encodePacked(s.keyEpoch));
        st = _pt(st, "Y_c", k, _i2(k.m));
        st = T.absorb(st, "secondAuditorUA", abi.encode(k.ua));
        st = _pt(st, "B1", k, B1);
        st = _pt(st, "B2", k, B1 + 1);
        st = _pt(st, "B3", k, B1 + 2);
        st = _pt(st, "dW", k, D_W);
    }

    /// @dev The legs' credits, `cCpW`, then the commitments, `a5` last: `cA2_0` after `dA0`, `a7` after `a40`.
    function _legs(Ctx memory k, bytes32 st) private pure returns (bytes32) {
        uint256 i2 = _i2(k.m);
        for (uint256 j; j < k.m; ++j) {
            uint256 i = _is(k.m, j);
            st = _pt(st, _label("c", j), k, i + 1);
            st = _pt(st, _label("cA", j), k, i + 2);
            st = _pt(st, _label("dA", j), k, i + 3);
            if (j == 0) st = _pt(st, "cA2_0", k, i2 + 1);
            st = _pt(st, _label("V", j), k, _ia(j));
        }
        st = _pt(st, "cCpW", k, CCP_W);
        st = _pt(st, "a1", k, _i1(k.m));
        for (uint256 j; j < k.m; ++j) {
            uint256 v = _ia(j);
            st = _pt(st, _label("a2", j), k, v + 1);
            st = _pt(st, _label("a3", j), k, v + 2);
            st = _pt(st, _label("a4", j), k, v + 3);
            if (j == 0) st = _pt(st, "a7", k, i2 + 2);
            st = _pt(st, _label("a6", j), k, v + 4);
        }
        return _pt(st, "a5", k, _i1(k.m) + 1);
    }

    function _at(Ctx memory k, uint256 i) private pure returns (bytes memory b) {
        bytes memory pts = k.pts;
        b = new bytes(F.P);
        assembly ("memory-safe") { mcopy(add(b, 32), add(add(pts, 32), mul(i, 128)), 128) }
    }

    function _pt(bytes32 st, string memory label, Ctx memory k, uint256 i) private pure returns (bytes32) {
        return T.absorb(st, label, _at(k, i));
    }

    /// @dev A leg's label carries its index: `c0`, `c1`, `c2`.
    function _label(string memory l, uint256 j) private pure returns (string memory) {
        return string(abi.encodePacked(l, uint8(48 + j)));
    }

    /// @dev `Hb`, the built store's first point.
    function _hb(IZetherTaxInnerProductVerifier ip) private view returns (bytes memory h) {
        address store = ip.generatorStore();
        h = new bytes(F.P);
        assembly ("memory-safe") { extcodecopy(store, add(h, 32), 1, 128) }
    }

    // ------------------------------------------------------------------ the link in the fold

    /// @dev L1; per leg L2_j, L3_j where the leg has a `t_j`, L4_j with the state's copies, on leg 0 L7, L6_j; L5. Each `Σ z·P −
    ///      a − [e]X` under its own power of `ρ`; a line left out leaves no gap.
    function _link(Ctx memory k) private pure {
        (uint256 ne, uint256 r1, uint256 a) = (F.R - k.x.c, F.R - 1, k.a);
        uint256[] memory z = k.z;
        // L1  [zS]G − a1 − [e]dW
        F.eq(k.x, [F.SLOT_G, a + _i1(k.m), a + D_W, 0], [z[0], r1, ne, 0], 3);
        uint256 zw;
        for (uint256 j; j < k.m; ++j) {
            _leg(k, j, ne);
            zw = addmod(zw, z[1 + 3 * j], F.R);
        }
        // L5  [Σ zV_j]B1 + [zR0]B2 + [zR1]B3 − a5 − [e]cCpW
        uint256 n = z.length;
        F.term(k.x, a + CCP_W, ne);
        F.eq(k.x, [a + B1, a + B1 + 1, a + B1 + 2, a + _i1(k.m) + 1], [zw, z[n - 2], z[n - 1], r1], 4);
    }

    function _leg(Ctx memory k, uint256 j, uint256 ne) private pure {
        uint256 r1 = F.R - 1;
        (uint256 i, uint256 y) = (k.a + _ia(j), k.a + _is(k.m, j)); // V a2 a3 a4 a6, Y c cA dA
        (uint256 zv, uint256 zt) = (k.z[1 + 3 * j], k.z[2 + 3 * j]);
        // L2_j  [zV_j]G + [zS]Y_j − a2_j − [e]c_j
        F.eq(k.x, [F.SLOT_G, y, i + 1, y + 1], [zv, k.z[0], r1, ne], 4);
        // L3_j  [zT_j]G − a3_j − [e]dA_j
        if (k.aud || j == 0) F.eq(k.x, [F.SLOT_G, i + 2, y + 3, 0], [zt, r1, ne, 0], 3);
        // L4_j  [zV_j]G + [zT_j]Y_a − a4_j − [e]cA_j
        if (k.aud) F.eq(k.x, [F.SLOT_G, k.a + Y_A, i + 3, y + 2], [zv, zt, r1, ne], 4);
        // L7  [zV_0]G + [zT_0]Y_c − a7 − [e]cA2_0
        uint256 c = k.a + _i2(k.m);
        if (j == 0) F.eq(k.x, [F.SLOT_G, c, c + 2, c + 1], [zv, zt, r1, ne], 4);
        // L6_j  [zV_j]G + [zG_j]Hb − a6_j − [e]V_j
        F.eq(k.x, [F.SLOT_G, F.SLOT_HB, i + 4, i], [zv, k.z[3 + 3 * j], r1, ne], 4);
    }

    // ------------------------------------------------------------------ the entry's digest

    /// @notice SAU-0033: the statement digest under the token's domain `separator`; the circuit takes it mod `r`, the links and
    ///         the opening proofs whole.
    function payWithTaxDigest(
        bytes32 separator,
        S.ZetherPoolPayWithTaxSecondAuditor memory p,
        bytes32 envHash,
        S.ZetherPoolTaxCreditSecondAuditor memory credit,
        bytes32 memoHash,
        bytes32 deliveryHash,
        bytes32 auditorLinkHash
    ) internal pure returns (bytes32) {
        bytes32 creditHash = keccak256(abi.encode(credit));
        bytes32 payHash = keccak256(abi.encode(TH_PAY, p));
        return MessageHashUtils.toTypedDataHash(
            separator,
            keccak256(abi.encode(TH_CTX, payHash, envHash, creditHash, memoHash, deliveryHash, auditorLinkHash))
        );
    }
}
