// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {ITransferDisclosure} from "./ITransferDisclosure.sol";
import {IZetherSecondAuditor} from "./IZetherSecondAuditor.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {IZetherVerifier} from "./IZetherVerifier.sol";
import {ZetherTranscript} from "./ZetherTranscript.sol";
import {ZetherTypes} from "./ZetherTypes.sol";

/// @title Tiết lộ có chọn lọc cho MỌI Zether token (owner Z13): không state, không admin, không nâng cấp.
/// @notice **UNAUDITED.** Đọc từ token qua view (`transferEntry`, `verifier`,
///         `auditorKeyOf(entryRef)` (the key of the entry's auditor epoch, CTR-ZTH-0095), `chainUid`); đường cong do verifier của token quyết. Tách khỏi token (CTR-ZTH-0043).
///         Challenge ràng địa chỉ TOKEN, không phải contract này: opening không phụ thuộc nơi deploy.
///         Every kind reads `secondAuditorOf(entryRef)` first (SAU-0050): an entry with a second auditor has its record in
///         `secondAuditorEntry`, in a layout of its own; an entry without one is answered as before.
contract ZetherDisclosure is ITransferDisclosure {
    bytes private constant DISCLOSE_TAG = "SCAAS-ZETHER-DISCLOSE-V2";
    /// @dev `2^n_v` (n_v = 64, RS-NV64-1): trần của số tiền tiết lộ.
    uint256 private constant VALUE_BOUND = 1 << 64;

    /// @dev Leg `index` của một entry, cùng verifier và tham số đường cong của token.
    struct Leg {
        IZetherVerifier v;
        uint256 p;
        uint256 r;
        bytes yt;
        bytes cOut;
        bytes dOut;
        bytes cAud;
        bytes cAud2; // the second auditor's copy; empty where the entry or the leg has none
        bytes32 secondAuditorUA; // 0 for an entry without one
        bytes dAud; // the auditor copy's D: `[t_j]G` on a multi-recipient leg (review C0-1), `D_out` on the single format
        // Chaum-Pedersen `log_G(K) == log_B(M − [amount]G)`
        bytes k;
        bytes m;
        bytes b;
    }

    function verifyTransferAmount(
        address token,
        bytes32 entryRef,
        uint256 index,
        uint256 amount,
        OpeningKind kind,
        bytes calldata opening
    ) external view returns (bool) {
        Leg memory l = _leg(token, entryRef, index);
        if (amount >= VALUE_BOUND) return false; // [amount]G chỉ phụ thuộc amount mod r
        if (kind == OpeningKind.SENDER_S) {
            if (opening.length != 32) revert OpeningMalformed();
            uint256 s = abi.decode(opening, (uint256));
            if (s >= l.r) return false;
            uint256[] memory sc = new uint256[](3);
            (sc[0], sc[1], sc[2]) = (amount, s, l.r - 1);
            return keccak256(l.v.g1MulBase(s)) == keccak256(l.dOut)
                && _isO(l.v.g1Msm(bytes.concat(l.v.g1MulBase(1), l.yt, l.cOut), sc));
        }
        if (kind == OpeningKind.RECEIVER_X) {
            (l.k, l.m, l.b) = (l.yt, l.cOut, l.dOut);
        } else if (kind == OpeningKind.SENDER_CP) {
            (l.k, l.m, l.b) = (l.dOut, l.cOut, l.yt);
        } else if (kind == OpeningKind.SECOND_AUDITOR) {
            if (l.secondAuditorUA == 0) return false;
            if (l.cAud2.length == 0) revert NoSecondAuditorCopy(uint8(index)); // `index` is below the record's three legs
            return _secondAuditor(
                l,
                abi.encodePacked(
                    DISCLOSE_TAG, block.chainid, IMetaTx(token).chainUid(), token, entryRef, index, amount, uint8(kind)
                ),
                amount,
                opening
            );
        } else {
            // the key of the entry's auditor epoch (CTR-ZTH-0095, set-auditor spec §9): `K` is in the challenge, so an opening made
            // with one epoch's key never verifies against another's; the current key here would be a forgery path
            bytes memory ya = IZetherToken(token).auditorKeyOf(entryRef);
            if (ya.length == 0 || _isO(l.cAud)) return false; // token không auditor, hoặc người gửi bỏ auditor (Z12)
            (l.k, l.m, l.b) = (ya, l.cAud, l.dAud);
        }
        bytes memory pre = abi.encodePacked(
            DISCLOSE_TAG, block.chainid, IMetaTx(token).chainUid(), token, entryRef, index, amount, uint8(kind)
        );
        (bytes memory a1, bytes memory a2, uint256 z) = abi.decode(opening, (bytes, bytes, uint256));
        return _chaumPedersen(l, pre, amount, a1, a2, z);
    }

    /// @dev `Y_c` comes with the opening and the entry's stored word fixes it (a Zether UA is its key's hash): no key source is
    ///      read, so an old copy opens whatever happened since to the registry, the list or the shared key.
    function _secondAuditor(Leg memory l, bytes memory pre, uint256 amount, bytes calldata opening)
        private
        view
        returns (bool)
    {
        (bytes memory yc, bytes memory a1, bytes memory a2, uint256 z) =
            abi.decode(opening, (bytes, bytes, bytes, uint256));
        if (yc.length != l.p) revert OpeningMalformed();
        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(yc)) != l.secondAuditorUA) return false;
        (l.k, l.m, l.b) = (yc, l.cAud2, l.dAud);
        return _chaumPedersen(l, pre, amount, a1, a2, z);
    }

    /// @notice `C_out ‖ D_out ‖ C_aud ‖ D_aud` of leg `index` (`D_aud = D_out` on the single format), and `Y_t`; `C_aud2` last
    ///         where the leg has a second auditor's copy.
    function transferCiphertext(address token, bytes32 entryRef, uint256 index)
        external
        view
        returns (bytes memory encodedCiphertext, bytes memory encodedYTo)
    {
        Leg memory l = _leg(token, entryRef, index);
        return (bytes.concat(l.cOut, l.dOut, l.cAud, l.dAud, l.cAud2), l.yt);
    }

    /// @dev `[z]G − A1 − [e]K == O` và `[z]B − A2 − [e]M + [e·amount]G == O`,
    ///      `e = H(DISCLOSE_TAG ‖ chainid ‖ chainUid ‖ token ‖ entryRef ‖ index ‖ amount ‖ kind ‖ G ‖ K ‖ B ‖ M ‖ A1 ‖ A2)`
    ///      (CTR-ZTH-0036, CTR-ZTH-0040; the points in the token's G1 encoding).
    function _chaumPedersen(Leg memory l, bytes memory pre, uint256 amount, bytes memory a1, bytes memory a2, uint256 z)
        private
        view
        returns (bool)
    {
        if (a1.length != l.p || a2.length != l.p || z >= l.r) revert OpeningMalformed();
        if (_isO(l.k)) return false; // the key point K = O would make both equations trivial (mirrors the prover)
        bytes memory g = l.v.g1MulBase(1);
        // strong Fiat-Shamir (review C0-4): the statement points G, K, B, M are absorbed, in the token's own encoding
        uint256 e =
            ZetherTranscript.hashToScalar(keccak256(bytes.concat(bytes.concat(pre, g, l.k, l.b, l.m), a1, a2)), l.r);
        if (e == 0) return false;
        amount = mulmod(e, amount, l.r); // từ đây: e·amount
        if (!_cpEq(l, bytes.concat(g, a1, l.k), z, e, 0)) return false;
        return _cpEq(l, bytes.concat(l.b, a2, l.m, g), z, e, amount);
    }

    /// @dev `[z]P0 − P1 − [e]P2 (+ [extra]P3) == O`.
    function _cpEq(Leg memory l, bytes memory pts, uint256 z, uint256 e, uint256 extra) private view returns (bool) {
        uint256 n = pts.length / l.p;
        uint256[] memory sc = new uint256[](n);
        (sc[0], sc[1], sc[2]) = (z, l.r - 1, l.r - e);
        if (n == 4) sc[3] = extra;
        return _isO(l.v.g1Msm(pts, sc));
    }

    /// @dev `B_index` của `entryRef` trong `R = salt(16) ‖ B_1 ‖ … ‖ B_M`: bản ghi token giữ trong state (inline, hoặc
    ///      SSTORE2 ở commit-reveal; review C0-3). Token không ghi gì (ref lạ) ⇒ `UnknownEntry`. Định dạng một người nhận: `R` đúng `16 + 4P` byte,
    ///      `B = Y_t ‖ C_out ‖ D_out ‖ C_aud`, `D_aud = D_out`, chỉ `index = 0`; nhiều người nhận: `16 + 5P·M`,
    ///      `B_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` (review C0-1).
    function _leg(address token, bytes32 entryRef, uint256 index) private view returns (Leg memory l) {
        l.v = IZetherToken(token).verifier();
        l.p = l.v.g1EncodedBytes();
        l.r = l.v.groupOrder();
        IZetherSecondAuditor.SecondAuditorRecord memory c = IZetherSecondAuditor(token).secondAuditorOf(entryRef);
        if (c.secondAuditorUA != 0) {
            _legSecondAuditor(l, IZetherSecondAuditor(token).secondAuditorEntry(entryRef), c, entryRef, index);
            return l;
        }
        bytes memory all = IZetherToken(token).transferEntry(entryRef);
        if (all.length == 0) revert UnknownEntry(entryRef);
        uint256 len = 5 * l.p;
        if (all.length != 16 + 4 * l.p && (all.length < 16 || (all.length - 16) % len != 0)) {
            revert RecordMalformed(entryRef);
        }
        if (all.length == 16 + 4 * l.p) len = 4 * l.p; // the single format (a multi-recipient R is 16 + 5P·M: never 16 + 4P)
        if (16 + (index + 1) * len > all.length) revert BadRecipientIndex(index);
        uint256 o = 16 + index * len;
        (l.yt, l.cOut, l.dOut, l.cAud) =
        (_cut(all, o, l.p), _cut(all, o + l.p, l.p), _cut(all, o + 2 * l.p, l.p), _cut(all, o + 3 * l.p, l.p));
        l.dAud = len == 4 * l.p ? l.dOut : _cut(all, o + 4 * l.p, l.p);
    }

    /// @dev SAU-0038: leg `index` of `R2 = salt(16) ‖ layout(1) ‖ …`: a transfer's (`0x02`) six points a leg, `Y_tj ‖ C_out_j ‖ D_out ‖
    ///      C_aud_j ‖ D_aud_j ‖ C_aud2_j`; a taxed payment's (`0x03`) the same on leg 0 and the first five on the others. A pool
    ///      payout has no such record (`UnknownEntry`): its credit is opened off chain.
    function _legSecondAuditor(
        Leg memory l,
        bytes memory all,
        IZetherSecondAuditor.SecondAuditorRecord memory c,
        bytes32 entryRef,
        uint256 index
    ) private pure {
        if (all.length == 0) revert UnknownEntry(entryRef);
        bool taxed = c.form == 3; // the meta word's; the record's own byte must agree
        if (
            all.length != 17 + l.p * (taxed ? 5 * uint256(c.legs) + 1 : 6 * uint256(c.legs))
                || all[16] != (taxed ? bytes1(0x03) : bytes1(0x02))
        ) revert RecordMalformed(entryRef);
        if (index >= c.legs) revert BadRecipientIndex(index);
        uint256 o = 17 + l.p * (!taxed ? 6 * index : index == 0 ? 0 : 5 * index + 1);
        (l.yt, l.cOut, l.dOut) = (_cut(all, o, l.p), _cut(all, o + l.p, l.p), _cut(all, o + 2 * l.p, l.p));
        (l.cAud, l.dAud) = (_cut(all, o + 3 * l.p, l.p), _cut(all, o + 4 * l.p, l.p));
        if (!taxed || index == 0) l.cAud2 = _cut(all, o + 5 * l.p, l.p);
        l.secondAuditorUA = c.secondAuditorUA;
    }

    function _isO(bytes memory a) private pure returns (bool) {
        return keccak256(a) == keccak256(new bytes(a.length));
    }

    function _cut(bytes memory a, uint256 off, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            let d := add(out, 32)
            let s := add(add(a, 32), off)
            for { let i := 0 } lt(i, len) { i := add(i, 32) } { mstore(add(d, i), mload(add(s, i))) }
        }
    }
}
