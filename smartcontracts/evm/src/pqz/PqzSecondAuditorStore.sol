// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzSecondAuditor} from "./IPqzSecondAuditor.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzTaxLib} from "./PqzTaxLib.sol";

/// @title What a PQZ payment with a second auditor C keeps in state (SAU-0034, SAU-0038): the record words and the list, and where
///        every object of its one or two blobs stands. `internal`, compiled into the libraries that land and read such payments.
/// @notice **UNAUDITED.** The form is taken from the meta word, the token's opening flag and a taxed payment's record, and the
///         stored length must then be exactly that layout's; no built function reads these blobs and none of these reads a
///         built one.
library PqzSecondAuditorStore {
    /// @notice The meta word's `form`.
    uint256 internal constant TRANSFER = 1;
    uint256 internal constant TRANSFER_OPENING = 2;
    uint256 internal constant TAXED = 3;
    uint256 internal constant POOL = 4;
    uint256 internal constant POOL_TAXED = 5;
    /// @notice The count byte's top bit, on every blob of a payment with C and on no other: a reader that knows the built forms alone
    ///         sees 129 key versions or more and refuses.
    uint256 internal constant MARK = 0x80;
    /// @dev PPX-0043: the terms of a taxed pool payout in its main blob.
    uint256 private constant TERMS = 44;

    // ------------------------------------------------------------------ the writes

    /// @notice The two record words, the entry of C's list and the event, once at the landing of `ref`. The meta word from its low
    ///         bit: `index` (64), `stateCopy` (1), `pool` (1), `legs` (8), `form` (8), `landedBlock` (64).
    function land(bytes32 ref, bytes32 secondAuditorUA, bool stateCopy, uint256 legs, uint256 form) internal {
        PqzCore.PqzStorage storage s = PqzCore.$();
        bytes32[] storage list = s.secondAuditorEntries[secondAuditorUA];
        uint64 index = uint64(list.length);
        bool pool = form >= POOL;
        list.push(ref);
        s.entrySecondAuditor[ref] = secondAuditorUA;
        s.entrySecondAuditorMeta[ref] = uint256(index) | (stateCopy ? 1 << 64 : 0) | (pool ? 1 << 65 : 0) | (legs << 66)
            | (form << 74) | (uint256(uint64(block.number)) << 82);
        emit IPqzSecondAuditor.SecondAuditorNamed(secondAuditorUA, ref, index, pool);
    }

    /// @notice The reference's word, never written for 0. A taxed payment from a balance keeps its reference in `R`.
    function storePayId(bytes32 ref, bytes32 payId) internal {
        if (payId != 0) PqzCore.$().entrySecondAuditorPayId[ref] = payId;
    }

    /// @notice The end of a blob: `be64(kv[0]) … ‖ origin ‖ u8(0x80 | n)`, C's version last where the blob holds its copy; a main
    ///         blob has its `ownTag` before it. `origin`: `PqzCore._origin`, or a pool payout's `nf.w0 ‖ nf.w1 ‖ 2`.
    function tail(uint64[] memory kv, bytes memory origin) internal pure returns (bytes memory t) {
        for (uint256 i; i < kv.length; ++i) {
            t = bytes.concat(t, bytes8(kv[i]));
        }
        t = bytes.concat(t, origin, bytes1(uint8(MARK | kv.length)));
    }

    // ------------------------------------------------------------------ the layouts

    /// @notice A main blob's parts by their data offsets.
    struct Main {
        address blob;
        bool pool;
        bool open;
        bool taxed;
        uint256 a; // 1 with the token's auditor's copy
        uint256 legs; // the payment's
        uint256 here; // the legs in this blob
        uint256 at; // the first leg
        uint256 payId; // a taxed payment's, else 0
        uint256 r; // the length of `R2`
        uint256 o; // where the openings start on an opening token
        uint256 n; // key versions, and openings
        uint256 kv;
        PqzCore.TaxedBlob t;
    }

    /// @notice A leg's parts by their data offsets in `blob`; 0 for a copy, an opening or a version it does not have.
    struct Leg {
        address blob;
        uint256 u;
        uint256 v;
        uint256 vAuditor;
        uint256 vSecondAuditor;
        uint256 ua;
        uint256 o;
        uint256 oAuditor;
        uint256 oSecondAuditor;
        uint256 kv;
        uint256 kvAuditor;
        uint256 kvSecondAuditor;
    }

    /// @notice The legs of one randomness group of a transfer (SAU-0021).
    function groupLegs(uint256 a) internal pure returns (uint256) {
        return a == 1 ? PqzSet.S_AUD2 : PqzSet.S_AUD;
    }

    /// @notice The main blob of `ref`, its stored length and its last two bytes checked; `UnknownEntry` for an entry without C.
    function mainOf(bytes32 ref) internal view returns (Main memory m) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.entrySecondAuditor[ref] == 0) revert IPqzToken.UnknownEntry(ref);
        uint256 w = s.entrySecondAuditorMeta[ref];
        uint256 form = uint8(w >> 74);
        (m.a, m.pool, m.legs) = (w >> 64 & 1, w >> 65 & 1 != 0, uint8(w >> 66));
        (m.taxed, m.open, m.blob) = (form == TAXED || form == POOL_TAXED, s.pqzOpening, s.secondAuditorPtrs[ref].blob);
        if (m.taxed) {
            m.t = s.secondAuditorTaxedBlobs[ref];
            m.here = m.t.part & PqzCore.PART_SPLIT != 0 ? 1 : m.t.part & PqzCore.PART_FEE_SHARED != 0 ? 3 : 2;
            m.at = 16 + PqzCt.PKP;
            m.payId = m.at + m.here * _step(m.a) + PqzCt.VP;
            m.r = m.payId + 32 + (m.pool ? TERMS : 0) + (m.t.sealedRef ? PqzTaxLib.SEALED_REF_BYTES : 0);
            m.r += (PqzTaxLib.ENVELOPE_BYTES + 8) * ((m.t.envelope0 ? 1 : 0) + (m.t.envelope1 ? 1 : 0));
        } else {
            uint256 g = groupLegs(m.a);
            m.here = m.legs;
            m.at = 16 + PqzCt.PKP * ((m.legs + g - 1) / g);
            m.r = m.at + m.legs * (_step(m.a) + PqzCt.VP);
        }
        // the sender's `P(u_f)`, `P(v_f)`; a pool payout has none: zero bytes at full width as the built one, no bytes in a taxed one
        m.o = m.r + (form == POOL_TAXED ? 0 : (m.open ? PqzCt.PKP : 0) + PqzCt.VP);
        m.n = m.here + m.a + 1;
        m.kv = m.o + (m.open ? m.n * PqzCore.OPEN : 0) + 32;
        _end(m.blob, m.kv, m.n, m.pool);
    }

    /// @notice Leg `j` of `ref`, in whichever blob holds it; `BadPayload` for a leg the payment does not have.
    function legOf(bytes32 ref, uint256 j) internal view returns (Leg memory l) {
        Main memory m = mainOf(ref);
        if (j >= m.legs) revert IPqzToken.BadPayload(j);
        if (j >= m.here) return _secondLeg(m, j - m.here);
        bool c = !m.taxed || j == 0; // C has a copy of every leg of a transfer, of the payee's alone of a taxed payment
        l.blob = m.blob;
        l.u = 16 + (m.taxed ? 0 : PqzCt.PKP * (j / groupLegs(m.a)));
        l.v = m.at + j * _step(m.a) + PqzCt.VP * (m.taxed && j != 0 ? 1 : j);
        l.ua = l.v + PqzCt.VP * (1 + m.a);
        if (c) (l.vSecondAuditor, l.ua) = (l.ua, l.ua + PqzCt.VP);
        _readers(l, m.a, j, m.here, m.open ? m.o : 0, m.kv);
        if (c) l.kvSecondAuditor = m.kv + 8 * (m.n - 1);
        if (c && m.open) l.oSecondAuditor = m.o + PqzCore.OPEN * (m.n - 1);
    }

    /// @dev Leg `i` of a taxed payment's second blob: the fee leg under its own `u`, or the second group of a split one (the tax
    ///      leg, then the fee leg). `P(u) ‖ legs ‖ [openings]_S ‖ kv ‖ origin ‖ count`.
    function _secondLeg(Main memory m, uint256 i) private view returns (Leg memory l) {
        uint256 k = m.legs - m.here;
        uint256 o = PqzCt.PKP + k * _step(m.a);
        uint256 n = k + m.a;
        uint256 kv = o + (m.open ? n * PqzCore.OPEN : 0);
        _end(m.t.other, kv, n, m.pool);
        l.blob = m.t.other;
        l.v = PqzCt.PKP + i * _step(m.a);
        l.ua = l.v + PqzCt.VP * (1 + m.a);
        _readers(l, m.a, i, k, m.open ? o : 0, kv);
    }

    /// @dev The recipient's opening and version, and the token's auditor's, which stand after those of the blob's `k` legs.
    function _readers(Leg memory l, uint256 a, uint256 j, uint256 k, uint256 o, uint256 kv) private pure {
        l.kv = kv + 8 * j;
        if (o != 0) l.o = o + PqzCore.OPEN * j;
        if (a == 0) return;
        (l.vAuditor, l.kvAuditor) = (l.v + PqzCt.VP, kv + 8 * k);
        if (o != 0) l.oAuditor = o + PqzCore.OPEN * k;
    }

    /// @dev The bytes of a leg without C's copy.
    function _step(uint256 a) private pure returns (uint256) {
        return PqzCt.VP * (1 + a) + 32;
    }

    /// @dev `blob` holds exactly `n` versions from `kv` on, the origin of its kind and the marked count, and nothing after.
    function _end(address blob, uint256 kv, uint256 n, bool pool) private view {
        uint256 len = kv + 8 * n + (pool ? 66 : 42);
        uint256 code = blob.code.length;
        if (code != len + 1) revert IPqzToken.BadPayload(code);
        uint256 last;
        assembly ("memory-safe") {
            extcodecopy(blob, 30, sub(code, 2), 2) // the last two bytes into the low bytes of word 0 (scratch)
            last := and(mload(0), 0xffff)
        }
        if (last != uint256(pool ? PqzCore.ORIGIN_POOL : PqzCore.ORIGIN_BALANCE) << 8 | MARK | n) {
            revert IPqzToken.BadPayload(last);
        }
    }
}
