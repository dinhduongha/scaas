// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "./IUARegistry.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";

/// @title The list of member keys of an `fndsa512-multi` group (CTR-UA-0077; spec 2026-12-13-fndsa-multi-l01 §7; plan Task 21).
/// @notice Entry `i` (`0 ≤ i < 1,024`) is the address of a member's key blob, the `keyPtr` the registry wrote when the member
///         registered its `fndsa512` UA (`0x00 ‖ pk`, 898 B), or vacant (0). The entries are stored as pages: one SSTORE2 blob a
///         page of 128 entries, page `p` holding `128·p` up to its last written entry; `List` holds the eight page addresses and
///         the length (1 + the highest index ever joined). A linked external library of `UARegistry` (ARCH-POS-0029), run by
///         DELEGATECALL on storage the registry hands it, so `address(this)` is the registry: its records are `UAStore`'s and
///         its `predecessor()` the line's. Not linked into any contract yet (L2 links it and adds the entry points).
///         - The changes (`join`, `replace`, `leave`) are its `external` functions: a group id, member indexes, member UAs,
///           named and typed, never an address. A join or a replacement reads the UA's record where it is held: here, else by
///           the registry's one walk (the predecessor's `holderOf`) and then at the holder (`recordOf`), as every forwarding
///           reader does (CTR-UA-0070); its kind must be `fndsa512`, and the entry is that record's `keyPtr`. A change writes a
///           new blob for each page it touches, once, and nothing else; a blob is never written or deleted.
///         - A key blob is in the list once after every call: the whole list as the call leaves it is checked, so a key at
///           another index and two entries of one call with one key are refused (`MemberKeyTwice`); a refused call writes
///           nothing. The check marks each key in transient storage under a tag fresh to the call.
///         - No gas figure, no block limit, no cap on the pages of a call: the block gas limit is the chain's. A call that does
///           not fit runs out of gas and writes nothing; the caller splits by pages (spec §7).
///         - `copyKeys`, the keys of a use, is `internal`: compiled into the code that builds the `FNDSA_MULTI` input, it writes
///           the selected members' keys into that frame's memory, so no key crosses a call (CTR-UA-0077 items 5, 7).
///         UNAUDITED.
library UAMemberKeysLib {
    struct List {
        address[8] pages;
        uint256 length;
    }

    /// An index of 1,024 or more.
    error MemberIndexRange(uint256 index);
    /// A join at an index that holds a key (stored, or set by an earlier entry of the same call).
    error MemberIndexTaken(uint256 index);
    /// A replacement or a leave of a vacant entry; a use that selects one.
    error MemberVacant(uint256 index);
    /// A UA no generation of the line holds.
    error MemberNotRegistered(bytes32 ua);
    /// A UA whose record (where it is held) is not of the kind `fndsa512`.
    error MemberKind(bytes32 ua, uint16 kind);
    /// The key blob would be in the list twice after the call.
    error MemberKeyTwice(address keyPtr);
    /// A use that selects an index at or above the list's length.
    error MemberBeyondLength(uint256 index);
    /// No entry, or not one UA per index.
    error MemberArgs();

    uint256 internal constant MAX_MEMBERS = 1024;
    uint256 internal constant KEY_BYTES = 897;
    uint256 private constant _PAGE_BYTES = 2560; // 128 entries of 20 B
    uint256 private constant _JOIN = 0;
    uint256 private constant _REPLACE = 1;
    uint256 private constant _LEAVE = 2;
    /// The transient marks of `_once`: key `k` at `_SEEN | k`, the call counter at `_SEEN` (no entry is address 0).
    uint256 private constant _SEEN = 0x5caa0f026b6579736f6e63650000000000000000000000000000000000000000;

    // ----- the changes -----

    /// Sets the vacant entries `indexes` to the key blobs of the `fndsa512` UAs `uas`, one each, in one call.
    function join(
        mapping(bytes32 => List) storage lists,
        bytes32 group,
        uint16[] calldata indexes,
        bytes32[] calldata uas
    ) external {
        if (indexes.length == 0 || uas.length != indexes.length) revert MemberArgs();
        _change(lists[group], indexes, uas, _JOIN);
    }

    /// Sets the occupied entries `indexes` to the key blobs of `uas`; the blobs they held stay (a blob is never deleted).
    function replace(
        mapping(bytes32 => List) storage lists,
        bytes32 group,
        uint16[] calldata indexes,
        bytes32[] calldata uas
    ) external {
        if (indexes.length == 0 || uas.length != indexes.length) revert MemberArgs();
        _change(lists[group], indexes, uas, _REPLACE);
    }

    /// Makes the occupied entries `indexes` vacant; no index moves and the length stays.
    function leave(mapping(bytes32 => List) storage lists, bytes32 group, uint16[] calldata indexes) external {
        if (indexes.length == 0) revert MemberArgs();
        bytes32[] calldata none;
        assembly ("memory-safe") {
            none.offset := 0
            none.length := 0
        }
        _change(lists[group], indexes, none, _LEAVE);
    }

    function _change(List storage l, uint16[] calldata indexes, bytes32[] calldata uas, uint256 op) private {
        uint256 len0 = l.length;
        uint256 len = len0;
        bytes[8] memory img; // the touched pages, 2,560 B each (an untouched page: empty)
        uint256[8] memory n; // their entries after the call
        address pred = address(1); // the predecessor, read at the first record held elsewhere
        for (uint256 k; k < indexes.length; ++k) {
            uint256 i = indexes[k];
            if (i >= MAX_MEMBERS) revert MemberIndexRange(i);
            uint256 p = i >> 7;
            if (img[p].length == 0) (img[p], n[p]) = _load(l.pages[p]);
            uint256 o = (i & 127) * 20;
            address cur = _at(img[p], o);
            address key;
            if (op == _JOIN) {
                if (cur != address(0)) revert MemberIndexTaken(i);
            } else if (cur == address(0)) {
                revert MemberVacant(i);
            }
            if (op != _LEAVE) (key, pred) = _keyPtr(uas[k], pred);
            _put(img[p], o, key);
            if ((i & 127) >= n[p]) n[p] = (i & 127) + 1;
            if (i >= len) len = i + 1;
        }
        if (op != _LEAVE) _once(l, img, len);
        for (uint256 p; p < 8; ++p) {
            if (img[p].length != 0) l.pages[p] = _write(img[p], n[p]);
        }
        if (len != len0) l.length = len;
    }

    /// The `keyPtr` of the `fndsa512` UA `ua`, its record read where it is held (CTR-UA-0070): here, else the predecessor's
    /// `holderOf` (the line's one walk) and the holder's `recordOf`. `pred` caches the predecessor (`address(1)`: not read yet).
    function _keyPtr(bytes32 ua, address pred) private view returns (address, address) {
        IUARegistry.Record memory r = UAStore.layout().records[ua];
        if (r.kind == 0) {
            if (pred == address(1)) pred = IUARegistry(address(this)).predecessor();
            address h;
            if (pred != address(0)) (h,,) = IUARegistry(pred).holderOf(ua);
            if (h == address(0)) revert MemberNotRegistered(ua);
            (r,) = IUARegistry(h).recordOf(ua);
        }
        if (r.kind != UAKinds.FNDSA512) revert MemberKind(ua, r.kind);
        return (r.keyPtr, pred);
    }

    /// The whole list as the call leaves it (`img` over the stored pages it touches) holds each key blob once.
    function _once(List storage l, bytes[8] memory img, uint256 len) private {
        uint256 tag;
        assembly ("memory-safe") {
            tag := add(tload(_SEEN), 1)
            tstore(_SEEN, tag)
        }
        bytes memory page;
        // one buffer for the untouched pages. Unassigned, a `bytes memory` is Solidity's zero slot 0x60 (the documented
        // initial value of a memory reference), so `stored == 0x60` means "not allocated yet" (review FR1-3); its length
        // word is never written and never read: `_at` reads by offset, and `page` is reassigned at the next page
        bytes memory stored;
        for (uint256 i; i < len; ++i) {
            if (i & 127 == 0) {
                page = img[i >> 7];
                if (page.length == 0) {
                    assembly ("memory-safe") {
                        if eq(stored, 0x60) {
                            stored := mload(0x40) // allocated once, at the first untouched page
                            mstore(0x40, add(stored, add(32, _PAGE_BYTES)))
                        }
                        let ptr := sload(add(l.slot, shr(7, i))) // `l.pages[i >> 7]`
                        switch ptr
                        // an absent page holds no entry: zeros, never address 0's code (review CX-1)
                        case 0 { calldatacopy(add(stored, 32), calldatasize(), _PAGE_BYTES) }
                        default { extcodecopy(ptr, add(stored, 32), 1, _PAGE_BYTES) } // zeros past the blob
                        page := stored
                    }
                }
            }
            address a = _at(page, (i & 127) * 20);
            if (a == address(0)) continue;
            bool seen;
            assembly ("memory-safe") {
                let s := or(_SEEN, a)
                seen := eq(tload(s), tag)
                tstore(s, tag)
            }
            if (seen) revert MemberKeyTwice(a);
        }
    }

    // ----- pages -----

    /// A page's 128 entries (zeros past its blob) and the count its blob holds.
    function _load(address ptr) private view returns (bytes memory img, uint256 n) {
        img = new bytes(_PAGE_BYTES);
        if (ptr == address(0)) return (img, 0);
        assembly ("memory-safe") {
            extcodecopy(ptr, add(img, 32), 1, _PAGE_BYTES)
            n := div(sub(extcodesize(ptr), 1), 20)
        }
    }

    /// A new blob of the page's first `n` entries.
    function _write(bytes memory img, uint256 n) private returns (address ptr) {
        assembly ("memory-safe") {
            mstore(img, mul(n, 20))
        }
        ptr = SSTORE2.write(img);
    }

    function _at(bytes memory img, uint256 o) private pure returns (address a) {
        assembly ("memory-safe") {
            a := shr(96, mload(add(add(img, 32), o)))
        }
    }

    function _put(bytes memory img, uint256 o, address a) private pure {
        assembly ("memory-safe") {
            let q := add(add(img, 32), o)
            mstore(q, or(shl(96, a), and(mload(q), 0xffffffffffffffffffffffff)))
        }
    }

    // ----- the keys of a use -----

    /// Writes the 897-byte keys of the entries `bitmap` selects (bit `i` of word `i / 256` is member `i`), in ascending member
    /// index and with nothing between them, at memory `dst`, inside the caller's own region (allocated: below the free memory
    /// pointer, which this leaves as it is; a page is read into the memory above it). The caller's precondition: the region
    /// holds `897 · popcount(bitmap)` bytes from `dst` (no bound is checked here). Returns the count. A selected index at
    /// or above the length refuses (`MemberBeyondLength`), a selected vacant entry too (`MemberVacant`), an entry of a page
    /// never written included. Reads no record.
    function copyKeys(List storage l, uint256[4] memory bitmap, uint256 dst) internal view returns (uint256 count) {
        uint256 len = l.length;
        uint256 pages; // the slot of `l.pages[0]`
        assembly ("memory-safe") {
            pages := l.slot
        }
        (bytes4 beyond, bytes4 vacant) = (MemberBeyondLength.selector, MemberVacant.selector);
        // one loop in assembly: a member costs its key's cold EXTCODECOPY and a few dozen gas (spec §7's row)
        assembly ("memory-safe") {
            let buf := mload(0x40) // above the caller's region: one page's entries at a time
            let page := 8
            let start := dst
            for { let w := 0 } lt(w, 4) { w := add(w, 1) } {
                let bits := mload(add(bitmap, shl(5, w)))
                for {} bits {} {
                    let low := and(bits, sub(0, bits)) // ascending: the lowest set bit first
                    bits := xor(bits, low)
                    let i := or(shl(8, w), sub(255, clz(low)))
                    if iszero(lt(i, len)) {
                        mstore(0, beyond)
                        mstore(4, i)
                        revert(0, 36)
                    }
                    if iszero(eq(shr(7, i), page)) {
                        page := shr(7, i)
                        let ptr := sload(add(pages, page))
                        if iszero(ptr) {
                            // an absent page: every entry vacant, never address 0's code (review CX-1)
                            mstore(0, vacant)
                            mstore(4, i)
                            revert(0, 36)
                        }
                        extcodecopy(ptr, buf, 1, _PAGE_BYTES) // zeros past the blob
                    }
                    let a := shr(96, mload(add(buf, mul(and(i, 127), 20))))
                    if iszero(a) {
                        mstore(0, vacant)
                        mstore(4, i)
                        revert(0, 36)
                    }
                    extcodecopy(a, dst, 1, KEY_BYTES) // the key after the blob's STOP byte
                    dst := add(dst, KEY_BYTES)
                }
            }
            count := div(sub(dst, start), KEY_BYTES)
        }
    }
}
