// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @title Every value the target of every DELEGATECALL of a runtime code can take (T66b §4.5, M5): an abstract stack walk over
///        the whole control flow, tests only. UNAUDITED.
/// @notice A stack word is a jump destination, a library of the closure (`LIB`), the address mask (`MASK`), the mask of a function
///         pointer (`FN_MASK`), a word known to be zero (`NIL`) or one (`ONE`), or unknown (0): a constant of any other value, an
///         address outside the closure and everything read at run time are unknown. Fail closed: a DELEGATECALL whose target can be
///         anything but `LIB` is refused, and a jump to an unknown word or an opcode without a row in `OPS` is counted in
///         `unread`, so 0 there says that the walk read the code to its end. Of a condition known to be `NIL` or `ONE` only the
///         branch it takes is walked: after `try`, solc joins two paths of different depth on such a word.
library DelegateScan {
    uint256 private constant LIB = 1 << 16;
    uint256 private constant MASK = 1 << 17;
    uint256 private constant FN_MASK = 1 << 18;
    uint256 private constant NIL = 1 << 19;
    uint256 private constant ONE = 1 << 20;
    uint256 private constant SLOTS = 1 << 16; // of the set of seen states
    uint256 private constant DEPTH = 192; // of the stack: solc's reach 102 on the Zether modules; beyond it the walk reverts

    /// Each opcode's stack items taken (high 4 bits) and given (low 4), 0xff for one the walk does not know. PUSH, DUP, SWAP,
    /// JUMP, JUMPI, JUMPDEST and the halting ones have code of their own.
    bytes private constant OPS = hex"ff2121212121212131312121ffffffff212121212111212121112121212111ff"
        hex"21ffffffffffffffffffffffffffffff01110101011101300130011140013011"
        hex"110101010101010101110101ffffffff101120201120102001010100112030ff"
        hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        hex"2030405060ffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        hex"ffffffffffffffffffffffffffffffff3171ffff6141ffffffff61ffffffffff";

    struct Walk {
        bytes c;
        uint256 end;
        address[] closure;
        bytes mark; // per byte of code: 1 a jump destination, 2 a DELEGATECALL seen, 4 one refused
        uint256[] seen;
        uint256 states;
        uint256[] s; // s[0] the state's program counter, then the stack from its bottom
        uint256 n;
        uint256[][] work;
        uint256 pending;
        uint256 sites;
        uint256 refused;
        uint256 unread;
    }

    function scan(bytes memory c, address[] memory closure)
        internal
        pure
        returns (uint256 sites, uint256 refused, uint256 unread)
    {
        require(c.length < LIB, "code too long");
        Walk memory w;
        (w.c, w.closure) = (c, closure);
        w.end = c.length - 2 - ((uint256(uint8(c[c.length - 2])) << 8) | uint8(c[c.length - 1])); // the CBOR metadata
        w.mark = new bytes(w.end);
        for (uint256 i; i < w.end; ++i) {
            uint8 op = uint8(c[i]);
            if (op == 0x5b) w.mark[i] = 0x01;
            else if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        w.seen = new uint256[](SLOTS);
        w.s = new uint256[](DEPTH);
        w.work = new uint256[][](1024);
        _later(w, 0);
        while (w.pending != 0) {
            uint256[] memory f = w.work[--w.pending];
            w.n = f[DEPTH];
            _copy(w.s, f, w.n + 1);
            _path(w, f[0]);
        }
        return (w.sites, w.refused, w.unread);
    }

    /// The state (`at`, today's stack) for later.
    function _later(Walk memory w, uint256 at) private pure {
        if (w.work[w.pending].length == 0) w.work[w.pending] = new uint256[](DEPTH + 1);
        uint256[] memory f = w.work[w.pending++];
        _copy(f, w.s, w.n + 1);
        (f[0], f[DEPTH]) = (at, w.n);
    }

    /// The first `n` words of `from` into `to`; both arrays hold more.
    function _copy(uint256[] memory to, uint256[] memory from, uint256 n) private pure {
        assembly ("memory-safe") {
            mcopy(add(to, 32), add(from, 32), shl(5, n))
        }
    }

    /// Whether the state (`at`, today's stack) is new.
    function _new(Walk memory w, uint256 at) private pure returns (bool) {
        uint256[] memory s = w.s;
        uint256 n = w.n;
        s[0] = at;
        uint256 h;
        assembly ("memory-safe") {
            h := keccak256(add(s, 32), shl(5, add(n, 1)))
        }
        uint256 i = h % SLOTS;
        while (w.seen[i] != 0) {
            if (w.seen[i] == h) return false;
            i = (i + 1) % SLOTS;
        }
        w.seen[i] = h;
        require(++w.states < SLOTS / 4 * 3, "too many states");
        return true;
    }

    function _path(Walk memory w, uint256 at) private pure {
        uint256[] memory s = w.s;
        while (true) {
            uint256 word = _word(w.c, at);
            uint256 op = word >> 248;
            uint256 n = w.n;
            if (op == 0x5b) {
                if (!_new(w, at)) return;
                ++at;
            } else if (op == 0x60 && word >> 192 == 0x6001600160a01b03) {
                // solc's other form of the mask: PUSH1 1, PUSH1 1, PUSH1 160, SHL, SUB, with no jump destination inside
                s[n + 1] = MASK;
                w.n = n + 1;
                at += 8;
            } else if (op == 0x80 && word >> 232 == 0x801561 && (word >> 208) & 0xff == 0x57) {
                // DUP1, ISZERO, PUSH2, JUMPI: where it jumps, the word is zero
                uint256 to = _constant(w, at + 2, 2);
                if (to == 0) {
                    ++w.unread;
                    return;
                }
                uint256 v = s[n];
                s[n] = NIL;
                _later(w, to);
                s[n] = v;
                at += 6;
            } else if (op >= 0x5f && op <= 0x7f) {
                s[n + 1] = _constant(w, at, op - 0x5f);
                w.n = n + 1;
                at += op - 0x5e;
            } else if (op >= 0x80 && op <= 0x8f) {
                s[n + 1] = s[n - (op - 0x80)];
                w.n = n + 1;
                ++at;
            } else if (op >= 0x90 && op <= 0x9f) {
                uint256 d = n - (op - 0x8f);
                (s[n], s[d]) = (s[d], s[n]);
                ++at;
            } else if (op == 0 || op == 0xf3 || op >= 0xfd) {
                return;
            } else if (op == 0x56 || op == 0x57) {
                uint256 to = s[n];
                w.n = n - (op == 0x56 ? 1 : 2);
                if (to == 0 || to >= LIB) {
                    ++w.unread;
                    return;
                }
                if (op == 0x56 || s[n - 1] == ONE) {
                    at = to;
                } else {
                    if (s[n - 1] != NIL) _later(w, to);
                    ++at;
                }
            } else {
                uint8 row = uint8(OPS[op]);
                if (row == 0xff) {
                    ++w.unread;
                    return;
                }
                if (op == 0xf4) _site(w, at, s[n - 1]);
                uint256 v = op == 0x16 ? _and(s[n], s[n - 1]) : 0;
                n -= row >> 4;
                if (row & 1 == 1) s[++n] = v;
                w.n = n;
                ++at;
            }
        }
    }

    /// A library or a jump destination cleaned by its mask.
    function _and(uint256 a, uint256 b) private pure returns (uint256) {
        if (a == MASK || a == FN_MASK) (a, b) = (b, a);
        return (b == MASK && a == LIB) || (b == FN_MASK && a < LIB) ? a : 0;
    }

    function _site(Walk memory w, uint256 at, uint256 target) private pure {
        uint8 m = uint8(w.mark[at]);
        if (m & 2 == 0) ++w.sites;
        if (target != LIB && m & 4 == 0) (m, w.refused) = (m | 4, w.refused + 1);
        w.mark[at] = bytes1(m | 2);
    }

    /// The `k` bytes after `at` as a stack word.
    function _constant(Walk memory w, uint256 at, uint256 k) private pure returns (uint256) {
        if (k == 0) return 0;
        uint256 v = _word(w.c, at + 1) >> (256 - 8 * k);
        if (k == 20) {
            if (v == type(uint160).max) return MASK;
            for (uint256 i; i < w.closure.length; ++i) {
                if (uint160(w.closure[i]) == v) return LIB;
            }
            return 0;
        }
        if (k == 4 && v == type(uint32).max) return FN_MASK;
        if (v == 1) return ONE;
        return v < w.end && w.mark[v] & 0x01 != 0 ? v : 0;
    }

    /// The 32 bytes of `c` from `at`; past its end, whatever memory holds: no code the walk reaches ends without the metadata.
    function _word(bytes memory c, uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(add(c, 32), at))
        }
    }
}
