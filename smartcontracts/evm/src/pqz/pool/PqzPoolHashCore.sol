// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";
import {PoolNotCanonical, PoolUnsupportedSet} from "./PqzPoolTypes.sol";

/// @notice PQP-0011's three modes over a set's permutation, shared by the two linked hash libraries (one per
///         `hashMatrix`), which pass their permutation, `q` and IV. Every input word `< q`: `PoolNotCanonical()` for a
///         sponge word, a domain word and `tcompress`'s `y`; `compress`'s `l` and `r` and `tcompress`'s `x` are checked by
///         the permutation alone, which reverts `NonCanonical()` (every token caller unpacks a digest first, so no token
///         path reaches it; the Fable review's F-1). **UNAUDITED.**
library PqzPoolHashCore {
    /// a sponge input outside `1 ≤ len(m) ≤ 19`
    error PoolSpongeLength(uint256 len);

    /// `C(l, r)` = the first 8 words of `P(l ‖ r)` plus `l` (the feed-forward)
    function compress(
        uint256[8] memory l,
        uint256[8] memory r,
        uint256 q,
        function(uint256[16] memory) internal pure perm
    ) internal pure returns (uint256[8] memory o) {
        if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
        uint256[16] memory s;
        for (uint256 i; i < 8; ++i) {
            (s[i], s[i + 8]) = (l[i], r[i]);
        }
        perm(s); // every word < q on entry, else NonCanonical
        for (uint256 i; i < 8; ++i) {
            o[i] = addmod(s[i], l[i], q);
        }
    }

    /// `H_tag(dom; m)`: capacity word 8 = tag, word 9 = `len(m)`, words 10–15 = `IV + dom`; rate 8, absorb by addition,
    /// one permutation per block of 8 (the last one short), output the first 8 words
    function sponge(
        uint8 tag,
        uint256[6] memory dom,
        uint256[] memory m,
        uint256 q,
        uint256[6] memory iv,
        function(uint256[16] memory) internal pure perm
    ) internal pure returns (uint256[8] memory o) {
        if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
        uint256 n = m.length;
        if (n == 0 || n > 19) revert PoolSpongeLength(n);
        uint256[8] memory k = capacity(tag, n, dom, q, iv);
        uint256[16] memory s;
        for (uint256 i; i < 8; ++i) {
            s[i + 8] = k[i];
        }
        for (uint256 b; b < n; b += 8) {
            for (uint256 i; i < 8 && b + i < n; ++i) {
                s[i] = addmod(s[i], _canon(m[b + i], q), q);
            }
            perm(s);
        }
        for (uint256 i; i < 8; ++i) {
            o[i] = s[i];
        }
    }

    /// `C_tag(x, y; dom) = C(x, y + κ)`, `κ = (tag, 16, IV + dom)`
    function tcompress(
        uint8 tag,
        uint256[8] memory x,
        uint256[8] memory y,
        uint256[6] memory dom,
        uint256 q,
        uint256[6] memory iv,
        function(uint256[16] memory) internal pure perm
    ) internal pure returns (uint256[8] memory) {
        if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
        uint256[8] memory k = capacity(tag, 16, dom, q, iv);
        uint256[8] memory yk;
        for (uint256 i; i < 8; ++i) {
            yk[i] = addmod(_canon(y[i], q), k[i], q);
        }
        return compress(x, yk, q, perm);
    }

    /// the capacity of `H_tag` / `C_tag`: tag, input length, `IV + dom`
    function capacity(uint8 tag, uint256 len, uint256[6] memory dom, uint256 q, uint256[6] memory iv)
        internal
        pure
        returns (uint256[8] memory k)
    {
        (k[0], k[1]) = (tag, len);
        for (uint256 i; i < 6; ++i) {
            k[i + 2] = addmod(iv[i], _canon(dom[i], q), q);
        }
    }

    function _canon(uint256 w, uint256 q) private pure returns (uint256) {
        if (w >= q) revert PoolNotCanonical();
        return w;
    }
}
