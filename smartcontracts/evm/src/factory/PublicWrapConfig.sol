// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "./IFactoryToken.sol";
import {IOpenFactory} from "./IOpenFactory.sol";
import {IWrappedToken} from "../metatx/IWrappedToken.sol";

/// @title The public default config of a release of kinds 3 and 5 (PWR-0009, PWR-0010): internal code, compiled into the
///        kind's linked library (`ZetherWrappedLib`, `PqzWrappedLib`), whose `publicWrapConfig` the face forwards to
///        (PWR-0008). A view of the implementation: it reads the underlying and the factory, never an instance's env.
/// @notice **UNAUDITED.**
library PublicWrapConfig {
    /// @dev PWR-0009: the `symbol()` probe's stipend, made only with the whole stipend present (the factory's `_supports`
    ///      rule: `stipend · 64 / 63` plus a margin), so the answer never depends on the gas the caller forwards.
    uint256 internal constant SYMBOL_GAS = 30_000;
    uint256 internal constant SYMBOL_GAS_MARGIN = 5_000;
    /// @dev PWR-0009: at most 128 bytes of the answer are copied; an accepted symbol is 1 to 11 bytes of `[A-Za-z0-9]`.
    uint256 internal constant SYMBOL_COPY = 128;
    uint256 internal constant SYMBOL_MAX = 11;
    /// @dev PWR-0010: `10^(D − d)` must fit the leg's rate (`10^29 > 2^96 − 1`, `RateInvalid`).
    uint256 internal constant MAX_EXP = 28;
    /// @dev PWR-0009: bit 0 `PAYABLE` and bit 17 `RESCUABLE`, in `features` and `lockedFeatures` alike.
    uint256 internal constant FEATURES = 0x20001;

    /// @notice PWR-0010 in its order: `d ∉ {0, 2, 6}` empty; a confidential token of this factory
    ///         `UnderlyingConfidential(u)`; `D` 18 for the native coin, else `decimals()` by `_addLeg`'s rule
    ///         (`DecimalsUnreadable`, a code-less `u` included); `D < d` or `D − d > 28` empty; else the encoded config of
    ///         PWR-0009 (`pqz` the kind 5 column: the PQZ prefix and cap).
    function config(address factory, address u, uint8 d, bool pqz) internal view returns (bytes memory) {
        if (d != 0 && d != 2 && d != 6) return "";
        (IOpenFactory.TokenKind k,) = IOpenFactory(factory).versionOf(u);
        uint8 kind = uint8(k);
        if ((kind >= 2 && kind <= 5) || (kind >= 10 && kind <= 13)) revert UnderlyingConfidential(u);
        uint256 big = u == address(0) ? 18 : _decimals(u);
        if (big < d || big - d > MAX_EXP) return "";
        IFactoryToken.TokenConfig memory c;
        string memory s = u == address(0) ? "NATIVE" : symbolOf(u);
        string memory ds = d == 0 ? "0" : d == 2 ? "2" : "6";
        c.name = string.concat(pqz ? "Public PQZ wrap of " : "Public Zether wrap of ", s, " (", ds, " decimals)");
        c.symbol = string.concat(pqz ? "pq" : "zt", s, ".", ds);
        c.decimals = d;
        (c.features, c.lockedFeatures) = (FEATURES, FEATURES);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(u, 1, 10 ** (big - d));
        c.conf.shieldScale = 1;
        c.conf.maxShielded = pqz ? uint256(1) << 62 : uint256(1) << 54;
        c.conf.pqzPool.denominations = new uint64[](0);
        c.conf.zetherPool.denominations = new uint64[](0);
        return abi.encode(c);
    }

    /// @dev `_addLeg`'s rule: one word `≤ 255`, else `DecimalsUnreadable` (an address without code answers no data). At most
    ///      one word of the answer is copied and `returndatasize()` is checked apart (review Codex A-3): an oversized
    ///      successful answer is refused, never copied whole.
    function _decimals(address u) private view returns (uint256 w) {
        bool ok;
        uint256 n;
        assembly ("memory-safe") {
            mstore(0, shl(224, 0x313ce567)) // decimals()
            ok := staticcall(gas(), u, 0, 4, 0, 32)
            n := returndatasize()
            w := mload(0)
        }
        if (!ok || n != 32 || w > type(uint8).max) {
            revert IWrappedToken.DecimalsUnreadable(u);
        }
    }

    /// @notice PWR-0009's symbol probe: `symbol()` by staticcall with 30,000 gas, at most 128 bytes copied; kept when the
    ///         answer is at least 64 bytes, its first word exactly `0x20`, a length word of 1 to 11, `returndatasize ≥ 64
    ///         + length` and every byte in `[A-Za-z0-9]`; anything else `"TOKEN"`. Too little gas for the whole stipend:
    ///         `ProbeGasLow`, never `"TOKEN"`.
    function symbolOf(address u) internal view returns (string memory s) {
        uint256 left = gasleft();
        if (left < SYMBOL_GAS * 64 / 63 + SYMBOL_GAS_MARGIN) revert IOpenFactory.ProbeGasLow(left);
        bytes memory buf = new bytes(SYMBOL_COPY);
        bool ok;
        uint256 size;
        assembly ("memory-safe") {
            // symbol() = 0x95d89b41
            mstore(0, shl(224, 0x95d89b41))
            ok := staticcall(SYMBOL_GAS, u, 0, 4, add(buf, 32), SYMBOL_COPY)
            size := returndatasize()
        }
        if (!ok || size < 64) return "TOKEN";
        uint256 off;
        uint256 len;
        assembly ("memory-safe") {
            off := mload(add(buf, 32))
            len := mload(add(buf, 64))
        }
        if (off != 0x20 || len == 0 || len > SYMBOL_MAX || size < 64 + len) return "TOKEN";
        s = new string(len);
        for (uint256 i; i < len; ++i) {
            bytes1 b = buf[64 + i];
            if (!((b >= "0" && b <= "9") || (b >= "A" && b <= "Z") || (b >= "a" && b <= "z"))) return "TOKEN";
            bytes(s)[i] = b;
        }
    }

    /// @notice PWR-0010: a public wrap of a confidential token of this factory (kinds 2–5, 10–13). The kinds' interfaces
    ///         (`IZetherToken`, `IPqzToken`) declare the same error, one selector.
    error UnderlyingConfidential(address underlying);
}
