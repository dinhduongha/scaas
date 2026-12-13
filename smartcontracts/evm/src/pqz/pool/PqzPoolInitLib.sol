// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken, pqzPoolFirstSet} from "../../factory/IFactoryToken.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {TokenStore} from "../../metatx/TokenStore.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzSafety} from "../PqzSafety.sol";
import {PqzSet} from "../PqzSet.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PoolUnsupportedSet} from "./PqzPoolTypes.sol";

/// @title The PQZ pool's resolution at `initialize` (PQP-0001, PQP-0002): one of the PQZ release's `DELEGATECALL`
///        libraries, in the token's namespace `scaas.pqz.pool`. **UNAUDITED.** `address(this)` is the token.
library PqzPoolInitLib {
    uint8 internal constant DEFAULT = 0;
    uint8 internal constant CUSTOM = 1;
    uint8 internal constant CHAIN_DERIVED = 1;
    uint8 internal constant NAMED_ASP = 2;
    uint256 internal constant MAX_DENOMINATIONS = 8;

    /// @notice PQP-0002 in its order, the mode first; stores the field and the answer. `DEFAULT`: every other field zero,
    ///         then on iff eligible (kind 4 or 5, `PRECOMPILE`, `PqzSet.HAS_POOL`, op 15 answering `POOL_SELFTEST`), off
    ///         otherwise with no revert of its own; no op 15 call on kinds 12 / 13, `OFFCHAIN` or a set without a pool.
    ///         `OFF`: every other field zero, off. `CUSTOM`: the creator's fields, then the set, then the chain
    ///         (`PRECOMPILE` only). Op 15 decides by a 32-byte answer only: any other outcome is `ProbeGasLow`, in both
    ///         modes, so a sender's gas never chooses "off" or "unsupported". Called after the token's own self-test
    ///         (`PqzStateLib.init`), with the token's stored kind; `registry` reads `NAMED_ASP`'s holder.
    function resolve(
        IFactoryToken.PqzPoolConfig memory p,
        uint8 kind,
        IFactoryToken.ConfidentialConfig memory c,
        address registry
    ) public returns (bool on) {
        bool regulated = kind >= TokenStore.KIND_NORMAL_PQZ_REGULATED;
        bool offchain = c.pqzVerifyMode == PqzCore.OFFCHAIN;
        if (p.mode > 2) revert IFactoryToken.PoolConfigInvalid(1);
        if (p.mode != CUSTOM) {
            uint8 f = pqzPoolFirstSet(p);
            if (f != 0) revert IFactoryToken.PoolConfigInvalid(f);
            on = p.mode == DEFAULT && !regulated && !offchain && PqzSet.HAS_POOL && _probe();
        } else {
            _custom(p, c, registry, regulated);
            if (!PqzSet.HAS_POOL) revert PoolUnsupportedSet();
            if (!offchain && !_probe()) revert IPqzPool.PoolUnsupportedOnThisChain();
            on = true;
        }
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.config = p;
        l.on = on;
    }

    /// @dev `CUSTOM`'s field checks, each `PoolConfigInvalid(<field>)` (PQP-0002's numbers and order).
    function _custom(
        IFactoryToken.PqzPoolConfig memory p,
        IFactoryToken.ConfidentialConfig memory c,
        address registry,
        bool reg
    ) private view {
        if (p.hashMatrix > 1) revert IFactoryToken.PoolConfigInvalid(2);
        if (p.hashKind != 0) revert IFactoryToken.PoolConfigInvalid(3);
        if (p.ragequitMode > 1) revert IFactoryToken.PoolConfigInvalid(4);
        if (p.associationMode > 2 || (p.associationMode == CHAIN_DERIVED && !reg)) {
            revert IFactoryToken.PoolConfigInvalid(5);
        }
        if (p.associationMode == CHAIN_DERIVED && p.ragequitMode == 0) revert IFactoryToken.PoolConfigInvalid(4);
        if (p.associationMode == NAMED_ASP ? !_holder(registry, p.aspUA) : p.aspUA != 0) {
            revert IFactoryToken.PoolConfigInvalid(6);
        }
        if (p.auditorLink && c.auditorMode == uint8(ZetherTypes.AuditorMode.NONE)) {
            revert IFactoryToken.PoolConfigInvalid(7);
        }
        uint64[] memory d = p.denominations;
        if (d.length > MAX_DENOMINATIONS) revert IFactoryToken.PoolConfigInvalid(8);
        for (uint256 i; i < d.length; ++i) {
            if (d[i] == 0 || d[i] > c.maxShielded || (i != 0 && d[i] <= d[i - 1])) {
                revert IFactoryToken.PoolConfigInvalid(8);
            }
        }
        if (reg && p.maxFee == 0) revert IFactoryToken.PoolConfigInvalid(9);
    }

    /// @dev A registered CTR-PQZ-0012 holder: a usable PQZ key on this chain (the zero id is never registered, so `NAMED_ASP`
    ///      with `aspUA` zero fails here; Task 6's mutant of a separate zero check survived as equivalent).
    function _holder(address registry, bytes32 ua) private view returns (bool) {
        (, address ptr, bool proven) = PqzCore._keyOf(registry, ua);
        return PqzCore._usable(proven, ptr);
    }

    /// @dev Op 15 (PQP-0051): `0f 00000000`; one 32-byte word decides, `POOL_SELFTEST` true and any other word false; a
    ///      failed call or another length is out of gas, `ProbeGasLow` (the factory's error).
    function _probe() private view returns (bool) {
        address pqz = PqzSafety.PQZ;
        bool ok;
        bytes32 w;
        uint256 n;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, shl(248, 15)) // 0f 00 00 00 00
            mstore(0, 0)
            ok := staticcall(gas(), pqz, m, 5, 0, 0x20)
            n := returndatasize()
            w := mload(0)
        }
        if (!ok || n != 32) revert IOpenFactory.ProbeGasLow(gasleft());
        return w == PqzSet.POOL_SELFTEST;
    }
}
