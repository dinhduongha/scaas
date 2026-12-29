// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken, pqzPoolFirstSet, ENV_PQZ_POOL_SINK} from "../../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {UAKinds} from "../../ua/UAKinds.sol";
import {GovernanceLib} from "../../governance/GovernanceLib.sol";
import {GovernanceBits} from "../../governance/GovernanceBits.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {TokenStore} from "../../metatx/TokenStore.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzSafety} from "../PqzSafety.sol";
import {PqzSet} from "../PqzSet.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PoolUnsupportedSet} from "./PqzPoolTypes.sol";

/// @title The PQZ pool's resolution at `initialize` (PQP-0001, PQP-0002) and what it fixes (PQP-0003, PQP-0005): one of the PQZ release's `DELEGATECALL`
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
    ///         (`PqzStateLib.init`), with the token's stored kind; `registry` reads `NAMED_ASP`'s registration (its key
    ///         is the post's, PQP-0038, owner 2026-12-16) and, under `CHAIN_DERIVED`, `poolAssocStep()`'s verifier; a
    ///         `CHAIN_DERIVED` Cauchy token where that step is 2 is `PoolConfigInvalid(2)`. A pool token then gets
    ///         `_build`; a token without one reads and writes nothing more.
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
        if (p.associationMode == CHAIN_DERIVED) {
            uint8 step = _assocStep(registry);
            if (step == 2 && p.hashMatrix == 0) revert IFactoryToken.PoolConfigInvalid(2);
            l.assocStep = step;
        }
        if (on) _build(l, p, offchain);
    }

    /// @dev PQP-0003, PQP-0005: the sink key's pointer checked against the expansion (`PoolSinkKeyMismatch()`: no code,
    ///      other bytes, or an env of one dependency), `π`, `poolPsid`, the empty roots (the association ring under
    ///      `CHAIN_DERIVED`) and the withdraw form: merged only for `ALL`, no link, Cauchy, `PRECOMPILE` and the set's
    ///      `POOL_MERGED_WITHDRAW` (the flag, never the set's name), and a token created without feature 23 (PPX-0002: a
    ///      taxed step B needs step A's record; the form is fixed here, a later disable leaves it two-step).
    function _build(PqzPoolStore.Layout storage l, IFactoryToken.PqzPoolConfig memory p, bool offchain) private {
        bytes32 uid = ChainEnvCode.chainUid();
        address ptr = ChainEnvCode.dep(ENV_PQZ_POOL_SINK);
        if (!PqzPoolStore.sinkMatches(uid, ptr)) revert IPqzPool.PoolSinkKeyMismatch();
        l.sinkPointer = ptr;
        uint256[6] memory pi = PqzPoolStore.poolDom(uid, address(this));
        for (uint256 i; i < 6; ++i) {
            l.pi[i] = uint64(pi[i]);
        }
        l.psid = p.hashMatrix == 0 ? PqzSet.PQZH_POOL_ID_MDS : PqzSet.PQZH_POOL_ID_P2;
        _pushEmpty(l.notes, p.hashMatrix);
        if (p.associationMode == CHAIN_DERIVED) _pushEmpty(l.assoc, p.hashMatrix);
        bool taxed = GovernanceLib.$().features & (uint256(1) << GovernanceBits.TAX) != 0;
        bool merged = p.associationMode == 0 && !p.auditorLink && p.hashMatrix == 0 && !offchain && !taxed
            && PqzSet.POOL_MERGED_WITHDRAW;
        l.withdrawForm = merged ? 1 : 2;
    }

    /// @dev `PqzPoolTree.init` on a new tree (`z_32` the first root of the ring), without importing `PqzPoolTree`: its hash
    ///      libraries would join the release build's via-IR unit of the faces (`PqzPoolStore.zero`)
    function _pushEmpty(PqzPoolStore.Tree storage t, uint8 matrix) private {
        t.roots[0] = PqzPoolStore.zero(matrix, 32);
        t.rootCount = 1;
    }

    /// @dev Controller call 12: 1 iff the registry's `verifierOf(mldsa65)` is non-zero and its `PRECOMPILE()` call succeeds
    ///      with exactly one non-zero word; every other outcome 2, a registry whose `verifierOf` fails too
    ///      (`UAStore.noPrecompile` is not this read).
    function _assocStep(address registry) private view returns (uint8) {
        uint256 v = _word(registry, abi.encodeCall(IUARegistry.verifierOf, (UAKinds.MLDSA65)));
        if (v == 0 || v >> 160 != 0) return 2;
        return _word(address(uint160(v)), hex"0709d0b1") != 0 ? 1 : 2; // PRECOMPILE()
    }

    /// @dev The one word `data` answers at `a`, 0 when the call fails or answers anything but 32 bytes.
    function _word(address a, bytes memory data) private view returns (uint256 w) {
        assembly ("memory-safe") {
            let ok := staticcall(gas(), a, add(data, 32), mload(data), 0, 0x20)
            if and(ok, eq(returndatasize(), 0x20)) { w := mload(0) }
        }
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
        if (p.associationMode == NAMED_ASP ? !IUARegistry(registry).isRegistered(p.aspUA) : p.aspUA != 0) {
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
