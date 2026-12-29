// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "./IOpenFactory.sol";
import {IFactoryToken} from "./IFactoryToken.sol";
import {ChainEnvCode} from "./ChainEnvCode.sol";
import {Create3} from "./Create3.sol";
import {IAdmin} from "../governance/IAdmin.sol";
import {IGovernance} from "../governance/IGovernance.sol";
import {ChainUid} from "../common/ChainUid.sol";
import {SigCheck} from "../common/SigCheck.sol";

/// @title `OpenFactoryLib`: `OpenFactory`'s linked external library (size lever 1, `docs/research/evm-size-levers.md` §4;
///        ARCH-POS-0029's first choice). It holds, out of the factory's runtime:
///        - `checkRouter`, the router checks of `configureChain` (the owner's split, pre-approved 2026-11-24, recorded
///          2026-11-25 in `decisions.md`'s CTR-GOV-0033 Change, when the code review's G-3 took the factory over its line);
///        - `checkChain`, its genesis and reference-block checks (the owner's lever of 2026-12-02, when the derived
///          `chain_uid` took the factory over its ratchet);
///        - the creation engine (PWR-0018 (a), owner 2026-12-04): `instance` (the CREATE3 clone with its env, the record and
///          the two index pushes, for `createDex` and `createInstance`) and `createToken` (the same, then `initialize`,
///          the `chainUid()` post-check, the underlying index and `TokenCreated`, for every token creation entry);
///        - the release checks (PWR-0018 (b)): `checkToken`, `checkDex`, `checkRelease` (with `validateEnv`, the ERC-165
///          probe and the release's `factoryInfo()` read), each followed by the body-module check, `view`.
/// @notice Only ever delegate-called by the factory: `address(this)` is the factory (the CREATE3 deployer, the caller of
///         `initialize`, the address the release checks compare), and the storage is the factory's. The library declares
///         no state and names no slot: the factory passes its index (`Index`, one struct at the slots its five maps had,
///         8-12) and the release's `Env` by storage pointer, and its chain values by value. It reads no `msg.sender` (the
///         creator id is the factory's `_creatorId()`, passed in). The creation engine writes the index, creates (CREATE2,
///         the CREATE3 proxy's CREATE) and emits `TokenCreated` (from the factory's address); its state-changing functions
///         refuse a direct call (solc's call guard). The checks are `view`. Errors are the factory's (`IOpenFactory`,
///         `IAdmin`) and pass back verbatim. No SELFDESTRUCT, no CALLCODE and no DELEGATECALL of its own (pinned by
///         `test_openFactoryLibOpcodes`). **UNAUDITED.**
library OpenFactoryLib {
    /// @dev `Created` without `addr` (the key), two slots: creator, class ‖ kind ‖ version ‖ block ‖ time.
    struct Rec {
        bytes32 creatorId;
        uint16 contractClass;
        uint16 kind;
        uint64 version;
        uint64 createdBlock;
        uint64 createdAt;
    }

    /// @dev The factory's index (CTR-TOK-0027), declared as the factory's one state variable at slot 8: each map keeps the
    ///      slot it had as a variable of its own (`_rec` 8, which the Zether state vectors read, then 9-12). The member
    ///      names are the variables' (the layout pin `test/v2/layout/OpenFactory.json` reads them flattened).
    struct Index {
        mapping(address => Rec) _rec; // contractClass 0 = not made here
        mapping(bytes32 => mapping(address => address[])) _wrappers;
        mapping(address => address[]) _byUnderlying;
        mapping(uint16 => address[]) _all;
        mapping(bytes32 => mapping(uint16 => address[])) _byCreator;
    }

    /// @dev One creation: the creator id (the factory's `_creatorId()`), the class, kind and version recorded, the
    ///      caller's salt, the implementation cloned, and the factory's `chainUid` and router for the instance's env.
    struct Spec {
        bytes32 creatorId;
        uint16 contractClass;
        uint16 kind;
        uint64 version;
        bytes32 salt;
        address impl;
        bytes32 chainUid;
        address govRouter;
    }

    /// @dev EIP-2935's history contract, queried with a raw 32-byte block number (chain-neutral spec §3.1, Fable P3-2).
    address internal constant HISTORY = 0x0000F90827F1C53a10cb7A02335B175320002935;
    bytes4 private constant _CHAIN_UID = bytes4(keccak256("chainUid()"));
    bytes4 private constant _REGISTRY = bytes4(keccak256("registry()"));
    bytes4 private constant _CLONE_HASH = bytes4(keccak256("smartKeyCloneHash()"));
    bytes4 private constant _FACTORY = bytes4(keccak256("factory()"));
    uint256 private constant _MAX_LEGS = 8;
    /// @dev EIP-165's stipend for one `supportsInterface` probe, and the floor's margin above `30,000 × 64 / 63` for the
    ///      work between the floor check and the `STATICCALL` (SigCheck's rule, CTR-DEX-0008).
    uint256 private constant _PROBE_GAS = 30_000;
    uint256 private constant _PROBE_GAS_MARGIN = 5_000;

    // ------------------------------------------------------------------ configureChain

    /// @notice The router's code is the admin's hash `codeHash` (not 0, not `keccak256("")`), its `chainUid()` this
    ///         chain's, its `registry()` an account with code (0 included in "no code"), its `smartKeyCloneHash()` its
    ///         registry's, its `factory()` the factory `self` (CTR-GOV-0033, G-3: else G1 is off); a call that answers no
    ///         word fails closed.
    function checkRouter(address r, bytes32 codeHash, bytes32 chainUid_, address self) external view {
        if (codeHash == bytes32(0) || codeHash == keccak256("") || r.codehash != codeHash) {
            revert IOpenFactory.CodeHashMismatch(r, codeHash, r.codehash);
        }
        (bool okU, uint256 u) = _word(r, _CHAIN_UID);
        if (!okU || bytes32(u) != chainUid_) revert IAdmin.ChainUidMismatch(chainUid_, okU ? bytes32(u) : bytes32(0));
        (bool ok, uint256 w) = _word(r, _REGISTRY);
        address reg = address(uint160(w));
        if (!ok || w >> 160 != 0 || reg.code.length == 0) revert IOpenFactory.RouterRegistryInvalid(reg);
        (bool okR, uint256 a) = _word(r, _CLONE_HASH);
        (bool okG, uint256 b) = _word(reg, _CLONE_HASH);
        if (!okR || !okG || a != b) revert IOpenFactory.SmartKeyCloneHashMismatch(bytes32(a), bytes32(b));
        (bool okF, uint256 fw) = _word(r, _FACTORY);
        if (!okF || fw != uint256(uint160(self))) revert IOpenFactory.RouterFactoryMismatch(address(uint160(fw)));
    }

    /// @notice `configureChain`'s chain checks, in its order. The genesis: whenever the EVM proves it (`BLOCKHASH(0)`
    ///         within 256 blocks, else EIP-2935; no answer is nothing to compare), `chainUid_` must be its derived word for
    ///         `block.chainid` (`ChainUid.derive`, NET-ALL-0022), else `ChainUidNotGenesis(chainUid_, expected)`. A reference
    ///         block `refBlock ≠ 0` must have the hash `refHash` on this chain (no answer is a mismatch), which ties the
    ///         transaction to this chain against a sibling with the same chain id (Fable P1-1): `RefBlockMismatch`.
    function checkChain(bytes32 chainUid_, uint256 refBlock, bytes32 refHash) external view {
        bytes32 g = block.number <= 256 ? blockhash(0) : _history(0);
        if (g != bytes32(0)) {
            bytes32 want = ChainUid.derive(g, block.chainid);
            if (want != chainUid_) revert IOpenFactory.ChainUidNotGenesis(chainUid_, want);
        }
        if (refBlock != 0) {
            bytes32 a = blockhash(refBlock);
            if (a == bytes32(0)) a = _history(refBlock);
            if (a == bytes32(0) || a != refHash) revert IOpenFactory.RefBlockMismatch(refBlock, refHash, a);
        }
    }

    // ------------------------------------------------------------------ the creation engine (PWR-0018 (a))

    /// @notice `createDex`'s and `createInstance`'s engine: the CREATE3 clone of `s` with the env `env` appended and its
    ///         record (before any of its code runs: CTR-GOV-0033 G-1). The caller initializes it.
    function instance(Index storage ix, IFactoryToken.Env storage env, Spec memory s) external returns (address c) {
        return _instance(ix, env, s);
    }

    /// @notice Every token creation's engine (the factory checked the release and the kind switch): the CREATE3 clone and
    ///         its record (G-1, so `registryFor` is fixed for the whole transaction), `initialize` with the creator's
    ///         `initArgs`, the `chainUid()` post-check (an unregistered implementation's code is unvetted: what it reports
    ///         as its domain salt must be the factory's), then the leg index and `TokenCreated` from the token's own views
    ///         (no `admin()` read: 3r R1).
    function createToken(Index storage ix, IFactoryToken.Env storage env, Spec memory s, bytes memory initArgs)
        external
        returns (address token)
    {
        token = _instance(ix, env, s);
        IFactoryToken(token).initialize(s.creatorId, s.version, initArgs);
        _requireChainUid(token, s.chainUid);
        IGovernance t = IGovernance(token);
        address[] memory us = IFactoryToken(token).underlyings();
        if (us.length > _MAX_LEGS) revert IOpenFactory.UnderlyingCountInvalid(us.length);
        for (uint256 i; i < us.length; ++i) {
            ix._wrappers[s.creatorId][us[i]].push(token);
            ix._byUnderlying[us[i]].push(token);
        }
        emit IOpenFactory.TokenCreated(
            token, s.creatorId, IOpenFactory.TokenKind(s.kind), s.version, s.impl, t.features(), t.lockedFeatures(), us
        );
    }

    /// @dev Salt used (`SaltAlreadyUsed`): the proxy exists, the address has a record or code. `InstanceNotCreated`: the
    ///      proxy's `CREATE` failed (it answers success there, Fable P2-5). Then the record and the two pushes.
    function _instance(Index storage ix, IFactoryToken.Env storage env, Spec memory s) private returns (address c) {
        bytes32 k = keccak256(abi.encode(s.creatorId, s.contractClass, s.kind, s.salt));
        address proxy = Create3.proxyOf(address(this), k);
        address predicted = Create3.instanceOf(proxy);
        if (proxy.code.length != 0 || ix._rec[predicted].contractClass != 0 || predicted.code.length != 0) {
            revert IOpenFactory.SaltAlreadyUsed(predicted);
        }
        c = Create3.deploy(
            k, ChainEnvCode.initCode(s.impl, ChainEnvCode.encode(_chainEnv(env, s.chainUid, s.govRouter)))
        );
        if (c == address(0)) revert IOpenFactory.InstanceNotCreated();
        _index(ix, c, s.creatorId, s.contractClass, s.kind, s.version);
    }

    /// @dev The record of a creation and the two pushes.
    function _index(Index storage ix, address c, bytes32 creatorId, uint16 contractClass, uint16 kind, uint64 version)
        private
    {
        ix._rec[c] = Rec(creatorId, contractClass, kind, version, uint64(block.number), uint64(block.timestamp));
        ix._all[contractClass].push(c);
        ix._byCreator[creatorId][contractClass].push(c);
    }

    // ------------------------------------------------------------------ the release checks (PWR-0018 (b))

    /// @notice A token release or an unregistered implementation on env `env`: code, `kind()`, `factory()`, each read by
    ///         staticcall (a missing or short answer refused), then `validateEnv`, then its body modules.
    function checkToken(
        IOpenFactory.TokenKind kind,
        address implementation,
        IFactoryToken.Env storage env,
        bytes32 chainUid_,
        address govRouter_
    ) external view {
        if (!SigCheck.isContract(implementation)) {
            revert IOpenFactory.ImplementationNotAContract(implementation);
        }
        (bool ok, uint256 got) = _word(implementation, IFactoryToken.kind.selector);
        if (!ok) got = type(uint256).max;
        if (got != uint256(kind)) revert IOpenFactory.VersionKindMismatch(kind, got);
        _factoryIs(implementation);
        _validateEnv(implementation, _chainEnv(env, chainUid_, govRouter_));
        _checkModules(implementation, env.libs);
    }

    /// @notice A DEX release on env `env`: code, `factory()`, `validateEnv`, its body modules.
    function checkDex(address implementation, IFactoryToken.Env storage env, bytes32 chainUid_, address govRouter_)
        external
        view
    {
        if (!SigCheck.isContract(implementation)) revert IOpenFactory.ImplementationNotAContract(implementation);
        _factoryIs(implementation);
        _validateEnv(implementation, _chainEnv(env, chainUid_, govRouter_));
        _checkModules(implementation, env.libs);
    }

    /// @notice A generic release's checks (index spec §8.2; chain-neutral: no `chain_uid` on a release): code;
    ///         `factoryInfo()` 192 B naming the factory, its own id, initialized; ERC-165 for `0x01ffc9a7` and
    ///         `interfaceId`, not `0xffffffff`; `validateEnv`; then its body modules.
    function checkRelease(
        IOpenFactory.ReleaseId memory id,
        address impl,
        bytes4 interfaceId,
        IFactoryToken.Env storage env,
        bytes32 chainUid_,
        address govRouter_
    ) external view {
        if (!SigCheck.isContract(impl)) revert IOpenFactory.ImplementationNotAContract(impl);
        (bool ok, IOpenFactory.FactoryInfo memory fi) = _factoryInfo(impl);
        if (
            !ok || fi.factory != address(this) || fi.contractClass != id.contractClass || fi.kind != id.kind
                || fi.version != id.version || !fi.initialized
        ) revert IOpenFactory.ReleaseInfoMismatch(impl);
        if (!_supports(impl, 0x01ffc9a7)) revert IOpenFactory.InterfaceNotSupported(impl, 0x01ffc9a7);
        if (!_supports(impl, interfaceId)) revert IOpenFactory.InterfaceNotSupported(impl, interfaceId);
        if (_supports(impl, 0xffffffff)) revert IOpenFactory.InterfaceNotSupported(impl, 0xffffffff);
        _validateEnv(impl, _chainEnv(env, chainUid_, govRouter_));
        _checkModules(impl, env.libs);
    }

    /// @dev `factory()` is the factory (`address(this)`: delegate-called).
    function _factoryIs(address implementation) private view {
        (bool ok, uint256 got) = _word(implementation, _FACTORY);
        if (!ok || got != uint256(uint160(address(this)))) {
            revert IOpenFactory.ImplementationFactoryMismatch(implementation);
        }
    }

    /// @dev T66b §4.5, CTR-TOK-0030: every body module the release names in `modules()` is one of the env's `libs`, whose
    ///      code hashes the deploy checked; an answer that is not one ABI-encoded `address[]` is `ModulesUnreadable`. Every
    ///      release of every class answers (an empty list allowed), read once: its answer is fixed by its code.
    function _checkModules(address implementation, address[] storage libs) private view {
        (bool ok, bytes memory ret) = implementation.staticcall(abi.encodeWithSignature("modules()"));
        if (!ok || ret.length < 64 || ret.length % 32 != 0) revert IOpenFactory.ModulesUnreadable(implementation);
        (uint256 offset, uint256 n) = abi.decode(ret, (uint256, uint256));
        if (offset != 32 || n != (ret.length - 64) / 32) revert IOpenFactory.ModulesUnreadable(implementation);
        address[] memory ms = abi.decode(ret, (address[]));
        for (uint256 i; i < ms.length; ++i) {
            uint256 j;
            while (j < libs.length && libs[j] != ms[i]) ++j;
            if (j == libs.length) revert IOpenFactory.ModuleNotPinned(ms[i]);
        }
    }

    /// @dev The release's own checks of the env (`validateEnv`, by staticcall): its revert bubbled, an empty one
    ///      `EnvRefused`.
    function _validateEnv(address implementation, IFactoryToken.ChainEnv memory env) private view {
        (bool ok, bytes memory ret) = implementation.staticcall(abi.encodeCall(IFactoryToken.validateEnv, (env)));
        if (ok) return;
        if (ret.length == 0) revert IOpenFactory.EnvRefused(implementation);
        assembly ("memory-safe") {
            revert(add(ret, 32), mload(ret))
        }
    }

    /// @dev `factoryInfo()` by staticcall: exactly six words, else `ok` false.
    function _factoryInfo(address target) private view returns (bool ok, IOpenFactory.FactoryInfo memory fi) {
        bytes memory ret;
        (ok, ret) = target.staticcall(abi.encodeWithSelector(bytes4(keccak256("factoryInfo()"))));
        ok = ok && ret.length == 192;
        if (ok) fi = abi.decode(ret, (IOpenFactory.FactoryInfo));
    }

    /// @dev ERC-165 by staticcall (30,000 gas, EIP-165): one word, true. Only with the gas for the whole stipend
    ///      (`ProbeGasLow` otherwise: spec §5.6 item 3, Fable re-check N3), so a failed probe is the release's answer, never
    ///      the sender's gas. The guard reads the gas left here, where the probe is made.
    function _supports(address target, bytes4 interfaceId) private view returns (bool) {
        uint256 left = gasleft();
        if (left < _PROBE_GAS * 64 / 63 + _PROBE_GAS_MARGIN) revert IOpenFactory.ProbeGasLow(left);
        (bool ok, bytes memory ret) =
            target.staticcall{gas: _PROBE_GAS}(abi.encodeWithSelector(0x01ffc9a7, interfaceId));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    // ------------------------------------------------------------------ shared

    /// @dev The instance env of the release env `e`: the factory's `chainUid` and router, the admin's values.
    function _chainEnv(IFactoryToken.Env storage e, bytes32 chainUid_, address govRouter_)
        private
        view
        returns (IFactoryToken.ChainEnv memory)
    {
        return IFactoryToken.ChainEnv(
            chainUid_, e.registry, govRouter_, e.smartKeyAccountImpl, e.hedera, e.deps, e.params
        );
    }

    /// @dev `target.chainUid()` is `expected` (`ChainUidMismatch`, `got` 0 when it does not answer one word).
    function _requireChainUid(address target, bytes32 expected) private view {
        (bool ok, uint256 got) = _word(target, _CHAIN_UID);
        if (!ok || bytes32(got) != expected) revert IAdmin.ChainUidMismatch(expected, ok ? bytes32(got) : bytes32(0));
    }

    /// @dev EIP-2935's answer for block `n`: a revert or a return of another length is no answer (0).
    function _history(uint256 n) private view returns (bytes32 h) {
        (bool ok, bytes memory r) = HISTORY.staticcall(abi.encode(n));
        if (ok && r.length == 32) h = abi.decode(r, (bytes32));
    }

    /// @dev `target.sel()` as one word (`OpenFactory._word`'s copy): a revert or a return of another length is no answer.
    function _word(address target, bytes4 sel) private view returns (bool ok, uint256 w) {
        bytes memory ret;
        (ok, ret) = target.staticcall(abi.encodeWithSelector(sel));
        ok = ok && ret.length == 32;
        if (ok) w = abi.decode(ret, (uint256));
    }
}
