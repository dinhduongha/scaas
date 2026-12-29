// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../src/factory/ChainEnvCode.sol";
import {nid} from "./Ids.sol";

/// @notice Chain-neutral releases for tests (chain-spec §2, §3; plan T71, T72): a factory configured for one chain, and
///         clones with an appended `ChainEnv` for the tests that play the factory themselves (the test is `FACTORY`).
library EnvKit {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function env(bytes32 uid, address registry, address ska, bool hedera)
        internal
        pure
        returns (IFactoryToken.ChainEnv memory e)
    {
        (e.chainUid, e.registry, e.smartKeyAccountImpl, e.hedera) = (uid, registry, ska, hedera);
    }

    function env(bytes32 uid, address registry, address ska, bool hedera, address govRouter)
        internal
        pure
        returns (IFactoryToken.ChainEnv memory e)
    {
        e = env(uid, registry, ska, hedera);
        e.govRouter = govRouter;
    }

    /// @dev The runtime code of a clone of `impl` with `e` appended (for `vm.etch` at a vector's address).
    function runtime(address impl, IFactoryToken.ChainEnv memory e) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3", ChainEnvCode.encode(e)
            );
    }

    /// @dev The EIP-1167 clone code hash of `impl` (the router's and the UA registry's `smartKeyCloneHash()`).
    function cloneHash(address impl) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3"));
    }

    /// @dev A clone of `impl` with `e` appended, created by the caller (which plays the factory).
    function clone(address impl, IFactoryToken.ChainEnv memory e) internal returns (address c) {
        bytes memory code = ChainEnvCode.initCode(impl, ChainEnvCode.encode(e));
        assembly ("memory-safe") {
            c := create(0, add(code, 0x20), mload(code))
        }
        require(c != address(0) && c.code.length != 0, "EnvKit: clone not created");
    }

    /// @dev The address of the caller's `k`-th CREATE from now (1: the next one). `configureChain` requires the router's
    ///      `factory()` to be the factory (CTR-GOV-0033, G-3), so a router built before its factory names this prediction:
    ///      `new GovernanceRouter(..., EnvKit.nextCreate(2))` then `EnvKit.factory(...)`, with no CREATE in between.
    function nextCreate(uint256 k) internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + k - 1);
    }

    function factory(address registrar, bytes32 uid, uint64 notice) internal returns (OpenFactory f) {
        return factory(registrar, uid, notice, address(0));
    }

    /// @dev `new OpenFactory(nid(registrar))` and its `configureChain(uid, notice, router, its code hash)`, on a chain whose genesis hash
    ///      is `uid` (`BLOCKHASH(0)`, provable while `block.number <= 256`). Pranks the admin once: no `startPrank`.
    function factory(address registrar, bytes32 uid, uint64 notice, address router) internal returns (OpenFactory f) {
        f = new OpenFactory(nid(registrar));
        configure(f, uid, notice, router);
    }

    function configure(OpenFactory f, bytes32 uid, uint64 notice, address router) internal {
        genesis(uid);
        vm.prank(address(uint160(uint256(f.admin()))));
        f.configureChain(uid, notice, router, codeHashOf(router), 0, bytes32(0));
    }

    /// @dev `OpenFactory.chainUid` read from its storage slot, not by a call: the `chainUid_` argument of a deprecation or a
    ///      kind switch right after a `vm.prank` or `vm.expectRevert`, which a view call would consume (Fable D P3-2).
    ///      `test_siblingReplay_chainBound` (Factory.t.sol) pins the slot.
    function uidOf(address f) internal view returns (bytes32) {
        return vm.load(f, bytes32(uint256(13)));
    }

    /// @dev A factory-made instance's `chainUid` from its clone code (`ChainEnvCode` offset 45), not by a call: the
    ///      `renounceAdmin(chainUid_)` argument of a token or a DEX right after a `vm.prank` (Fable recheck-2 P3-1); 0 for code
    ///      that is no clone (its `chainUid()` answers 0 too).
    function codeUidOf(address t) internal view returns (bytes32 u) {
        bytes memory c = t.code;
        if (c.length < ChainEnvCode.HEAD) return bytes32(0);
        assembly ("memory-safe") {
            if eq(shr(176, mload(add(c, 32))), 0x363d3d373d3d3d363d73) { u := mload(add(c, 77)) } // 32 (length) + 45
        }
    }

    /// @dev A `ComplianceRegistry`'s `chainUid` read from its storage slot 1 (after `govRouter` and `_lastId` in slot 0), not
    ///      by a call: the `chainUid_` argument of `setKycProvider` / `setCompliance` right after a `vm.prank` (CTR-GOV-0028).
    ///      `test_regUidOf_slot` (RegistryAdmin.t.sol) pins the slot.
    function regUidOf(address r) internal view returns (bytes32) {
        return vm.load(r, bytes32(uint256(1)));
    }

    /// @dev `configureChain`'s router code hash argument: 0 for no router (spec §13.3).
    function codeHashOf(address router) internal view returns (bytes32) {
        return router == address(0) ? bytes32(0) : router.codehash;
    }

    /// @dev EIP-2935's history contract (forge runs it at Amsterdam): its ring buffer keeps block `n` at slot `n % 8191`.
    address internal constant HISTORY = 0x0000F90827F1C53a10cb7A02335B175320002935;

    /// @dev The chain of the fixed word `uid` (a test word with no genesis preimage, NET-ALL-0022): neither `BLOCKHASH(0)`
    ///      nor EIP-2935 answers for block 0, so `configureChain` has nothing to compare and takes `uid` (chain-uid-derived
    ///      spec §4). The provable path: `test/v2/ChainNeutralFactory.t.sol`, `DeployHarness.deployOnGenesis`.
    function genesis(bytes32) internal {
        if (block.number >= 1 && block.number <= 256) vm.setBlockhash(0, bytes32(0));
        if (HISTORY.code.length != 0) vm.store(HISTORY, bytes32(0), bytes32(0));
    }
}
