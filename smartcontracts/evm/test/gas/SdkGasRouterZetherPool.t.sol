// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceRouterTypes as T} from "../../src/governance/GovernanceRouterBase.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {MockWallet} from "../ua/UARegistryBase.sol";
import {SALTED_DOMAIN} from "../metatx/NamedEntry.t.sol";
import {PoolExcludeBase} from "../zether/pool/harness/PoolExcludeFixture.t.sol";
import {poolGasSplit} from "./SdkGasConfZetherPool.sol";
import {sgReadKey} from "./SdkGasOps.sol";

/// zether-pool L2 Task 32 Step 1 (review R2-2, ZAP-0080's exclusion row, CTR-GOV-0034): the relayed `mtxZetherPoolExclude`
/// through the merged `GovernanceRouter` into the real token's `poolExclude`, replacing Part S's router-and-stub rows. The
/// token is `PoolExcludeBase`'s X (kind 10, `CREATOR`, `CHAIN_DERIVED`, three deposits in the association tree). Bit 5 is
/// contract-only on kinds 10 and 11, the only kinds with `poolExclude` (a native key or a single-key UA is refused,
/// `RoleNotContract`, the issuer seat too): its holders are a contract or a threshold (`msig`) UA. Measured here: the
/// granted ERC-1271 wallet whose owner is an ECDSA key (variant `zetherpool1271`), a fresh lane and a used one; the `msig`
/// holder is not measured (no `msig` kind in the pool fixture's registry). Each row excludes label 0 with the tree's current
/// siblings at fee 0, its own transaction (`poolGasSplit`: regular and state apart, pinned in
/// `test/vectors/sdk_gas/GovernanceRouter.json`). UNAUDITED.
contract SdkGasRouterZetherPoolTest is PoolExcludeBase {
    uint8 constant FREEZE = GovernanceBits.FREEZE;
    bytes32 constant REF = bytes32(uint256(0x5EF));
    address constant ADMIN = address(0x0A11);
    address constant SENDER = address(0x5EAD);
    uint256 constant LANE = 9;
    uint256 constant GWK = 0xA0D1;
    string constant PRE = "gov_router_mtxZetherPoolExclude_";

    address w;

    function setUp() public {
        _excludeScenario();
        w = address(new MockWallet(vm.addr(GWK), 0, 0, address(reg)));
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 100);
        bytes32 u = EnvKit.codeUidOf(xtok);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(w), g, u);
        vm.warp(block.timestamp + 1 days);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(w), g, u);
        assertTrue(IGovernance(xtok).hasRole(FREEZE, nid(w)), "the wallet holds bit 5");
    }

    function _domain() internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) =
            router.eip712Domain();
        return
            keccak256(abi.encode(SALTED_DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt));
    }

    /// The router calldata of `w`'s exclusion of label 0 of `t` (the tree's current siblings), fee 0, signed by the
    /// wallet's owner over the router's digest.
    function _call(address t) internal view returns (bytes memory) {
        bytes32 from = nid(w);
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            from, LANE, router.mtxNonce(from, LANE), block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
        (bytes32[32] memory sib,) = _tree(_leavesOf(t, 100), 0);
        (bytes32 label, bytes32 u) = (_labelOf(t, 0), EnvKit.codeUidOf(t));
        bytes32 d = MessageHashUtils.toTypedDataHash(
            _domain(),
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_ZETHER_POOL_EXCLUDE, from, t),
                    abi.encode(label, REF, keccak256(abi.encodePacked(sib)), u),
                    abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
                )
            )
        );
        IUARegistry.UASig memory a;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GWK, d);
        a.signature = abi.encodePacked(r, s, v);
        return abi.encodeCall(router.mtxZetherPoolExclude, (e, t, label, REF, sib, u, a));
    }

    /// The lane's nonce slot set to 1 (a used lane: everything else the same).
    function _useLane() internal {
        vm.record();
        router.mtxNonce(nid(w), LANE);
        (bytes32[] memory r,) = vm.accesses(address(router));
        vm.store(address(router), r[r.length - 1], bytes32(uint256(1)));
        assertEq(router.mtxNonce(nid(w), LANE), 1, "the lane's nonce slot");
    }

    /// One row: the exclusion relayed as its own transaction, the label's record `excluded`, the window restarted
    /// (`assocEpoch + 1`), pinned as `key`; the state before it restored. Returns the row's figure (regular + state).
    function _row(string memory key, bool used) internal returns (uint256) {
        uint256 snap = vm.snapshotState();
        if (used) _useLane();
        bytes memory cd = _call(xtok);
        (,, uint32 e0) = IZetherPool(xtok).poolAssocRoots();
        assertFalse(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 0)).excluded);
        vm.prank(SENDER);
        (bool ok,) = address(router).call(cd);
        assertTrue(ok, "the relayed exclusion");
        (uint256 regular, uint256 state) = poolGasSplit(key, cd);
        assertTrue(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 0)).excluded, "the label excluded");
        (,, uint32 e1) = IZetherPool(xtok).poolAssocRoots();
        assertEq(e1, e0 + 1, "assocEpoch + 1");
        vm.revertToState(snap);
        return regular + state;
    }

    /// The relayed exclusion on the real token, a fresh lane and a used one; each figure above the direct `poolExclude`
    /// row (`zether_poolExclude_direct`, Task 32): the router's pipeline and the holder's signature add to the token's work.
    function test_gas_relayedZetherPoolExclude_realToken() public {
        (bool has, uint256 direct) = sgReadKey("zether_poolExclude_direct");
        assertTrue(has, "the direct row");
        assertGt(_row(string.concat(PRE, "fresh_zetherpool1271"), false), direct, "fresh: above the direct row");
        assertGt(_row(string.concat(PRE, "used_zetherpool1271"), true), direct, "used: above the direct row");
    }
}
