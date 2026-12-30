// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceRouterTypes as T} from "../../../src/governance/GovernanceRouterBase.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {PoolExcludeBase} from "./harness/PoolExcludeFixture.t.sol";

/// @notice zether-pool L2 Task 24 (anonymity contract spec §5.6, ZAP-0025, ZAP-0012's `CHAIN_DERIVED` tree, ZAP-0045,
///         ZAP-0046): `poolExclude` on kind 10 under `CHAIN_DERIVED`. `freeze`'s authority pair, each refusal beside its
///         control (bit 5 not set, a stranger, a sibling chain's word, an expired and a used-up grant); the pool, mode,
///         `ref`, label and path checks after it; the label's withdraw refused under every later root, its ragequit
///         accepted, another label's withdraw against the new root accepted; open under `PAUSE`; the tree rebuilt from
///         `poolDeposits` pages. The proofs: `exclude-entries.json` (key 6), `exclude-ragequit-entries.json` (key 17).
///         UNAUDITED.
contract PoolExcludeTest is PoolExcludeBase {
    /// One exclusion of label 0 of three by the issuer (`gasTotalUsed`), measured. §10's estimate beside it: ≈ 4.7 M direct
    /// (64 permutations, the siblings, the frontier rewrites).
    /// ABS-0001 to ABS-0012 (the token's dispatch and auditor checks with the auditor list): 5,015,544 -> 5,015,501.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the SDK's row moved then and this one left behind: 5,027,698 -> 5,027,632.
    uint256 constant GAS_EXCLUDE = 5_027_632;
    uint256 constant R = ZetherPoolTypes.R;
    uint8 constant FREEZE = GovernanceBits.FREEZE;
    bytes32 constant REF = bytes32(uint256(0x5EF));
    address constant ADMIN = address(0x0A11);
    address constant STRANGER = address(0x5757);
    /// a limited holder: a contract
    address H;
    /// EIP-712's domain typehash with the salt, the router's
    bytes32 constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");

    function setUp() public {
        _excludeScenario();
        H = address(new Holder());
        _exLoad();
    }

    // ------------------------------------------------------------------ the tree from pages (ZAP-0012, ZAP-0066)

    function _sib(address t, uint256 i) internal view returns (bytes32[32] memory s) {
        (s,) = _tree(_leavesOf(t, 100), i);
    }

    function _uid(address t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(t);
    }

    function _exclude(address who, address t, uint64 nonce) internal {
        bytes32[32] memory s = _sib(t, nonce);
        (bytes32 label, bytes32 word) = (_labelOf(t, nonce), _uid(t));
        vm.prank(who);
        IZetherPool(t).poolExclude(label, REF, s, word);
    }

    function _excludeExpect(address who, address t, uint64 nonce, bytes32 word, bytes memory err) internal {
        bytes32[32] memory s = _sib(t, nonce);
        bytes32 label = _labelOf(t, nonce);
        vm.prank(who);
        vm.expectRevert(err);
        IZetherPool(t).poolExclude(label, REF, s, word);
    }

    function _excluded(address t, uint64 nonce) internal view returns (bool) {
        ZetherPoolTypes.ZetherPoolDepositRecord memory r = IZetherPool(t).poolDeposit(_labelOf(t, nonce));
        assertEq(r.excludeRef, r.excluded ? REF : bytes32(0), "PFS-0023: the reference stands with the flag");
        return r.excluded;
    }

    /// `holder` gets `g` on bit 5 from the admin (two calls a `grantDelay` apart: a new holder widens).
    function _setGrant(address holder, IGovernance.GrantTerms memory g) internal {
        _setGrant(nid(holder), g);
    }

    function _setGrant(bytes32 holder, IGovernance.GrantTerms memory g) internal {
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, holder, g, _uid(xtok));
        vm.warp(block.timestamp + 1 days);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, holder, g, _uid(xtok));
        assertTrue(IGovernance(xtok).hasRole(FREEZE, holder), "holder");
    }

    function _uses(uint32 n) internal pure returns (IGovernance.GrantTerms memory g) {
        (g.max, g.maxUses) = (type(uint128).max, n);
    }

    function _routerDigest(bytes32 structHash) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) =
            router.eip712Domain();
        return MessageHashUtils.toTypedDataHash(
            keccak256(abi.encode(DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt)),
            structHash
        );
    }

    /// The exclusion of label `n` of X by `from`, unsigned: the envelope (batch 9, fee 0), and the router's digest.
    function _toSign(bytes32 from, uint64 n) internal view returns (MetaTxLib.UAEnvelope memory e, bytes32) {
        e = MetaTxLib.UAEnvelope(
            from, 9, router.mtxNonce(from, 9), block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
        bytes32 sib = keccak256(abi.encodePacked(_sib(xtok, n)));
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(T.UA_ZETHER_POOL_EXCLUDE, from, xtok),
                abi.encode(_labelOf(xtok, n), REF, sib, _uid(xtok)),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        return (e, _routerDigest(h));
    }

    function _routerCall(MetaTxLib.UAEnvelope memory e, uint64 n, bytes memory signature)
        internal
        view
        returns (bytes memory)
    {
        IUARegistry.UASig memory a;
        a.signature = signature;
        return
            abi.encodeCall(router.mtxZetherPoolExclude, (e, xtok, _labelOf(xtok, n), REF, _sib(xtok, n), _uid(xtok), a));
    }

    /// The router calldata of the exclusion of label 0 of X by `u`'s UA, signed by its one key, fee 0.
    function _relayedBy(User memory u) internal view returns (bytes memory) {
        (MetaTxLib.UAEnvelope memory e, bytes32 d) = _toSign(ZetherTypes.UA.unwrap(u.ua), 0);
        return _routerCall(e, 0, ZetherKeys.schnorr(u.x, reg.uaMessage(_zkind(), UAKinds.PURPOSE_METATX, d), bls));
    }

    /// The exclusion of label `n` of X signed by the EOA of key `k`, sent to the router by a stranger at fee 0.
    function _relayEoa(uint256 k, uint64 n) internal returns (bool ok, bytes memory ret) {
        (MetaTxLib.UAEnvelope memory e, bytes32 d) = _toSign(nid(vm.addr(k)), n);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k, d);
        bytes memory cd = _routerCall(e, n, abi.encodePacked(r, s, v));
        vm.prank(STRANGER);
        (ok, ret) = address(router).call(cd);
    }

    function _assoc(address t) internal view returns (bytes32[30] memory roots, uint32 window, uint32 epoch) {
        return IZetherPool(t).poolAssocRoots();
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    // ------------------------------------------------------------------ the entry

    /// The issuer (bit 5) excludes label 0 of three: the record `excluded`, the label kept in `depositLabels`, the window
    /// restarted with the recomputed root alone (`assocEpoch` 1), `PoolLabelExcluded(label, ref)`.
    function test_excludeAccepted() public {
        bytes32 label = _labelOf(xtok, 0);
        (, uint32 w0, uint32 e0) = _assoc(xtok);
        assertEq(w0, 4, "the empty root and three deposits");
        assertEq(e0, 0);
        vm.recordLogs();
        _exclude(issuer, xtok, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[0], IZetherPool.PoolLabelExcluded.selector);
        assertEq(logs[0].topics[1], label);
        assertEq(logs[0].data, abi.encode(REF));
        assertTrue(_excluded(xtok, 0), "excluded");
        assertFalse(_excluded(xtok, 1), "another label not");
        (bytes32[] memory labels,) = IZetherPool(xtok).poolDeposits(0, 1);
        assertEq(labels[0], label, "the label kept");
        (bytes32[30] memory roots, uint32 w, uint32 e) = _assoc(xtok);
        (, bytes32 want) = _tree(_leavesOf(xtok, 100), 0);
        assertEq(roots[0], want, "the recomputed root");
        assertEq(w, 1);
        assertEq(e, 1);
    }

    /// zether-pool L2 Task 32 (ZAP-0080's exclusion row): `poolExclude` direct by the holder of bit 5 (label 0 of three),
    /// regular and state apart (`poolGasRow`).
    function test_sdkGas_exclude() public {
        bytes32[32] memory s = _sib(xtok, 0);
        (bytes32 label, bytes32 word) = (_labelOf(xtok, 0), _uid(xtok));
        vm.prank(issuer);
        IZetherPool(xtok).poolExclude(label, REF, s, word);
        poolGasRow("zether_poolExclude_direct", abi.encodeCall(IZetherPool.poolExclude, (label, REF, s, word)));
    }

    function test_gasPin() public {
        _exclude(issuer, xtok, 0);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("poolExclude transaction gas (label 0 of three)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_EXCLUDE, "exclusion gas pin");
    }

    // ------------------------------------------------------------------ the authority (CTR-GOV-0034's set, direct)

    /// Bit 5 not set (Y): `FeatureNotSet(5)` for the issuer, the admin and a stranger alike; the issuer on X accepted.
    function test_authority_FeatureNotSet() public {
        _excludeExpect(issuer, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        _excludeExpect(ADMIN, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        _excludeExpect(
            STRANGER, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE)
        );
        _exclude(issuer, xtok, 0);
    }

    /// A token without bit 5 has no exclusion: nobody's call lands, every label stays in the association set.
    function test_noFreezeNoExclusion() public {
        assertFalse(IGovernance(ytok).hasRole(FREEZE, nid(ADMIN)));
        _excludeExpect(issuer, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        assertFalse(_excluded(ytok, 0), "kept");
        (, uint32 w, uint32 e) = _assoc(ytok);
        assertEq(w, 2);
        assertEq(e, 0);
    }

    /// A stranger is `MissingRole(5, it)` whatever its word (its own chain's or a sibling's); the issuer accepted.
    function test_authority_stranger() public {
        bytes memory err = abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER));
        _excludeExpect(STRANGER, xtok, 0, _uid(xtok), err);
        _excludeExpect(STRANGER, xtok, 0, bytes32(uint256(_uid(xtok)) ^ 1), err);
        _exclude(issuer, xtok, 0);
    }

    /// The issuer under a sibling chain's word: `ChainUidMismatch`, nothing written, no use debited from a grant holder.
    function test_authority_siblingChainWord() public {
        bytes32 other = bytes32(uint256(_uid(xtok)) ^ 1);
        _excludeExpect(
            issuer, xtok, 0, other, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), other)
        );
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 2);
        _setGrant(H, g);
        _excludeExpect(H, xtok, 0, other, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), other));
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 0, "no use debited");
        assertFalse(_excluded(xtok, 0), "nothing written");
        (, uint32 w, uint32 e) = _assoc(xtok);
        assertEq(w, 4);
        assertEq(e, 0);
        _exclude(H, xtok, 0);
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 1, "one use");
    }

    /// A limited holder past its grant's `validUntil`: `GrantExpired(5, holder)`; before it accepted.
    function test_authority_grantExpired() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.validUntil) = (type(uint128).max, uint64(block.timestamp + 5 days));
        _setGrant(H, g);
        uint256 snap = vm.snapshotState();
        _exclude(H, xtok, 0);
        vm.revertToState(snap);
        vm.warp(uint256(g.validUntil) + 1);
        _excludeExpect(
            H, xtok, 0, _uid(xtok), abi.encodeWithSelector(IGovernance.GrantExpired.selector, FREEZE, nid(H))
        );
    }

    /// A one-use grant: the first exclusion accepted, a second (another label) `GrantExhausted(5)`.
    function test_authority_grantExhausted() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        _setGrant(H, g);
        _exclude(H, xtok, 0);
        _excludeExpect(H, xtok, 1, _uid(xtok), abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)));
    }

    /// CTR-GOV-0038, ZAP-0077: a native holder. An EOA is granted bit 5, limited and whole, and excludes by a call of its own;
    /// before the grant it is `MissingRole`, after its one use `GrantExhausted`, after the revoke `MissingRole` again.
    function test_nativeHolder_excludes() public {
        address eoa = address(0xE0A);
        assertEq(eoa.code.length, 0);
        bytes memory missing = abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(eoa));
        _excludeExpect(eoa, xtok, 0, _uid(xtok), missing);
        _setGrant(eoa, _uses(1));
        _exclude(eoa, xtok, 0);
        assertTrue(_excluded(xtok, 0), "the EOA's exclusion");
        _excludeExpect(eoa, xtok, 1, _uid(xtok), abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)));
        vm.prank(ADMIN);
        IGovernance(xtok).revokeRole(FREEZE, nid(eoa), _uid(xtok));
        vm.warp(block.timestamp + 1 days); // a relaxation waits the grant delay
        vm.prank(ADMIN);
        IGovernance(xtok).revokeRole(FREEZE, nid(eoa), _uid(xtok));
        _excludeExpect(eoa, xtok, 1, _uid(xtok), missing);
        address whole = address(0xE0B);
        vm.prank(ADMIN);
        IGovernance(xtok).grantRole(FREEZE, nid(whole), _uid(xtok));
        vm.warp(block.timestamp + 1 days);
        vm.prank(ADMIN);
        IGovernance(xtok).grantRole(FREEZE, nid(whole), _uid(xtok));
        _exclude(whole, xtok, 1);
        assertTrue(_excluded(xtok, 1), "a whole holder's exclusion");
    }

    /// A single-key UA granted bit 5 excludes through the router's `mtxZetherPoolExclude`, sent by a stranger at fee 0; the
    /// same signed call without the grant is `MissingRole`.
    function test_singleKeyHolder_excludesRelayed() public {
        User memory u = _user(0x51C1E, address(0x51C));
        bytes32 ua = ZetherTypes.UA.unwrap(u.ua);
        bytes memory cd = _relayedBy(u);
        vm.prank(STRANGER);
        (bool ok, bytes memory ret) = address(router).call(cd);
        assertFalse(ok, "no grant");
        assertEq(ret, abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, ua));
        _setGrant(ua, _uses(1));
        cd = _relayedBy(u); // the envelope's time moved with the grant's delay
        vm.prank(STRANGER);
        (ok,) = address(router).call(cd);
        assertTrue(ok, "the single-key UA's exclusion");
        assertTrue(_excluded(xtok, 0));
        assertEq(IGovernance(xtok).grantOf(FREEZE, ua).uses, 1, "one use");
    }

    /// CTR-GOV-0038: no bit reads its holder's form, the token's role-holder level does. At level 0 an `msig` UA, a contract and
    /// an EOA are granted bit 5 and the bits beside it; at level 1 an EOA is refused on each (`RoleNotContract`), an `msig` UA not.
    function test_holderForms() public {
        bytes32 ms = keccak256("msig");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        _setGrant(ms, _uses(1));
        _setGrant(H, _uses(1));
        _exclude(H, xtok, 0);
        uint8[3] memory other = [GovernanceBits.FREEZE, GovernanceBits.FORCE, GovernanceBits.PAUSE];
        bytes32 word = _uid(xtok);
        vm.startPrank(ADMIN);
        for (uint256 i; i < 3; ++i) {
            IGovernance(xtok).grantRole(other[i], nid(STRANGER), word);
        }
        IGovernance(xtok).setRoleHolderLevel(1, word);
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, other[i], nid(address(0xE0B))));
            IGovernance(xtok).grantRole(other[i], nid(address(0xE0B)), word);
            IGovernance(xtok).grantRole(other[i], ms, word);
        }
        vm.stopPrank();
    }

    function _level(address t, uint8 l) internal {
        bytes32 word = _uid(t);
        vm.prank(ADMIN);
        IGovernance(t).setRoleHolderLevel(l, word);
    }

    /// CTR-GOV-0038, plan task RH2: bit 5 of a token with a pool x level 0, 1, 2 x an EOA, a single-key UA, an `msig` UA and a
    /// contract, the grant proposed and confirmed. Level 0 takes all four, 1 the last two, 2 the contract alone.
    function test_poolToken_bit5_everyLevelAndGrantee() public {
        bytes32 ms = keccak256("msig");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        bytes32 single = ZetherTypes.UA.unwrap(_user(0x51C1E, address(0x51C)).ua);
        bytes32[4] memory ids = [nid(address(0xE0A)), single, ms, nid(H)];
        bytes32 word = _uid(xtok);
        uint256 s = vm.snapshotState();
        for (uint8 l; l < 3; ++l) {
            for (uint256 i; i < 4; ++i) {
                if (l != 0) _level(xtok, l);
                bool refused = l != 0 && i <= l;
                for (uint256 call_; call_ < 2; ++call_) {
                    vm.prank(ADMIN);
                    if (refused) {
                        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, FREEZE, ids[i]));
                    }
                    IGovernance(xtok).grantRole(FREEZE, ids[i], word);
                    vm.warp(block.timestamp + 1 days);
                }
                assertEq(IGovernance(xtok).hasRole(FREEZE, ids[i]), !refused, "granted unless the level refuses");
                vm.revertToState(s);
            }
        }
    }

    /// An EOA granted bit 5 at level 0 excludes, by its own call and by its signature relayed at fee 0, and still does after a
    /// raise to 1 and to 2, which refuses the same grant to another EOA. Before the grant both are `MissingRole`.
    function test_eoaHolder_directAndRelayed_andAfterARaise() public {
        uint256 k = 0xE0A;
        address eoa = vm.addr(k);
        bytes memory missing = abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(eoa));
        _excludeExpect(eoa, xtok, 0, _uid(xtok), missing);
        (bool ok, bytes memory ret) = _relayEoa(k, 1);
        assertFalse(ok, "no grant");
        assertEq(ret, missing);
        _setGrant(eoa, _uses(6));
        bytes32 word = _uid(xtok);
        uint256 s = vm.snapshotState();
        for (uint8 l; l < 3; ++l) {
            if (l != 0) {
                _level(xtok, l);
                bytes32 other = nid(address(0xE0B));
                vm.prank(ADMIN);
                vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, FREEZE, other));
                IGovernance(xtok).grantRole(FREEZE, other, word);
            }
            _exclude(eoa, xtok, 0);
            assertTrue(_excluded(xtok, 0), "direct");
            (ok,) = _relayEoa(k, 1);
            assertTrue(ok, "relayed");
            assertTrue(_excluded(xtok, 1), "relayed");
            assertEq(IGovernance(xtok).grantOf(FREEZE, nid(eoa)).uses, 2, "two uses");
            vm.revertToState(s);
        }
    }

    /// The pool is a layer of its token: it reads the token's level and has none of its own. A raise of X writes one word, slot 4 of
    /// `scaas.governance`; bit 5 of X, the pool's authority, follows it, and another pool token (W2, level 0) does not.
    function test_poolReadsItsTokensLevel() public {
        vm.record();
        _level(xtok, 2);
        (, bytes32[] memory writes) = vm.accesses(xtok);
        bytes32 slot = bytes32(uint256(0x0a3a361961b35589cdb03530b6f9e23a4db6ca9a0dad5ddf5d7761c7fabc8700) + 4);
        assertGt(writes.length, 0);
        for (uint256 i; i < writes.length; ++i) {
            assertEq(writes[i], slot, "the token's word alone");
        }
        (uint8 lx,,) = IGovernance(xtok).roleHolderLevel();
        (uint8 lw,,) = IGovernance(wtok[2]).roleHolderLevel();
        assertEq(lx, 2);
        assertEq(lw, 0);
        bytes32 eoa = nid(address(0xE0A));
        (bytes32 ux, bytes32 uw) = (_uid(xtok), _uid(wtok[2]));
        vm.startPrank(ADMIN);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, FREEZE, eoa));
        IGovernance(xtok).grantRole(FREEZE, eoa, ux);
        IGovernance(wtok[2]).grantRole(FREEZE, eoa, uw);
        vm.warp(block.timestamp + 1 days);
        IGovernance(wtok[2]).grantRole(FREEZE, eoa, uw);
        vm.stopPrank();
        assertTrue(IGovernance(wtok[2]).hasRole(FREEZE, eoa), "W2 at level 0");
    }

    // ------------------------------------------------------------------ the checks after the authority

    /// `ref = 0`: `RefRequired()` (the regulated kinds' error); the same call with a reference accepted.
    function test_refRequired() public {
        bytes32[32] memory s = _sib(xtok, 0);
        (bytes32 label, bytes32 word) = (_labelOf(xtok, 0), _uid(xtok));
        vm.prank(issuer);
        vm.expectRevert(_sel(IRegulatedToken.RefRequired.selector));
        IZetherPool(xtok).poolExclude(label, 0, s, word);
        _exclude(issuer, xtok, 0);
    }

    /// On a pool not `CHAIN_DERIVED` (W2, kind 10 under `ALL`) `PoolFieldForMode`, and on a token without a pool
    /// `PoolDisabled`, both only after `freeze`'s pair: a stranger is `MissingRole` there first.
    function test_poolAndModeAfterAuthority() public {
        bytes32[32] memory s;
        bytes32 label = _labelOf(wtok[2], 0);
        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER)));
        IZetherPool(wtok[2]).poolExclude(label, REF, s, _uid(wtok[2]));
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.PoolFieldForMode.selector));
        IZetherPool(wtok[2]).poolExclude(label, REF, s, _uid(wtok[2]));
        address off = _offToken();
        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER)));
        IZetherPool(off).poolExclude(label, REF, s, _uid(off));
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.PoolDisabled.selector));
        IZetherPool(off).poolExclude(label, REF, s, _uid(off));
    }

    /// Kind 10 with bit 5 and the pool off.
    function _offToken() internal returns (address t) {
        IFactoryToken.TokenConfig memory c = _pcfg(10, false, _zp(2));
        c.lockedFeatures = 0;
        c.admin = nid(ADMIN);
        c.grantDelay = 1 days;
        c.features |= REG;
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
        c.reg.termsHash = keccak256("terms");
        t = factory.createToken(IOpenFactory.TokenKind(10), _release(10, SET_OK), abi.encode(c), bytes32(++saltN));
        assertFalse(IZetherPool(t).poolOn());
    }

    /// A label without a record `LabelUnknown`; an excluded one `LabelExcluded`.
    function test_labelUnknownAndExcluded() public {
        bytes32[32] memory s = _sib(xtok, 0);
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.LabelUnknown.selector));
        IZetherPool(xtok).poolExclude(bytes32(uint256(0x1abe1)), REF, s, _uid(xtok));
        _exclude(issuer, xtok, 0);
        _excludeExpect(issuer, xtok, 0, _uid(xtok), _sel(IZetherPool.LabelExcluded.selector));
    }

    /// An exclusion is permanent: no entry re-admits the label; a second exclusion is `LabelExcluded`, under any path.
    function test_reExclusionImpossible() public {
        _exclude(issuer, xtok, 1);
        bytes32[32] memory s = _sib(xtok, 1);
        bytes32 label = _labelOf(xtok, 1);
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.LabelExcluded.selector));
        IZetherPool(xtok).poolExclude(label, REF, s, _uid(xtok));
        assertTrue(_excluded(xtok, 1), "still excluded");
    }

    /// A path made before another deposit is stale (`AssociationPathStale`): the grant's use count, the association
    /// window and the records unchanged; the fresh path accepted.
    function test_stalePathChangesNothing() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        _setGrant(H, g);
        bytes32[32] memory s = _sib(xtok, 0);
        bytes32 label = _labelOf(xtok, 0);
        _deposit(xtok, 0xC3);
        (bytes32[30] memory r0, uint32 w0, uint32 e0) = _assoc(xtok);
        vm.prank(H);
        vm.expectRevert(_sel(IZetherPool.AssociationPathStale.selector));
        IZetherPool(xtok).poolExclude(label, REF, s, _uid(xtok));
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 0, "no use debited");
        (bytes32[30] memory r1, uint32 w1, uint32 e1) = _assoc(xtok);
        assertEq(keccak256(abi.encode(r0, w0, e0)), keccak256(abi.encode(r1, w1, e1)), "the window unchanged");
        assertFalse(_excluded(xtok, 0), "the record unchanged");
        _exclude(H, xtok, 0);
    }

    /// `PAUSE` stops deposits and withdraws, never an exclusion (ZAP-0045, ZAP-0046).
    function test_openUnderPause() public {
        vm.prank(issuer);
        IRegulatedToken(xtok).pause(REF, uint64(block.timestamp + 1 days), _uid(xtok));
        _exclude(issuer, xtok, 0);
        assertTrue(_excluded(xtok, 0));
    }

    // ------------------------------------------------------------------ after the exclusion

    /// Note 0's withdraw: accepted before (the control); after label 0's exclusion `UnknownAspRoot` against the root it
    /// was proved under, `BadProof` against the current root (its label is leaf 0 there), and the same after a later
    /// deposit moved the root again; note 1's withdraw against the new root accepted.
    function test_excludedLabelCannotWithdraw() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w(0);
        uint256 snap = vm.snapshotState();
        _withdraw(0, w);
        vm.revertToState(snap);
        _exclude(issuer, xtok, 0);
        _withdrawExpect(0, w, _sel(IZetherPool.UnknownAspRoot.selector));
        (bytes32[30] memory roots,,) = _assoc(xtok);
        w.aspRoot = roots[0];
        _withdrawExpect(0, w, _sel(IZetherPoolVerifier.BadProof.selector));
        ZetherPoolTypes.ZetherPoolWithdraw memory w1 = _w(1);
        assertEq(w1.aspRoot, roots[0], "row 1 is proved under the new root");
        snap = vm.snapshotState();
        _withdraw(1, w1);
        vm.revertToState(snap);
        _deposit(xtok, 0xC3);
        (roots,,) = _assoc(xtok);
        w = _w(0);
        (bytes32[30] memory nroots, uint64 n) = IZetherPool(xtok).poolRoots();
        (w.root, w.aspRoot) = (nroots[(n - 1) % 30], roots[1]);
        _withdrawExpect(0, w, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    /// The excluded label's depositor ragequits (ZAP-0046's exit): accepted, the depositor paid.
    function test_excludedLabelRagequits() public {
        _exclude(issuer, xtok, 0);
        uint256 b0 = NormalZetherToken(xtok).balanceOf(dAddr);
        _ragequit();
        assertEq(NormalZetherToken(xtok).balanceOf(dAddr), b0 + V * SCALE, "paid");
    }

    /// A reader rebuilds the contract's association root from `poolDeposits` pages (`excluded` read as leaf 0), any page
    /// size; label 1 of three excluded; the page bound (`PageTooLarge` over 100, a short page at the end, an empty one
    /// past it).
    function test_readerRebuildsTreeFromPages() public {
        _exclude(issuer, xtok, 1);
        (bytes32[30] memory roots,,) = _assoc(xtok);
        for (uint32 page = 1; page <= 4; ++page) {
            (, bytes32 root) = _tree(_leavesOf(xtok, page), 0);
            assertEq(root, roots[0], "the contract's root from the pages");
        }
        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
            IZetherPool(xtok).poolDeposits(1, 1);
        assertEq(labels[0], _labelOf(xtok, 1), "the excluded label listed");
        assertTrue(recs[0].excluded);
        assertEq(recs[0].depositor, dep);
        (labels,) = IZetherPool(xtok).poolDeposits(2, 5);
        assertEq(labels.length, 1, "short at the end");
        (labels,) = IZetherPool(xtok).poolDeposits(3, 5);
        assertEq(labels.length, 0, "empty past it");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101)));
        IZetherPool(xtok).poolDeposits(0, 101);
    }
}
