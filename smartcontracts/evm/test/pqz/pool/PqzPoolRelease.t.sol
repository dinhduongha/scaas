// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../../src/ua/UARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {SmartKeyAccountFactory} from "../../../src/account/SmartKeyAccountFactory.sol";
import {PublishGuard} from "../../../script/pqz/PublishGuard.sol";
import {PqzChainWord, PqzWordsProbe} from "../../../script/pqz/PqzChainWords.sol";
import {DeploySend} from "../../../script/DeploySend.s.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {checkedBothMaxPayees, deployKindModules} from "../../../script/KindModules.sol";
import {ReleaseCaps} from "../../../script/ReleaseCaps.s.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {Catalogue, envCopy, pinned, pqzEnv, regArgs, withModules} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {DeployHarness} from "../../helpers/DeployHarness.sol";
import {PqzKeyVerifierStandIn} from "../../governance/GovDeploy.t.sol";
import {UACall} from "../../ua/UACall.sol";
import {ZUID} from "../../zether/helpers/ZetherFixture.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {WrappedPqzRegulatedToken} from "../../../src/regulated/WrappedPqzRegulatedToken.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";
import {PqzPoolPins} from "./PqzPoolPins.sol";

/// A registry generation of a line, as the guard reads it: `predecessor()`, `kindEnabled(0x0142)`, `uaCount(0x0142)`.
contract LineReg {
    address public immutable predecessor;
    bool internal immutable enabled;
    uint256 internal immutable count;

    constructor(address p, bool e, uint256 n) {
        (predecessor, enabled, count) = (p, e, n);
    }

    function kindEnabled(uint16 k) external view returns (bool) {
        return k == UAKinds.PQZ_MLWE && enabled;
    }

    function uaCount(uint16 k) external view returns (uint256) {
        return k == UAKinds.PQZ_MLWE ? count : 0;
    }
}

/// `DeploySend._send` on a plan of one batch, the node's answer given.
contract SendHarness is DeploySend {
    bytes internal node;

    function setNode(bytes calldata n) external {
        node = n;
    }

    function _pqzNode() internal view override returns (bytes memory) {
        return node;
    }

    function send(uint256 pk, address[] calldata to, bytes[] calldata input) external {
        _send(pk, vm.addr(pk), to, input, 0, to.length);
    }
}

/// The guard's helpers as external calls (a call given a gas limit, a refusal caught).
contract GuardProbe {
    function check(uint8 kind, bytes32 uid, IFactoryToken.Env memory e) external view returns (string memory) {
        return PublishGuard.check(kind, uid, e);
    }

    function harnessEnv(address[] memory deps) external pure {
        PublishGuard.harnessEnv(deps);
    }
}

/// @notice pqz-pool L2 Task 27 (PWR-0016, controller call 15): the off-chain publish-order guard of the repository's
///         harnesses (`script/pqz/PublishGuard.sol`), its four rows, the kind 5 key rule on the registry line, every
///         publishing path (the approval, `DeployBase`'s deploy as the admin), the env-shape check of the on-chain run's
///         publishers, and the sink pointer `DeployBase` stores. The priced stand-in at the precompile's address answers
///         op 15; op 6 is mocked (the stand-in has none). UNAUDITED.
contract PqzPoolReleaseTest is PqzPoolFixture {
    uint256 internal constant PRICE = 1 << 24;
    bytes internal constant OP6 = hex"0600000000";
    bytes internal constant OP15 = hex"0f00000000";

    PqzPoolPrecompile internal pq;
    GuardProbe internal probe;
    OpenFactory internal f;
    IFactoryToken.Env internal e;
    bytes32 internal uid;
    address internal admin;

    function setUp() public {
        noOp15Mock = true;
        _stack();
        f = factory;
        uid = EnvKit.uidOf(address(f));
        admin = address(uint160(uint256(f.admin())));
        e = pqzEnv(address(f), PQZ_UID, address(reg), address(pqv), poolSink);
        pq = _standIn();
        pq.setPoolSelftest(bytes32(0), PRICE); // the pre-pool schedule: op 15 answers `…00`
        vm.mockCall(PqzSafety.PQZ, OP6, abi.encode(PqzSet.SELFTEST)); // this set's precompile
        probe = new GuardProbe();
    }

    // ------------------------------------------------------------------ helpers

    struct Rel {
        IOpenFactory.TokenKind kind;
        uint64 version;
        uint16 env;
        bytes code;
        bytes implArgs;
    }

    function _kinds() internal pure returns (IOpenFactory.TokenKind[2] memory) {
        return [IOpenFactory.TokenKind.NORMAL_PQZ, IOpenFactory.TokenKind.WRAPPED_PQZ];
    }

    function _code(IOpenFactory.TokenKind k) internal pure returns (bytes memory) {
        return
            k == IOpenFactory.TokenKind.NORMAL_PQZ
                ? type(NormalPqzToken).creationCode
                : type(WrappedPqzToken).creationCode;
    }

    /// The next release of kind `k` (4 or 5) under env `env_`: its modules deployed, its env registered.
    function _rel(IOpenFactory.TokenKind k, IFactoryToken.Env memory env_) internal returns (Rel memory r) {
        (address[] memory ms, bytes memory implArgs) = deployKindModules(uint8(k), address(f), bytes(""));
        r = Rel(
            k,
            f.latestVersion(k) + 1,
            Catalogue.env(f, k, withModules(pinned(envCopy(env_), k), ms)),
            _code(k),
            implArgs
        );
    }

    function _key(Rel memory r) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("scaas.factory.release.token"),
                uid,
                address(f),
                r.kind,
                r.version,
                r.env,
                keccak256(r.code),
                keccak256(r.implArgs)
            )
        );
    }

    /// The approval path: the guard on the published env, then the approval, as the admin; the refusal's name or "".
    function approveExt(Rel memory r) external returns (string memory refusal) {
        vm.startPrank(admin);
        refusal = PublishGuard.approve(
            f, r.kind, r.version, r.env, [keccak256(r.code), keccak256(r.implArgs)], uint64(block.timestamp + 1 days)
        );
        vm.stopPrank();
    }

    /// The approval path end to end: approved, then deployed by another account; "" when published, else the refusal
    /// with nothing approved and the kind's `latestVersion` unchanged.
    function _publish(Rel memory r) internal returns (string memory refusal) {
        uint64 latest = f.latestVersion(r.kind);
        refusal = this.approveExt(r);
        if (bytes(refusal).length != 0) {
            assertEq(uint8(f.approvalOf(_key(r)).state), uint8(IOpenFactory.ApprovalState.NONE), "nothing approved");
            assertEq(f.latestVersion(r.kind), latest, "nothing published");
            return refusal;
        }
        assertEq(uint8(f.approvalOf(_key(r)).state), uint8(IOpenFactory.ApprovalState.LIVE), "approved");
        vm.prank(address(0xBEEF));
        f.deployTokenImplementation(r.kind, r.version, r.env, r.code, r.implArgs, uid);
        assertEq(f.latestVersion(r.kind), r.version, "published");
    }

    function _env(address verifier, address sink) internal view returns (IFactoryToken.Env memory) {
        return pqzEnv(address(f), PQZ_UID, address(reg), verifier, sink);
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    /// The calls at the precompile's address among `a` with exactly `data` (every call where `data` is empty).
    function _calls(VmSafe.AccountAccess[] memory a, bytes memory data) internal pure returns (uint256 n) {
        for (uint256 i; i < a.length; ++i) {
            bool call = a[i].kind == VmSafe.AccountAccessKind.Call || a[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && a[i].account == PqzSafety.PQZ && (data.length == 0 || keccak256(a[i].data) == keccak256(data)))
            {
                ++n;
            }
        }
    }

    /// `_publish(r)` with the state-diff recording on: its refusal and the precompile's calls for `data` (the guard's
    /// and the release's own `validateEnv`, together).
    function _publishCounted(Rel memory r, bytes memory data) internal returns (string memory refusal, uint256 n) {
        vm.startStateDiffRecording();
        refusal = _publish(r);
        n = _calls(vm.stopAndReturnStateDiff(), data);
    }

    /// A fresh registry of this chain whose `0x0142` list is empty (the fixture's holds the stack's holders).
    function _freshReg() internal returns (UARegistry r) {
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](2);
        k[0] = UARegistry.KindConfig(UAKinds.MLDSA65, address(mlv), 200_000, false, 0);
        k[1] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(pqv), CAP_PQZ, false, 0);
        r = new UARegistry(PQZ_UID, address(0), false, 12_000_000, 1 << 24, address(0), true, k);
    }

    function _deps(address a, address b) internal pure returns (address[] memory d) {
        d = new address[](2);
        (d[0], d[1]) = (a, b);
    }

    function _dep(address a) internal pure returns (address[] memory d) {
        d = new address[](1);
        d[0] = a;
    }

    // ------------------------------------------------------------------ row 2 and the schedule

    /// This set's precompile (op 6 `SELFTEST`), the same env of two dependencies (the verifier, the stored pointer), on the
    /// priced stand-in: under the pre-pool schedule refused for the schedule, op 15 asked once by the guard, the name the
    /// schedule's and not the pointer's, nothing approved or published; the complete schedule on the same chain, nothing
    /// else changed: published.
    function test_publishOrder_refusedBeforeSchedule() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint256 i; i < 2; ++i) {
            this.beforeScheduleOne(_kinds()[i]); // its own frame: the recorded diff leaves memory with it
        }
    }

    function beforeScheduleOne(IOpenFactory.TokenKind k) external {
        Rel memory r = _rel(k, e);
        pq.setPoolSelftest(bytes32(0), PRICE);
        (string memory refusal, uint256 n) = _publishCounted(r, OP15);
        assertEq(refusal, PublishGuard.SCHEDULE_NOT_IN_FORCE, "the schedule's name");
        assertEq(n, 1, "op 15 asked once");
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        assertEq(_publish(r), "", "published under the complete schedule");
    }

    /// No precompile (op 6 succeeds with no data) and another set's word, the pointer stored in both: refused
    /// `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`, op 15 not asked; the control: `SELFTEST` with the pool rows publishes.
    function test_publishOrder_envVerifierNoPrecompile_refused() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        bytes[2] memory answers = [bytes(""), abi.encode(keccak256("another set's self-test"))];
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i], e);
            for (uint256 j; j < 2; ++j) {
                vm.mockCall(PqzSafety.PQZ, OP6, answers[j]);
                (string memory refusal, uint256 n) = _publishCounted(r, OP15);
                assertEq(refusal, PublishGuard.ENV_VERIFIER_NO_PRECOMPILE, "no precompile of this set");
                assertEq(n, 0, "op 15 not asked");
            }
            vm.mockCall(PqzSafety.PQZ, OP6, abi.encode(PqzSet.SELFTEST));
            assertEq(_publish(r), "", "the control: this set's precompile with the pool rows");
        }
    }

    /// The precompile could not be read: the check given less than op 15's price on the pre-pool schedule fails the call:
    /// `PUBLISH_PRECOMPILE_UNREAD`, never `…_NO_PRECOMPILE`; read at its whole price the same stand-in is this set's
    /// precompile, refused for the schedule, and with the pool rows passes.
    function test_publishOrder_precompileUnread_refused() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint256 i; i < 2; ++i) {
            uint8 k = uint8(_kinds()[i]);
            assertEq(probe.check{gas: PRICE / 4}(k, PQZ_UID, e), PublishGuard.PRECOMPILE_UNREAD, "unread");
            assertEq(probe.check(k, PQZ_UID, e), PublishGuard.SCHEDULE_NOT_IN_FORCE, "read: the schedule");
        }
        // the approval path at the starved gas: nothing approved
        Rel memory r = _rel(IOpenFactory.TokenKind.NORMAL_PQZ, e);
        assertEq(this.approveExt{gas: PRICE / 4}(r), PublishGuard.PRECOMPILE_UNREAD, "the approval refused");
        assertEq(uint8(f.approvalOf(_key(r)).state), uint8(IOpenFactory.ApprovalState.NONE), "nothing approved");
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        assertEq(probe.check(4, PQZ_UID, e), "", "the pool rows: passes");
    }

    // ------------------------------------------------------------------ row 1

    /// The env naming no verifier, kinds 4 and 5, on a chain whose precompile address fails every call: published with the
    /// pointer stored, no call at that address, kind 5's `0x0142` lists empty; a pointer whose data differs: refused, nothing
    /// published; the control for the zero count: the same chain under a verifier env makes the call and is refused.
    function test_publishOrder_envNoVerifier_pointerOnly() public {
        vm.skip(!PqzSet.HAS_POOL);
        UARegistry fresh = _freshReg();
        vm.clearMockedCalls();
        vm.etch(PqzSafety.PQZ, hex"5f5ffd"); // every call reverts
        address wrong = SSTORE2.write(hex"00112233");
        for (uint256 i; i < 2; ++i) {
            IFactoryToken.Env memory z = pqzEnv(address(f), PQZ_UID, address(fresh), address(0), poolSink);
            Rel memory r = _rel(_kinds()[i], z);
            assertEq(fresh.uaCount(UAKinds.PQZ_MLWE), 0, "the 0x0142 list empty");
            (string memory refusal, uint256 n) = _publishCounted(r, "");
            assertEq(refusal, "", "published");
            assertEq(n, 0, "no call at the precompile's address");
            Rel memory w = _rel(_kinds()[i], pqzEnv(address(f), PQZ_UID, address(fresh), address(0), wrong));
            assertEq(_publish(w), PublishGuard.SINK_POINTER, "a pointer of other data");
            Rel memory v = _rel(_kinds()[i], pqzEnv(address(f), PQZ_UID, address(fresh), address(pqv), poolSink));
            (refusal, n) = _publishCounted(v, "");
            assertEq(refusal, PublishGuard.PRECOMPILE_UNREAD, "the control: a verifier env asks and is refused");
            assertGt(n, 0, "the control: the call made");
        }
    }

    // ------------------------------------------------------------------ the kind 5 key rule

    /// Row 2 (the schedule in force, the pointer stored), the env's registry fresh: kind 5 refused while every list is
    /// empty, still refused with one key stored unproven, published after its proof; kind 4 published with the lists
    /// empty (the rule is kind 5's).
    function test_publishOrder_kind5_needsProvenKey() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        UARegistry fresh = _freshReg();
        IFactoryToken.Env memory x = pqzEnv(address(f), PQZ_UID, address(fresh), address(pqv), poolSink);
        assertEq(_publish(_rel(IOpenFactory.TokenKind.NORMAL_PQZ, x)), "", "kind 4: no key asked");
        Rel memory r = _rel(IOpenFactory.TokenKind.WRAPPED_PQZ, x);
        assertEq(_publish(r), PublishGuard.KIND5_NO_PROVEN_KEY, "kind 5: the lists empty");
        bytes32 ua = UACall.register(fresh, UAKinds.MLDSA65, _mlPk(91), _pqzAttrs(_pk(91)), new bytes(ML65_SIG), "");
        assertEq(fresh.uaCount(UAKinds.PQZ_MLWE), 0, "an unproven key is in no list");
        assertEq(_publish(r), PublishGuard.KIND5_NO_PROVEN_KEY, "kind 5: one key stored unproven");
        fresh.storePqzPop(ua, 0, hex"aa");
        assertEq(fresh.uaCount(UAKinds.PQZ_MLWE), 1, "proven: in the list");
        assertEq(_publish(r), "", "kind 5 published after the proof");
    }

    /// The line, not one generation's list: the env naming the newer of two enabling generations, its own list empty and
    /// one key in the predecessor's: passes; the whole line empty: refused; a middle generation that does not enable
    /// `0x0142` is skipped (its count not read), the key behind it still found.
    function test_publishOrder_kind5_keyOnTheLine() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        IFactoryToken.Env memory x = envCopy(e);
        address g1 = address(new LineReg(address(0), true, 1));
        x.registry = address(new LineReg(g1, true, 0));
        assertEq(probe.check(5, PQZ_UID, x), "", "the key in the predecessor's list");
        x.registry = address(new LineReg(address(new LineReg(address(0), true, 0)), true, 0));
        assertEq(probe.check(5, PQZ_UID, x), PublishGuard.KIND5_NO_PROVEN_KEY, "the whole line empty");
        x.registry = address(new LineReg(address(new LineReg(g1, false, 0)), true, 0));
        assertEq(probe.check(5, PQZ_UID, x), "", "a middle generation without 0x0142 skipped");
        address empty = address(new LineReg(address(0), true, 0));
        x.registry = address(new LineReg(address(new LineReg(empty, false, 1)), true, 0));
        assertEq(probe.check(5, PQZ_UID, x), PublishGuard.KIND5_NO_PROVEN_KEY, "a skipped generation's count unread");
        assertEq(probe.check(4, PQZ_UID, x), "", "kind 4 asks no key");
    }

    // ------------------------------------------------------------------ every path

    /// B-1: in a refused row (the pre-pool schedule) the approval's creation and `DeployBase`'s deploy as the admin each
    /// leave no approval and the kind's `latestVersion` unchanged; the control: each publishes in the passing row, the
    /// published env carrying the pointer in the sink slot. (`e2e.py`'s loop: `script/pqz/test_e2e_linked.py`.)
    function test_publishOrder_everyPath() public {
        vm.skip(!PqzSet.HAS_POOL);
        // the approval
        Rel memory r = _rel(IOpenFactory.TokenKind.NORMAL_PQZ, e);
        assertEq(_publish(r), PublishGuard.SCHEDULE_NOT_IN_FORCE, "the approval refused");
        // DeployBase as the admin
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        vm.expectRevert(bytes(_line(PublishGuard.SCHEDULE_NOT_IN_FORCE, 4)));
        h.pqzOn(g, ZUID, greg, ska);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ), 0, "DeployBase: nothing published");
        // the passing row
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        assertEq(_publish(r), "", "the approval: published");
        assertEq(f.tokenEnvOf(r.kind, r.env).deps[1], poolSink, "the pointer in the sink slot");
        h.pqzOn(g, ZUID, greg, ska);
        assertTrue(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ) == 1, "DeployBase: published");
        address sink = g.tokenEnvOf(IOpenFactory.TokenKind.NORMAL_PQZ, 1).deps[1];
        assertTrue(PublishGuard.sinkOk(sink, ZUID), "DeployBase: the pointer of this chain and set");
    }

    /// A fresh line in row 2: kinds 4, 12, 13 published, kind 5 not (the named line, no revert); the continuation run after
    /// one proven registration on the line publishes kind 5 on the same factory and registry.
    function test_freshDeploy_leavesKind5() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        h.pqzOn(g, ZUID, greg, ska);
        uint8[3] memory ks = [4, 12, 13];
        for (uint256 i; i < 3; ++i) {
            assertTrue(g.implementationOf(IOpenFactory.TokenKind(ks[i]), 1) != address(0), "published");
            assertTrue(g.tokenKindEnabled(IOpenFactory.TokenKind(ks[i])), "enabled");
        }
        assertEq(g.latestVersion(IOpenFactory.TokenKind.WRAPPED_PQZ), 0, "kind 5 left");
        h.continuePqz(g, ZUID);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.WRAPPED_PQZ), 0, "the continuation without a key: still left");
        // one proven registration on the line (the deployment's registry has the stand-in verifier: its list answered)
        vm.mockCall(greg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.PQZ_MLWE)), abi.encode(true));
        vm.mockCall(greg, abi.encodeCall(IUARegistry.uaCount, (UAKinds.PQZ_MLWE)), abi.encode(uint256(1)));
        h.continuePqz(g, ZUID);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.WRAPPED_PQZ), 1, "kind 5 published by the continuation");
        assertTrue(g.tokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_PQZ), "kind 5 enabled");
        assertEq(g.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED_PQZ, 1).registry, greg, "the same registry");
    }

    /// The Fable review's G-2 (PWR-0016 "A fresh deployment"): a kind whose env 1 landed and whose release did not (three
    /// transactions, the last out of gas) is finished by the continuation: an equal env 1 is not published again, the
    /// release is sent; an env 1 that differs is refused by its name, nothing published.
    function test_continuation_envLandedReleaseNot() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        h.pqzOn(g, ZUID, greg, ska);
        vm.mockCall(greg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.PQZ_MLWE)), abi.encode(true));
        vm.mockCall(greg, abi.encodeCall(IUARegistry.uaCount, (UAKinds.PQZ_MLWE)), abi.encode(uint256(1)));
        IOpenFactory.TokenKind k = IOpenFactory.TokenKind.WRAPPED_PQZ;
        bytes32 uid = g.chainUid();
        uint256 s = vm.snapshotState();
        h.continuePqz(g, ZUID);
        IFactoryToken.Env memory e = g.tokenEnvOf(k, 1);
        vm.revertToState(s);
        uint256 s2 = vm.snapshotState();
        // env 1 as the continuation publishes it, no release
        vm.prank(address(h));
        g.publishTokenEnv(k, 1, uid, e);
        assertEq(g.latestVersion(k), 0, "env landed, no release");
        h.continuePqz(g, ZUID);
        assertEq(g.latestVersion(k), 1, "the release sent");
        assertEq(g.latestTokenEnvVersion(k), 1, "env 1 not published again");
        assertTrue(g.tokenKindEnabled(k), "kind 5 enabled");
        // an env 1 that differs: refused by its name
        vm.revertToState(s2);
        e.registry = address(0);
        vm.prank(address(h));
        g.publishTokenEnv(k, 1, uid, e);
        vm.expectRevert(
            bytes(
                "WrappedPqzToken: env 1 published and not the env this run would publish (publish by hand under another env version)"
            )
        );
        h.continuePqz(g, ZUID);
    }

    function bothMax(uint256 n) external pure returns (uint256) {
        return checkedBothMaxPayees(n);
    }

    /// SAU-0022: the deploy's payee cap. Only 1, 2, 4 and 8. A run with another value on a factory that holds the kind publishes
    /// its next version on the same env and modules; the first version, its code and the admin's switch stay as they were; the
    /// same run again publishes nothing; a value the catalogue holds already publishes nothing. `ReleaseCaps` asks a token of
    /// the newest live release with the value of the run, an older one too; with none it is refused by name.
    function test_anotherPayeeCap_isTheNextVersion() public {
        for (uint256 i; i <= 16; ++i) {
            if (i == 1 || i == 2 || i == 4 || i == 8) {
                assertEq(this.bothMax(i), i);
                continue;
            }
            vm.expectRevert(bytes("SECOND_AUDITOR_BOTH_MAX_PAYEES: 1, 2, 4 or 8 (SAU-0022)"));
            this.bothMax(i);
        }
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        string memory json = h.pqzOn(g, ZUID, greg, ska);
        assertEq(vm.parseJsonUint(json, ".second_auditor_both_max_payees"), 4, "the book names the value");
        // one proven registration on the line: kind 5 too, whose hooks are asked before each release
        vm.mockCall(greg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.PQZ_MLWE)), abi.encode(true));
        vm.mockCall(greg, abi.encodeCall(IUARegistry.uaCount, (UAKinds.PQZ_MLWE)), abi.encode(uint256(1)));
        h.continuePqz(g, ZUID);
        ReleaseCaps c = new ReleaseCaps();
        c.check(g, 4);
        IOpenFactory.TokenKind k = IOpenFactory.TokenKind.NORMAL_PQZ;
        (address one, bytes32 uid) = (g.implementationOf(k, 1), g.chainUid());
        vm.prank(address(h));
        g.setTokenKindEnabled(k, false, uid);
        h.setBothMaxPayees(8);
        json = h.continuePqz(g, ZUID);
        address two = g.implementationOf(k, 2);
        assertEq(abi.encode(g.latestVersion(k), g.implementationOf(k, 1)), abi.encode(2, one), "the first stays");
        assertEq(IPqzSecondAuditor(one).secondAuditorBothMaxPayees(), 4);
        assertEq(IPqzSecondAuditor(two).secondAuditorBothMaxPayees(), 8);
        assertEq(vm.parseJsonAddress(json, ".implementation_normal_pqz_v2"), two, "its own key");
        assertEq(vm.parseJsonUint(h.releases(), ".NormalPqzToken_v2.secondAuditorBothMaxPayees"), 8, "its own row");
        assertEq(vm.parseJsonUint(h.releases(), ".NormalPqzToken.secondAuditorBothMaxPayees"), 4, "the first's");
        assertEq(abi.encode(g.latestTokenEnvVersion(k), g.releaseOf(k, 2).envVersion), abi.encode(1, 1), "one env");
        assertFalse(g.tokenKindEnabled(k), "a switched-off kind stays off");
        h.continuePqz(g, ZUID);
        h.setBothMaxPayees(4);
        h.continuePqz(g, ZUID);
        assertEq(g.latestVersion(k), 2, "nothing published twice");
        assertEq(g.latestVersion(IOpenFactory.TokenKind.WRAPPED_PQZ), 2, "kind 5 too");
        c.check(g, 8);
        c.check(g, 4); // 4, 8, then 4 again: version 1 still has it
        vm.expectRevert(bytes("RELEASE_CAP: no live release of kind 4 answers 2; version 2 answers 8"));
        c.check(g, 2);
        vm.prank(address(h));
        g.deprecateToken(k, 1, uid, "");
        vm.expectRevert(bytes("RELEASE_CAP: no live release of kind 4 answers 4; version 2 answers 8"));
        c.check(g, 4);
    }

    // ------------------------------------------------------------------ the deploy's EVM and its fit (reviews G-1 to G-3)

    /// The probe's answer on a chain whose precompile is the stand-in as it is now: its constructor's code, as an
    /// `eth_call` with no `to` returns it.
    function _nodeWords() internal returns (bytes memory) {
        return address(new PqzWordsProbe()).code;
    }

    /// The script's EVM as forge has it: nothing at the precompile's address.
    function _noPrecompileHere() internal {
        vm.clearMockedCalls();
        vm.etch(PqzSafety.PQZ, "");
        assertEq(PqzSafety.PQZ.code.length, 0, "no precompile in the script's EVM");
    }

    /// A correct chain (op 6 and op 15 answered by the node) and a script EVM without the precompile: `DeployBase` as the
    /// admin publishes kinds 4, 12, 13, the guard and `validateEnv` both reading the node's words; the stub burns at least
    /// the node's gas for op 15 and answers nothing else.
    function test_deployReadsTheNodesPrecompile() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        bytes memory node = _nodeWords();
        _noPrecompileHere();
        h.setPqzNode(node);
        h.pqzOn(g, ZUID, greg, ska);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ), 1, "kind 4 published");
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED), 1, "kind 12 published");
        uint256 left = gasleft();
        (bool ok, bytes memory r) = PqzSafety.PQZ.staticcall(OP15);
        assertGe(left - gasleft(), PRICE, "op 15 at the node's gas, for DeploySend's limit");
        assertTrue(ok && abi.decode(r, (bytes32)) == PqzSet.POOL_SELFTEST, "op 15: the node's word");
        // any other input: an invalid opcode, so all the gas goes; enough of it that op 15's price is not what refuses
        bytes[3] memory other = [bytes(hex"0d00000000"), hex"0f0000000000", hex"0f00000001"];
        string[3] memory why = ["an op the node was not asked", "op 15, another length", "op 15, another tail"];
        for (uint256 i; i < 3; ++i) {
            left = gasleft();
            (ok,) = PqzSafety.PQZ.staticcall{gas: 2 * PRICE}(other[i]);
            assertFalse(ok, why[i]);
            assertGe(left - gasleft(), 2 * PRICE, why[i]);
        }
    }

    /// The stub loosens nothing: each wrong answer of the node is refused by the guard's own name, nothing published: the
    /// `eth_call` failed, op 15 failed, op 15 another word, op 6 another word, op 15 of another length, no precompile.
    function test_deployRefusesTheNodesRefusals() public {
        vm.skip(!PqzSet.HAS_POOL);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        _noPrecompileHere();
        PqzChainWord memory w6 = PqzChainWord(true, 32, PqzSet.SELFTEST, 3_000);
        PqzChainWord memory w15 = PqzChainWord(true, 32, PqzSet.POOL_SELFTEST, 3_000);
        bytes[6] memory node = [
            bytes(""),
            abi.encode(w6, PqzChainWord(false, 0, 0, 3_000)),
            abi.encode(w6, PqzChainWord(true, 32, bytes32(uint256(1)), 3_000)),
            abi.encode(PqzChainWord(true, 32, bytes32(uint256(1)), 3_000), w15),
            abi.encode(w6, PqzChainWord(true, 64, PqzSet.POOL_SELFTEST, 3_000)),
            abi.encode(PqzChainWord(true, 0, 0, 100), PqzChainWord(true, 0, 0, 100))
        ];
        string[6] memory want = [
            PublishGuard.PRECOMPILE_UNREAD,
            PublishGuard.PRECOMPILE_UNREAD,
            PublishGuard.SCHEDULE_NOT_IN_FORCE,
            PublishGuard.ENV_VERIFIER_NO_PRECOMPILE,
            PublishGuard.SCHEDULE_NOT_IN_FORCE,
            PublishGuard.ENV_VERIFIER_NO_PRECOMPILE
        ];
        for (uint256 i; i < 6; ++i) {
            uint256 s = vm.snapshotState();
            h.setPqzNode(node[i]);
            vm.expectRevert(bytes(_line(want[i], 4)));
            h.pqzOn(g, ZUID, greg, ska);
            vm.revertToState(s);
        }
        h.setPqzNode(abi.encode(w6, w15)); // control
        h.pqzOn(g, ZUID, greg, ska);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ), 1, "control: published");
    }

    /// `DeploySend` (deploy.sh's sending run) measures a plan on the same fork: a kind 4 release under a verifier lands there
    /// only with the node's words, and again at the limit measured there (the stub burns op 15's gas in both).
    function test_deploySend_readsTheNodesPrecompile() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 2_439_000);
        Rel memory r = _rel(IOpenFactory.TokenKind.NORMAL_PQZ, e);
        assertEq(this.approveExt(r), "", "approved while the script's EVM still answers");
        bytes memory node = _nodeWords();
        _noPrecompileHere();
        SendHarness s = new SendHarness();
        address[] memory to = new address[](1);
        bytes[] memory input = new bytes[](1);
        (to[0], input[0]) =
        (
            address(f),
            abi.encodeCall(OpenFactory.deployTokenImplementation, (r.kind, r.version, r.env, r.code, r.implArgs, uid))
        );
        vm.expectRevert(abi.encodeWithSelector(DeploySend.PlanTxNotSendable.selector, 0, "reverts on the fork"));
        s.send(0xBEEF, to, input);
        s.setNode(node);
        s.send(0xBEEF, to, input);
        assertEq(f.latestVersion(r.kind), r.version, "published");
    }

    /// G-2: a factory whose kind 4 env is a harness's (one zero dependency, no sink pointer) is refused by the
    /// continuation, nothing published; the control: the deployment's own factory (`test_freshDeploy_leavesKind5`).
    function test_continuation_refusesAHarnessFactory() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        IFactoryToken.Env memory x = pqzEnv(address(g), ZUID, greg, address(0));
        (x.deps, x.smartKeyAccountImpl) = (_dep(address(0)), ska);
        vm.prank(address(h));
        g.publishTokenEnv(IOpenFactory.TokenKind.NORMAL_PQZ, 1, ZUID, x);
        vm.expectRevert(
            "PQZ continuation: kind 4's env 1 names no sink pointer (a harness's release, not a deployment)"
        );
        h.continuePqz(g, ZUID);
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED), 0, "nothing published");
    }

    /// G-3 (PQP-0120): the deploy holds each kind's measured creation to this chain's block before it sends anything of
    /// these kinds: a block gas limit one below the largest creation's whole gas is refused by that row's name, the exact
    /// one passes.
    function test_deployChecksTheCreationFit() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (DeployHarness h, OpenFactory g, address greg, address ska) = _deployment();
        string[] memory rows = h.pqzCreationRows();
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/pqz-pool-gas/", PqzSet.NAME, ".json"));
        (uint256 top, string memory name) = (0, "");
        for (uint256 i; i < rows.length; ++i) {
            string memory k = string.concat(".", rows[i]);
            uint256 all = vm.parseJsonUint(j, string.concat(k, "_regular"))
                + vm.parseJsonUint(j, string.concat(k, "_state")) + 15_000 + 64
                * vm.parseJsonUint(j, string.concat(k, "_calldata"));
            if (all > top) (top, name) = (all, rows[i]);
        }
        assertEq(rows.length, 4, "the four kinds");
        assertEq(name, "pqz_pool_createToken_fresh_k13", "the largest: the regulated wrapped kind");
        h.limitBlockGas(top - 1);
        try h.pqzOn(g, ZUID, greg, ska) {
            fail();
        } catch Error(string memory why) {
            assertTrue(vm.contains(why, string.concat("gas row ", name, ":")), why);
        }
        assertEq(g.latestVersion(IOpenFactory.TokenKind.NORMAL_PQZ), 0, "nothing published");
        h.limitBlockGas(top);
        string[] memory one = new string[](1);
        for (uint256 i; i < rows.length; ++i) {
            one[0] = rows[i];
            h.checkGasRowsFit(j, one); // control
        }
    }

    /// A deployment of `DeployHarness` without the PQZ kinds (its factory's admin the harness), then `setPqz` with the
    /// stand-in verifier: the factory, its registry and account implementation.
    function _deployment() internal returns (DeployHarness h, OpenFactory g, address greg, address ska) {
        h = new DeployHarness();
        ska = new SmartKeyAccountFactory(ZUID).IMPLEMENTATION();
        string memory json;
        (g, json) = h.deploy(ZUID, false, ska);
        greg = vm.parseJsonAddress(json, ".ua_registry");
        h.setPqz(true, address(new PqzKeyVerifierStandIn()));
    }

    function _line(string memory name, uint256 kind) internal pure returns (string memory) {
        return string.concat(name, ": kind ", vm.toString(kind), " not published: ", PublishGuard.remedy(name));
    }

    // ------------------------------------------------------------------ the sink pointer

    /// `DeployBase._poolSink`: stored by CREATE2 (its code PQP-0005's expansion of the chain), found again by a later run;
    /// a given pointer of the expansion taken; one whose data's hash differs refused by name and never returned.
    function test_deployHelper_refusesWrongPointer() public {
        vm.skip(!PqzSet.HAS_POOL);
        DeployHarness h = new DeployHarness();
        address p = h.poolSinkOf(ZUID);
        assertEq(keccak256(p.code), keccak256(PublishGuard.sinkCode(ZUID)), "the expansion stored");
        assertEq(h.poolSinkOf(ZUID), p, "found again");
        h.setPoolSinkPointer(PoolSinkKey.write(ZUID));
        assertTrue(h.poolSinkOf(ZUID) != p, "a given pointer of the expansion");
        h.setPoolSinkPointer(SSTORE2.write(hex"0011223344")); // other data
        vm.expectRevert(
            bytes("PUBLISH_SINK_POINTER: the pointer's data is not PQP-0005's sink key of this chain and set")
        );
        h.poolSinkOf(ZUID);
    }

    // ------------------------------------------------------------------ the set without a pool

    /// `n2816-kmax65536` (`HAS_POOL` false): kinds 4 and 5 under an env of one dependency, the verifier, on the priced
    /// stand-in with the pre-pool schedule: published, no op 15 call, the `0x0142` lists empty. The control is
    /// `test_publishOrder_refusedBeforeSchedule` at a set with a pool.
    function test_publishOrder_noPoolSet_published() public {
        vm.skip(PqzSet.HAS_POOL);
        UARegistry fresh = _freshReg();
        for (uint256 i; i < 2; ++i) {
            IFactoryToken.Env memory one = pqzEnv(address(f), PQZ_UID, address(fresh), address(pqv), poolSink);
            one.deps = _dep(address(pqv));
            Rel memory r = _rel(_kinds()[i], one);
            (string memory refusal, uint256 n) = _publishCounted(r, OP15);
            assertEq(refusal, "", "published");
            assertEq(n, 0, "no op 15 call");
            assertEq(f.tokenEnvOf(r.kind, r.env).deps.length, 1, "one dependency");
        }
        assertEq(fresh.uaCount(UAKinds.PQZ_MLWE), 0, "the 0x0142 list empty");
    }

    // ------------------------------------------------------------------ the harnesses' env

    /// The shared check: one zero dependency passes; a verifier named, a second dependency, an empty list: each refused
    /// `PUBLISH_HARNESS_ENV`.
    function test_harnessEnv_shape() public {
        probe.harnessEnv(_dep(address(0)));
        address[][3] memory bad = [_dep(address(pqv)), _deps(address(0), address(0)), new address[](0)];
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(bytes(PublishGuard.HARNESS_ENV));
            probe.harnessEnv(bad[i]);
        }
    }

    /// A release of kinds 4 and 5 under the one-dependency zero env, as the harnesses publish it: a creation with the
    /// pool on reverts `PoolSinkKeyMismatch()`, a `PRECOMPILE` creation `SelfTestFailed(address(0))`, an `OFFCHAIN`
    /// `DEFAULT` creation answers `poolOn() = false`; the control: the same release under an env with the pointer creates
    /// the pool.
    function test_harnessRelease_holdsNoPool() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        for (uint256 i; i < 2; ++i) {
            bool wrapped = i == 1;
            OpenFactory g = _factoryWith(_kinds()[i], _dep(address(0)));
            IOpenFactory.TokenKind k = _kinds()[i];
            // the configs first: a wrapped one deploys its leg's token
            bytes memory offOn = abi.encode(_offCfg(wrapped, _poolCfg(1)));
            bytes memory pre = abi.encode(_kindCfg(wrapped, _poolCfg(0)));
            bytes memory offDefault = abi.encode(_offCfg(wrapped, _poolCfg(0)));
            vm.expectRevert(IPqzPool.PoolSinkKeyMismatch.selector);
            g.createToken(k, 1, offOn, bytes32(++poolSalt));
            vm.expectRevert(abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, address(0)));
            g.createToken(k, 1, pre, bytes32(++poolSalt));
            address t = g.createToken(k, 1, offDefault, bytes32(++poolSalt));
            assertFalse(IPqzPool(t).poolOn(), "OFFCHAIN DEFAULT: no pool");
            OpenFactory c = _factoryWith(k, _deps(address(0), poolSink));
            t = c.createToken(k, 1, offOn, bytes32(++poolSalt));
            assertTrue(IPqzPool(t).poolOn(), "the control: the pointer creates the pool");
        }
    }

    /// A factory of this chain whose only release is kind `k` under `deps`, enabled.
    function _factoryWith(IOpenFactory.TokenKind k, address[] memory deps) internal returns (OpenFactory g) {
        g = EnvKit.factory(registrar, PQZ_UID, 0);
        IFactoryToken.Env memory x = pqzEnv(address(g), PQZ_UID, address(reg), address(pqv));
        x.deps = deps;
        Catalogue.release(g, k, 1, x, _code(k));
        vm.prank(registrar);
        g.setTokenKindEnabled(k, true, EnvKit.uidOf(address(g)));
    }
}

/// @notice Task 27 Step 3: each pool kind's creation (kinds 4, 5, 12, 13, the pool on, `CUSTOM`), its transaction's
///         regular and EIP-8037 state gas (`isolate = true`, forge's figures, no calibration) against the SCaaS testnet's
///         block (ARCH-POS-0033: regular within 2^24, regular + state within the block); the figures logged for the
///         other chain profiles. Does not fit: the task stops. The precompile's ops 6 and 15 at the chain's prices (the
///         priced stand-in, no mock left), each creation pinned as `pqz_pool_createToken_fresh_k<kind>`, the rows the deploy's
///         fit check reads (PQP-0120; `DeployBase._checkPqzCreationFit`). UNAUDITED.
contract PqzPoolReleaseFitTest is PqzRegFixture, PqzPoolPrecompileKit, PqzPoolPins {
    uint256 internal constant TX_CAP = 1 << 24;
    uint256 internal constant SCAAS_BLOCK = 200_000_000;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        vm.skip(!PqzSet.HAS_POOL);
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        Catalogue.release(factory, IOpenFactory.TokenKind.WRAPPED_PQZ, 1, _penv(), type(WrappedPqzToken).creationCode);
    }

    function _pool(IFactoryToken.TokenConfig memory c) internal pure returns (IFactoryToken.TokenConfig memory) {
        c.conf.pqzPool.mode = 1;
        c.conf.pqzPool.maxFee = 1 << 32; // a regulated pool names its fee bound (field 9)
        c.conf.pqzPool.denominations = new uint64[](0);
        return c;
    }

    function _wrap(IFactoryToken.TokenConfig memory c) internal view returns (IFactoryToken.TokenConfig memory) {
        c.features = (1 << GovernanceBits.PAYABLE) | (c.features & ~uint256(0x1F));
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        return c;
    }

    function test_poolCreation_fitsTheBlock() public {
        IFactoryToken.TokenConfig[4] memory cs =
            [_pool(_cfg(1 << 40)), _pool(_wrap(_cfg(1 << 40))), _pool(_regCfg()), _pool(_wrap(_regCfg()))];
        uint8[4] memory ks = [4, 5, 12, 13];
        vm.clearMockedCalls();
        PqzPoolPrecompile pq = _standIn();
        _priceStandIn(pq);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 0); // its price the schedule's (`setPrices`)
        for (uint256 i; i < 4; ++i) {
            bytes memory cd = abi.encodeCall(
                factory.createToken,
                (IOpenFactory.TokenKind(ks[i]), 1, abi.encode(cs[i]), keccak256(abi.encode("fit", i)))
            );
            (bool ok, bytes memory ret) = address(factory).call(cd);
            if (!ok) {
                assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
            }
            Vm.Gas memory g = vm.lastCallGas();
            uint256 regular = g.gasTotalUsed;
            uint256 state = uint256(int256(g.gasStateUsed));
            console.log(string.concat("kind ", vm.toString(uint256(ks[i])), " pool creation: regular / state / total"));
            console.log(regular, state, regular + state);
            assertTrue(IPqzPool(abi.decode(ret, (address))).poolOn(), "the pool on");
            assertLe(regular, TX_CAP, "regular within 2^24 (EIP-7825)");
            assertLe(regular + state, SCAAS_BLOCK, "regular + state within the SCaaS testnet's block (EIP-8037)");
            Fig memory f = Fig(regular, regular - 15_000 - _cdGas(cd), state, cd.length, _cdGas(cd));
            assertGt(f.tx, 15_000 + 64 * f.len, "standard-bound: the execution is the transaction's");
            _pins(string.concat("pqz_pool_createToken_fresh_k", vm.toString(uint256(ks[i]))), f);
        }
    }
}

/// @notice A release on an env that fills `OpenFactory.MAX_LIBS` (48): each deploy of the domain reads the two slots and the code of
///         every library. The kind with the largest release, 13, on its own closure and on that closure filled to the bound
///         with other contracts: both transactions pay the calldata floor of the init code (64 a byte), above their
///         execution, so a full env adds nothing. The default build, whose face is larger than the release build's. UNAUDITED.
contract PqzReleaseFullEnvTest is PqzRegFixture {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function test_deploy_onAFullEnv() public {
        IOpenFactory.TokenKind k = IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED;
        (address[] memory ms, bytes memory args) = deployKindModules(uint8(k), address(factory), regArgs());
        IFactoryToken.Env memory e = withModules(pinned(_penv(), k), ms);
        uint256 own = e.libs.length;
        bytes32 u = EnvKit.uidOf(address(factory));
        bytes memory code = type(WrappedPqzRegulatedToken).creationCode;
        for (uint16 v = 11; v < 13; ++v) {
            if (v == 12) {
                address[] memory more_ = new address[](48 - own);
                for (uint256 i; i < more_.length; ++i) {
                    more_[i] = address(new LineReg(address(0), false, i));
                }
                e = withModules(e, more_);
            }
            vm.prank(registrar);
            factory.publishTokenEnv(k, v, u, e);
            vm.prank(registrar);
            factory.deployTokenImplementation(k, v, v, code, args, u);
            Vm.Gas memory g = vm.lastCallGas();
            console.log("deploy of kind 13, libraries / regular / state", e.libs.length, g.gasTotalUsed);
            console.log(uint256(int256(g.gasStateUsed)));
            assertLe(g.gasTotalUsed, 1 << 24, "regular within 2^24 (EIP-7825)");
        }
    }
}
