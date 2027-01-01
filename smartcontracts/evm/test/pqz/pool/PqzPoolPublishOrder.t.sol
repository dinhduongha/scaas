// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {NormalPqzRegulatedToken} from "../../../src/regulated/NormalPqzRegulatedToken.sol";
import {WrappedPqzRegulatedToken} from "../../../src/regulated/WrappedPqzRegulatedToken.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {Catalogue, envCopy, pinned, pqzEnv, regArgs, withModules} from "../../helpers/Catalogue.sol";
import {deployKindModules} from "../../../script/KindModules.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";

/// @notice pqz-pool L2 Task 24b (PWR-0016, the publish order on-chain): a kind 4 / 5 pool release publishes only where the
///         env's `PqzKeyVerifier` is bound to the precompile's address (its `PRECOMPILE()` read; owner 2026-12-16, T24b-7:
///         op 6 dropped, the verifier's constructor ran the set's self-test and the `R_REG` probe on this chain) and the
///         precompile answers op 15 with the set's `POOL_SELFTEST`; the check is the release's `validateEnv`, which the
///         factory reaches by `staticcall` at every `deployTokenImplementation`.
///         Entered only for kinds 4 and 5, in a build with a pool, under an env with a verifier. Every deploy here goes
///         through the factory, on the priced stand-in at the precompile's address. UNAUDITED.
contract PqzPoolPublishOrderTest is PqzPoolFixture {
    uint256 internal constant PRICE = 1 << 24;
    bytes internal constant OP6 = hex"0600000000";
    bytes internal constant OP15 = hex"0f00000000";
    bytes internal constant BOUND = hex"0709d0b1"; // PqzKeyVerifier.PRECOMPILE()
    /// `OpenFactory`'s init and runtime code (the artifact's hex strings, library placeholders included) at the task's
    /// parent commit: the check is the release's, the factory does not move.
    /// merged into public-wraps-build (2026-12-20): the factory of public wraps Part A (`createPublicWraps`), init 0x1c52e6aa…
    /// -> 0x06644851…, runtime 0x8b3a5dee… -> 0xb7a8d017…; the pool task still moves no factory byte
    /// public wraps review A-1 (01f5530ea, owner 2026-12-21: the implementation read before `gasleft()`): init 0x06644851…
    /// -> 0x2cc347a7…, runtime 0xb7a8d017… -> 0xe97c9034…
    /// the Zether taxed payment Z11 (ZTX-0025: `ChainEnvCode.MAX_DEPS` 5 -> 7): init 0x2cc347a7… -> 0xe1a11def…, runtime
    /// 0xe97c9034… -> 0x9056781a…
    /// the second auditor's libraries (2d394a227, owner 2026-12-30: `OpenFactory.MAX_LIBS` 32 -> 48): init 0xe1a11def… ->
    /// 0xa5cf2d0d…, runtime 0x9056781a… -> 0xdfd86d73…
    bytes32 internal constant FACTORY_INIT = 0xa5cf2d0dfa6415a957b6983b9495b9df71c93f3a560664ac8945654173c989c8;
    bytes32 internal constant FACTORY_RUNTIME = 0xdfd86d734d8e89656c7272b063c209386d120aad963f4315094a00f6d6301cc5;

    PqzPoolPrecompile internal pq;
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
    }

    struct Rel {
        IOpenFactory.TokenKind kind;
        uint64 version;
        uint16 env;
        bytes code;
        bytes implArgs;
    }

    function _code(IOpenFactory.TokenKind k) internal pure returns (bytes memory) {
        if (k == IOpenFactory.TokenKind.NORMAL_PQZ) return type(NormalPqzToken).creationCode;
        if (k == IOpenFactory.TokenKind.WRAPPED_PQZ) return type(WrappedPqzToken).creationCode;
        if (k == IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED) return type(NormalPqzRegulatedToken).creationCode;
        return type(WrappedPqzRegulatedToken).creationCode;
    }

    /// The next release of kind `k` under env `env_`: its modules deployed, its env registered.
    function _rel(IOpenFactory.TokenKind k, IFactoryToken.Env memory env_) internal returns (Rel memory r) {
        bool reg_ =
            k == IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED || k == IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED;
        (address[] memory ms, bytes memory implArgs) =
            deployKindModules(uint8(k), address(f), reg_ ? regArgs() : bytes(""));
        r = Rel(
            k,
            f.latestVersion(k) + 1,
            Catalogue.env(f, k, withModules(pinned(envCopy(env_), k), ms)),
            _code(k),
            implArgs
        );
    }

    function _rel(IOpenFactory.TokenKind k) internal returns (Rel memory) {
        return _rel(k, e);
    }

    function deployExt(Rel memory r, address sender) external returns (address) {
        vm.prank(sender);
        return f.deployTokenImplementation(r.kind, r.version, r.env, r.code, r.implArgs, uid);
    }

    function _kinds() internal pure returns (IOpenFactory.TokenKind[2] memory) {
        return [IOpenFactory.TokenKind.NORMAL_PQZ, IOpenFactory.TokenKind.WRAPPED_PQZ];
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

    function _approve(Rel memory r) internal returns (bytes32) {
        uint32 gen = f.adminGeneration();
        vm.prank(admin);
        f.approveTokenRelease(
            r.kind,
            r.version,
            r.env,
            keccak256(r.code),
            keccak256(r.implArgs),
            uid,
            address(f),
            gen,
            uint64(block.timestamp + 1 days)
        );
        return _key(r);
    }

    function _state(bytes32 key) internal view returns (IOpenFactory.ApprovalState) {
        return f.approvalOf(key).state;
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

    /// `r` deployed by `sender` with the state-diff recording on; the precompile's calls counted for `data`.
    function _deployCounted(Rel memory r, address sender, bytes memory data) internal returns (uint256) {
        vm.startStateDiffRecording();
        this.deployExt(r, sender);
        return _calls(vm.stopAndReturnStateDiff(), data);
    }

    /// `r` refused `PublishEnvVerifierNoPrecompile()`, op 15 not asked (`_calls` sees the stand-in's op 15, never a mock).
    function _refusedNoOp15(Rel memory r) internal {
        vm.startStateDiffRecording();
        try this.deployExt(r, admin) {
            revert("published without the precompile");
        } catch (bytes memory err) {
            assertEq(err, _err(IPqzToken.PublishEnvVerifierNoPrecompile.selector), "the name");
        }
        assertEq(_calls(vm.stopAndReturnStateDiff(), OP15), 0, "op 15 not asked");
    }

    function _err(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    // ------------------------------------------------------------------ the rows

    /// The verifier bound and op 15's word: published; per deploy one `PRECOMPILE()` read of the env's verifier and one
    /// op 15 at the precompile's address, no op 6 (T24b-7): two reads, two op 15 and no op 6 over the test's two deploys
    /// (`_rel` calls neither).
    function test_publishOnChain_scheduleInForce_published() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        vm.expectCall(address(pqv), BOUND, 2);
        vm.expectCall(PqzSafety.PQZ, OP6, 0);
        vm.expectCall(PqzSafety.PQZ, OP15, 2);
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i]);
            address a = this.deployExt(r, admin);
            assertGt(a.code.length, 0, "published");
            assertEq(f.latestVersion(r.kind), r.version, "in the catalogue");
        }
    }

    /// Op 15 answering `…00`: `PublishPoolScheduleNotInForce()`, sent by the admin without an approval and by another
    /// account under a live approval; the kind's `latestVersion` unchanged and the approval live after each. Then the
    /// complete schedule, nothing else changed: the same two sends publish, the approval consumed.
    function test_publishOnChain_beforeSchedule_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint256 i; i < 2; ++i) {
            IOpenFactory.TokenKind k = _kinds()[i];
            Rel memory r = _rel(k);
            uint64 latest = f.latestVersion(k);
            uint256 snap = vm.snapshotState();
            // the admin, no approval
            vm.expectRevert(_err(IPqzToken.PublishPoolScheduleNotInForce.selector));
            this.deployExt(r, admin);
            assertEq(f.latestVersion(k), latest, "admin: not published");
            pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
            this.deployExt(r, admin);
            assertEq(f.latestVersion(k), r.version, "admin: published under the schedule");
            vm.revertToState(snap);
            // another account under a live approval
            bytes32 key = _approve(r);
            vm.expectRevert(_err(IPqzToken.PublishPoolScheduleNotInForce.selector));
            this.deployExt(r, address(0xBEEF));
            assertEq(f.latestVersion(k), latest, "approved: not published");
            assertEq(uint8(_state(key)), uint8(IOpenFactory.ApprovalState.LIVE), "the approval still live");
            pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
            this.deployExt(r, address(0xBEEF));
            assertEq(f.latestVersion(k), r.version, "approved: published under the schedule");
            assertEq(uint8(_state(key)), uint8(IOpenFactory.ApprovalState.CONSUMED), "the approval consumed");
            vm.revertToState(snap);
        }
    }

    /// The env's verifier not bound to the precompile's address while op 15 answers this set's `POOL_SELFTEST`: its
    /// `PRECOMPILE()` read answering 0, another address, a short, a dirty or a longer word, or failing (with any data,
    /// the bound word too):
    /// `PublishEnvVerifierNoPrecompile()`, op 15 not asked. The control: the verifier's own answer publishes.
    function test_publishOnChain_noPrecompile_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i]);
            vm.mockCall(address(pqv), BOUND, abi.encode(address(0)));
            _refusedNoOp15(r);
            vm.mockCall(address(pqv), BOUND, abi.encode(address(uint160(PqzSafety.PQZ) + 1)));
            _refusedNoOp15(r);
            vm.mockCall(address(pqv), BOUND, abi.encodePacked(PqzSafety.PQZ));
            _refusedNoOp15(r);
            vm.mockCall(address(pqv), BOUND, abi.encode(uint256(uint160(PqzSafety.PQZ)) | (1 << 160)));
            _refusedNoOp15(r);
            vm.mockCall(address(pqv), BOUND, abi.encode(PqzSafety.PQZ, uint256(0)));
            _refusedNoOp15(r);
            vm.mockCallRevert(address(pqv), BOUND, "the read fails");
            _refusedNoOp15(r);
            vm.mockCallRevert(address(pqv), BOUND, abi.encode(PqzSafety.PQZ));
            _refusedNoOp15(r);
            vm.clearMockedCalls();
            this.deployExt(r, admin);
            assertEq(f.latestVersion(r.kind), r.version, "the control publishes");
        }
    }

    /// Op 15 failing: `PublishPrecompileUnread()`, never either other name. Op 6 not asked (T24b-7): with op 6 failing
    /// or answering no data, the release publishes.
    function test_publishOnChain_precompileUnread_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint256 i; i < 2; ++i) {
            vm.clearMockedCalls(); // the last iteration's op 15 mock (mocks outlive `revertToState`)
            Rel memory r = _rel(_kinds()[i]);
            uint256 snap = vm.snapshotState();
            pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
            vm.mockCallRevert(PqzSafety.PQZ, OP6, "op 6 fails");
            this.deployExt(r, admin);
            assertEq(f.latestVersion(r.kind), r.version, "op 6 failing: published");
            vm.revertToState(snap);
            pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
            vm.mockCall(PqzSafety.PQZ, OP6, "");
            this.deployExt(r, admin);
            assertEq(f.latestVersion(r.kind), r.version, "op 6 answering no data: published");
            vm.revertToState(snap);
            vm.mockCallRevert(PqzSafety.PQZ, OP15, "op 15 fails");
            vm.expectRevert(_err(IPqzToken.PublishPrecompileUnread.selector));
            this.deployExt(r, admin);
        }
    }

    /// No gas limit publishes under the pre-pool schedule: over every limit from half the deploy's full cost to the full
    /// cost, in steps of the stand-in's price / 64, the deploy reverts. The control: with the complete schedule the full
    /// cost publishes. A test a kind: the two sweeps together pass the gas limit of one test.
    function test_publishOnChain_gasSweep_neverPublishes_kind4() public {
        _sweep(IOpenFactory.TokenKind.NORMAL_PQZ);
    }

    function test_publishOnChain_gasSweep_neverPublishes_kind5() public {
        _sweep(IOpenFactory.TokenKind.WRAPPED_PQZ);
    }

    function _sweep(IOpenFactory.TokenKind k) internal {
        vm.skip(!PqzSet.HAS_POOL);
        Rel memory r = _rel(k);
        bytes memory call = abi.encodeCall(this.deployExt, (r, admin));
        uint256 snap = vm.snapshotState();
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        uint256 g0 = gasleft();
        this.deployExt(r, admin);
        uint256 full = g0 - gasleft();
        vm.revertToState(snap);
        uint256 n;
        for (uint256 g = full / 2; g <= full; g += PRICE / 64) {
            (bool ok,) = address(this).call{gas: g}(call);
            assertFalse(ok, "a gas limit published before the schedule");
            ++n;
        }
        assertGt(n, 1, "the sweep ran");
        console.log("full cost, limits tried", full, n);
        assertEq(f.latestVersion(r.kind), r.version - 1, "nothing published");
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
        (bool okFull,) = address(this).call{gas: full + full / 32}(call);
        assertTrue(okFull, "the control publishes at the full cost");
    }

    /// The zero-dependency env, on a chain whose precompile address fails every call: published, no call there.
    function test_publishOnChain_envNoVerifier_noCall() public {
        IFactoryToken.Env memory z = pqzEnv(address(f), PQZ_UID, address(reg), address(0), poolSink);
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i], z);
            vm.mockCallRevert(PqzSafety.PQZ, bytes(""), bytes("every call fails"));
            assertEq(_deployCounted(r, admin, ""), 0, "no call at the precompile's address");
            assertEq(f.latestVersion(r.kind), r.version, "published");
        }
    }

    /// Kinds 12 and 13 under a verifier env and the pre-pool schedule: published, no call at the precompile's address.
    function test_publishOnChain_kinds12_13_notEntered() public {
        IOpenFactory.TokenKind[2] memory ks =
            [IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED, IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED];
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(ks[i]);
            assertEq(_deployCounted(r, admin, ""), 0, "no call at the precompile's address");
            assertEq(f.latestVersion(r.kind), r.version, "published");
        }
    }

    /// The set without a pool: kinds 4 and 5 under a verifier env and the pre-pool schedule publish, no op 15 call (the
    /// control is `test_publishOnChain_beforeSchedule_reverts` at a set with a pool).
    function test_publishOnChain_noPoolSet_noCall() public {
        vm.skip(PqzSet.HAS_POOL);
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i]);
            assertEq(_deployCounted(r, admin, OP15), 0, "no op 15 call");
            assertEq(f.latestVersion(r.kind), r.version, "published");
        }
    }

    /// The approval is created under the pre-pool schedule and is live.
    function test_publishOnChain_approvalBeforeSchedule_accepted() public {
        for (uint256 i; i < 2; ++i) {
            Rel memory r = _rel(_kinds()[i]);
            assertEq(uint8(_state(_approve(r))), uint8(IOpenFactory.ApprovalState.LIVE));
        }
    }

    // ------------------------------------------------------------------ the gas note (Step 4)

    /// Op 15 on the SCaaS testnet schedule (the plan's figure), added by arithmetic to the deploy measured with op 15
    /// answered at no price (the stand-in at price 0): a frame's figure does not show a priced stand-in's burn in full
    /// (measured: 1.34 M of op 15's 2.44 M at kind 4), so the price is added. Op 6 (2,232,000 on that schedule) is no
    /// longer asked (T24b-7); the verifier's `PRECOMPILE()` read is in the measured frame.
    uint256 internal constant OP15_GAS = 2_439_000;
    uint256 internal constant TX_CAP = 1 << 24; // EIP-7825: regular gas only (ARCH-POS-0033)
    uint256 internal constant SCAAS_BLOCK = 200_000_000;

    /// ARCH-POS-0033: a transaction fits when its regular gas is within the transaction cap and regular + state within
    /// the block; nothing else is held to 2^24.
    function _fits(uint256 regular, uint256 state, uint256 blockLimit) internal pure returns (bool) {
        return regular <= TX_CAP && regular + state <= blockLimit;
    }

    /// `_fits`' control: regular + state above 2^24 with regular within it and the total within the block fits; one
    /// change each: regular over 2^24, the total over the block.
    function test_publishOnChain_gasNote_fitsRule() public pure {
        assertTrue(_fits(TX_CAP - 1, 50_000_000, SCAAS_BLOCK), "regular + state above 2^24 fits");
        assertFalse(_fits(TX_CAP + 1, 50_000_000, SCAAS_BLOCK), "regular over 2^24");
        assertFalse(_fits(TX_CAP - 1, SCAAS_BLOCK, SCAAS_BLOCK), "the total over the block");
    }

    /// Kind 4 and kind 5 release deploys through the factory, the frame's regular and state gas (`isolate = true`, the
    /// forge run's figures, no calibration): without the check (the zero-dependency env) and with it (a verifier env, the
    /// `PRECOMPILE()` read and op 15 at no price, `OP15_GAS` added); both held to `_fits` on the SCaaS testnet's block.
    /// The other chain profiles' blocks are compared in the commit from the logged figures.
    function test_publishOnChain_gasNote() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 0);
        IFactoryToken.Env memory z = pqzEnv(address(f), PQZ_UID, address(reg), address(0), poolSink);
        for (uint256 i; i < 2; ++i) {
            IOpenFactory.TokenKind k = _kinds()[i];
            uint256 snap = vm.snapshotState();
            (uint256 r0, uint256 s0) = _deployGas(_rel(k, z));
            vm.revertToState(snap);
            (uint256 r1, uint256 s1) = _deployGas(_rel(k));
            r1 += OP15_GAS;
            console.log(i == 0 ? "kind 4 release deploy" : "kind 5 release deploy");
            console.log("  without the check: regular, state", r0, s0);
            console.log("  with the read + op 15: regular, state", r1, s1);
            console.log("  with: regular + state", r1 + s1);
            assertGe(r1, r0 + OP15_GAS, "op 15 is added");
            assertTrue(_fits(r0, s0, SCAAS_BLOCK), "without the calls");
            assertTrue(_fits(r1, s1, SCAAS_BLOCK), "with the calls");
            vm.revertToState(snap);
        }
    }

    function _deployGas(Rel memory r) internal returns (uint256 regular, uint256 state) {
        vm.prank(admin);
        f.deployTokenImplementation(r.kind, r.version, r.env, r.code, r.implArgs, uid);
        Vm.Gas memory g = vm.lastFrameGas();
        return (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
    }

    /// `OpenFactory`'s init and runtime code equal the parent commit's: the check is the release's, not the factory's.
    function test_publishOnChain_factoryBytecodeUnchanged() public view {
        string memory j = vm.readFile(
            string.concat(
                vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/OpenFactory.sol/OpenFactory.json"
            )
        );
        assertEq(keccak256(bytes(vm.parseJsonString(j, ".bytecode.object"))), FACTORY_INIT, "init code");
        assertEq(keccak256(bytes(vm.parseJsonString(j, ".deployedBytecode.object"))), FACTORY_RUNTIME, "runtime code");
    }
}
