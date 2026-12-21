// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {nid} from "../helpers/Ids.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {ZetherFixture} from "../zether/helpers/ZetherFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {UID_} from "./helpers/V2Fixture.sol";
import {PublicWrapStub, StubArgs} from "./mocks/PublicWrapStub.sol";
import {PricedPqzStandIn} from "./mocks/PricedPqzStandIn.sol";
import {PublicWrapSweep} from "../helpers/PublicWrapSweep.sol";

/// One call's gas, measured inside a frame (not a top-level call, which `isolate = true` makes its own transaction).
contract PublicWrapsMeter {
    function used(address t, bytes calldata d, uint256 g) external view returns (bool ok, bytes memory ret, uint256 u) {
        uint256 g0 = gasleft();
        (ok, ret) = t.staticcall{gas: g}(d);
        u = g0 - gasleft();
    }
}

/// The stub release and the factory the public wraps tests share (public wraps plan, Task A3; spec section 10, factory tests
/// 1-11). A factory configured on `UID_`, kinds 3 and 5 enabled, one env (empty) per kind; each stub release is deployed by
/// the admin (its own approval). `R` is the stub's reserve: one stub creation measures about 0.24 M regular and up to
/// 1.77 M EIP-8037 state gas (a gas limit under 2^24 has no reservoir, so `gasleft()` pays both), times 1.25 and a
/// margin. UNAUDITED.
abstract contract PublicWrapsBase is Test {
    IOpenFactory.TokenKind internal constant WZ = IOpenFactory.TokenKind.WRAPPED_ZETHER;
    IOpenFactory.TokenKind internal constant WP = IOpenFactory.TokenKind.WRAPPED_PQZ;
    IOpenFactory.PublicWrapKind internal constant ZETHER = IOpenFactory.PublicWrapKind.ZETHER;
    IOpenFactory.PublicWrapKind internal constant PQZK = IOpenFactory.PublicWrapKind.PQZ;
    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;
    uint256 internal constant R = 2_600_000;
    /// Ample: under 2^24 (no EIP-8037 reservoir), over three stub creations and the reserve.
    uint256 internal constant AMPLE = 15_000_000;
    /// A limit in the sweeps' step: fine against a creation of about 2 M.
    uint256 internal constant STEP = 20_000;

    uint8 internal constant ANSWER = 0;
    uint8 internal constant REVERT_DATA = 1;
    uint8 internal constant REVERT_EMPTY = 2;
    uint8 internal constant BURN = 3;
    uint8 internal constant WRITE = 4;
    uint8 internal constant BAD_OFFSET = 5;
    uint8 internal constant TRAILING = 6;
    uint8 internal constant SHORT = 7;
    uint8 internal constant NO_GAS_VIEW = 8;
    uint8 internal constant GAS_TWO_WORDS = 9;
    uint8 internal constant REENTER = 10;
    uint8 internal constant INIT_REVERT_6 = 11;
    uint8 internal constant HEAVY_GAS = 12;

    address internal registrar = address(0xF00D);
    OpenFactory internal f;

    function _factory(uint64 notice) internal {
        f = EnvKit.factory(registrar, UID_, notice);
        IFactoryToken.Env memory e;
        vm.startPrank(registrar);
        f.publishTokenEnv(WZ, 1, UID_, e);
        f.publishTokenEnv(WP, 1, UID_, e);
        f.setTokenKindEnabled(WZ, true, UID_);
        f.setTokenKindEnabled(WP, true, UID_);
        vm.stopPrank();
    }

    function _args(IOpenFactory.TokenKind k, uint256 reserve, uint8 mode, uint8 mask)
        internal
        pure
        returns (StubArgs memory)
    {
        return StubArgs(uint8(k), reserve, mode, mask, false, bytes32(0));
    }

    function _release(IOpenFactory.TokenKind k, uint64 v, StubArgs memory a) internal returns (address impl) {
        vm.prank(registrar);
        impl = f.deployTokenImplementation(k, v, 1, type(PublicWrapStub).creationCode, abi.encode(a), UID_);
    }

    /// A release of `k` answering by the decimals rule, reserve `R`, no mode.
    function _std(IOpenFactory.TokenKind k, uint64 v) internal returns (address) {
        return _release(k, v, _args(k, R, ANSWER, 0));
    }

    function _mode(IOpenFactory.TokenKind k, uint64 v, uint8 mode) internal returns (address) {
        return _release(k, v, _args(k, R, mode, 0));
    }

    function _masked(IOpenFactory.TokenKind k, uint64 v, uint8 mask) internal returns (address) {
        return _release(k, v, _args(k, R, ANSWER, mask));
    }

    function _pub() internal view returns (bytes32) {
        return bytes32(uint256(uint160(address(f))));
    }

    function _salt(address u, uint8 d) internal pure returns (bytes32) {
        return keccak256(abi.encode(u, d));
    }

    function _at(address u, IOpenFactory.TokenKind k, uint8 d) internal view returns (address) {
        return f.predictAddress(_pub(), 1, uint16(uint8(k)), _salt(u, d));
    }

    function _three(address u, IOpenFactory.TokenKind k) internal view returns (address[3] memory a) {
        (a[0], a[1], a[2]) = (_at(u, k, 0), _at(u, k, 2), _at(u, k, 6));
    }

    function _u(uint8 dec) internal returns (address) {
        return address(new MockERC20("Mock", "MCK", dec));
    }

    function _call(address u, IOpenFactory.PublicWrapKind w, uint256 g) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(f).call{gas: g}(abi.encodeCall(IOpenFactory.createPublicWraps, (u, w)));
    }

    /// The call at ample gas, which must return; its three places.
    function _make(address u, IOpenFactory.PublicWrapKind w) internal returns (address[3] memory a) {
        (bool ok, bytes memory ret) = _call(u, w, AMPLE);
        assertTrue(ok, _why(ret));
        a = abi.decode(ret, (address[3]));
    }

    function _why(bytes memory ret) internal pure returns (string memory) {
        return string.concat("createPublicWraps reverted: ", vm.toString(ret));
    }

    /// The call at `g` must revert with exactly `err`.
    function _refused(address u, IOpenFactory.PublicWrapKind w, uint256 g, bytes memory err) internal {
        (bool ok, bytes memory ret) = _call(u, w, g);
        assertFalse(ok, "createPublicWraps returned");
        assertEq(ret, err, "the revert");
    }

    function _complete() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IOpenFactory.PublicWrapsComplete.selector);
    }

    function _eq(address[3] memory a, address[3] memory b, string memory what) internal pure {
        for (uint256 i; i < 3; ++i) {
            assertEq(a[i], b[i], string.concat(what, " place ", vm.toString(i)));
        }
    }

    /// `TokenCreated` events from the factory in `logs`.
    function _created(Vm.Log[] memory logs) internal view returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(f) && logs[i].topics[0] == IOpenFactory.TokenCreated.selector) ++n;
        }
    }

    function _count(address[3] memory a) internal pure returns (uint256 n) {
        for (uint256 i; i < 3; ++i) {
            if (a[i] != address(0)) ++n;
        }
    }

    /// The least limit, in steps of `STEP` from `lo`, at which the call returns with exactly `n` places set; 0 if none
    /// up to `hi`. The state is restored after every try.
    function _leastFor(address u, IOpenFactory.PublicWrapKind w, uint256 n, uint256 lo, uint256 hi)
        internal
        returns (uint256)
    {
        for (uint256 g = lo; g <= hi; g += STEP) {
            uint256 snap = vm.snapshotState();
            (bool ok, bytes memory ret) = _call(u, w, g);
            vm.revertToState(snap);
            if (ok && _count(abi.decode(ret, (address[3]))) == n) return g;
        }
        return 0;
    }

    function _noRecord(address a) internal view {
        assertEq(a.code.length, 0, "no code");
        assertEq(f.infoOf(a).contractClass, 0, "no record");
    }
}

/// Step 1: the two test contracts, each shown able to fail (controller calls 3, 4).
contract PublicWrapsMocksTest is PublicWrapsBase {
    PublicWrapsMeter internal meter;
    PricedPqzStandIn internal pqz = PricedPqzStandIn(PQZ);

    function setUp() public {
        meter = new PublicWrapsMeter();
        vm.etch(PQZ, address(new PricedPqzStandIn()).code);
    }

    /// Starved at `P − 1` the call fails and consumes its gas; with `P` and the stand-in's own overhead it answers.
    function test_standIn_starvedFails_atPriceAnswers() public {
        bytes32 w = keccak256("op6");
        pqz.setOp(6, w, 100_000);
        (bool ok, bytes memory ret, uint256 used) = meter.used(PQZ, hex"0600000000", 100_000 - 1);
        assertFalse(ok, "starved at P - 1");
        assertGe(used, 100_000 - 1, "and consumes its gas");
        (ok, ret,) = meter.used(PQZ, hex"0600000000", 100_000 + 10_000);
        assertTrue(ok, "at P (and the overhead)");
        assertEq(bytes32(ret), w, "the word");
    }

    /// The charge on success: the same call at two prices; the gas used differs by the prices' difference (to the burn
    /// loop's step). A stand-in that refused below `P` and answered free at `P` fails this.
    function test_standIn_chargesThePrice() public {
        bytes32 w = keccak256("op6");
        pqz.setOp(6, w, 100_000);
        (bool ok1,, uint256 u1) = meter.used(PQZ, hex"0600000000", 1_000_000);
        pqz.setOp(6, w, 400_000);
        (bool ok2,, uint256 u2) = meter.used(PQZ, hex"0600000000", 1_000_000);
        assertTrue(ok1 && ok2);
        assertApproxEqAbs(u2 - u1, 300_000, 100, "charged the price");
    }

    /// Op 13 answers its word only for its exact five bytes; a truncated or a longer input at the same price is charged
    /// alike and answered with 32 zero bytes. An op without a row: zero bytes, uncharged.
    function test_standIn_op13ExactInputOnly() public {
        bytes32 w = keccak256("op13");
        pqz.setOp(13, w, 200_000);
        (bool ok, bytes memory ret, uint256 uExact) = meter.used(PQZ, hex"0d00000000", 1_000_000);
        assertTrue(ok);
        assertEq(bytes32(ret), w, "the exact input");
        uint256 uShort;
        (ok, ret, uShort) = meter.used(PQZ, hex"0d000000", 1_000_000);
        assertTrue(ok);
        assertEq(ret, abi.encode(bytes32(0)), "truncated: zero bytes");
        assertApproxEqAbs(uShort, uExact, 200, "charged alike");
        (ok, ret,) = meter.used(PQZ, hex"0d0000000000", 1_000_000);
        assertEq(ret, abi.encode(bytes32(0)), "longer: zero bytes");
        uint256 uNone;
        (ok, ret, uNone) = meter.used(PQZ, hex"0400000000", 1_000_000);
        assertEq(ret, abi.encode(bytes32(0)), "no row");
        assertLt(uNone, 20_000, "uncharged");
    }

    /// The stub's own answers: each mode gives the bytes it claims, and `publicWrapGas()` fails below its 25,000.
    function test_stub_modesAnswerAsClaimed() public {
        address u = _u(18);
        bytes memory cd = abi.encodeCall(PublicWrapStub.publicWrapConfig, (u, 2));
        PublicWrapStub s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, ANSWER, 0)));
        (bool ok, bytes memory ret) = address(s).call(cd);
        assertEq(ret, abi.encode(abi.encode(u, uint8(2))), "answer: one ABI bytes");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, ANSWER, 2)));
        (, ret) = address(s).call(cd);
        assertEq(ret, abi.encode(bytes("")), "masked: empty");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, BAD_OFFSET, 0)));
        (, ret) = address(s).call(cd);
        assertEq(uint256(bytes32(ret)), 64, "bad offset");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, TRAILING, 0)));
        (, ret) = address(s).call(cd);
        assertEq(ret.length, 64 + 64 + 32, "trailing word");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, SHORT, 0)));
        (, ret) = address(s).call(cd);
        assertEq(ret.length, 64 + 64 - 32, "short");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, REVERT_EMPTY, 0)));
        (ok, ret) = address(s).call(cd);
        assertTrue(!ok && ret.length == 0, "revert without data");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, NO_GAS_VIEW, 0)));
        (ok, ret) = address(s).call(abi.encodeCall(PublicWrapStub.publicWrapGas, ()));
        assertTrue(!ok && ret.length == 0, "no publicWrapGas");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, GAS_TWO_WORDS, 0)));
        (ok, ret) = address(s).call(abi.encodeCall(PublicWrapStub.publicWrapGas, ()));
        assertEq(ret.length, 64, "two words");
        s = new PublicWrapStub(address(this), abi.encode(_args(WZ, R, ANSWER, 0)));
        (ok, ret) = address(s).call{gas: 20_000}(abi.encodeCall(PublicWrapStub.publicWrapGas, ()));
        assertFalse(ok, "publicWrapGas below its 25,000");
        (ok, ret) = address(s).call{gas: 30_000}(abi.encodeCall(PublicWrapStub.publicWrapGas, ()));
        assertEq(ret, abi.encode(R), "publicWrapGas within the stipend");
    }
}

/// Step 2: spec section 10 factory tests 1-11 on the stub (both kinds), and the gas rule (10a-h).
contract PublicWrapsTest is PublicWrapsBase {
    function setUp() public {
        _factory(0);
    }

    // ------------------------------------------------------------------ 1

    /// Test 1: one call at ample gas creates three tokens of the kind at PWR-0004's addresses (`predictAddress` with the
    /// public creator), each recorded with the factory as its creator, three `TokenCreated`; both kinds.
    function test_1_ampleGas_createsThree_bothKinds() public {
        _std(WZ, 1);
        _std(WP, 1);
        address u = _u(18);
        for (uint256 j; j < 2; ++j) {
            (IOpenFactory.PublicWrapKind w, IOpenFactory.TokenKind k) = j == 0 ? (ZETHER, WZ) : (PQZK, WP);
            vm.recordLogs();
            address[3] memory a = _make(u, w);
            assertEq(_created(vm.getRecordedLogs()), 3, "three TokenCreated");
            _eq(a, _three(u, k), "PWR-0004's address");
            for (uint256 i; i < 3; ++i) {
                assertEq(f.creatorOf(a[i]), address(f), "creatorOf = factory");
                assertEq(f.infoOf(a[i]).creatorId, _pub(), "infoOf.creatorId = PUBLIC_CREATOR");
                (IOpenFactory.TokenKind kk, uint64 v) = f.versionOf(a[i]);
                assertEq(uint8(kk), uint8(k), "the token kind");
                assertEq(v, 1);
                assertEq(PublicWrapStub(a[i]).creatorId(), _pub(), "initialize's creator");
                assertEq(PublicWrapStub(a[i]).decimals(), uint8(i * (i + 1)), "d = 0, 2, 6");
            }
        }
    }

    // ------------------------------------------------------------------ 2

    /// Test 2: the three exist: `PublicWrapsComplete`, also under a deprecated release, a release inside its notice and a
    /// disabled kind. The control: a fresh underlying, one call, three created.
    function test_2_threeExist_complete_whateverTheReleaseState() public {
        _factory(30 days);
        _std(WZ, 1);
        address u = _u(18);
        _make(u, ZETHER);
        _refused(u, ZETHER, AMPLE, _complete());
        vm.prank(registrar);
        f.deprecateToken(WZ, 1, UID_, "old");
        _refused(u, ZETHER, AMPLE, _complete());
        _std(WZ, 2); // the latest, inside its public notice
        _refused(u, ZETHER, AMPLE, _complete());
        vm.prank(registrar);
        f.setTokenKindEnabled(WZ, false, UID_);
        _refused(u, ZETHER, AMPLE, _complete());
    }

    /// Test 2: an underlying of 2 decimals once d = 0 and 2 exist: `PublicWrapsComplete`, under a deprecated and under a
    /// not-yet-public release too (the hook answers empty before step 5).
    function test_2_twoDecimals_complete_afterTwo() public {
        _factory(30 days);
        _std(WZ, 1);
        address u = _u(2);
        address[3] memory a = _make(u, ZETHER);
        assertEq(a[2], address(0));
        _refused(u, ZETHER, AMPLE, _complete());
        _std(WZ, 2);
        _refused(u, ZETHER, AMPLE, _complete());
        vm.prank(registrar);
        f.deprecateToken(WZ, 2, UID_, "old");
        _refused(u, ZETHER, AMPLE, _complete());
    }

    /// Test 2: an underlying whose three places are impossible (`D − d > 28` for each): `PublicWrapsComplete` on the
    /// first call, nothing created.
    function test_2_allImpossible_completeOnFirstCall() public {
        _std(WZ, 1);
        address u = _u(35);
        _refused(u, ZETHER, AMPLE, _complete());
        address[6] memory p = f.publicWraps(u);
        for (uint256 i; i < 6; ++i) {
            assertEq(p[i], address(0));
        }
    }

    /// Test 2 (and 10d): something missing and the gas under the reserve: `PublicWrapGasLow(R)`, never
    /// `PublicWrapsComplete`; the same call at ample gas creates (the control).
    function test_2_missingUnderReserve_gasLowNotComplete() public {
        _std(WZ, 1);
        address u = _u(18);
        _refused(u, ZETHER, 1_000_000, abi.encodeWithSelector(IOpenFactory.PublicWrapGasLow.selector, R));
        _noRecord(_at(u, WZ, 0));
        assertEq(_count(_make(u, ZETHER)), 3, "the control");
    }

    // ------------------------------------------------------------------ 3

    /// Test 3: one place made by a first call under a release that allows only it; a later call under a full release
    /// creates exactly the two missing.
    function test_3_partialRelease_thenFullCreatesTheMissing() public {
        _masked(WZ, 1, 6); // d = 2 and d = 6 empty
        address u = _u(18);
        address[3] memory want = _three(u, WZ);
        address[3] memory a = _make(u, ZETHER);
        _eq(a, [want[0], address(0), address(0)], "first call");
        _std(WZ, 2);
        vm.recordLogs();
        a = _make(u, ZETHER);
        assertEq(_created(vm.getRecordedLogs()), 2, "two created");
        _eq(a, want, "second call");
        (, uint64 v0) = f.versionOf(want[0]);
        (, uint64 v2) = f.versionOf(want[1]);
        assertEq(v0, 1, "d = 0 kept its release");
        assertEq(v2, 2, "d = 2 from the latest");
    }

    // ------------------------------------------------------------------ 4

    /// Test 4: 2 decimals `[a0, a2, 0]`, 0 decimals `[a0, 0, 0]`; the bound as a pair: `D − d = 28` creates, `D − d = 29`
    /// answers zero at that place.
    function test_4_decimalsPlaces_andTheBound() public {
        _std(WZ, 1);
        address u = _u(2);
        address[3] memory w = _three(u, WZ);
        _eq(_make(u, ZETHER), [w[0], w[1], address(0)], "2 decimals");
        u = _u(0);
        w = _three(u, WZ);
        _eq(_make(u, ZETHER), [w[0], address(0), address(0)], "0 decimals");
        u = _u(28);
        assertTrue(_make(u, ZETHER)[0] != address(0), "D - d = 28 creates");
        u = _u(29);
        w = _three(u, WZ);
        _eq(_make(u, ZETHER), [address(0), w[1], w[2]], "D - d = 29 answers zero");
    }

    // ------------------------------------------------------------------ 5

    /// Test 5: `publicWraps` six zeros before; the fixed order after each kind's call; a wrap of a deprecated release is
    /// still answered. A public address is a class-1 address: the class word is in its salt, so no other class's
    /// creation reaches it.
    function test_5_publicWraps_orderAndRecords() public {
        _std(WZ, 1);
        _std(WP, 1);
        address u = _u(18);
        address[6] memory p = f.publicWraps(u);
        for (uint256 i; i < 6; ++i) {
            assertEq(p[i], address(0), "six zeros before");
        }
        address[3] memory z = _make(u, ZETHER);
        _eq(z, _three(u, WZ), "the Zether wraps");
        p = f.publicWraps(u);
        for (uint256 i; i < 3; ++i) {
            assertEq(p[i], z[i], "Zether places");
            assertEq(p[i + 3], address(0), "PQZ places still zero");
        }
        address[3] memory q = _make(u, PQZK);
        _eq(q, _three(u, WP), "the PQZ wraps");
        p = f.publicWraps(u);
        for (uint256 i; i < 3; ++i) {
            assertEq(p[i], z[i], "Zether d = 0, 2, 6");
            assertEq(p[i + 3], q[i], "PQZ d = 0, 2, 6");
        }
        vm.prank(registrar);
        f.deprecateToken(WZ, 1, UID_, "old");
        assertEq(f.publicWraps(u)[0], z[0], "a deprecated release's wrap still answered");
        for (uint16 cls = 2; cls < 6; ++cls) {
            assertTrue(f.predictAddress(_pub(), cls, uint16(uint8(WZ)), _salt(u, 0)) != z[0], "another class word");
        }
    }

    // ------------------------------------------------------------------ 6

    /// Test 6: no caller reaches the public creator id: any other caller's `createToken` with any salt (the public salt
    /// included) creates elsewhere, never `SaltAlreadyUsed` on a public address, also once the public wraps exist. A
    /// nested creation from an `initialize` is a caller too (`pad(instance)`); a router's subject is a UA it
    /// authenticated, never the factory's own id (it has no key).
    function testFuzz_6_otherCreatorsNeverPublic(address caller, bytes32 salt, bool publicSalt) public {
        vm.assume(caller != address(f) && caller != address(this));
        _std(WZ, 1);
        address u = _u(18);
        address[3] memory pub = _make(u, ZETHER);
        if (publicSalt) salt = _salt(u, 0);
        vm.prank(caller);
        address t = f.createToken(WZ, 1, abi.encode(u, uint8(0)), salt);
        for (uint256 i; i < 3; ++i) {
            assertTrue(t != pub[i], "a public address");
        }
        assertEq(f.infoOf(t).creatorId, bytes32(uint256(uint160(caller))), "under the caller's id");
    }

    /// Test 6: `createTokenUnregistered` refuses kinds 3 and 5.
    function test_6_unregisteredRefusesConfidentialKinds() public {
        address impl = _std(WZ, 1);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.UnregisteredConfidentialKind.selector, WZ));
        f.createTokenUnregistered(WZ, impl, "", bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.UnregisteredConfidentialKind.selector, WP));
        f.createTokenUnregistered(WP, impl, "", bytes32(0));
    }

    // ------------------------------------------------------------------ 7

    function test_7_noRelease_versionUnknown() public {
        _refused(_u(18), PQZK, AMPLE, abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, WP, 0));
    }

    function test_7_deprecated() public {
        _std(WZ, 1);
        vm.prank(registrar);
        f.deprecateToken(WZ, 1, UID_, "old");
        _refused(_u(18), ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.VersionDeprecated.selector, WZ, 1));
    }

    function test_7_notYetPublic() public {
        _factory(30 days);
        _std(WZ, 1);
        vm.warp(block.timestamp + 100);
        uint64 pub = uint64(block.timestamp);
        _std(WZ, 2);
        bytes memory err = abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, WZ, 2, pub + 7 days);
        _refused(_u(18), ZETHER, AMPLE, err);
    }

    function test_7_kindDisabled() public {
        _std(WZ, 1);
        vm.prank(registrar);
        f.setTokenKindEnabled(WZ, false, UID_);
        _refused(_u(18), ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.KindDisabled.selector, WZ));
    }

    /// Not `payable`: a call with value is refused (no data), nothing created.
    function test_7_valueRefused() public {
        _std(WZ, 1);
        address u = _u(18);
        vm.deal(address(this), 1);
        (bool ok, bytes memory ret) =
            address(f).call{value: 1, gas: AMPLE}(abi.encodeCall(IOpenFactory.createPublicWraps, (u, ZETHER)));
        assertFalse(ok);
        assertEq(ret.length, 0);
        _noRecord(_at(u, WZ, 0));
    }

    function test_7_unconfiguredFactory() public {
        f = new OpenFactory(nid(registrar));
        _refused(_u(18), ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.ChainNotConfigured.selector));
    }

    function test_7_noPublicWrapGas_unsupported() public {
        _mode(WZ, 1, NO_GAS_VIEW);
        _refused(_u(18), ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.PublicWrapUnsupported.selector, WZ, 1));
    }

    function test_7_publicWrapGasNotOneWord_unsupported() public {
        _mode(WZ, 1, GAS_TWO_WORDS);
        _refused(_u(18), ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.PublicWrapUnsupported.selector, WZ, 1));
    }

    /// The reserve read with less than its stipend is `ProbeGasLow`, never `PublicWrapUnsupported` (the hook exists):
    /// over the low limits every revert is `ProbeGasLow` or `PublicWrapGasLow` (or an out-of-gas failure below the
    /// guard), and `ProbeGasLow` is seen.
    function test_7_reserveReadStarved_probeGasLow() public {
        _std(WZ, 1);
        address u = _u(18);
        bool seen;
        for (uint256 g = 25_000; g <= 200_000; g += 1_000) {
            (bool ok, bytes memory ret) = _call(u, ZETHER, g);
            assertFalse(ok);
            if (ret.length == 0) continue;
            bytes4 s = bytes4(ret);
            assertTrue(s != IOpenFactory.PublicWrapUnsupported.selector, "a starved read reported as no hook");
            if (s == IOpenFactory.ProbeGasLow.selector) seen = true;
            else assertEq(s, IOpenFactory.PublicWrapGasLow.selector, "no other refusal");
        }
        assertTrue(seen, "ProbeGasLow below the stipend");
    }

    /// One call at `g` with the factory and the implementation cold (as a transaction's first touch): the revert's
    /// selector, or 0 for an out-of-gas failure with no data below the guard.
    function _coldRead(address u, address impl, uint256 g) internal returns (bytes4) {
        vm.cool(address(f));
        vm.cool(impl);
        (bool ok, bytes memory ret) = _call(u, ZETHER, g);
        assertFalse(ok, "never a creation at these limits");
        return ret.length < 4 ? bytes4(0) : bytes4(ret);
    }

    /// Review Codex A-1 = Fable A-2 / A-4 (owner 2026-12-21; PWR-0005 step 2): the reserve read's floor is measured after
    /// the implementation's cold read and its account's cold access, so at the floor the probe gets its whole 30,000. With
    /// a cold implementation whose `publicWrapGas()` needs nearly all of it, a 1-gas sweep around the floor gives
    /// `ProbeGasLow` below it and passes the read from it on (`PublicWrapGasLow`, R over the limit), never
    /// `PublicWrapUnsupported` (a starved hook reported as none).
    function test_7_reserveReadAtTheFloor_oneGasSweep() public {
        address impl = _mode(WZ, 1, HEAVY_GAS);
        vm.cool(impl);
        (bool ok,) = impl.staticcall{gas: 30_000}(abi.encodeWithSignature("publicWrapGas()"));
        assertTrue(ok, "the hook answers within the stipend");
        vm.cool(impl);
        (ok,) = impl.staticcall{gas: 29_400}(abi.encodeWithSignature("publicWrapGas()"));
        assertFalse(ok, "the hook needs nearly the whole stipend");
        address u = _u(18);
        uint256 g = 30_000;
        while (g <= 200_000 && _coldRead(u, impl, g) != IOpenFactory.PublicWrapGasLow.selector) g += 100;
        assertLe(g, 200_000, "the read passes somewhere");
        uint256 floor;
        for (uint256 x = g - 200; x <= g + 100; ++x) {
            bytes4 s = _coldRead(u, impl, x);
            assertTrue(s != IOpenFactory.PublicWrapUnsupported.selector, "a starved hook reported as no hook");
            if (s == IOpenFactory.PublicWrapGasLow.selector) {
                if (floor == 0) floor = x;
            } else {
                assertEq(floor, 0, "past the read once, past it at every higher limit");
            }
        }
        assertGt(floor, g - 200, "the floor inside the sweep");
        assertEq(
            _coldRead(u, impl, floor - 1), IOpenFactory.ProbeGasLow.selector, "ProbeGasLow one gas below the floor"
        );
    }

    function _configFailed(uint8 mode) internal {
        _mode(WZ, 1, mode);
        address u = _u(18);
        _refused(u, ZETHER, 5_000_000, abi.encodeWithSelector(IOpenFactory.PublicWrapConfigFailed.selector, WZ, 1, 0));
        _noRecord(_at(u, WZ, 0));
    }

    function test_7_hookFailsWithoutData_configFailed() public {
        _configFailed(REVERT_EMPTY);
    }

    function test_7_hookBurnsItsGas_configFailed() public {
        _configFailed(BURN);
    }

    function test_7_hookWritesState_configFailed() public {
        _configFailed(WRITE);
    }

    function test_7_hookBadOffset_configFailed() public {
        _configFailed(BAD_OFFSET);
    }

    function test_7_hookTrailingBytes_configFailed() public {
        _configFailed(TRAILING);
    }

    function test_7_hookShortAnswer_configFailed() public {
        _configFailed(SHORT);
    }

    function test_7_hookRevertsWithData_bubbled() public {
        _mode(WZ, 1, REVERT_DATA);
        address u = _u(18);
        _refused(u, ZETHER, AMPLE, abi.encodeWithSelector(PublicWrapStub.StubRefused.selector, u, uint8(0)));
    }

    // ------------------------------------------------------------------ 8

    /// Test 8 through the entry, `createToken` on the same release as the control: the kind's first release makes public
    /// wraps in the block after its deployment while `createToken` waits for `usableFrom`; a second release with a 30-day
    /// notice is refused one second before publication + 7 days and creates at it, while `createToken` still waits.
    function test_8_publicNotice_throughTheEntry() public {
        _factory(30 days);
        _std(WZ, 1);
        vm.roll(block.number + 1);
        address u = _u(18);
        assertEq(_count(_make(u, ZETHER)), 3, "the first release at once");
        bytes memory late =
            abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, WZ, 1, f.releaseOf(WZ, 1).usableFrom);
        vm.expectRevert(late);
        f.createToken(WZ, 1, abi.encode(u, uint8(0)), bytes32(uint256(1)));
        vm.warp(block.timestamp + 100);
        uint64 pub = uint64(block.timestamp);
        _std(WZ, 2);
        address v = _u(18);
        vm.warp(pub + 7 days - 1);
        _refused(
            v, ZETHER, AMPLE, abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, WZ, 2, pub + 7 days)
        );
        vm.warp(pub + 7 days);
        assertEq(_count(_make(v, ZETHER)), 3, "at publication + 7 days");
        vm.expectRevert(
            abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, WZ, 2, f.releaseOf(WZ, 2).usableFrom)
        );
        f.createToken(WZ, 2, abi.encode(v, uint8(0)), bytes32(uint256(2)));
    }

    // ------------------------------------------------------------------ 9

    /// Test 9: `initialize` reverting at d = 6 reverts the whole call: no token of d = 0 or 2 from it.
    function test_9_revertAtSix_revertsTheWholeCall() public {
        _mode(WZ, 1, INIT_REVERT_6);
        address u = _u(18);
        _refused(u, ZETHER, AMPLE, abi.encodeWithSelector(PublicWrapStub.StubInitRefused.selector, uint8(6)));
        address[3] memory w = _three(u, WZ);
        for (uint256 i; i < 3; ++i) {
            _noRecord(w[i]);
        }
    }

    // ------------------------------------------------------------------ 10

    /// 10b: with gas for one, and for two, the call returns, creates exactly d = 0, or d = 0 and 2, emits that many
    /// `TokenCreated` and answers zero in the places after.
    function test_10b_gasForOneAndForTwo() public {
        _std(WZ, 1);
        address u = _u(18);
        address[3] memory w = _three(u, WZ);
        uint256 g1 = _leastFor(u, ZETHER, 1, R, AMPLE);
        uint256 g2 = _leastFor(u, ZETHER, 2, g1, AMPLE);
        assertTrue(g1 != 0 && g2 != 0, "limits for one and for two");
        uint256 snap = vm.snapshotState();
        vm.recordLogs();
        (bool ok, bytes memory ret) = _call(u, ZETHER, g1);
        assertTrue(ok);
        assertEq(_created(vm.getRecordedLogs()), 1);
        _eq(abi.decode(ret, (address[3])), [w[0], address(0), address(0)], "gas for one");
        vm.revertToState(snap);
        vm.recordLogs();
        (ok, ret) = _call(u, ZETHER, g2);
        assertTrue(ok);
        assertEq(_created(vm.getRecordedLogs()), 2);
        _eq(abi.decode(ret, (address[3])), [w[0], w[1], address(0)], "gas for two");
    }

    /// 10c: the repeat completes: at the limit for one, a second and a third call make the rest, and the final three
    /// are the addresses of an ample call.
    function test_10c_repeatCompletes() public {
        _std(WZ, 1);
        address u = _u(18);
        address[3] memory w = _three(u, WZ);
        uint256 g1 = _leastFor(u, ZETHER, 1, R, AMPLE);
        (bool ok, bytes memory ret) = _call(u, ZETHER, g1);
        _eq(abi.decode(ret, (address[3])), [w[0], address(0), address(0)], "first");
        (ok, ret) = _call(u, ZETHER, g1);
        assertTrue(ok);
        _eq(abi.decode(ret, (address[3])), [w[0], w[1], address(0)], "second");
        (ok, ret) = _call(u, ZETHER, g1);
        assertTrue(ok);
        _eq(abi.decode(ret, (address[3])), w, "third");
        _refused(u, ZETHER, AMPLE, _complete());
    }

    /// 10e: a stop at d = 2 with d = 6 already there returns `[a0, 0, a6]`: an existing record is answered after a stop,
    /// and nothing is created after it.
    function test_10e_stopAnswersALaterRecord() public {
        _masked(WZ, 1, 3); // d = 0 and d = 2 empty: d = 6 only
        address u = _u(18);
        address[3] memory w = _three(u, WZ);
        _eq(_make(u, ZETHER), [address(0), address(0), w[2]], "d = 6 first");
        _std(WZ, 2);
        uint256 g = _leastFor(u, ZETHER, 2, R, AMPLE);
        assertTrue(g != 0);
        (bool ok, bytes memory ret) = _call(u, ZETHER, g);
        assertTrue(ok);
        _eq(abi.decode(ret, (address[3])), [w[0], address(0), w[2]], "a stop, then the record");
        _noRecord(w[1]);
    }

    /// 10g: two releases with different reserves: the call reads the latest's, in that call.
    function test_10g_reserveOfTheLatest() public {
        _release(WZ, 1, _args(WZ, R, ANSWER, 0));
        address u = _u(18);
        uint256 g = 5_000_000;
        uint256 snap = vm.snapshotState();
        (bool ok,) = _call(u, ZETHER, g);
        assertTrue(ok, "control: R = 2.6 M creates at 5 M");
        vm.revertToState(snap);
        _release(WZ, 2, _args(WZ, 8_000_000, ANSWER, 0));
        _refused(u, ZETHER, g, abi.encodeWithSelector(IOpenFactory.PublicWrapGasLow.selector, 8_000_000));
    }

    /// 10h: the gas of a call that creates three, pinned (one reserve read and one release-state check per call).
    /// Regular and EIP-8037 state gas of the transaction (`vm.lastCallGas`), at ample gas (new pin, Task A3: 594,250
    /// regular, 4,522,680 state; review Codex A-1, the implementation's account read before the floor: 594,250 → 594,559
    /// regular, state unchanged).
    function test_10h_gasOfThree_pinned() public {
        _std(WZ, 1);
        address u = _u(18);
        f.createPublicWraps{gas: AMPLE}(u, ZETHER);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("GAS createPublicWraps three (regular)", g.gasTotalUsed);
        emit log_named_int("GAS createPublicWraps three (state)", int256(g.gasStateUsed));
        assertEq(g.gasTotalUsed, 594_559, "regular gas pin");
        assertEq(int256(g.gasStateUsed), 4_522_680, "state gas pin");
    }

    // ------------------------------------------------------------------ 11

    /// Test 11: a release whose `initialize` calls `createPublicWraps` back (swallowing `PublicWrapsComplete`): the outer
    /// call ends with three records, no `SaltAlreadyUsed`, one index entry each.
    function test_11_reentry_threeRecordsOnce() public {
        _mode(WZ, 1, REENTER);
        address u = _u(18);
        _eq(_make(u, ZETHER), _three(u, WZ), "three");
        assertEq(f.getWrapperCount(_pub(), u), 3, "one index entry each");
        assertEq(f.deployCountFor(u), 3);
        (, uint256 total) = f.contractsOfCreator(_pub(), 1, 0, 0);
        assertEq(total, 3);
    }
}

/// 10f on the kind-5-shaped stub over the priced stand-in: a sweep of the transaction's gas limit under 2^24 (no
/// reservoir), from the least limit that reaches the reserve read's guard to ample: every limit gives `ProbeGasLow`,
/// `PublicWrapGasLow`, or k = 1, 2, 3 creations in order, k non-decreasing in the gas; never an out-of-gas revert,
/// never a `d` created after one skipped for gas. The stub's `initialize` calls op 6 (price `P`), so a reserve without
/// that call, or one whose margin does not carry the 1/64 kept back per call level, runs out.
contract PublicWrapsSweepTest is PublicWrapsBase {
    uint256 internal constant P = 1_000_000;
    uint256 internal constant R5 = 4_000_000;
    bytes32 internal constant W6 = keccak256("selftest");

    function setUp() public {
        _factory(0);
        vm.etch(PQZ, address(new PricedPqzStandIn()).code);
        PricedPqzStandIn(PQZ).setOp(6, W6, P);
        _release(WP, 1, StubArgs(uint8(WP), R5, ANSWER, 0, true, W6));
    }

    function test_10f_sweep_kind5Priced() public {
        (string memory fault, uint256 k) = _sweep();
        assertEq(fault, "");
        assertEq(k, 3, "ample gas creates the three");
    }

    /// 10f's control (plan B3, review E-9): a stub release whose reserve is under its creation's cost and whose second
    /// creation is reachable: the same rule fails over the same sweep.
    function test_10f_control_reserveUnderCost_ruleFails() public {
        _release(WP, 2, StubArgs(uint8(WP), P / 2, ANSWER, 0, true, W6));
        (string memory fault,) = _sweep();
        assertNotEq(fault, "", "the sweep's rule must fail on a reserve under the creation's cost");
        emit log_named_string("10f control fault", fault);
    }

    /// The sweep from the least limit that reaches the reserve read's guard to 11 M: the first fault of 10f's rule, or
    /// "", and the places made at the top limit.
    function _sweep() internal returns (string memory, uint256) {
        address u = _u(18);
        uint256 lo = 40_000;
        for (; lo < 200_000; lo += 1_000) {
            (, bytes memory r) = _call(u, PQZK, lo);
            if (r.length != 0) break; // the first named answer: the guard is reached
        }
        PublicWrapSweep.Seen memory seen;
        for (uint256 g = lo; g <= 11_000_000; g += STEP) {
            uint256 snap = vm.snapshotState();
            (bool ok, bytes memory ret) = _call(u, PQZK, g);
            vm.revertToState(snap);
            string memory fault = PublicWrapSweep.step(seen, ok, ret);
            if (bytes(fault).length != 0) return (string.concat(fault, " at ", vm.toString(g)), seen.k);
        }
        return ("", seen.k);
    }
}

/// The real kind 3 release since public wraps B3 carries the hook (PWR-0008); this fixture's env has no fifth (pool)
/// dependency, so its pool resolves off and the public creation reverts `PublicWrapNeedsPool` (PWR-0011), leaving six
/// zeros. Before B3 the same call reverted `PublicWrapUnsupported(3, 1)`; the hookless case keeps the stub release's
/// "no `publicWrapGas`" mode (`test/v2/PublicWraps.t.sol`'s stub rows) and B6's fixture release.
contract PublicWrapsRealZetherTest is ZetherFixture {
    function setUp() public {
        _stack();
        Catalogue.release(
            factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
        );
    }

    function test_realKind3_poolOff_needsPool_sixZeros() public {
        address u = address(new MockERC20("Mock", "MCK", 18));
        vm.expectRevert(bytes4(keccak256("PublicWrapNeedsPool()")));
        factory.createPublicWraps{gas: 15_000_000}(u, IOpenFactory.PublicWrapKind.ZETHER);
        address[6] memory p = factory.publicWraps(u);
        for (uint256 i; i < 6; ++i) {
            assertEq(p[i], address(0));
        }
    }
}

/// The real kind 5 release since public wraps B4 carries the hook; this fixture's op 15 answers the zero word, so its pool
/// resolves off and the public creation reverts `PublicWrapNeedsPool` (PWR-0011), six zeros. Before B4 the same call
/// reverted `PublicWrapUnsupported(5, 1)`.
contract PublicWrapsRealPqzTest is PqzFixture {
    function setUp() public {
        _stack();
        _releaseWrapped();
    }

    function test_realKind5_poolOff_needsPool_sixZeros() public {
        address u = address(new MockERC20("Mock", "MCK", 18));
        vm.expectRevert(bytes4(keccak256("PublicWrapNeedsPool()")));
        factory.createPublicWraps{gas: 15_000_000}(u, IOpenFactory.PublicWrapKind.PQZ);
        address[6] memory p = factory.publicWraps(u);
        for (uint256 i; i < 6; ++i) {
            assertEq(p[i], address(0));
        }
    }
}
