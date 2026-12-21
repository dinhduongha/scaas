// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {PublicWrapConfig} from "../../../src/factory/PublicWrapConfig.sol";
import {IWrappedToken} from "../../../src/metatx/IWrappedToken.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IRescuable} from "../../../src/governance/IRescuable.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzWrappedLib} from "../../../src/pqz/PqzWrappedLib.sol";
import {WrappedPqzToken, IWrappedPqzTokenAbi} from "../../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {Catalogue} from "../../helpers/Catalogue.sol";
import {PublicWrapSweep} from "../../helpers/PublicWrapSweep.sol";
import {PublicWrapConfigCheck} from "../../helpers/PublicWrapConfigRows.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {PublishGuard} from "../../../script/pqz/PublishGuard.sol";
import {PQZ_UID, PQZH_ID} from "../helpers/PqzRegistryBase.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";

interface IPublicWrapHook5 {
    function publicWrapConfig(address underlying, uint8 decimals) external view returns (bytes memory);
    function publicWrapGas() external pure returns (uint256);
}

interface IWrapViews5 {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function admin() external view returns (bytes32);
    function features() external view returns (uint256);
    function lockedFeatures() external view returns (uint256);
    function rescueTo() external view returns (address);
    function creator() external view returns (address);
}

/// A `0x0142` verifier of another set: `PROOF_SYSTEM_ID()` answers `id` (one word), or two words when `id` is zero.
contract OtherSetKeyVerifier {
    bytes32 internal id;

    constructor(bytes32 i) {
        id = i;
    }

    function PROOF_SYSTEM_ID() external view returns (bytes32, bytes32) {
        if (id == 0) return (PqzSet.PQZL_ID, PqzSet.PQZL_ID);
        assembly ("memory-safe") {
            mstore(0, sload(id.slot))
            return(0, 32)
        }
    }
}

/// The kind 5 public wrap's shared stack: the PQZ pool fixture with the kind 5 release (its env the verifier and the sink
/// pointer), op 15 answering the set's word (the pool on at the three sets with a pool).
abstract contract PublicWrapsKind5Base is PqzPoolFixture {
    address internal impl;
    uint64 internal latest;

    function _wraps(address u) internal returns (address[3] memory) {
        return factory.createPublicWraps(u, IOpenFactory.PublicWrapKind.PQZ);
    }

    function _hook() internal view returns (IPublicWrapHook5) {
        return IPublicWrapHook5(impl);
    }

    /// The fixture's env with the verifier `verifier` and the sink pointer `sink`.
    function _envWith(address verifier, address sink) internal view returns (IFactoryToken.Env memory e) {
        e = _penv();
        (e.deps[0], e.deps[1]) = (verifier, sink);
    }

    /// A further kind 5 release version under `e`, past PWR-0017's notice.
    function _releaseNext(IFactoryToken.Env memory e) internal returns (uint64 v) {
        v = ++latest;
        Catalogue.release(factory, IOpenFactory.TokenKind.WRAPPED_PQZ, v, e, type(WrappedPqzToken).creationCode);
        vm.warp(block.timestamp + 8 days);
    }

    /// The public creation of `u` reverts `err` and leaves no record in the three places.
    function _refusedPublic(address u, bytes memory err) internal {
        vm.expectRevert(err);
        _wraps(u);
        address[6] memory w = factory.publicWraps(u);
        for (uint256 i; i < 6; ++i) {
            assertEq(w[i], address(0), "places left empty");
        }
    }

    function _usd(uint8 d) internal returns (address) {
        return address(new MockERC20("USD", "USDC", d));
    }
}

/// Spec section 10 tests 1, 4, 13–19 (kind 5) on the real kind 5 release (public wraps plan B4, PWR-0008 … PWR-0011,
/// PWR-0013): the three sets with a pool create; at `n2816-kmax65536` every public creation reverts
/// `PublicWrapNeedsPool`. **UNAUDITED.**
contract PublicWrapsKind5Test is PublicWrapsKind5Base {
    bytes32 internal constant OTHER_SET_ID = keccak256("another set's PQZL id");

    function setUp() public {
        _stack();
        _releaseWrapped();
        latest = 1;
        impl = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_PQZ, 1);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        vm.warp(block.timestamp + 8 days);
    }

    /// The regenerated face declares the hook and PWR-0011's errors: compiled only if they are in its ABI.
    function test_face_declaresHookAndErrors() public pure {
        assertEq(WrappedPqzToken.publicWrapConfig.selector, IPublicWrapHook5.publicWrapConfig.selector);
        assertEq(WrappedPqzToken.publicWrapGas.selector, IPublicWrapHook5.publicWrapGas.selector);
        assertEq(IWrappedPqzTokenAbi.PublicWrapNeedsPool.selector, bytes4(keccak256("PublicWrapNeedsPool()")));
        assertEq(IWrappedPqzTokenAbi.PublicWrapNeedsPqzl.selector, bytes4(keccak256("PublicWrapNeedsPqzl()")));
        assertEq(
            IWrappedPqzTokenAbi.PublicWrapNeedsKeyKind.selector, bytes4(keccak256("PublicWrapNeedsKeyKind(uint16)"))
        );
        assertEq(
            IWrappedPqzTokenAbi.UnderlyingConfidential.selector, bytes4(keccak256("UnderlyingConfidential(address)"))
        );
    }

    // ------------------------------------------------------------------ test 13

    /// Test 13 / PWR-0016: the release's hook gives every kind 5 row of `public_wrap_config.json`.
    function test13_config_equalsVector() public {
        assertGt(new PublicWrapConfigCheck().run(address(_hook()), 5), 0, "rows checked");
    }

    /// Test 13 (kind 5): the config's fields against PWR-0009, the whole struct encoded (the vector file is B5's).
    function test13_config_fieldsArePwr0009() public {
        address u = _usd(6);
        bytes memory b = _hook().publicWrapConfig(u, 2);
        IFactoryToken.TokenConfig memory c = abi.decode(b, (IFactoryToken.TokenConfig));
        assertEq(c.name, "Public PQZ wrap of USDC (2 decimals)");
        assertEq(c.symbol, "pqUSDC.2");
        IFactoryToken.TokenConfig memory w;
        w.name = c.name;
        w.symbol = c.symbol;
        w.decimals = 2;
        (w.features, w.lockedFeatures) = (0x20001, 0x20001);
        w.legs = new IFactoryToken.Leg[](1);
        w.legs[0] = IFactoryToken.Leg(u, 1, 1e4);
        w.conf.shieldScale = 1;
        w.conf.maxShielded = uint256(1) << 62;
        w.conf.pqzPool.denominations = new uint64[](0);
        w.conf.zetherPool.denominations = new uint64[](0);
        assertEq(keccak256(b), keccak256(abi.encode(w)), "the bytes are PWR-0009's struct");
        c = abi.decode(_hook().publicWrapConfig(address(0), 6), (IFactoryToken.TokenConfig));
        assertEq(c.symbol, "pqNATIVE.6");
        assertEq(c.legs[0].den, 1e12);
    }

    /// Test 13: `publicWrapGas()` is the build's set's literal; the selection's last arm (a name of no set) answers
    /// `type(uint256).max` (M34's last-arm form, which no build of the four sets reaches); each set's literal under the
    /// lower ceiling of PWR-0013.
    function test13_reserveSelection_perSetAndLastArm() public view {
        assertEq(_hook().publicWrapGas(), PqzWrappedLib.gasOf(PqzSet.NAME));
        assertEq(PqzWrappedLib.gasOf("n2048-kmax1024"), PqzWrappedLib.GAS_N2048);
        assertEq(PqzWrappedLib.gasOf("n2304-kmax4096"), PqzWrappedLib.GAS_N2304);
        assertEq(PqzWrappedLib.gasOf("n2560-kmax16384"), PqzWrappedLib.GAS_N2560);
        assertEq(PqzWrappedLib.gasOf("n2816-kmax65536"), PqzWrappedLib.GAS_N2816);
        assertEq(PqzWrappedLib.gasOf("n3072-kmax262144"), type(uint256).max, "the last arm");
        assertEq(PqzWrappedLib.gasOf(""), type(uint256).max, "the last arm, empty");
        uint256[4] memory g =
            [PqzWrappedLib.GAS_N2048, PqzWrappedLib.GAS_N2304, PqzWrappedLib.GAS_N2560, PqzWrappedLib.GAS_N2816];
        for (uint256 i; i < 4; ++i) {
            assertLe(g[i], 16_190_000, "under the lower ceiling");
            assertEq(g[i] % 1000, 0, "rounded up to 1,000");
        }
    }

    /// Test 13: the public wrap and `createToken` of the hook's bytes by another creator give the same views.
    function test13_publicAndCreateToken_sameViews() public {
        vm.skip(!PqzSet.HAS_POOL);
        address u = _usd(6);
        address[3] memory w = _wraps(u);
        bytes memory b = _hook().publicWrapConfig(u, 2);
        vm.prank(address(0xA11CE));
        address own = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, b, bytes32(uint256(7)));
        IWrapViews5 p = IWrapViews5(w[1]);
        IWrapViews5 o = IWrapViews5(own);
        assertEq(p.name(), o.name());
        assertEq(p.symbol(), o.symbol());
        assertEq(p.decimals(), o.decimals());
        assertEq(p.features(), o.features());
        assertEq(p.lockedFeatures(), o.lockedFeatures());
        assertEq(p.admin(), o.admin());
        assertEq(p.rescueTo(), o.rescueTo());
        assertTrue(IPqzPool(w[1]).poolOn());
        assertTrue(IPqzPool(own).poolOn());
        assertEq(keccak256(abi.encode(IPqzPool(w[1]).poolConfig())), keccak256(abi.encode(IPqzPool(own).poolConfig())));
        assertEq(p.creator(), address(factory));
        assertEq(o.creator(), address(0xA11CE));
    }

    // ------------------------------------------------------------------ test 1

    /// Test 1 on the real release: three kind 5 tokens at PWR-0004's addresses with three `TokenCreated`; at
    /// `n2816-kmax65536` `PublicWrapNeedsPool` and no record.
    function test1_ampleGas_threeKind5AtTheirAddresses() public {
        address u = _usd(18);
        if (!PqzSet.HAS_POOL) {
            _refusedPublic(u, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector));
            return;
        }
        bytes32 pub = bytes32(uint256(uint160(address(factory))));
        vm.recordLogs();
        address[3] memory w = factory.createPublicWraps{gas: 30_000_000}(u, IOpenFactory.PublicWrapKind.PQZ);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint8[3] memory ds = [0, 2, 6];
        for (uint256 i; i < 3; ++i) {
            bytes32 salt = keccak256(abi.encode(u, ds[i]));
            assertEq(w[i], factory.predictAddress(pub, 1, 5, salt), "PWR-0004's address");
            assertEq(factory.creatorOf(w[i]), address(factory));
            IOpenFactory.Created memory c = factory.infoOf(w[i]);
            assertEq(c.creatorId, pub);
            assertEq(c.kind, 5);
            assertTrue(IPqzPool(w[i]).poolOn());
        }
        uint256 created;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(factory) && logs[i].topics[0] == IOpenFactory.TokenCreated.selector) {
                ++created;
            }
        }
        assertEq(created, 3, "three TokenCreated");
    }

    // ------------------------------------------------------------------ test 4 (PWR-0010's bound)

    /// Test 4, the `D − d = 28 / 29` pair: `D = 34` makes place 2 only, `D = 35` reverts `PublicWrapsComplete`; at
    /// `n2816-kmax65536` the hook's bytes read directly and the place that reaches `initialize` refused.
    function test4_D34_then_D35() public {
        address u34 = address(new MockERC20("T", "T", 34));
        assertEq(_hook().publicWrapConfig(u34, 0).length, 0);
        assertEq(_hook().publicWrapConfig(u34, 2).length, 0);
        assertGt(_hook().publicWrapConfig(u34, 6).length, 0, "D - d = 28");
        if (PqzSet.HAS_POOL) {
            address[3] memory w = _wraps(u34);
            assertEq(w[0], address(0));
            assertEq(w[1], address(0));
            assertTrue(w[2] != address(0));
        } else {
            _refusedPublic(u34, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector));
        }
        address u35 = address(new MockERC20("T", "T", 35));
        for (uint8 i; i < 3; ++i) {
            assertEq(_hook().publicWrapConfig(u35, i * (i + 1)).length, 0, "D - d = 29 and above");
        }
        vm.expectRevert(IOpenFactory.PublicWrapsComplete.selector);
        _wraps(u35);
    }

    // ------------------------------------------------------------------ test 14, 15

    /// Tests 14 and 15 on one public wrap: no admin, the locked bits, no governance path for any caller, `rescue` pays
    /// only the surplus to the vault; the rate `10^(D − d)`.
    function test14_15_governanceRescueRate() public {
        vm.skip(!PqzSet.HAS_POOL);
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        address w2 = _wraps(address(u))[1];
        IWrapViews5 p = IWrapViews5(w2);
        assertEq(p.admin(), bytes32(0));
        assertEq(p.features(), 0x20001);
        assertEq(p.lockedFeatures(), 0x20001);
        IGovernance g = IGovernance(w2);
        uint256 valid = g.validBits();
        for (uint256 bit; bit < 256; ++bit) {
            if ((valid >> bit) & 1 == 1) assertEq(g.holderCount(uint8(bit)), 0, "a role holder");
        }
        address bob = address(0xB0B);
        address[5] memory callers = [address(0xBEEF), bob, address(factory), p.rescueTo(), address(0)];
        bytes32 who = bytes32(uint256(uint160(bob)));
        for (uint256 i; i < callers.length; ++i) {
            bytes[8] memory calls = [
                abi.encodeCall(IGovernance.grantRole, (0, who, PQZ_UID)),
                abi.encodeCall(IGovernance.revokeRole, (0, who, PQZ_UID)),
                abi.encodeCall(IGovernance.renounceRole, (0, PQZ_UID)),
                abi.encodeCall(IGovernance.disableFeature, (17, PQZ_UID)),
                abi.encodeCall(IGovernance.disableFeature, (0, PQZ_UID)),
                abi.encodeCall(IGovernance.renounceAdmin, (PQZ_UID)),
                abi.encodeCall(IGovernance.cancelGrant, (0, who, PQZ_UID)),
                abi.encodeWithSignature("transferAdmin(bytes32,bytes32)", who, PQZ_UID)
            ];
            for (uint256 j; j < calls.length; ++j) {
                vm.prank(callers[i]);
                (bool ok,) = w2.call(calls[j]);
                assertFalse(ok, string.concat("caller ", vm.toString(i), " path ", vm.toString(j)));
            }
            vm.prank(callers[i]);
            (bool minted,) = w2.call(abi.encodeCall(IWrappedToken.mint, (bob, 1, PQZ_UID)));
            assertFalse(minted, "mint");
        }
        // the rate: 3 * 10^4 + 5 pulls 3 * 10^4, mints 3
        u.mint(bob, 30_005);
        vm.startPrank(bob);
        u.approve(w2, type(uint256).max);
        IWrappedToken(w2).wrap(address(u), 30_005);
        vm.stopPrank();
        assertEq(MockERC20(w2).balanceOf(bob), 3);
        assertEq(u.balanceOf(bob), 5);
        assertEq(u.balanceOf(w2), 30_000);
        // a donation is a surplus: anyone's rescue sweeps it to the vault, never the reserve
        u.mint(w2, 77);
        address vault = p.rescueTo();
        uint256 before = u.balanceOf(vault);
        vm.prank(address(0xBEEF));
        IRescuable(w2).rescue(address(u));
        assertEq(u.balanceOf(vault) - before, 77);
        assertEq(u.balanceOf(w2), 30_000);
        vm.prank(bob);
        IWrappedToken(w2).unwrap(address(u), 3, bob, 0);
        assertEq(u.balanceOf(bob), 30_005);
    }

    // ------------------------------------------------------------------ test 17

    /// Test 17 (kind 5's hook): `UnderlyingConfidential` for each confidential kind of this factory, accepted for kinds
    /// 0, 1, 8, 9; and on a real kind 5 public wrap.
    function test17_underlyingConfidential() public {
        address u = _usd(6);
        uint8[8] memory conf = [2, 3, 4, 5, 10, 11, 12, 13];
        for (uint256 i; i < 8; ++i) {
            vm.mockCall(
                address(factory),
                abi.encodeCall(IOpenFactory.versionOf, (u)),
                abi.encode(IOpenFactory.TokenKind(conf[i]), uint64(1))
            );
            vm.expectRevert(abi.encodeWithSelector(PublicWrapConfig.UnderlyingConfidential.selector, u));
            _hook().publicWrapConfig(u, 6);
        }
        uint8[4] memory open = [0, 1, 8, 9];
        for (uint256 i; i < 4; ++i) {
            vm.mockCall(
                address(factory),
                abi.encodeCall(IOpenFactory.versionOf, (u)),
                abi.encode(IOpenFactory.TokenKind(open[i]), uint64(1))
            );
            assertGt(_hook().publicWrapConfig(u, 6).length, 0);
        }
        vm.clearMockedCalls();
        if (!PqzSet.HAS_POOL) return;
        _mockSelfTest();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        address w = _wraps(u)[2];
        vm.expectRevert(abi.encodeWithSelector(PublicWrapConfig.UnderlyingConfidential.selector, w));
        _wraps(w);
    }

    // ------------------------------------------------------------------ test 18, 19 (kind 5 rows)

    /// Test 18 / 19, the pool: op 15 answering `…00` resolves the pool off: the public creation reverts
    /// `PublicWrapNeedsPool`, no record; the same bytes through `createToken` give a token with the pool off.
    function test19_op15Zero_PublicWrapNeedsPool() public {
        _mockPoolSelftest(bytes32(0));
        address u = _usd(6);
        _refusedPublic(u, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector));
        bytes memory b = _hook().publicWrapConfig(u, 6);
        vm.prank(address(0xA11CE));
        address t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, b, bytes32(uint256(5)));
        assertFalse(IPqzPool(t).poolOn());
    }

    /// Test 19: no home for `0x0142` gives `PublicWrapNeedsKeyKind(0x0142)`, no record; the same bytes through
    /// `createToken` succeed (only the public creator is refused).
    function test19_noKeyKind_PublicWrapNeedsKeyKind() public {
        vm.mockCall(
            address(reg), abi.encodeWithSelector(reg.kindHome.selector, UAKinds.PQZ_MLWE), abi.encode(address(0))
        );
        address u = _usd(6);
        _refusedPublic(u, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsKeyKind.selector, UAKinds.PQZ_MLWE));
        bytes memory b = _hook().publicWrapConfig(u, 6);
        vm.prank(address(0xA11CE));
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, b, bytes32(uint256(6)));
    }

    /// Test 19: a `0x0142` verifier of another set (another id; an answer of two words) gives
    /// `PublicWrapNeedsKeyKind(0x0142)`.
    function test19_keyVerifierOfAnotherSet_PublicWrapNeedsKeyKind() public {
        bytes32[2] memory ids = [OTHER_SET_ID, bytes32(0)];
        address home = reg.kindHome(UAKinds.PQZ_MLWE);
        assertTrue(home != address(0), "the control: the fixture's registry has the kind");
        for (uint256 i; i < 2; ++i) {
            address other = address(new OtherSetKeyVerifier(ids[i]));
            vm.mockCall(
                home, abi.encodeWithSelector(IUARegistryLike.verifierOf.selector, UAKinds.PQZ_MLWE), abi.encode(other)
            );
            _refusedPublic(_usd(6), abi.encodeWithSelector(IPqzToken.PublicWrapNeedsKeyKind.selector, UAKinds.PQZ_MLWE));
        }
    }

    /// Test 19's order: one state with two faults (no key kind and the pool off) gives `PublicWrapNeedsKeyKind`.
    function test19_order_keyKindBeforePool() public {
        _mockPoolSelftest(bytes32(0));
        vm.mockCall(
            address(reg), abi.encodeWithSelector(reg.kindHome.selector, UAKinds.PQZ_MLWE), abi.encode(address(0))
        );
        _refusedPublic(_usd(6), abi.encodeWithSelector(IPqzToken.PublicWrapNeedsKeyKind.selector, UAKinds.PQZ_MLWE));
    }

    /// Test 19: op 6 failing gives `SelfTestFailed(PQZ)`, before any public-wrap rule.
    function test19_op6Failing_SelfTestFailed() public {
        vm.mockCall(PQZ, hex"0600000000", abi.encode(bytes32(0)));
        _refusedPublic(_usd(6), abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, PQZ));
    }

    /// Test 19: a PQZH verifier in the latest release's env, the expected error per set: `PublicWrapNeedsPqzl` at
    /// `n2048-kmax1024` (the same bytes through `createToken` succeed), `PqzhValueUnsupported` at `n2304-kmax4096` and
    /// `n2560-kmax16384`, `NotPqz` at `n2816-kmax65536`.
    function test19_pqzhVerifier_perSet() public {
        // a set without PQZH cannot construct its verifier (`NotPqz` in the constructor): a stand-in of its two reads
        address h = PqzSet.HAS_PQZH ? address(_newPqzVerifier(PQZH_ID)) : address(new PqzhVerifierStandIn(PQZ));
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        uint64 v = _releaseNext(_envWith(h, poolSink));
        address u = _usd(6);
        bytes32 n = keccak256(bytes(PqzSet.NAME));
        bytes memory err;
        if (n == keccak256("n2048-kmax1024")) {
            err = abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPqzl.selector);
        } else if (n == keccak256("n2816-kmax65536")) {
            err = abi.encodeWithSelector(PqzSafety.NotPqz.selector, PQZ, PQZH_ID);
        } else {
            err = abi.encodeWithSelector(IPqzToken.PqzhValueUnsupported.selector);
        }
        _refusedPublic(u, err);
        address impl2 = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_PQZ, v);
        bytes memory b = IPublicWrapHook5(impl2).publicWrapConfig(u, 6);
        if (n == keccak256("n2048-kmax1024")) {
            vm.prank(address(0xA11CE));
            factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, v, b, bytes32(uint256(8)));
        } else {
            vm.expectRevert(err);
            vm.prank(address(0xA11CE));
            factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, v, b, bytes32(uint256(8)));
        }
    }

    /// Test 19: the gas under the reserve gives `PublicWrapGasLow(reserve)`; the reserve read starved gives `ProbeGasLow`;
    /// no record either way.
    function test19_gasUnderReserve_and_reserveReadStarved() public {
        address u = _usd(6);
        uint256 r = _hook().publicWrapGas();
        bytes memory cd = abi.encodeCall(IOpenFactory.createPublicWraps, (u, IOpenFactory.PublicWrapKind.PQZ));
        (bool ok, bytes memory ret) = address(factory).call{gas: r - 50_000}(cd);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IOpenFactory.PublicWrapGasLow.selector, r), "PublicWrapGasLow(reserve)");
        bool starved;
        for (uint256 g = 20_000; g < 60_000 && !starved; g += 1_000) {
            (ok, ret) = address(factory).call{gas: g}(cd);
            assertFalse(ok);
            starved = ret.length >= 4 && bytes4(ret) == IOpenFactory.ProbeGasLow.selector;
        }
        assertTrue(starved, "the reserve read starved: ProbeGasLow");
        assertEq(factory.publicWraps(u)[0], address(0), "no record");
    }

    /// Test 19: a wrong sink pointer in the latest release's env gives `PoolSinkKeyMismatch` (the three sets with a
    /// pool; at `n2816-kmax65536` the pool is never built and the creation `PublicWrapNeedsPool`).
    function test19_wrongSinkPointer() public {
        _releaseNext(_envWith(address(pqv), PoolSinkKey.write(keccak256("another chain"))));
        bytes memory err = PqzSet.HAS_POOL
            ? abi.encodeWithSelector(IPqzPool.PoolSinkKeyMismatch.selector)
            : abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector);
        _refusedPublic(_usd(6), err);
    }

    /// Plan B6 (review E-4, Codex E-7): the deploy script's check before a kind 3 / 5 release is sent: on a factory with
    /// the entry a candidate without the hooks (the kind 4 implementation), or whose config hook answers empty, is
    /// `PUBLISH_WRAP_HOOKLESS`; the control, the kind 5 hook release, passes; another kind, or a factory without the entry
    /// (an address answering no `publicWraps`), is not asked.
    function test_publish_refusesHooklessWrapRelease() public {
        address hookless = factory.implementationOf(IOpenFactory.TokenKind.NORMAL_PQZ, 1);
        assertEq(PublishGuard.wrapHooks(address(factory), 5, impl), "", "the control: the hook release");
        assertEq(PublishGuard.wrapHooks(address(factory), 5, hookless), PublishGuard.WRAP_HOOKLESS, "no hook");
        assertEq(PublishGuard.wrapHooks(address(factory), 3, hookless), PublishGuard.WRAP_HOOKLESS, "kind 3, no hook");
        assertEq(
            PublishGuard.wrapHooks(address(factory), 5, address(new EmptyHook())),
            PublishGuard.WRAP_HOOKLESS,
            "an empty config"
        );
        assertEq(PublishGuard.wrapHooks(address(factory), 4, hookless), "", "kind 4 not asked");
        assertEq(PublishGuard.wrapHooks(address(reg), 5, hookless), "", "a factory without the entry");
    }

    /// Test 19, all present: three wraps, each with the pool on (the three sets with a pool).
    function test19_allPresent() public {
        address u = _usd(18);
        if (!PqzSet.HAS_POOL) {
            _refusedPublic(u, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector));
            return;
        }
        address[3] memory w = _wraps(u);
        for (uint256 i; i < 3; ++i) {
            assertTrue(IPqzPool(w[i]).poolOn());
        }
    }
}

/// A `PqzKeyVerifier`'s two reads at a set without PQZH: `PRECOMPILE()` the precompile, `PROOF_SYSTEM_ID()` the set's
/// `PQZH_ID` (the zero word there).
contract PqzhVerifierStandIn {
    address public immutable PRECOMPILE;
    bytes32 public constant PROOF_SYSTEM_ID = PqzSet.PQZH_ID;

    constructor(address p) {
        PRECOMPILE = p;
    }
}

/// A kind 3 / 5 candidate whose `publicWrapConfig` answers an empty config for the reference underlying.
contract EmptyHook {
    function publicWrapGas() external pure returns (uint256) {
        return 1;
    }

    function publicWrapConfig(address, uint8) external pure returns (bytes memory) {
        return "";
    }
}

interface IUARegistryLike {
    function verifierOf(uint16 kind) external view returns (address);
}

/// Test 20 (PWR-0019) on one factory: the first kind 5 release's env names no verifier; a second version names it.
/// **UNAUDITED.**
contract PublicWrapsKind5Pwr0019Test is PublicWrapsKind5Base {
    function setUp() public {
        _stack();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _releaseNext(_envWith(address(0), poolSink));
        impl = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_PQZ, 1);
    }

    function test20_noVerifierThenVerifier_sameAddresses() public {
        address u = _usd(18);
        bytes32 pub = bytes32(uint256(uint160(address(factory))));
        address[3] memory at;
        uint8[3] memory ds = [0, 2, 6];
        for (uint256 i; i < 3; ++i) {
            at[i] = factory.predictAddress(pub, 1, 5, keccak256(abi.encode(u, ds[i])));
        }
        _refusedPublic(u, abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, address(0)));
        for (uint256 i; i < 3; ++i) {
            assertEq(at[i].code.length, 0, "no code at the address");
        }
        bytes memory b = _hook().publicWrapConfig(u, 6);
        uint64 v2 = _releaseNext(_penv());
        assertEq(v2, 2);
        if (PqzSet.HAS_POOL) {
            address[3] memory w = _wraps(u);
            for (uint256 i; i < 3; ++i) {
                assertEq(w[i], at[i], "the same address");
                assertTrue(IPqzPool(w[i]).poolOn());
            }
        } else {
            _refusedPublic(u, abi.encodeWithSelector(IPqzToken.PublicWrapNeedsPool.selector));
        }
        vm.expectRevert(abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, address(0)));
        vm.prank(address(0xA11CE));
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, b, bytes32(uint256(9)));
    }
}

/// PWR-0013's reserve and test 10f on the priced stand-in (controller call 4): op 6 and op 15 burn the set's schedule,
/// the pool on with its sink pointer stored. **UNAUDITED.**
contract PublicWrapsKind5PricedTest is PublicWrapsKind5Base {
    PqzPoolPrecompile internal pq;

    function setUp() public {
        noOp15Mock = true;
        _stack();
        pq = _standIn();
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 0);
        _releaseWrapped();
        latest = 1;
        impl = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_PQZ, 1);
        vm.clearMockedCalls();
        vm.warp(block.timestamp + 8 days);
        if (PqzSet.HAS_POOL) {
            _priceStandIn(pq);
        } else {
            // no pool schedule at this set: op 6 at its provisional schedule's price, op 15 never called
            string memory b = vm.readFile(
                string.concat(
                    "../../pqz-core/nethermind/chain/engine-pqz-provisional-", vm.split(PqzSet.NAME, "-")[0], ".json"
                )
            );
            uint256 last;
            while (vm.keyExistsJson(b, string.concat(".schedules[", vm.toString(last + 1), "]"))) {
                ++last;
            }
            uint256[4] memory none;
            pq.setPrices(none, vm.parseJsonUint(b, string.concat(".schedules[", vm.toString(last), "].selftestGas")), 0);
        }
    }

    /// Test 13 (kind 5): one creation of the one-place reference underlying measured (regular + state, no reservoir),
    /// the reserve at least that x 1.25 and under the lower ceiling. At `n2816-kmax65536` the gas that reaches
    /// `PublicWrapNeedsPool` is the least gas limit that reaches it (the factory's gate opened by a zero reserve): the
    /// call reverts, so its gas used leaves out the state gas its frames charged and gave back, which a limit under 2^24
    /// must still hold (the 10f sweep failed at a used-gas figure: the self-test starved, `SelfTestFailed`).
    function test13_reserve_pin() public {
        address u = _usd(0);
        bytes memory cd = abi.encodeCall(IOpenFactory.createPublicWraps, (u, IOpenFactory.PublicWrapKind.PQZ));
        (bool ok,) = address(factory).call(cd);
        Vm.Gas memory lg = vm.lastFrameGas();
        assertEq(ok, PqzSet.HAS_POOL, "a creation at the sets with a pool, PublicWrapNeedsPool at the other");
        uint256 measured = lg.gasTotalUsed + uint256(int256(lg.gasStateUsed));
        emit log_named_uint("kind 5 creation regular", lg.gasTotalUsed);
        emit log_named_uint("kind 5 creation state", uint256(int256(lg.gasStateUsed)));
        if (!PqzSet.HAS_POOL) measured = _leastLimitToNeedsPool(cd);
        emit log_named_uint("kind 5 creation measured", measured);
        uint256 r = _hook().publicWrapGas();
        assertGe(r * 4, measured * 5, "reserve >= measured x 1.25");
        assertLe(r, 16_190_000, "under the lower ceiling");
    }

    /// Test 19: op 6 starved and op 15 starved on the priced stand-in, the factory's gate opened by a zero reserve: limits
    /// under the least that reaches the end give `SelfTestFailed(PQZ)` (op 6) and, at the sets with a pool, `ProbeGasLow`
    /// (op 15), each with no record.
    function test19_starvedOps_onThePricedStandIn() public {
        address u = _usd(0);
        bytes memory cd = abi.encodeCall(IOpenFactory.createPublicWraps, (u, IOpenFactory.PublicWrapKind.PQZ));
        vm.mockCall(impl, abi.encodeWithSignature("publicWrapGas()"), abi.encode(uint256(0)));
        bytes memory op6 = abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, PQZ);
        (bool seen6, bool seen15) = (false, false);
        for (uint256 g = 2_000_000; g < 16_000_000; g += 50_000) {
            (bool ok, bytes memory ret) = address(factory).call{gas: g}(cd);
            if (ok || (ret.length >= 4 && bytes4(ret) == IPqzToken.PublicWrapNeedsPool.selector)) break;
            if (keccak256(ret) == keccak256(op6)) seen6 = true;
            if (ret.length >= 4 && bytes4(ret) == IOpenFactory.ProbeGasLow.selector) seen15 = true;
            assertEq(factory.publicWraps(u)[0], address(0), "no record");
        }
        vm.clearMockedCalls();
        assertTrue(seen6, "op 6 starved: SelfTestFailed(PQZ)");
        if (PqzSet.HAS_POOL) assertTrue(seen15, "op 15 starved: ProbeGasLow");
    }

    /// The least gas limit of `cd` that reverts `PublicWrapNeedsPool`, by bisection, the reserve read as zero.
    function _leastLimitToNeedsPool(bytes memory cd) internal returns (uint256 hi) {
        vm.mockCall(impl, abi.encodeWithSignature("publicWrapGas()"), abi.encode(uint256(0)));
        uint256 lo = 20_000;
        hi = 16_000_000;
        (bool ok, bytes memory ret) = address(factory).call{gas: hi}(cd);
        require(!ok && bytes4(ret) == IPqzToken.PublicWrapNeedsPool.selector, "16 M reaches PublicWrapNeedsPool");
        while (hi - lo > 1) {
            uint256 g = (lo + hi) / 2;
            (ok, ret) = address(factory).call{gas: g}(cd);
            if (!ok && ret.length >= 4 && bytes4(ret) == IPqzToken.PublicWrapNeedsPool.selector) hi = g;
            else lo = g;
        }
        vm.clearMockedCalls();
    }

    /// 10f with its outcome order on the priced stand-in. At the three sets with a pool: `ProbeGasLow` only below the
    /// lowest limit that gives `PublicWrapGasLow`, from the first creation on every limit creates, the count never
    /// decreasing. At `n2816-kmax65536`: every limit gives `ProbeGasLow`, `PublicWrapGasLow` or `PublicWrapNeedsPool`,
    /// never a creation, with no record.
    function test10f_outcomeOrder() public {
        uint256 r = _hook().publicWrapGas();
        bytes memory cd = abi.encodeCall(IOpenFactory.createPublicWraps, (address(0), IOpenFactory.PublicWrapKind.PQZ));
        PublicWrapSweep.Seen memory seen;
        uint256 snap = vm.snapshotState();
        for (uint256 g = 20_000; g <= 4 * r; g += r / 16 + 1) {
            vm.revertToState(snap);
            address u = _usd(18);
            assembly ("memory-safe") {
                mstore(add(cd, 36), u)
            }
            (bool ok, bytes memory ret) = address(factory).call{gas: g}(cd);
            if (PqzSet.HAS_POOL) {
                assertEq(PublicWrapSweep.step(seen, ok, ret), "", string.concat("10f at ", vm.toString(g)));
            } else {
                assertFalse(ok, "never a creation");
                bytes4 s = ret.length >= 4 ? bytes4(ret) : bytes4(0);
                assertTrue(
                    s == IOpenFactory.ProbeGasLow.selector || s == IOpenFactory.PublicWrapGasLow.selector
                        || s == IPqzToken.PublicWrapNeedsPool.selector,
                    string.concat("10f at ", vm.toString(g))
                );
                assertEq(factory.publicWraps(u)[0], address(0), "no record");
            }
        }
        if (PqzSet.HAS_POOL) assertTrue(seen.created, "the sweep creates");
        emit log_named_uint("10f wraps at the top limit", seen.k);
    }
}
