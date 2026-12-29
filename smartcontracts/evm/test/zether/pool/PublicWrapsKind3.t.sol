// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IWrappedToken} from "../../../src/metatx/IWrappedToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherWrappedLib} from "../../../src/zether/ZetherWrappedLib.sol";
import {WrappedZetherToken, IWrappedZetherTokenAbi} from "../../../src/zether/WrappedZetherToken.sol";
import {PublicWrapConfig} from "../../../src/factory/PublicWrapConfig.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IRescuable} from "../../../src/governance/IRescuable.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {PoolFixture} from "./harness/PoolFixture.sol";
import {Vm} from "forge-std/Vm.sol";
import {ZUID} from "../helpers/ZetherFixture.sol";
import {PublicWrapSweep} from "../../helpers/PublicWrapSweep.sol";
import {PublicWrapConfigCheck} from "../../helpers/PublicWrapConfigRows.sol";

interface IPublicWrapHook {
    function publicWrapConfig(address underlying, uint8 decimals) external view returns (bytes memory);
    function publicWrapGas() external pure returns (uint256);
}

interface IWrapViews {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function admin() external view returns (bytes32);
    function features() external view returns (uint256);
    function lockedFeatures() external view returns (uint256);
    function rescueTo() external view returns (address);
    function creator() external view returns (address);
}

/// A `symbol()` answer of the test's choice (PWR-0009's acceptance rows, spec test 16).
contract SymbolToken {
    uint8 public decimals;
    bytes internal answer;
    uint8 internal mode; // 0 the stored answer, 1 revert, 2 loop, 3 costly cold, 4 "USDC" + `pad` zero bytes, 5 `pad` zero bytes
    uint256 internal pad;
    mapping(uint256 => uint256) internal cold;

    constructor(uint8 d, bytes memory a, uint8 m, uint256 p) {
        (decimals, answer, mode, pad) = (d, a, m, p);
    }

    function setDecimals(uint8 d) external {
        decimals = d;
    }

    function touch() external view returns (uint256 s) {
        for (uint256 i; i < 14; ++i) {
            s += cold[i];
        }
    }

    function symbol() external view returns (string memory) {
        if (mode == 1) revert("no");
        if (mode == 2) {
            while (true) {}
        }
        if (mode == 3) {
            uint256 s;
            for (uint256 i; i < 14; ++i) {
                s += cold[i]; // 14 cold reads (29,400) over the stipend; warm (1,400) under it
            }
        }
        bytes memory a = mode == 4
            ? abi.encodePacked(uint256(0x20), uint256(4), bytes32("USDC"), new bytes(pad))
            : mode == 5 ? new bytes(pad) : answer;
        assembly ("memory-safe") {
            return(add(a, 32), mload(a))
        }
    }
}

/// Warms the token's storage, then reads the hook, in one transaction.
contract Warmer {
    function run(SymbolToken t, address hook) external returns (bytes memory) {
        t.touch();
        t.symbol();
        return IPublicWrapHook(hook).publicWrapConfig(address(t), 6);
    }
}

/// Spec section 10 tests 13–19 (kind 3), test 4 and 10f on the real kind 3 release with the pool (public wraps plan B3,
/// PWR-0008 … PWR-0011, PWR-0013). **UNAUDITED.**
contract PublicWrapsKind3Test is PoolFixture {
    uint64 internal v;
    address internal impl;

    function setUp() public {
        _poolStack();
        v = _release(3, SET_OK);
        impl = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, v);
    }

    function _hook() internal view returns (IPublicWrapHook) {
        return IPublicWrapHook(impl);
    }

    function _wraps(address u) internal returns (address[3] memory) {
        return factory.createPublicWraps(u, IOpenFactory.PublicWrapKind.ZETHER);
    }

    function _str(bytes memory a) internal pure returns (bytes memory) {
        return abi.encode(string(a));
    }

    /// The regenerated face declares the hook and PWR-0011's errors (plan item 3 (b)): compiled only if they are in its ABI.
    function test_face_declaresHookAndErrors() public pure {
        assertEq(WrappedZetherToken.publicWrapConfig.selector, IPublicWrapHook.publicWrapConfig.selector);
        assertEq(WrappedZetherToken.publicWrapGas.selector, IPublicWrapHook.publicWrapGas.selector);
        assertEq(IWrappedZetherTokenAbi.PublicWrapNeedsPool.selector, bytes4(keccak256("PublicWrapNeedsPool()")));
        assertEq(
            IWrappedZetherTokenAbi.PublicWrapNeedsKeyKind.selector, bytes4(keccak256("PublicWrapNeedsKeyKind(uint16)"))
        );
        assertEq(
            IWrappedZetherTokenAbi.UnderlyingConfidential.selector, bytes4(keccak256("UnderlyingConfidential(address)"))
        );
    }

    // ------------------------------------------------------------------ test 13

    /// Test 13 / PWR-0016: the release's hook gives every kind 3 row of `public_wrap_config.json`.
    function test13_config_equalsVector() public {
        assertGt(new PublicWrapConfigCheck().run(address(_hook()), 3), 0, "rows checked");
    }

    /// Test 13 (kind 3): the config's fields against PWR-0009, field by field (the vector file is B5's).
    function test13_config_fieldsArePwr0009() public {
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        bytes memory b = _hook().publicWrapConfig(address(u), 2);
        IFactoryToken.TokenConfig memory c = abi.decode(b, (IFactoryToken.TokenConfig));
        assertEq(c.name, "Public Zether wrap of USDC (2 decimals)");
        assertEq(c.symbol, "ztUSDC.2");
        assertEq(c.decimals, 2);
        assertEq(c.features, 0x20001);
        assertEq(c.lockedFeatures, 0x20001);
        assertEq(c.admin, bytes32(0));
        assertEq(c.grantDelay, 0);
        assertEq(c.legs.length, 1);
        assertEq(c.legs[0].underlying, address(u));
        assertEq(c.legs[0].num, 1);
        assertEq(c.legs[0].den, 1e4);
        assertEq(c.rate.rateDelay, 0);
        assertEq(c.rate.maxRateStepBps, 0);
        assertEq(c.rescueTo, address(0));
        assertEq(c.initialSupply + c.maxSupply + c.maxWrapSupply, 0);
        assertEq(c.initialHolder, address(0));
        assertEq(c.conf.shieldScale, 1);
        assertEq(c.conf.maxShielded, uint256(1) << 54);
        assertEq(c.conf.confidentialFee + c.conf.minDecoyFee, 0);
        assertEq(c.conf.disclosureMode + c.conf.auditorMode + c.conf.pqzVerifyMode + c.conf.proofStore, 0);
        assertEq(c.conf.auditorKey.length, 0);
        assertEq(c.conf.zetherPool.mode, 0);
        assertEq(c.conf.zetherPool.denominations.length, 0);
        assertEq(c.conf.pqzPool.mode, 0);
        // the whole config: the expected struct encoded
        IFactoryToken.TokenConfig memory w;
        w.name = c.name;
        w.symbol = c.symbol;
        w.decimals = 2;
        (w.features, w.lockedFeatures) = (0x20001, 0x20001);
        w.legs = new IFactoryToken.Leg[](1);
        w.legs[0] = IFactoryToken.Leg(address(u), 1, 1e4);
        w.conf.shieldScale = 1;
        w.conf.maxShielded = uint256(1) << 54;
        w.conf.pqzPool.denominations = new uint64[](0);
        w.conf.zetherPool.denominations = new uint64[](0);
        assertEq(keccak256(b), keccak256(abi.encode(w)), "the bytes are PWR-0009's struct");
        // the native coin
        c = abi.decode(_hook().publicWrapConfig(address(0), 6), (IFactoryToken.TokenConfig));
        assertEq(c.symbol, "ztNATIVE.6");
        assertEq(c.legs[0].den, 1e12);
    }

    /// Test 13: `createToken` with the hook's bytes and `createPublicWraps` give tokens whose config-derived views are
    /// equal; the creator, the address and `poolId()` differ, each bound to its own token.
    function test13_publicAndCreateToken_sameViews() public {
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        address[3] memory w = _wraps(address(u));
        bytes memory b = _hook().publicWrapConfig(address(u), 2);
        vm.prank(alice.evm);
        address own = factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, v, b, bytes32(uint256(7)));
        IWrapViews p = IWrapViews(w[1]);
        IWrapViews o = IWrapViews(own);
        assertEq(p.name(), o.name());
        assertEq(p.symbol(), o.symbol());
        assertEq(p.decimals(), o.decimals());
        assertEq(p.features(), o.features());
        assertEq(p.lockedFeatures(), o.lockedFeatures());
        assertEq(p.admin(), o.admin());
        assertEq(p.rescueTo(), o.rescueTo());
        (uint96 pn, uint96 pd,,,,) = IWrappedToken(w[1]).legOf(address(u));
        (uint96 on_, uint96 od,,,,) = IWrappedToken(own).legOf(address(u));
        assertEq(pn, on_);
        assertEq(pd, od);
        assertTrue(IZetherPool(w[1]).poolOn());
        assertTrue(IZetherPool(own).poolOn());
        assertEq(
            keccak256(abi.encode(IZetherPool(w[1]).poolConfig())), keccak256(abi.encode(IZetherPool(own).poolConfig()))
        );
        assertEq(p.creator(), address(factory));
        assertEq(o.creator(), alice.evm);
        assertTrue(IZetherPool(w[1]).poolId() != IZetherPool(own).poolId(), "poolId bound to each token");
    }

    /// Test 13: `publicWrapGas()` is the release's constant; PWR-0013's pin: one creation measured (the pool on, its
    /// first writes, the reference underlying, no reservoir) and `PUBLIC_WRAP_GAS >= measured * 1.25`, under the lower
    /// ceiling (about 12.95 M through `relay`).
    function test13_reserve_pin() public {
        assertEq(_hook().publicWrapGas(), ZetherWrappedLib.PUBLIC_WRAP_GAS);
        // the one-place reference underlying (D = 0: only d = 0), its creation the call's only one
        MockERC20 u = new MockERC20("USD", "USDC", 0);
        _wraps(address(u));
        Vm.Gas memory lg = vm.lastFrameGas();
        // regular + state, no reservoir (`isolate`: the transaction's intrinsic gas included, so above the creation alone)
        uint256 measured = lg.gasTotalUsed + uint256(int256(lg.gasStateUsed));
        emit log_named_uint("kind 3 creation regular", lg.gasTotalUsed);
        emit log_named_uint("kind 3 creation state", uint256(int256(lg.gasStateUsed)));
        emit log_named_uint("kind 3 creation measured", measured);
        assertGe(ZetherWrappedLib.PUBLIC_WRAP_GAS * 4, measured * 5, "reserve >= measured x 1.25");
        // the lower ceiling: what the entry sees through `relay` (2^24 x (63/64)^2 less the router's code, about 16.2 M)
        assertLe(ZetherWrappedLib.PUBLIC_WRAP_GAS, 16_190_000, "under the lower ceiling");
        assertLe(measured, 12_950_000, "a creation the relayed bound admits");
    }

    // ------------------------------------------------------------------ test 4 (PWR-0010's bound)

    function test4_D2() public {
        address[3] memory w = _wraps(address(new MockERC20("T", "T", 2)));
        assertTrue(w[0] != address(0) && w[1] != address(0));
        assertEq(w[2], address(0));
    }

    function test4_D0() public {
        address[3] memory w = _wraps(address(new MockERC20("T", "T", 0)));
        assertTrue(w[0] != address(0));
        assertEq(w[1], address(0));
        assertEq(w[2], address(0));
    }

    function test4_D34_then_D35() public {
        address u34 = address(new MockERC20("T", "T", 34));
        assertEq(_hook().publicWrapConfig(u34, 0).length, 0);
        assertEq(_hook().publicWrapConfig(u34, 2).length, 0);
        address[3] memory w = _wraps(u34);
        assertEq(w[0], address(0));
        assertEq(w[1], address(0));
        assertTrue(w[2] != address(0));
        address u35 = address(new MockERC20("T", "T", 35));
        for (uint8 i; i < 3; ++i) {
            assertEq(_hook().publicWrapConfig(u35, i * (i + 1)).length, 0);
        }
        vm.expectRevert(IOpenFactory.PublicWrapsComplete.selector);
        _wraps(u35);
    }

    function test4_otherDecimals_empty() public {
        address u = address(new MockERC20("T", "T", 18));
        assertEq(_hook().publicWrapConfig(u, 1).length, 0);
        assertEq(_hook().publicWrapConfig(u, 18).length, 0);
    }

    // ------------------------------------------------------------------ test 14, 15

    /// Tests 14 and 15 on one public wrap: no admin, the locked bits, `rescue` pays only the surplus to the vault; the
    /// rate `10^(D − d)`.
    function test14_15_governanceRescueRate() public {
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        address w2 = _wraps(address(u))[1];
        IWrapViews p = IWrapViews(w2);
        assertEq(p.admin(), bytes32(0));
        assertEq(p.features(), 0x20001);
        assertEq(p.lockedFeatures(), 0x20001);
        vm.expectRevert();
        IGovernance(w2).disableFeature(17, ZUID);
        // the rate: 3 * 10^4 + 5 pulls 3 * 10^4, mints 3
        u.mint(bob.evm, 30_005);
        vm.startPrank(bob.evm);
        u.approve(w2, type(uint256).max);
        IWrappedToken(w2).wrap(address(u), 30_005);
        vm.stopPrank();
        assertEq(MockERC20(w2).balanceOf(bob.evm), 3);
        assertEq(u.balanceOf(bob.evm), 5);
        assertEq(u.balanceOf(w2), 30_000);
        // a donation is a surplus: anyone's rescue sweeps it to the vault, never the reserve
        u.mint(w2, 77);
        address vault = p.rescueTo();
        uint256 before = u.balanceOf(vault);
        vm.prank(address(0xBEEF));
        IRescuable(w2).rescue(address(u));
        assertEq(u.balanceOf(vault) - before, 77);
        assertEq(u.balanceOf(w2), 30_000);
        // unwrap pays k * 10^4
        vm.prank(bob.evm);
        IWrappedToken(w2).unwrap(address(u), 3, bob.evm, 0);
        assertEq(u.balanceOf(bob.evm), 30_005);
    }

    /// Test 14 (the governance negatives): no admin, no role holder on any valid bit, and no admin, role or feature path
    /// succeeds for any caller (a stranger, a holder, the factory, the vault, the zero address).
    function test14_noGovernancePathForAnyCaller() public {
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        address w = _wraps(address(u))[2];
        IGovernance g = IGovernance(w);
        uint256 valid = g.validBits();
        for (uint256 bit; bit < 256; ++bit) {
            if ((valid >> bit) & 1 == 1) assertEq(g.holderCount(uint8(bit)), 0, "a role holder");
        }
        address[5] memory callers = [address(0xBEEF), bob.evm, address(factory), IWrapViews(w).rescueTo(), address(0)];
        bytes32 who = bytes32(uint256(uint160(bob.evm)));
        for (uint256 i; i < callers.length; ++i) {
            bytes[8] memory calls = [
                abi.encodeCall(IGovernance.grantRole, (0, who, ZUID)),
                abi.encodeCall(IGovernance.revokeRole, (0, who, ZUID)),
                abi.encodeCall(IGovernance.renounceRole, (0, ZUID)),
                abi.encodeCall(IGovernance.disableFeature, (17, ZUID)),
                abi.encodeCall(IGovernance.disableFeature, (0, ZUID)),
                abi.encodeCall(IGovernance.renounceAdmin, (ZUID)),
                abi.encodeCall(IGovernance.cancelGrant, (0, who, ZUID)),
                abi.encodeWithSignature("transferAdmin(bytes32,bytes32)", who, ZUID)
            ];
            for (uint256 j; j < calls.length; ++j) {
                vm.prank(callers[i]);
                (bool ok,) = w.call(calls[j]);
                assertFalse(ok, string.concat("caller ", vm.toString(i), " path ", vm.toString(j)));
            }
            vm.prank(callers[i]);
            (bool minted,) = w.call(abi.encodeCall(IWrappedToken.mint, (bob.evm, 1, ZUID)));
            assertFalse(minted, "mint");
        }
        assertEq(IWrapViews(w).admin(), bytes32(0));
        assertEq(IWrapViews(w).features(), 0x20001);
        assertEq(IWrapViews(w).lockedFeatures(), 0x20001);
    }

    /// Test 1 on the real release: ample gas, one `createPublicWraps(U, ZETHER)` on a fresh 18-decimal `U` makes three
    /// kind 3 tokens at PWR-0004's addresses, each `creatorOf = factory`, `infoOf.creatorId = pad(factory)`, with three
    /// `TokenCreated`.
    function test1_ampleGas_threeKind3AtTheirAddresses() public {
        MockERC20 u = new MockERC20("USD", "USDC", 18);
        bytes32 pub = bytes32(uint256(uint160(address(factory))));
        vm.recordLogs();
        address[3] memory w = factory.createPublicWraps{gas: 30_000_000}(address(u), IOpenFactory.PublicWrapKind.ZETHER);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint8[3] memory ds = [0, 2, 6];
        for (uint256 i; i < 3; ++i) {
            bytes32 salt = keccak256(abi.encode(address(u), ds[i]));
            assertEq(w[i], factory.predictAddress(pub, 1, 3, salt), "PWR-0004's address");
            assertEq(factory.creatorOf(w[i]), address(factory));
            IOpenFactory.Created memory c = factory.infoOf(w[i]);
            assertEq(c.creatorId, pub);
            assertEq(c.kind, 3);
        }
        uint256 created;
        bytes32 topic = IOpenFactory.TokenCreated.selector;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(factory) && logs[i].topics[0] == topic) ++created;
        }
        assertEq(created, 3, "three TokenCreated");
    }

    // ------------------------------------------------------------------ test 16 (the symbol)

    function _sym(bytes memory raw, uint8 mode) internal returns (string memory) {
        return _sym(raw, mode, 0);
    }

    function _sym(bytes memory raw, uint8 mode, uint256 pad) internal returns (string memory) {
        SymbolToken t = new SymbolToken(6, raw, mode, pad);
        IFactoryToken.TokenConfig memory c =
            abi.decode(_hook().publicWrapConfig(address(t), 6), (IFactoryToken.TokenConfig));
        return c.name;
    }

    function _named(string memory s) internal pure returns (string memory) {
        return string.concat("Public Zether wrap of ", s, " (6 decimals)");
    }

    function test16_symbolRules() public {
        assertEq(_sym(_str("AbC123"), 0), _named("AbC123"), "valid kept");
        assertEq(_sym(_str(""), 0), _named("TOKEN"), "empty");
        assertEq(_sym(_str("ABCDEFGHIJKL"), 0), _named("TOKEN"), "12 bytes");
        assertEq(_sym(_str("AB-C"), 0), _named("TOKEN"), "non-alphanumeric");
        assertEq(_sym(abi.encode(bytes32("USDC")), 0), _named("TOKEN"), "not a string");
        assertEq(_sym(abi.encodePacked(uint256(0x40), uint256(4), bytes32("USDC")), 0), _named("TOKEN"), "offset 0x40");
        assertEq(_sym(abi.encodePacked(uint256(0x20), uint256(129), bytes32("USDC")), 0), _named("TOKEN"), "length 129");
        assertEq(_sym(abi.encodePacked(uint256(0x20), uint256(4)), 0), _named("TOKEN"), "short of its length");
        assertEq(_sym("", 4, 4000), _named("USDC"), "a valid answer of 4,096 bytes, copied 128");
        assertEq(_sym("", 5, 4096), _named("TOKEN"), "4,096 zero bytes, copied 128");
        assertEq(_sym("", 1), _named("TOKEN"), "revert");
        assertEq(_sym("", 2), _named("TOKEN"), "loop");
    }

    /// Test 16's copy bound: a valid answer of 4,096 bytes is read within a fixed 400,000 gas, the hook's memory not
    /// growing with the answer (at most 128 bytes copied).
    function test16_copyBound_memoryDoesNotGrow() public {
        SymbolToken t = new SymbolToken(6, "", 4, 4000);
        (bool ok, bytes memory r) =
            impl.staticcall{gas: 400_000}(abi.encodeCall(IPublicWrapHook.publicWrapConfig, (address(t), 6)));
        assertTrue(ok, "within 400,000");
        IFactoryToken.TokenConfig memory c = abi.decode(abi.decode(r, (bytes)), (IFactoryToken.TokenConfig));
        assertEq(c.symbol, "ztUSDC.6");
    }

    function test16_oneMiB_TOKEN() public {
        assertEq(_sym("", 5, 1 << 20), _named("TOKEN"));
    }

    function test16_starved_ProbeGasLow() public {
        SymbolToken t = new SymbolToken(6, _str("USDC"), 0, 0);
        bytes memory cd = abi.encodeCall(IPublicWrapHook.publicWrapConfig, (address(t), 6));
        bool seen;
        for (uint256 g = 20_000; g < 80_000; g += 1_000) {
            (bool ok, bytes memory r) = impl.staticcall{gas: g}(cd);
            if (ok) {
                IFactoryToken.TokenConfig memory c = abi.decode(abi.decode(r, (bytes)), (IFactoryToken.TokenConfig));
                assertEq(c.symbol, "ztUSDC.6", "never TOKEN for a lack of gas");
            } else if (r.length >= 4 && bytes4(r) == IOpenFactory.ProbeGasLow.selector) {
                seen = true;
            }
        }
        assertTrue(seen, "the sweep starves the probe");
    }

    function test16_coldWarm() public {
        SymbolToken t = new SymbolToken(6, _str("USDC"), 3, 0);
        IFactoryToken.TokenConfig memory c =
            abi.decode(_hook().publicWrapConfig(address(t), 6), (IFactoryToken.TokenConfig));
        assertEq(c.symbol, "ztTOKEN.6", "cold");
        // warm in the same transaction (`isolate`: each top-level call is its own transaction)
        c = abi.decode(new Warmer().run(t, address(_hook())), (IFactoryToken.TokenConfig));
        assertEq(c.symbol, "ztUSDC.6", "warm");
    }

    // ------------------------------------------------------------------ test 17

    /// Test 17: `UnderlyingConfidential` for each confidential kind's token of this factory (by its `versionOf`, mocked
    /// per kind on one ERC-20), accepted for kinds 0, 1, 8, 9; and on a real public wrap (kind 3) of this factory.
    function test17_underlyingConfidential_eachKind() public {
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        uint8[8] memory conf = [2, 3, 4, 5, 10, 11, 12, 13];
        for (uint256 i; i < 8; ++i) {
            vm.mockCall(
                address(factory),
                abi.encodeCall(IOpenFactory.versionOf, (address(u))),
                abi.encode(IOpenFactory.TokenKind(conf[i]), uint64(1))
            );
            vm.expectRevert(abi.encodeWithSelector(PublicWrapConfig.UnderlyingConfidential.selector, address(u)));
            _hook().publicWrapConfig(address(u), 6);
        }
        uint8[4] memory open = [0, 1, 8, 9];
        for (uint256 i; i < 4; ++i) {
            vm.mockCall(
                address(factory),
                abi.encodeCall(IOpenFactory.versionOf, (address(u))),
                abi.encode(IOpenFactory.TokenKind(open[i]), uint64(1))
            );
            assertGt(_hook().publicWrapConfig(address(u), 6).length, 0);
        }
        vm.clearMockedCalls();
        address w = _wraps(address(u))[2];
        vm.expectRevert(abi.encodeWithSelector(PublicWrapConfig.UnderlyingConfidential.selector, w));
        _wraps(w);
    }

    function test17_codeless_DecimalsUnreadable() public {
        address u = address(0xC0DE1E55);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.DecimalsUnreadable.selector, u));
        _wraps(u);
    }

    function test17_proxyDecimalsZero_onlyD0() public {
        SymbolToken t = new SymbolToken(0, "", 0, 0);
        address[3] memory w = _wraps(address(t));
        assertTrue(w[0] != address(0));
        assertEq(w[1], address(0));
        (, uint96 den,,,,) = IWrappedToken(w[0]).legOf(address(t));
        assertEq(den, 1);
        assertEq(IWrapViews(w[0]).name(), "Public Zether wrap of TOKEN (0 decimals)");
        t.setDecimals(18);
        w = _wraps(address(t));
        assertTrue(w[1] != address(0) && w[2] != address(0));
    }

    // ------------------------------------------------------------------ test 18, 19 (kind 3 rows)

    /// Test 18, the pool: on a release over a set that answers false the pool resolves off: the public creation reverts
    /// `PublicWrapNeedsPool` and leaves no record; the same bytes through `createToken` give a token with the pool off.
    function test18_poolOff_PublicWrapNeedsPool() public {
        uint64 vf = _release(3, SET_FALSE);
        vm.warp(block.timestamp + 8 days);
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        vm.expectRevert(IZetherToken.PublicWrapNeedsPool.selector);
        _wraps(address(u));
        assertEq(factory.publicWraps(address(u))[0], address(0));
        address impl2 = factory.implementationOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, vf);
        bytes memory b = IPublicWrapHook(impl2).publicWrapConfig(address(u), 6);
        vm.prank(alice.evm);
        address t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, vf, b, bytes32(uint256(5)));
        assertFalse(IZetherPool(t).poolOn());
    }

    /// Test 18 / 19, the Zether account kind: an env registry with no home for `0x0141` refuses the public creation
    /// `PublicWrapNeedsKeyKind(0x0141)`, no record left; the same bytes through `createToken` succeed.
    function test18_noZetherKind_PublicWrapNeedsKeyKind() public {
        vm.mockCall(address(reg), abi.encodeWithSelector(reg.kindHome.selector, uint16(0x0141)), abi.encode(address(0)));
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.PublicWrapNeedsKeyKind.selector, uint16(0x0141)));
        _wraps(address(u));
        assertEq(factory.publicWraps(address(u))[0], address(0));
        bytes memory b = _hook().publicWrapConfig(address(u), 6);
        vm.prank(alice.evm);
        factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, v, b, bytes32(uint256(6)));
    }

    /// Test 19's order: no `0x0141` home on a state whose pool resolves off gives `PublicWrapNeedsKeyKind`.
    function test19_order_keyKindBeforePool() public {
        _release(3, SET_FALSE);
        vm.warp(block.timestamp + 8 days);
        vm.mockCall(address(reg), abi.encodeWithSelector(reg.kindHome.selector, uint16(0x0141)), abi.encode(address(0)));
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.PublicWrapNeedsKeyKind.selector, uint16(0x0141)));
        _wraps(address(u));
    }

    /// Test 19, kind 3: the pool's probe starved on a public creation gives `ProbeGasLow`, never a wrap with the pool off.
    function test19_probeStarved_ProbeGasLow() public {
        _release(3, SET_STARVED);
        vm.warp(block.timestamp + 8 days);
        MockERC20 u = new MockERC20("USD", "USDC", 6);
        vm.expectRevert();
        _wraps(address(u));
        assertEq(factory.publicWraps(address(u))[0], address(0));
    }

    /// Test 19, all present: three wraps, each with the pool on.
    function test19_allPresent() public {
        MockERC20 u = new MockERC20("USD", "USDC", 18);
        address[3] memory w = _wraps(address(u));
        for (uint256 i; i < 3; ++i) {
            assertTrue(IZetherPool(w[i]).poolOn());
        }
    }

    // ------------------------------------------------------------------ test 10f (outcome order on the real release)

    /// 10f with its outcome order: `ProbeGasLow` only below the lowest limit that gives `PublicWrapGasLow`; from the first
    /// limit that creates on, every limit succeeds with the count non-decreasing. The outcomes go to the log.
    function test10f_outcomeOrder() public {
        uint256 r = ZetherWrappedLib.PUBLIC_WRAP_GAS;
        bytes memory cd =
            abi.encodeCall(IOpenFactory.createPublicWraps, (address(0), IOpenFactory.PublicWrapKind.ZETHER));
        PublicWrapSweep.Seen memory seen;
        uint256 snap = vm.snapshotState();
        for (uint256 g = 20_000; g <= 4 * r; g += r / 16 + 1) {
            vm.revertToState(snap);
            MockERC20 u = new MockERC20("USD", "USDC", 18);
            assembly ("memory-safe") {
                mstore(add(cd, 36), u)
            }
            (bool ok, bytes memory ret) = address(factory).call{gas: g}(cd);
            string memory fault = PublicWrapSweep.step(seen, ok, ret);
            assertEq(fault, "", string.concat("10f at ", vm.toString(g)));
        }
        assertTrue(seen.created, "the sweep creates");
        emit log_named_uint("10f wraps at the top limit", seen.k);
    }
}
