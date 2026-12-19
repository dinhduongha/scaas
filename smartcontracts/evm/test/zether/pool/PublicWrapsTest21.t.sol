// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {WrappedZetherToken} from "../../../src/zether/WrappedZetherToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {Catalogue} from "../../helpers/Catalogue.sol";
import {FailingPrecompile, PoolFixture} from "./harness/PoolFixture.sol";
import {PoolProbeTwin, PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";

/// FORGE-ONLY: a precompile behind a proxy that charges `PRICE` gas on every call, then forwards with all that is left
/// and answers as the precompile does (what the price does not use stays with the caller).
contract PricedPrecompile {
    address internal immutable TARGET;
    uint256 internal immutable PRICE;

    constructor(address target, uint256 price) {
        (TARGET, PRICE) = (target, price);
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 stop = gasleft() - PRICE; // underflow (a call given less than the price) fails, as a starved precompile
        while (gasleft() > stop) {}
        (bool ok, bytes memory out) = TARGET.staticcall(input);
        if (!ok) revert();
        return out;
    }
}

/// @notice Public wraps plan, Task B1 (Zether half): spec §10 test 21 (PWR-0001, PWR-0002; ZAP-0001, ZAP-0002) on the
///         built kind 2 / 3 / 10 / 11 releases of the Zether pool (zether-pool L2 Tasks 11, 13, 14), one test per row, by
///         the spec's number. Rows the L2 suites hold under other names (`PoolCreate.t.sol`, `PoolProbe.t.sol`) run here
///         again. Tests only: no pool source is edited here. **UNAUDITED.**
contract PublicWrapsTest21ZetherTest is PoolFixture {
    uint8 internal constant DEFAULT = 0;
    uint8 internal constant CUSTOM = 1;
    uint8 internal constant OFF = 2;
    uint256 internal t21Salt;
    uint64 internal nextVersion = 40; // releases of this file's own verifier sets, above the fixture's (set + 1)

    function setUp() public {
        _poolStack();
    }

    function _try(uint8 k, uint64 v, IFactoryToken.TokenConfig memory c) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(factory)
            .call(
                abi.encodeCall(
                    IOpenFactory.createToken, (IOpenFactory.TokenKind(k), v, abi.encode(c), bytes32(++t21Salt))
                )
            );
    }

    function _on(uint8 k, uint8 s, IFactoryToken.TokenConfig memory c, bool want, string memory what) internal {
        (bool ok, bytes memory ret) = _try(k, _release(k, s), c);
        assertTrue(ok, string.concat(what, ": created"));
        assertEq(IZetherPool(abi.decode(ret, (address))).poolOn(), want, string.concat(what, ": poolOn"));
    }

    function _refused(uint8 k, uint64 v, IFactoryToken.TokenConfig memory c, bytes memory err, string memory what)
        internal
    {
        (bool ok, bytes memory ret) = _try(k, v, c);
        assertFalse(ok, string.concat(what, ": refused"));
        if (err.length == 4) assertEq(bytes4(ret), bytes4(err), string.concat(what, ": error"));
        else assertEq(ret, err, string.concat(what, ": error"));
    }

    function _inv(uint8 f) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, f);
    }

    /// A release of kind `k` over a verifier set of this file's own (`set` the fifth dependency).
    function _releaseOver(uint8 k, address set) internal returns (uint64 v) {
        v = ++nextVersion;
        IFactoryToken.Env memory e = _zenv();
        address[] memory d = new address[](5);
        for (uint256 i; i < 4; ++i) {
            d[i] = e.deps[i];
        }
        d[4] = set;
        e.deps = d;
        bytes memory code = k == 2 ? type(NormalZetherToken).creationCode : type(WrappedZetherToken).creationCode;
        Catalogue.release(factory, IOpenFactory.TokenKind(k), v, e, code);
    }

    // ------------------------------------------------------------------ test 21, row by row

    /// 21: `DEFAULT` accepted with the pool off on every ineligible case: no pool verifier set in the env (kinds 2, 3),
    /// the set's probe answering `false`, the regulated kinds 10 and 11. The control: kinds 2 and 3 on an eligible set.
    function test21_default_offOnEveryIneligibleCase() public {
        for (uint8 k = 2; k <= 3; ++k) {
            _on(k, SET_NONE, _pcfg(k, false, _zp(DEFAULT)), false, "no verifier set");
            _on(k, SET_FALSE, _pcfg(k, false, _zp(DEFAULT)), false, "probe false");
            _on(k, SET_OK, _pcfg(k, false, _zp(DEFAULT)), true, "the control: eligible");
        }
        for (uint8 k = 10; k <= 11; ++k) {
            _on(k, SET_OK, _pcfg(k, false, _zp(DEFAULT)), false, "kinds 10 / 11");
        }
    }

    /// 21: `OFF` resolves off on every Zether kind (M15's third form), with an eligible set.
    function test21_off_resolvesOff() public {
        uint8[4] memory ks = [2, 3, 10, 11];
        for (uint256 i; i < 4; ++i) {
            _on(ks[i], SET_OK, _pcfg(ks[i], false, _zp(OFF)), false, "OFF");
        }
    }

    /// 21: each `CUSTOM` refusal unchanged (ZAP-0002's field numbers), each with its accepted control.
    function test21_custom_refusalsUnchanged() public {
        uint64 v = _release(2, SET_OK);
        IFactoryToken.ZetherPoolConfig memory z = _zp(CUSTOM);
        z.denominations = new uint64[](9);
        for (uint256 i; i < 9; ++i) {
            z.denominations[i] = uint64(i + 1);
        }
        _refused(2, v, _pcfg(2, false, z), _inv(2), "nine denominations");
        z = _zp(CUSTOM);
        z.ragequitMode = 2;
        _refused(2, v, _pcfg(2, false, z), _inv(3), "ragequitMode");
        z = _zp(CUSTOM);
        z.auditorLink = true;
        _refused(2, v, _pcfg(2, false, z), _inv(4), "link without an auditor");
        z = _zp(CUSTOM);
        z.associationMode = 3;
        _refused(2, v, _pcfg(2, false, z), _inv(5), "associationMode");
        z = _zp(CUSTOM);
        z.aspUA = ZetherTypes.UA.unwrap(alice.ua);
        _refused(2, v, _pcfg(2, false, z), _inv(6), "aspUA without NAMED_ASP");
        z = _zp(CUSTOM);
        z.depositProofSystem = 2;
        _refused(2, v, _pcfg(2, false, z), _inv(7), "depositProofSystem 2");
        _refused(
            2,
            _release(2, SET_FALSE),
            _pcfg(2, false, _zp(CUSTOM)),
            abi.encodeWithSelector(IZetherToken.VerifierUnsupportedOnThisChain.selector, _set(SET_FALSE), ""),
            "probe false under CUSTOM"
        );
        _on(2, SET_OK, _pcfg(2, false, _zp(CUSTOM)), true, "the control: CUSTOM on");
    }

    /// 21: `DEFAULT` with an auditor: the pool on, `auditorLink` off.
    function test21_default_withAuditor_poolOn_linkOff() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        (bool ok, bytes memory ret) = _try(2, _release(2, SET_OK), _pcfg(2, true, _zp(DEFAULT)));
        assertTrue(ok, "created");
        address t = abi.decode(ret, (address));
        assertEq(uint8(IZetherToken(t).auditorMode()), uint8(ZetherTypes.AuditorMode.FULL), "an auditor");
        assertTrue(IZetherPool(t).poolOn(), "on");
        assertFalse(IZetherPool(t).poolConfig().auditorLink, "link off");
    }

    /// 21: "off" written in the other design's field (`pqzPool.mode = 2` on a Zether kind) refused,
    /// `ConfigFieldForOtherKind`; the control without it is created.
    function test21_offInOtherDesignsField_refused() public {
        for (uint8 k = 2; k <= 3; ++k) {
            IFactoryToken.TokenConfig memory c = _pcfg(k, false, _zp(DEFAULT));
            c.conf.pqzPool.mode = 2;
            _refused(
                k,
                _release(k, SET_OK),
                c,
                abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4)),
                "pqzPool OFF on a Zether kind"
            );
            _on(k, SET_OK, _pcfg(k, false, _zp(DEFAULT)), true, "the control");
        }
    }

    /// 21: on a release that carries the field without building the kind's pool (the four-dependency env), `OFF` in the
    /// kind's own field accepted (off) and `CUSTOM` refused by name, `ConfigFieldForOtherKind` (M44's Zether form).
    function test21_ownOff_onReleaseWithoutPool_accepted_customRefused() public {
        for (uint8 k = 2; k <= 3; ++k) {
            uint64 v = _release(k, SET_NONE);
            _on(k, SET_NONE, _pcfg(k, false, _zp(OFF)), false, "OFF without the pool");
            _refused(
                k,
                v,
                _pcfg(k, false, _zp(CUSTOM)),
                abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4)),
                "CUSTOM without the pool"
            );
        }
    }

    /// 21: a starved Zether probe under `CUSTOM` is `ProbeGasLow`, never `VerifierUnsupportedOnThisChain` (and under
    /// `DEFAULT` never off); a probe whose must-succeed call fails: the same.
    function test21_starvedProbe_ProbeGasLow_bothModes() public {
        for (uint8 m; m < 2; ++m) {
            _refused(
                2,
                _release(2, SET_STARVED),
                _pcfg(2, false, _zp(m)),
                abi.encodePacked(IZetherPool.ProbeGasLow.selector),
                "starved"
            );
            _refused(
                2,
                _release(2, SET_FAILS),
                _pcfg(2, false, _zp(m)),
                abi.encodePacked(IZetherPool.ProbeGasLow.selector),
                "a must-succeed call fails"
            );
        }
    }

    /// 21, the gas sweep: `createToken` with `DEFAULT` on an eligible chain over every gas limit from too little to
    /// ample, directly and through a relayed `mtxCreateToken`: a revert or a token with `poolOn() = true`, never success
    /// with the pool off. The sweep starves the probe at some limit (`ProbeGasLow`) and creates at others.
    function test21_gasSweep_defaultNeverCreatesOff() public {
        uint64 v = _release(2, SET_OK);
        bytes memory initArgs = abi.encode(_pcfg(2, false, _zp(DEFAULT)));
        uint256 g0 = gasleft();
        factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, v, initArgs, "full");
        uint256 full = g0 - gasleft();
        (uint256 made, uint256 starved) = (0, 0);
        for (uint256 g = 100_000; g < full + 200_000; g += 10_000) {
            try factory.createToken{gas: g}(IOpenFactory.TokenKind.NORMAL_ZETHER, v, initArgs, bytes32(g)) returns (
                address t
            ) {
                assertTrue(IZetherPool(t).poolOn(), string.concat("direct, created off at gas ", vm.toString(g)));
                ++made;
            } catch (bytes memory err) {
                if (err.length >= 4 && bytes4(err) == IZetherPool.ProbeGasLow.selector) ++starved;
            }
            bytes32 s = bytes32(g + 1);
            bytes memory call = _relayedCall(2, v, initArgs, s);
            vm.prank(relayer);
            (bool ok,) = address(router).call{gas: g + 100_000}(call);
            if (ok) {
                address t = factory.predictAddress(signer, 1, 2, s);
                assertTrue(factory.isToken(t), "relayed: the token");
                assertTrue(IZetherPool(t).poolOn(), string.concat("relayed, created off at gas ", vm.toString(g)));
                ++made;
            }
        }
        assertGt(made, 0, "the sweep creates");
        assertGt(starved, 0, "the sweep starves the probe");
    }

    /// 21, the Zether half on the test twin (review rounds 5, 6): a must-succeed G1MSM priced above `probeGas()` itself:
    /// ample gas creates with the pool on, under `DEFAULT` and `CUSTOM` (the floor is a presence check and all gas is
    /// forwarded); with that call made to fail at any gas, both modes revert `ProbeGasLow` (M44's must-succeed form, and
    /// its stipend form, killed here).
    function test21_twin_mustSucceedMsm_pricedAboveFloor_and_failing() public {
        uint256 floor = PoolVerifierTwin(_set(SET_OK)).probeFloor();
        uint256 price = 2 * PoolVerifierTwin(_set(SET_OK)).probeGas();
        PoolProbeTwin dear =
            new PoolProbeTwin(address(0x0b), address(new PricedPrecompile(address(0x0c), price)), address(0x0f), floor);
        assertGt(price, dear.probeGas(), "the G1MSM's price is above the floor itself");
        PoolProbeTwin dead = new PoolProbeTwin(address(0x0b), address(new FailingPrecompile()), address(0x0f), floor);
        uint64 vDear = _releaseOver(2, address(dear));
        uint64 vDead = _releaseOver(2, address(dead));
        for (uint8 m; m < 2; ++m) {
            (bool ok, bytes memory ret) = _try(2, vDear, _pcfg(2, false, _zp(m)));
            assertTrue(ok, "a dear must-succeed call: created at ample gas");
            assertTrue(IZetherPool(abi.decode(ret, (address))).poolOn(), "the pool on");
            _refused(2, vDead, _pcfg(2, false, _zp(m)), abi.encodePacked(IZetherPool.ProbeGasLow.selector), "failing");
        }
    }

    /// 21, the gas sweep on a twin whose floor (8 M) is far above the probe's own cost: from the token's presence check
    /// up, every limit creates with the pool on or reverts; a probe that answered `false` for low gas above its floor (the
    /// old `ZetherVerifier`'s `gasleft() < 3 · PROBE_GAS`) would leave the creation enough gas (1/64 of millions) to
    /// finish with the pool off, so this sweep is the one that can see it (M44's low-gas form).
    function test21_gasSweep_highFloorTwin_neverCreatesOff() public {
        uint256 floor = 8_000_000;
        PoolProbeTwin high = new PoolProbeTwin(address(0x0b), address(0x0c), address(0x0f), floor);
        uint64 v = _releaseOver(2, address(high));
        bytes memory initArgs = abi.encode(_pcfg(2, false, _zp(DEFAULT)));
        uint256 made;
        for (uint256 g = floor; g < 4 * floor; g += 250_000) {
            try factory.createToken{gas: g}(IOpenFactory.TokenKind.NORMAL_ZETHER, v, initArgs, bytes32(g)) returns (
                address t
            ) {
                assertTrue(IZetherPool(t).poolOn(), string.concat("created off at gas ", vm.toString(g)));
                ++made;
            } catch {}
        }
        assertGt(made, 0, "the sweep creates");
    }

    /// 21: the probe is the chain's: a probe that answers `false` resolves `DEFAULT` off (no revert) and `CUSTOM` to
    /// `VerifierUnsupportedOnThisChain`, while a starved one is `ProbeGasLow` (the pair M33 / M44 split).
    function test21_probeFalse_isTheChainsAnswer() public {
        _on(2, SET_FALSE, _pcfg(2, false, _zp(DEFAULT)), false, "DEFAULT, false: off");
        _refused(
            2,
            _release(2, SET_FALSE),
            _pcfg(2, false, _zp(CUSTOM)),
            abi.encodeWithSelector(IZetherToken.VerifierUnsupportedOnThisChain.selector, _set(SET_FALSE), ""),
            "CUSTOM, false"
        );
    }
}
