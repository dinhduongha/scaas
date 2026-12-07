// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {CostlyPrecompile, LaxPairing, PoolProbeTwin, PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";

/// @notice zether-pool L2 Task 11 (ZAP-0037, ZAP-0002, PWR-0002): the pool verifier set's support probe, its floor
///         `probeGas()` and `ProbeGasLow`. The floor is a forge bisection over gas limits on a twin whose floor is 0
///         (no timing). UNAUDITED.
contract PoolProbeTest is Test {
    PoolVerifierTwin set; // the set's own floor
    PoolProbeTwin free; // floor 0

    function setUp() public {
        set = new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f));
        free = new PoolProbeTwin(address(0x0b), address(0x0c), address(0x0f), 0);
    }

    function test_probeTrueWithPrecompiles() public view {
        assertTrue(set.isSupportedOnThisChain());
        assertTrue(set.isSupportedOnThisChain{gas: set.probeGas()}());
        assertTrue(free.isSupportedOnThisChain());
    }

    /// `0x0f` an empty account ("success, empty"): `false`, the chain's answer.
    function test_probeFalseWithout0f() public {
        PoolProbeTwin t = new PoolProbeTwin(address(0x0b), address(0x0c), address(0xE0E0), 0);
        assertFalse(t.isSupportedOnThisChain());
        t = new PoolProbeTwin(address(0x0b), address(0xE0E0), address(0x0f), 0);
        assertFalse(t.isSupportedOnThisChain());
        t = new PoolProbeTwin(address(0xE0E0), address(0x0c), address(0x0f), 0);
        assertFalse(t.isSupportedOnThisChain());
    }

    /// A pairing that accepts an off-subgroup G1 input, then one that accepts an off-subgroup G2 input: `false`.
    function test_probeRefusalCalls() public {
        for (uint8 mode = 1; mode <= 2; ++mode) {
            LaxPairing lax = new LaxPairing(mode);
            PoolProbeTwin t = new PoolProbeTwin(address(0x0b), address(0x0c), address(lax), 0);
            assertFalse(t.isSupportedOnThisChain(), "a refusal call taken");
        }
        PoolProbeTwin c = new PoolProbeTwin(address(0x0b), address(0x0c), address(new LaxPairing(0)), 0);
        assertTrue(c.isSupportedOnThisChain(), "the control: a strict proxy");
    }

    /// The least gas limit with which the floor-0 twin answers `true`, plus 10 %, is `probeGas()`.
    function test_probeGasIsBisectedFloor() public {
        uint256 lo = 0;
        uint256 hi = 2_000_000;
        assertTrue(_answers(hi));
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_answers(mid)) hi = mid;
            else lo = mid;
        }
        emit log_named_uint("bisected floor", hi);
        assertEq(set.probeGas(), hi * 110 / 100, "probeGas = the bisected floor + 10 %");
        assertEq(set.probeFloor(), hi, "the floor the probe checks");
    }

    function _answers(uint256 g) internal view returns (bool) {
        try free.isSupportedOnThisChain{gas: g}() returns (bool ok) {
            require(ok, "false at some gas");
            return true;
        } catch {
            return false;
        }
    }

    /// Every gas limit under the floor: `ProbeGasLow`, never `false`.
    function test_probeUnderFloorReverts() public view {
        uint256 floor = set.probeFloor();
        for (uint256 g = 10_000; g < floor; g += floor / 64) {
            _lowGas(set, g);
        }
        _lowGas(set, floor - 1);
    }

    function _lowGas(PoolVerifierTwin t, uint256 g) internal view {
        try t.isSupportedOnThisChain{gas: g}() returns (bool) {
            revert("answered under the floor");
        } catch (bytes memory err) {
            assertEq(bytes4(err), IZetherPool.ProbeGasLow.selector, "ProbeGasLow");
        }
    }

    /// The pairing priced ten times higher: at `probeGas()` a must-succeed call fails, `ProbeGasLow`; more gas cures it.
    function test_mustSucceedFailureReverts() public {
        PoolProbeTwin t = new PoolProbeTwin(
            address(0x0b), address(0x0c), address(new CostlyPrecompile(address(0x0f))), set.probeFloor()
        );
        _lowGas(PoolVerifierTwin(address(t)), set.probeGas());
        assertTrue(t.isSupportedOnThisChain{gas: 20 * set.probeGas()}(), "cured by more gas");
    }

    /// The must-succeed calls forward all the probe's gas: no stipend of the floor.
    function test_noStipend() public {
        PoolProbeTwin t = new PoolProbeTwin(
            address(0x0b), address(0x0c), address(new CostlyPrecompile(address(0x0f))), set.probeFloor()
        );
        assertTrue(t.isSupportedOnThisChain());
    }

    /// One error, the factory's signature and selector (PWR-0002).
    function test_probeGasLowIsTheFactorys() public pure {
        assertEq(IZetherPool.ProbeGasLow.selector, IOpenFactory.ProbeGasLow.selector);
    }
}
