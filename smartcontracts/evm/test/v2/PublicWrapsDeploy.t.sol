// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";

/// A factory stand-in whose `publicWraps` answers one non-zero place (the self-check's positive control).
contract PublicWrapsOne {
    uint256 internal immutable at;

    constructor(uint256 at_) {
        at = at_;
    }

    function publicWraps(address) external view returns (address[6] memory w) {
        w[at] = address(0xBEEF);
    }
}

/// Public wraps plan Task A9 (PWR-0016): the deploy's self-check. A full deploy (the harness's `_deployTokenFactory`, which
/// runs the check) leaves `publicWraps` at six zeros and creates no public wrap; the check refuses a factory that answers
/// any non-zero place, each place in turn.
contract PublicWrapsDeployTest is Test {
    DeployHarness internal h;
    OpenFactory internal f;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.chainId(22779);
        h = new DeployHarness();
        (f,) = h.deploy(keccak256("public-wraps-deploy"), false, address(0));
    }

    function test_deploy_selfCheck_sixZeros() public view {
        address[6] memory w = f.publicWraps(address(0));
        for (uint256 i; i < 6; ++i) {
            assertEq(w[i], address(0));
        }
        h.publicWrapsNone(f);
    }

    function test_selfCheck_refusesAnyNonZeroPlace() public {
        for (uint256 i; i < 6; ++i) {
            OpenFactory one = OpenFactory(address(new PublicWrapsOne(i)));
            vm.expectRevert(bytes("PWR-0016: a fresh factory's publicWraps answers six zeros"));
            h.publicWrapsNone(one);
        }
    }
}
