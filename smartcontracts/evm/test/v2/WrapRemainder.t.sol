// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {V2Fixture} from "./helpers/V2Fixture.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";

/// The wrap remainder (owner 2026-12-04): a wrap pulls only `previewWrap`'s `used`, the multiple of the wrap unit; the rest
/// stays with the sender; `used == 0` is `WrapTooSmall`. An underlying of `D = 18` decimals under a `d = 0` wrap: one wrap
/// unit is `10^18` (`num = 1`, `den = 10^18`). UNAUDITED.
contract WrapRemainderTest is V2Fixture {
    address alice = address(0xA11CE);
    MockERC20 dai;
    WrappedToken w;

    function setUp() public {
        dai = new MockERC20("Dai", "DAI", 18);
        w = _single(address(dai), 0, 1, 1e18, _fixedRate());
        dai.mint(alice, 2e18);
        vm.prank(alice);
        dai.approve(address(w), type(uint256).max);
    }

    function _reserve() internal view returns (uint256 r) {
        (,, r,,,) = w.legOf(address(dai));
    }

    /// Red before the rule: 1.5 tokens pulled, 1 minted, 0.5 locked in the reserve.
    function test_wrap_pullsOnlyTheMultiple() public {
        (uint256 m, uint256 used) = w.previewWrap(address(dai), 1.5e18);
        assertEq(abi.encode(m, used), abi.encode(uint256(1), uint256(1e18)), "previewWrap");
        vm.prank(alice);
        assertEq(w.wrap(address(dai), 1.5e18), 1);
        assertEq(dai.balanceOf(alice), 1e18, "0.5 stays with the sender");
        assertEq(dai.balanceOf(address(w)), 1e18, "only the multiple pulled");
        assertEq(_reserve(), 1e18, "the reserve holds the multiple only");
    }

    /// Control: an exact multiple is pulled whole, as before.
    function test_wrap_exactMultiple() public {
        vm.prank(alice);
        assertEq(w.wrap(address(dai), 2e18), 2);
        assertEq(dai.balanceOf(alice), 0);
        assertEq(_reserve(), 2e18);
    }

    /// Less than one unit: `WrapTooSmall`, nothing pulled.
    function test_wrap_belowOneUnit_WrapTooSmall() public {
        vm.prank(alice);
        vm.expectRevert(IWrappedToken.WrapTooSmall.selector);
        w.wrap(address(dai), 1e18 - 1);
    }
}
