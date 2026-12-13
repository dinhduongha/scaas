// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PqzFixtureNoW} from "./PqzFixtureNoW.sol";

interface IWrapOne {
    function wrap(address underlying, uint256 amount) external payable returns (uint256);
}

contract Spender {
    function pull(IERC20 t, address from, address to, uint256 a) external {
        t.transferFrom(from, to, a);
    }
}

/// Sketch (Task 1 lever measure, never merged): the ERC-20 hot paths of a `WRAPPED_PQZ` clone, whatever codegen built its
/// face (the face is read by `vm.getCode`, so this file never joins the face's compilation profile).
contract ViaIrErc20GasTest is PqzFixtureNoW {
    function setUp() public {
        _stack();
    }

    function test_erc20Gas() public {
        _releaseWrapped();
        address w = _newWrapped("viair-gas");
        lastUsd.mint(address(this), 2e12);
        lastUsd.approve(w, type(uint256).max);
        IWrapOne(w).wrap(address(lastUsd), 1e12);
        address alice = address(0xA11CE);
        Spender bob = new Spender();
        IERC20(w).transfer(alice, 1e6);
        console2.log("transfer (fresh to)", vm.lastCallGas().gasTotalUsed);
        IERC20(w).transfer(alice, 1e6);
        console2.log("transfer (warm to)", vm.lastCallGas().gasTotalUsed);
        IERC20(w).approve(address(bob), 1e9);
        console2.log("approve", vm.lastCallGas().gasTotalUsed);
        bob.pull(IERC20(w), address(this), alice, 1e6);
        console2.log("transferFrom (through a spender contract)", vm.lastCallGas().gasTotalUsed);
        IERC20(w).balanceOf(alice);
        console2.log("balanceOf", vm.lastCallGas().gasTotalUsed);
        IWrapOne(w).wrap(address(lastUsd), 1e6);
        console2.log("wrap (a forwarded entry)", vm.lastCallGas().gasTotalUsed);
        (bool ok,) = w.call(abi.encodeWithSignature("confidentialFee()"));
        require(ok);
        console2.log("confidentialFee (a forwarded view, low-level)", vm.lastCallGas().gasTotalUsed);
    }
}
