// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

/// @notice What a script read in its simulation, listed for the chain: a view, its calldata and the bytes it answered on the
///         script's state. `coverage.py neg` asks the node the same after the broadcast and fails on any other answer: a
///         `require` on a view here proves the simulation only. List a view when the script changes it no more. A balance is
///         listed as its ciphertexts (`accountState`), the ones the script decrypted. UNAUDITED.
library OnchainReads {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @dev `file`: the group's list, a line `from to data =answer what`. `times`: bit i set when word i of the answer holds a
    ///      time (the simulation's clock is not the chain's): its digits are `.`, any digit.
    function list(string memory file, address to, bytes memory data, uint256 times, string memory what) internal {
        (bool ok, bytes memory r) = to.staticcall(data);
        require(ok && r.length != 0, string.concat("a view to list reverted: ", what));
        bytes memory h = bytes(VM.toString(r)); // 0x…
        for (uint256 w; times >> w != 0; ++w) {
            if (times >> w & 1 == 0) continue;
            for (uint256 i = 2 + 64 * w; i < 66 + 64 * w; ++i) {
                h[i] = ".";
            }
        }
        string memory a = string.concat(VM.toString(address(0)), " ", VM.toString(to), " ", VM.toString(data), " =");
        VM.writeLine(file, string.concat(a, string(h), " ", what));
    }
}
