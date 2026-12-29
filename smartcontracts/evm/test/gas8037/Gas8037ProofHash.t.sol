// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";

/// keccak256 of a PQZ proof held in calldata: copied into fresh memory and hashed (`copyHash`), or hashed where it already
/// sits in memory (`inPlace`: the PRECOMPILE path copies the proof into the precompile's input buffer anyway).
contract ProofHashProbe {
    event H(bytes32 h);

    function copyHash(bytes calldata p) external returns (uint256 g) {
        uint256 g0 = gasleft();
        bytes32 h = keccak256(p);
        g = g0 - gasleft();
        emit H(h);
    }

    function inPlace(bytes calldata p) external returns (uint256 g) {
        bytes memory m = p;
        uint256 g0 = gasleft();
        bytes32 h = keccak256(m);
        g = g0 - gasleft();
        emit H(h);
    }
}

/// gas-8037 T2 (owner 2026-11-30, ARCH-POS-0033: `PqzAuth` gains `proofHash`): the extra keccak per PQZ debit at the proof
/// lengths of every set (`GAS8037_PROOF_LENS`, comma-separated, from test/vectors/pqz-gas/<set>.json via
/// runs/2026-11-30-gas8037-table.py). The figures include the two `gasleft` reads' own cost (a few gas). Regular gas only:
/// a hash writes no state.
contract Gas8037ProofHashTest is Test {
    function test_proofHashGas() public {
        uint256[] memory lens = vm.envOr("GAS8037_PROOF_LENS", ",", new uint256[](0));
        if (lens.length == 0) lens = new uint256[](1);
        if (lens[0] == 0) lens[0] = 251_608; // n2304-kmax4096 PQZH BURN (a default for a plain run)
        ProofHashProbe p = new ProofHashProbe();
        for (uint256 i; i < lens.length; ++i) {
            bytes memory proof = new bytes(lens[i]);
            uint256 a = p.copyHash(proof);
            uint256 b = p.inPlace(proof);
            console.log("PROOFHASH", lens[i], a, b);
            assertEq(b, 30 + 6 * ((lens[i] + 31) / 32) + 25, "in place: KECCAK256's 30 + 6 a word, and the reads");
        }
    }
}
