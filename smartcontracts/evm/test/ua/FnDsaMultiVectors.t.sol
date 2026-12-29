// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {FnDsaWire} from "./FnDsaVectors.t.sol";

/// smartcontracts/vectors/fndsa-multi/vectors.json (the fndsa-multi spec CTR-PQZ-0054; plan 2026-12-13-fndsa-multi-l01
/// Task 8): every known answer's signatures through `Falcon.verify` (each accepted: the same bytes the aggregate proves),
/// and the prover-side rows (the signature at `badIndex` refused, every other one accepted). UNAUDITED.
contract FnDsaMultiVectorsTest is Test {
    function _file() internal view returns (string memory) {
        return vm.readFile("../vectors/fndsa-multi/vectors.json");
    }

    function _row(string memory section, uint256 i) internal pure returns (string memory) {
        return string.concat(".", section, "[", vm.toString(i), "]");
    }

    /// signature `i` of row `r` through `Falcon.verify` at logn 9, over the row's message
    function _verifies(string memory j, string memory r, FnDsaWire w) internal returns (bool[] memory ok) {
        bytes[] memory keys = vm.parseJsonBytesArray(j, string.concat(r, ".keys"));
        bytes[] memory sigs = vm.parseJsonBytesArray(j, string.concat(r, ".signatures"));
        bytes memory message = vm.parseJsonBytes(j, string.concat(r, ".message"));
        assertEq(keys.length, vm.parseJsonUint(j, string.concat(r, ".count")), "keys");
        assertEq(sigs.length, keys.length, "one signature per key");
        assertEq(message.length, 32, "message");
        ok = new bool[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            ok[i] = w.verify(9, bytes.concat(keys[i], sigs[i], message));
        }
    }

    function test_known_answer_signatures_verify() public {
        vm.pauseGasMetering();
        string memory j = _file();
        FnDsaWire w = new FnDsaWire();
        uint256 n;
        for (; vm.keyExistsJson(j, _row("kat", n)); ++n) {
            string memory r = _row("kat", n);
            bool[] memory ok = _verifies(j, r, w);
            for (uint256 i; i < ok.length; ++i) {
                assertTrue(ok[i], string.concat(vm.parseJsonString(j, string.concat(r, ".id")), " #", vm.toString(i)));
            }
        }
        assertEq(n, 5, "known answers: N = 1, 8, 9, 64, 513");
    }

    function test_prover_side_rows() public {
        vm.pauseGasMetering();
        string memory j = _file();
        FnDsaWire w = new FnDsaWire();
        uint256 n;
        uint256 negatives;
        for (; vm.keyExistsJson(j, _row("prove", n)); ++n) {
            string memory r = _row("prove", n);
            string memory id = vm.parseJsonString(j, string.concat(r, ".id"));
            bool negative = vm.keyExistsJson(j, string.concat(r, ".badIndex"));
            uint256 bad = negative ? vm.parseJsonUint(j, string.concat(r, ".badIndex")) : type(uint256).max;
            if (negative) ++negatives;
            bool[] memory ok = _verifies(j, r, w);
            for (uint256 i; i < ok.length; ++i) {
                assertEq(ok[i], i != bad, string.concat(id, " #", vm.toString(i)));
            }
        }
        assertEq(n - negatives, 1, "one control");
        assertEq(negatives, 4, "FN-DSA framing, -0, 2048, a non-zero tail");
    }
}
