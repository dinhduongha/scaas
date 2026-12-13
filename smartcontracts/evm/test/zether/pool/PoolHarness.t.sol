// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {PoolTestKeys} from "./harness/PoolTestKeys.sol";

/// @notice zether-pool L2 Task 6 (ZAP-0009's "test keys only under `test/`"): the forge-only test-SRS key harness.
///         UNAUDITED.
contract PoolHarnessTest is Test {
    string keys;

    function setUp() public {
        keys = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/keys.json"));
    }

    /// The marker, and each circuit's key as its row: the preimage, the digest reported, `sha256` of the preimage.
    function test_testKeysCarryInsecureMarker() public {
        assertEq(PoolTestKeys.srs(), "test-insecure");
        for (uint8 c; c < 19; ++c) {
            string memory k = string.concat(".rows[", vm.toString(c), "]");
            assertEq(vm.parseJsonUint(keys, string.concat(k, ".circuitId")), c);
            assertEq(vm.parseJsonString(keys, string.concat(k, ".srs")), "test-insecure");
            bytes memory pre = PoolTestKeys.keyBytes(c);
            assertEq(pre, vm.parseJsonBytes(keys, string.concat(k, ".preimage")), "preimage");
            assertEq(PoolTestKeys.keyDigest(c), vm.parseJsonBytes32(keys, string.concat(k, ".digest")), "digest");
            assertEq(sha256(pre), PoolTestKeys.keyDigest(c), "sha256");
        }
        vm.expectRevert(abi.encodeWithSelector(PoolTestKeys.NoKey.selector, uint8(19)));
        PoolTestKeys.keyDigest(19);
    }

    /// No file under `src/` carries the digest of a test-SRS key row (with or without `0x`, in any case: both sides
    /// lowercased).
    function test_noTestKeyUnderSrc() public view {
        string[19] memory digests;
        for (uint8 c; c < 19; ++c) {
            string memory d = vm.parseJsonString(keys, string.concat(".rows[", vm.toString(c), "].digest"));
            digests[c] = vm.toLowercase(vm.replace(d, "0x", ""));
        }
        Vm.DirEntry[] memory files = vm.readDir("./src", 8);
        uint256 read;
        for (uint256 i; i < files.length; ++i) {
            if (files[i].isDir) continue;
            string memory body = vm.toLowercase(vm.readFile(files[i].path));
            ++read;
            for (uint8 c; c < 19; ++c) {
                assertEq(vm.indexOf(body, digests[c]), type(uint256).max, files[i].path);
            }
        }
        assertGt(read, 100, "the scan read src/");
    }
}
