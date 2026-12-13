// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";

/// @notice zether-pool L2 Task 5 (ZAP-0005, ZAP-0006, ZAP-0024): `H_pool`, `poolId` and the label against L0's `derive.json`.
///         UNAUDITED.
contract ZetherPoolDeriveTest is Test {
    string derive;

    function setUp() public {
        derive = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/derive.json"));
    }

    function test_deriveEqualsVector() public view {
        for (uint256 i; i < 4; ++i) {
            string memory k = string.concat(".pools[", vm.toString(i), "]");
            bytes32 c = vm.parseJsonBytes32(derive, string.concat(k, ".chainUid"));
            address t = vm.parseJsonAddress(derive, string.concat(k, ".token"));
            assertEq(ZetherPoolLib._sinkKey(c, t), vm.parseJsonBytes(derive, string.concat(k, ".hPool")), "H_pool");
            assertEq(ZetherPoolLib._poolId(c, t), vm.parseJsonUint(derive, string.concat(k, ".poolId")), "poolId");
        }
        for (uint256 i; i < 6; ++i) {
            string memory k = string.concat(".labels[", vm.toString(i), "]");
            assertEq(
                ZetherPoolLib._label(
                    vm.parseJsonBytes32(derive, string.concat(k, ".chainUid")),
                    vm.parseJsonAddress(derive, string.concat(k, ".token")),
                    vm.parseJsonBytes32(derive, string.concat(k, ".depositor")),
                    uint8(vm.parseJsonUint(derive, string.concat(k, ".source"))),
                    uint64(vm.parseJsonUint(derive, string.concat(k, ".nonce")))
                ),
                vm.parseJsonBytes32(derive, string.concat(k, ".label")),
                "label"
            );
        }
    }

    /// ZAP-0006: 222 bits, so `index + 2^32·poolId < r` for every index below `2^32`.
    function test_poolIdBelow222Bits() public pure {
        for (uint256 i; i < 64; ++i) {
            uint256 p =
                ZetherPoolLib._poolId(keccak256(abi.encode(i)), address(uint160(uint256(keccak256(abi.encode(i, 1))))));
            assertLt(p, uint256(1) << 222, "222 bits");
            assertLt((uint256(1) << 32) - 1 + (p << 32), ZetherPoolTypes.R, "index + 2^32 poolId < r");
        }
    }

    /// ZAP-0024: each field changed alone gives another label, and every label is below `r`.
    function test_labelBindsEachField() public pure {
        (bytes32 c, address t, bytes32 d) = (bytes32(uint256(1)), address(2), bytes32(uint256(3)));
        bytes32 base = ZetherPoolLib._label(c, t, d, ZetherPoolTypes.SOURCE_HIDDEN, 4);
        assertLt(uint256(base), ZetherPoolTypes.R);
        assertNotEq(ZetherPoolLib._label(bytes32(uint256(9)), t, d, ZetherPoolTypes.SOURCE_HIDDEN, 4), base, "chainUid");
        assertNotEq(ZetherPoolLib._label(c, address(9), d, ZetherPoolTypes.SOURCE_HIDDEN, 4), base, "token");
        assertNotEq(
            ZetherPoolLib._label(c, t, bytes32(uint256(9)), ZetherPoolTypes.SOURCE_HIDDEN, 4), base, "depositor"
        );
        assertNotEq(ZetherPoolLib._label(c, t, d, ZetherPoolTypes.SOURCE_PUBLIC, 4), base, "source");
        assertNotEq(ZetherPoolLib._label(c, t, d, ZetherPoolTypes.SOURCE_HIDDEN, 5), base, "nonce");
    }

    function test_sinkKeyDstPinned() public pure {
        assertEq(ZetherPoolTypes.SINK_DST, bytes("SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"));
        assertEq(ZetherPoolTypes.PURPOSE_ZETHER_POOL, keccak256("scaas.ua.purpose.zether-pool.v1"));
        assertEq(ZetherPoolTypes.R, 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001);
    }
}
