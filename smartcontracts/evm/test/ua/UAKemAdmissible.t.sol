// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";

/// `UAKinds.kemAdmissible` (CTR-UA-0079), the one function the registry's writes and PqChat's trees compile, against the
/// `admission` rows of vectors/pqchat/tree.json. The writes are `UAKemCheck.t.sol`'s. UNAUDITED.
contract UAKemAdmissibleTest is Test {
    using stdJson for string;

    function tree() internal view returns (string memory) {
        return vm.readFile("../vectors/pqchat/tree.json");
    }

    /// Spec §8 (C19, C32): every `admission` row, accepted and refused, as clientkeys' `kemAdmission`.
    function test_admissionRowsMatchVectors() public view {
        string memory tj = tree();
        for (uint256 i; i < 5; ++i) {
            string memory row = string.concat(".admission.accepted[", vm.toString(i), "]");
            assertTrue(
                UAKinds.kemAdmissible(tj.readBytes(string.concat(row, ".kemPk"))),
                tj.readString(string.concat(row, ".name"))
            );
        }
        for (uint256 i; i < 15; ++i) {
            string memory row = string.concat(".admission.refused[", vm.toString(i), "]");
            assertFalse(
                UAKinds.kemAdmissible(tj.readBytes(string.concat(row, ".kemPk"))),
                tj.readString(string.concat(row, ".name"))
            );
        }
    }

    /// FIPS 203 §7.2 on both 12-bit coefficients of a 3-byte group (the vector's refused row sets a first one): the base key
    /// with coefficient `k` set to 3,329 is refused and to 3,328 admitted, for the first and second of a group, first and last.
    function test_admissionEveryCoefficientOfAGroup() public view {
        bytes memory base = tree().readBytes(".admission.accepted[0].kemPk");
        uint256[4] memory ks = [uint256(0), 1, 1022, 1023];
        for (uint256 j; j < 4; ++j) {
            for (uint256 v = 3328; v <= 3329; ++v) {
                bytes memory pk = bytes.concat(base);
                uint256 o = 1 + 3 * (ks[j] / 2);
                if (ks[j] % 2 == 0) {
                    (pk[o], pk[o + 1]) = (bytes1(uint8(v & 0xff)), bytes1((uint8(pk[o + 1]) & 0xf0) | uint8(v >> 8)));
                } else {
                    (pk[o + 1], pk[o + 2]) =
                    (bytes1((uint8(pk[o + 1]) & 0x0f) | uint8((v & 15) << 4)), bytes1(uint8(v >> 4)));
                }
                assertEq(UAKinds.kemAdmissible(pk), v == 3328, string.concat("coefficient ", vm.toString(ks[j])));
            }
        }
    }
}
