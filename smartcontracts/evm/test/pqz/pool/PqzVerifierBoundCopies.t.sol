// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {UARegistryRegLib} from "../../../src/ua/UARegistryRegLib.sol";
import {UAStore} from "../../../src/ua/UAStore.sol";

/// The Fable review's B-1 (CTR-PQZ-0028's Change of 2026-12-16 (2), "as the registry's own bound counts it"): the verifier
/// bound's copies of the registry's terms equal the registry's own, so a move of one (a kind added to `_sigBytes`, a term
/// re-measured) fails here instead of leaving the token admitting a verifier at the old figure. UNAUDITED.
contract PqzVerifierBoundCopiesTest is Test {
    function test_registryTerms_areTheRegistrys() public pure {
        assertEq(PqzCore.NATIVE_VERIFY_GAS, UAStore.SMART_KEY_1271_GAS, "NATIVE_VERIFY_GAS");
        assertEq(PqzCore.MSIG_MEMBER_GAS, UARegistryRegLib.MSIG_MEMBER_GAS, "MSIG_MEMBER_GAS");
        assertEq(PqzCore.MSIG_ACCEPTED_GAS, UARegistryRegLib.MSIG_ACCEPTED_GAS, "MSIG_ACCEPTED_GAS");
        assertEq(PqzCore.LINE_HOP_GAS, UARegistryRegLib.LINE_HOP_GAS, "LINE_HOP_GAS");
        assertEq(PqzCore.VO_READ_GAS, UARegistryRegLib.VO_READ_GAS, "VO_READ_GAS");
    }

    /// `_sigSize(k) = 192 + ceil(_sigBytes(k) / 32) * 32` for every kind id (CTR-UA-0016's count).
    function test_sigSize_isTheRegistrysTable() public pure {
        for (uint256 k; k <= type(uint16).max; ++k) {
            uint256 b = UARegistryRegLib._sigBytes(uint16(k));
            assertEq(PqzCore._sigSize(uint16(k)), 192 + (b + 31) / 32 * 32, vm.toString(k));
        }
    }
}

/// The Fable review's B-2: `PqzCore._sort` (heapsort) sorts as the insertion sort it replaced, kept here as the reference:
/// every n from 0 to 256 (seeded values, many ties), more seeds up to 32, and the descending worst at 256. UNAUDITED.
contract PqzVerifierSortTest is Test {
    function _insertion(uint256[] memory x) internal pure {
        for (uint256 i = 1; i < x.length; ++i) {
            for (uint256 j = i; j > 0 && x[j - 1] > x[j]; --j) {
                (x[j - 1], x[j]) = (x[j], x[j - 1]);
            }
        }
    }

    function _same(uint256[] memory a, string memory what) internal pure {
        uint256[] memory b = new uint256[](a.length);
        for (uint256 i; i < a.length; ++i) {
            b[i] = a[i];
        }
        PqzCore._sort(a);
        _insertion(b);
        for (uint256 i; i < a.length; ++i) {
            assertEq(a[i], b[i], what);
        }
    }

    function _seeded(uint256 n, uint256 seed, uint256 span) internal pure returns (uint256[] memory x) {
        x = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            x[i] = uint256(keccak256(abi.encode(seed, n, i))) % span;
        }
    }

    function test_sort_isTheInsertionSort() public pure {
        for (uint256 n; n <= 256; ++n) {
            _same(_seeded(n, 1, n / 4 + 2), string.concat("ties, n ", vm.toString(n)));
            if (n <= 32) {
                for (uint256 s = 2; s < 6; ++s) {
                    _same(_seeded(n, s, s == 5 ? type(uint256).max : n + 1), string.concat("n ", vm.toString(n)));
                }
            }
        }
        uint256[] memory w = new uint256[](256);
        for (uint256 i; i < 256; ++i) {
            w[i] = 256 - i;
        }
        _same(w, "descending, 256");
    }
}
