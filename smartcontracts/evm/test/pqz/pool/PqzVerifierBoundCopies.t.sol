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
