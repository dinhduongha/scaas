// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";

/// @notice Every proof system id of the built set names one proof system: the four of PQZL (transfer, split, and the taxed
///         payment's two, specs 2026-12-22-pqz-taxed-payment PTX-0021), the pool's two and its taxed payout's two
///         (2026-12-22-pqz-pool-taxed-payment PPX-0011) are pairwise distinct. UNAUDITED.
contract PqzSetIdsTest is Test {
    function test_proofSystemIds_pairwiseDistinct() public pure {
        bytes32[8] memory id = [
            PqzSet.PQZL_ID,
            PqzSet.PQZL_SPLIT_ID,
            PqzSet.PQZL_TAX_ID,
            PqzSet.PQZL_TAX_SPLIT_ID,
            PqzSet.PQZH_POOL_ID_MDS,
            PqzSet.PQZH_POOL_ID_P2,
            PqzSet.PQZH_POOL_TAX_ID_MDS,
            PqzSet.PQZH_POOL_TAX_ID_P2
        ];
        uint256 n = PqzSet.HAS_POOL ? 8 : 4; // a set without a pool has zero pool ids
        for (uint256 i; i < 8; ++i) {
            assertEq(id[i] != 0, i < n, "zero exactly without a pool");
            for (uint256 j; j < i && i < n; ++j) {
                assertNotEq(id[i], id[j], "two proof systems under one id");
            }
        }
    }
}
