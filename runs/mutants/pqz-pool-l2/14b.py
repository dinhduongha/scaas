# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 14's `packed_no_unused_bit_assert` as a forge test (controller call T14-1, option (b')): a synthetic set whose
`N·PACK_BITS` is not a multiple of 8 (the default set's `N` 2,304 -> 2,302 in the lane's PqzSet.sol, restored after) must
make `test_packed_noUnusedBit` fail. `PACK_BITS` alone cannot: `16·PACK_BITS` is a multiple of 8 for any width, and so is
`N·PACK_BITS` while `N` is. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
N = "uint256 internal constant N = 2_304;"

MUTANTS = [
    (
        "packed-set-n-unused-bit",
        [(SET, N, N.replace("2_304", "2_302"))],
        forge("test/pqz/pool/PqzPoolWithdrawHidden.t.sol", "test_packed_noUnusedBit", "pqz/pool"),
        "test_packed_noUnusedBit",
    ),
]
