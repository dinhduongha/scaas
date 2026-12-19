# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 3 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import LANES, SOL

MUTANTS = [
    (
        "sol-perm-sbox",
        [
            (
                SOL,
                "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), mod(mul(mul(x, x), x), q)) }",
                "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), addmod(mul(mul(x, x), x), 1, q)) }",
            )
        ],
        # the mutants lane takes the work tree's src/pqz/pool/ copy (the default set's)
        'sh smartcontracts/evm/script/pqz/at-set.sh mutants "$PWD/scripts/capped" forge test --match-path "test/pqz/pool/*"',
        "test_permutationRows_mds",
    ),
    (
        # the install dropped: no exclude, no copy, so the lane keeps the work tree's default-set library
        "lanes-no-install",
        [
            (LANES, "    XP=--exclude=/src/pqz/pool/PqzPoolPerm*.sol\n", "    XP=\n"),
            (
                LANES,
                '            cp "$L/pqz-core/params/sets/$S/$f" "$LE/src/pqz/pool/$f"\n',
                "            true\n",
            ),
        ],
        'sh smartcontracts/evm/script/pqz/at-set.sh n2560-kmax16384 test --match-path "test/pqz/pool/*"',
        "test_permutationRows_mds",
    ),
]
