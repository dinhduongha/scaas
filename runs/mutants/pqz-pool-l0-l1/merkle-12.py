# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 12 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-12): the
EVM-side bounds harness pqz-core/nethermind/pool-evm-bounds/ (its forge tests at the design set, on the inputs
`bounds.py rows n2304-kmax4096` wrote into its git-ignored target/) and pool_ceilings.py's reading of the bounds.
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

TREE = "pqz-core/nethermind/pool-evm-bounds/src/BoundsTree.sol"
PC = "pqz-core/nethermind/pool_ceilings.py"


def forge(test):
    return (
        "cd pqz-core/nethermind/pool-evm-bounds && PATH=$HOME/.foundry/bin:$PATH BOUNDS_SET=n2304-kmax4096"
        f" CAPPED_MEM=3G ${{CAPPED:-../../../scripts/capped}} forge test --match-test {test}"
    )


MUTANTS = [
    # the codec's `< q` check dropped (a cheaper codec)
    (
        "eb-merkle-codec-no-canonical",
        [(TREE, "                bad := or(bad, iszero(lt(c, qq)))\n", "")],
        forge("test_codec_roundtrip"),
        "did not revert as expected] test_codec_roundtrip",
    ),
    # the APPEND's leaf not stored
    (
        "eb-merkle-append-skips-leaf",
        [(TREE, "        leaves[idx] = D(leaf.w0, leaf.w1);\n", "")],
        forge("test_append_storage_equals_reference"),
        "the leaf stored",
    ),
    # the APPEND's counter not advanced
    (
        "eb-merkle-append-skips-counter",
        [(TREE, "        t.next = idx + 1;\n", "")],
        forge("test_append_storage_equals_reference"),
        "nextIndex",
    ),
    # a bound counted twice in E
    (
        "eb-merkle-bound-twice",
        [
            (
                PC,
                '        out.append({"item": f"{m} EVM side", "gas": bounds.get(EVM_SIDE[m])})\n',
                '        out.append({"item": f"{m} EVM side", "gas": bounds.get(EVM_SIDE[m])})\n'
                '        out.append({"item": f"{m} EVM side", "gas": bounds.get(EVM_SIDE[m])})\n',
            )
        ],
        "python3 -I pqz-core/nethermind/test_pool_ceilings.py PoolCeilings.test_evm_bounds_are_inputs",
        "each tree write's bound, once",
    ),
]
