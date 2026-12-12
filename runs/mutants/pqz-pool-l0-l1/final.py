# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the final L0 + L1 code review's fixes (Codex areas A-F, 2026-12-12), one group per finding; run with
POOL_TASK=final runs/2026-12-02-pqz-pool-l0-l1-mutants.py run [name...]."""

from _common import LIG

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
# F-1 at the set whose q is smallest
F1 = LIG.replace("set-n2304-kmax4096", "set-n2048-kmax1024") + " --test pool_fixture"

BT = "pqz-core/nethermind/pool-evm-bounds/test/Bounds.t.sol"
HC = "pqz-core/nethermind/pool-evm-bounds/src/HashCost.sol"
PC = "pqz-core/nethermind/pool_ceilings.py"


def forge(test):
    """the bounds harness at the design set, on the inputs `bounds.py rows n2304-kmax4096` wrote into its target/"""
    return (
        "cd pqz-core/nethermind/pool-evm-bounds && PATH=$HOME/.foundry/bin:$PATH BOUNDS_SET=n2304-kmax4096"
        f" CAPPED_MEM=3G ${{CAPPED:-../../../scripts/capped}} forge test --match-test {test}"
    )


def ceilings(test):
    return f"python3 -I pqz-core/nethermind/test_pool_ceilings.py PoolCeilings.{test}"


MUTANTS = [
    # F-1: the spent value compared whole with q again
    (
        "fr-f1-spent-v-below-q",
        [
            (
                REL,
                "                v: _,\n                beta,\n                label,",
                "                v,\n                beta,\n                label,",
            ),
            (
                REL,
                "                | ge(*beta)\n                | d8(label)",
                "                | us(&[*v, *beta])\n                | d8(label)",
            ),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: the change
    (
        "fr-f1-change-below-q",
        [
            (REL, "                change_v: _,", "                change_v,"),
            (
                REL,
                "                | ge(*beta)\n                | d8(label)",
                "                | us(&[*change_v, *beta])\n                | d8(label)",
            ),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: step A's w
    (
        "fr-f1-step-a-w-below-q",
        [
            (
                REL,
                "map_or(0, |(_, d)| d8(d))\n                | out(o)",
                "map_or(0, |(c, d)| ge(*c) | d8(d))\n                | out(o)",
            )
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: the ragequit's v (read by the public form only)
    (
        "fr-f1-ragequit-v-below-q",
        [
            (
                REL,
                "            v: _,\n            beta,\n            rho,",
                "            v,\n            beta,\n            rho,",
            ),
            (REL, "            ge(*beta) | d8(rho)", "            us(&[*v, *beta]) | d8(rho)"),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1's negative side: beta no longer checked (near 2^64 it overflows Fq)
    (
        "fr-f1-beta-unchecked",
        [(REL, "            ge(*beta) | d8(rho)", "            d8(rho) | (*beta & 0)")],
        F1,
        "witness_word_not_below_q_refused",
    ),
    # C-3: the be8 handling deducted again
    (
        "fr-c3-codec-net-again",
        [
            (
                BT,
                "            Fig memory f = Fig(\n                gp,",
                "            Fig memory f = Fig(\n                gp - gb,",
            )
        ],
        forge("test_codec_bound_is_gross"),
        "one v leg: the whole codec",
    ),
    # C-2: the capacity left out (another hash, the same gas)
    (
        "fr-c2-hash-no-capacity",
        [(HC, "            s[8 + i] = cap[i];\n", "")],
        forge("test_hash_equals_vectors"),
        "mds h5",
    ),
    # C-2: the label's hash missing from a ragequit's execution
    (
        "fr-c2-ragequit-no-label",
        [(PC, '    ("RAGEQUIT-PUB", "basic"): (LABEL,),\n', "")],
        ceilings("test_solidity_hashes_in_execution"),
        "RAGEQUIT-PUB",
    ),
    # C-2: the association leaf's hash missing from step 2
    (
        "fr-c2-no-assoc-leaf",
        [(PC, "(LABEL, ASSOC_LEAF)", "(LABEL,)")],
        ceilings("test_solidity_hashes_in_execution"),
        "assoc-step-2",
    ),
    # C-4: the prices not checked
    (
        "fr-c4-price-unchecked",
        [(PC, '(("bound", bounds), ("price", prices))', '(("bound", bounds),)')],
        ceilings("test_invalid_prices_refused"),
        "InputError not raised",
    ),
    # E-1: a variant given twice
    (
        "fr-e1-duplicate-variant",
        [(PC, "            if k in out:\n                raise", "            if False:\n                raise")],
        ceilings("test_variant_sets_unique_and_equal"),
        "AssertionError",
    ),
    # E-1: a statement variant without its proof length
    (
        "fr-e1-missing-length",
        [(PC, "            if k not in ml:\n                raise", "            if False:\n                raise")],
        ceilings("test_variant_sets_unique_and_equal"),
        "AssertionError",
    ),
]
