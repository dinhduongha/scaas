# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 4 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-4):
op 13's fixture-independent rows, <set>/merkle-op.json: the generator's stage `merkle` (killed by the tests over its
fresh output, never by a stale-file message) and the independent Python check. runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory."""

from _common import T18, VBIN

KAT = "smartcontracts/vectors/pqz/pqz_kat.py"
TKAT = "python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool n2304-kmax4096"
RECOMPUTE = (
    '        inp, out = bytes.fromhex(r["input"][2:]), bytes.fromhex(r["output"][2:])\n        want = merkle_op(inp)\n'
)
NEGS = '        for (k, v) in negs {\n            x.row(\n                "refusal",'
APPEND = "        let append = if next < 1 << 32 {\n"
STORED = "        self.scenarios.push(obj(&stored));\n"
SAMPLE = "    s.sort_unstable();\n    s\n}\n"
SIB = "        let sib = tree.path(i);\n"

MUTANTS = [
    # the Python check passes over PATH rows
    (
        "v-merkle-kat-skips-path",
        [(KAT, RECOMPUTE, RECOMPUTE.replace("        want =", "        if inp[2] == 1:\n            return inp, out\n        want ="))],
        TKAT,
        "rows of mode 1",
    ),
    # the stage writes no negatives
    (
        "v-merkle-stage-drops-neg",
        [(VBIN, NEGS, NEGS.replace("in negs {", "in negs.into_iter().take(0) {"))],
        T18 + " merkle_op_coverage",
        "no row of class refusal",
    ),
    # the frontier-repair scenario at a middle h written without its following APPEND
    (
        "v-merkle-scenario-no-append",
        [(VBIN, APPEND, APPEND.replace("1 << 32 {", '1 << 32 && !sc.ends_with("-h16") {'))],
        T18 + " merkle_op_coverage",
        "frontier-exclusion-h16: ends before call 2",
    ),
    # a stored-node deposit scenario given a frontier repair
    (
        "v-merkle-stored-node-repair",
        [
            (
                VBIN,
                STORED,
                '        if kind == "stored-deposits" {\n'
                '            stored.push(("repairH", "[0]".into()));\n'
                '            stored.push(("repairNode", "[\\"none\\"]".into()));\n'
                "        }\n" + STORED,
            )
        ],
        T18 + " merkle_op_coverage",
        "a stored-node scenario with a frontier repair",
    ),
    # one sampled index written twice
    (
        "v-merkle-sample-duplicate",
        [(VBIN, SAMPLE, SAMPLE.replace("    s\n}", "    s[1] = s[0];\n    s\n}"))],
        T18 + " path_sample_is_the_ruled_one",
        "a sampled index twice",
    ),
    # one sampled path (index 0) taken from the 999-leaf tree; the indices, the 1,000th APPEND and the other paths
    # unchanged, the 1,000th leaf a seeded digest (not 0^8), so its insert moves the root; the generation succeeds
    (
        "v-merkle-sample-earlier-tree",
        [
            (
                VBIN,
                SIB,
                "        let sib = if i == 0 {\n"
                "            let mut t = Tree::new(m);\n"
                "            for k in 0..SEQ - 1 {\n"
                "                t.insert(tree.leaf(k)).unwrap();\n"
                "            }\n"
                "            t.path(0)\n"
                "        } else {\n"
                "            tree.path(i)\n"
                "        };\n",
            )
        ],
        T18 + " path_sample_is_the_ruled_one",
        "not the 1,000-leaf tree's root",
    ),
]
