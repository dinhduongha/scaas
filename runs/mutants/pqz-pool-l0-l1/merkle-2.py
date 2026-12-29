# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 2 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-2):
op 13 OP_POOL_MERKLE_HASH in pqz-ffi, APPEND and PATH, its refusals. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads
this directory."""

from _common import T18

MK = "pqz-core/ffi/src/merkle.rs"
TM = T18.replace("--test pool_vectors", "--test pool_merkle")
APPEND_BIT = "            if (idx >> i) & 1 == 1 {\n                cur = compress_opt(m, &digest(next), &cur);"
PATH_BIT = "            cur = if (idx >> i) & 1 == 1 {"

MUTANTS = [
    # a wrong index bit, one per mode
    (
        "m-merkle-append-bit",
        [(MK, APPEND_BIT, APPEND_BIT.replace("(idx >> i)", "(idx >> (i ^ 1))"))],
        TM + " append_matches_reference_tree",
        "append_matches_reference_tree",
    ),
    (
        "m-merkle-path-bit",
        [(MK, PATH_BIT, PATH_BIT.replace("(idx >> i)", "(idx >> (i ^ 1))"))],
        TM + " path_matches_root_of",
        "path_matches_root_of",
    ),
    # the matrix swapped
    (
        "m-merkle-matrix-swapped",
        [
            (
                MK,
                "        0 => PoolMatrix::Mds,\n        1 => PoolMatrix::P2,",
                "        0 => PoolMatrix::P2,\n        1 => PoolMatrix::Mds,",
            )
        ],
        TM + " append_matches_reference_tree",
        "append_matches_reference_tree",
    ),
    # APPEND's node taken at the second zero bit
    (
        "m-merkle-append-other-zero-bit",
        [
            (
                MK,
                "        let (mut next, mut node) = (1, None);",
                "        let (mut next, mut node, mut seen) = (1, None, false);",
            ),
            (
                MK,
                "                node.get_or_insert(cur);",
                "                if seen {\n                    node.get_or_insert(cur);\n                }\n"
                "                seen = true;",
            ),
        ],
        TM + " append_matches_reference_tree",
        "the node to store",
    ),
    # PATH's left and right swapped at one level (level 8)
    (
        "m-merkle-path-swap-one-level",
        [(MK, PATH_BIT, "            cur = if ((idx >> i) & 1 == 1) != (i == 7) {")],
        TM + " path_matches_root_of",
        "path_matches_root_of",
    ),
    # a path node written one slot off: cur before each level's step (the leaf first, the root never)
    (
        "m-merkle-path-node-level",
        [
            (MK, "            let s = digest(1 + i);\n", "            let s = digest(1 + i);\n            put(&mut out, &cur);\n"),
            (MK, "            };\n            put(&mut out, &cur);\n        }", "            };\n        }"),
        ],
        TM + " path_matches_root_of",
        ": level 1",
    ),
    # the canonical check on the leaf only
    (
        "m-merkle-canon-leaf-only",
        [
            (
                MK,
                "        .map(|w| (w < Q).then_some(Fq(w)))",
                "        .enumerate()\n        .map(|(k, w)| (k >= 8 || w < Q).then_some(Fq(w)))",
            )
        ],
        TM + " refuses_noncanonical_each_position",
        "node lane",
    ),
    # a longer input accepted (the length a prefix bound)
    (
        "m-merkle-len-prefix-only",
        [(MK, "    if input.len() != HEADER + 64 + 64 * nodes {", "    if input.len() < HEADER + 64 + 64 * nodes {")],
        TM + " refuses_wrong_length",
        "one byte long",
    ),
    # each digest checked as its level is hashed (a refusal after some hashing)
    (
        "m-merkle-canon-while-hashing",
        [
            (MK, "        .map(|w| (w < Q).then_some(Fq(w)))", "        .map(|w| Some(Fq(w)))"),
            (
                MK,
                "    let mut cur = digest(0);\n",
                "    let mut cur = digest(0);\n    if cur.iter().any(|w| w.0 >= Q) {\n        return None;\n    }\n",
            ),
            (
                MK,
                "                cur = compress_opt(m, &digest(next), &cur);",
                "                let d = digest(next);\n                if d.iter().any(|w| w.0 >= Q) {\n"
                "                    return None;\n                }\n                cur = compress_opt(m, &d, &cur);",
            ),
            (
                MK,
                "            let s = digest(1 + i);\n",
                "            let s = digest(1 + i);\n            if s.iter().any(|w| w.0 >= Q) {\n"
                "                return None;\n            }\n",
            ),
        ],
        TM + " refusal_hashes_nothing",
        "refusal_hashes_nothing",
    ),
]
