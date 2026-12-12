# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the final L0 + L1 code review's fixes (Codex areas A-F, 2026-12-12), one group per finding; run with
POOL_TASK=final runs/2026-12-02-pqz-pool-l0-l1-mutants.py run [name...]."""

from _common import LIG

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
# F-1 at the set whose q is smallest
F1 = LIG.replace("set-n2304-kmax4096", "set-n2048-kmax1024") + " --test pool_fixture"

MUTANTS = [
    # F-1: the spent value compared whole with q again
    (
        "fr-f1-spent-v-below-q",
        [
            (REL, "                v: _,\n                beta,\n                label,", "                v,\n                beta,\n                label,"),
            (REL, "                | ge(*beta)\n                | d8(label)", "                | us(&[*v, *beta])\n                | d8(label)"),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: the change
    (
        "fr-f1-change-below-q",
        [
            (REL, "                change_v: _,", "                change_v,"),
            (REL, "                | ge(*beta)\n                | d8(label)", "                | us(&[*change_v, *beta])\n                | d8(label)"),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: step A's w
    (
        "fr-f1-step-a-w-below-q",
        [(REL, "map_or(0, |(_, d)| d8(d))\n                | out(o)", "map_or(0, |(c, d)| ge(*c) | d8(d))\n                | out(o)")],
        F1,
        "the prover says witness",
    ),
    # F-1: the ragequit's v (read by the public form only)
    (
        "fr-f1-ragequit-v-below-q",
        [
            (REL, "            v: _,\n            beta,\n            rho,", "            v,\n            beta,\n            rho,"),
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
]
