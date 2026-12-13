# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 6 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import POOL, T6

MUTANTS = [
    ("dec-word-le-q", [(POOL, "            if *o >= crate::Q {", "            if *o > crate::Q {")], T6, "refuses_field_word_q"),
    ("dec-skip-token-pad", [(POOL, "    if tw[..12] != [0; 12] {", "    if false {")], T6, "refuses_token_leading_byte"),
    (
        "dec-idx-64",
        [(POOL, "u32::try_from(r.be8()).map_err(|_| Reject::Index)?", "r.be8() as u32")],
        T6,
        "refuses_idx_2_pow_32",
    ),
]
