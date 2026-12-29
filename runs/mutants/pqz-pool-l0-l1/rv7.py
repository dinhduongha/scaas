# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv7 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import HASH

C = (
    "CARGO_INCREMENTAL=0 ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml --release"
    " --offline --features set-n2304-kmax4096"
)
T_FULL = C + " --test pool_hash tree_full_at_2_pow_32"
T_HIST = C + " --lib tree_tests"

# L0 review group 7: a full tree never resumed from its frontier, a u64 count, no history when resumed (Codex C-6,
# R-11, R-12, E-8; Fable R-6)
MUTANTS = [
    (
        "rv7-full-resumes",
        [(HASH, "        if next >= 1u64 << DEPTH {", "        if next > 1u64 << DEPTH {")],
        T_FULL,
        "a full tree from the frontier",
    ),
    (
        "rv7-beyond-capacity",
        [(HASH, "        if next >= 1u64 << DEPTH {", "        if next == 1u64 << DEPTH {")],
        T_FULL,
        "beyond capacity",
    ),
    (
        "rv7-len-clamped",
        [(HASH, "    pub fn len(&self) -> u64 {\n        self.next\n", "    pub fn len(&self) -> u64 {\n        self.next.min(u64::from(u32::MAX))\n")],
        T_FULL,
        "a full tree counts 2^32 leaves",
    ),
    (
        "rv7-resumed-keeps-leaves",
        [(HASH, "        if self.history {\n            self.leaves.push(leaf);\n        }", "        self.leaves.push(leaf);")],
        T_HIST,
        "a resumed tree keeps no leaves",
    ),
]
