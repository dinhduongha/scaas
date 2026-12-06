# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv6 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import SELF

C = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    " --release --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
)
T_ID = C + " --test ffi pool_pairs_checked_by_id"
T_OOM = C + " --test pool_oom pool_digest_fault_not_cached"

# L0 review group 6: op 13 tests each matrix once, under its slot's id; a fault is NodeFault, only a success cached
# (Codex R-9, R-10, E-1)
MUTANTS = [
    (
        "rv6-report-skips-pair-check",
        [(SELF, "        if !pool_pair_ok(i, stmt) {\n            return Err(NodeFault);\n        }\n", "")],
        T_ID,
        "the MDS pair in both slots",
    ),
    (
        "rv6-pair-ignores-id",
        [(SELF, "        s.header.psid == *id\n            && matches!", "        matches!")],
        T_ID,
        "the MDS statement in the P2 slot",
    ),
    (
        "rv6-pair-ignores-c",
        [(SELF, "Some((PoolName::RagequitPub, f)) if !f.c)", "Some((PoolName::RagequitPub, _)))")],
        T_ID,
        "a C1 statement in the MDS slot",
    ),
    (
        "rv6-fault-panics",
        [(SELF, "    let d = pool_report()?.map_or(", '    let d = pool_report().expect("fixed").map_or(')],
        T_OOM,
        "a fault, not a panic",
    ),
    (
        "rv6-fault-cached-as-zero",
        [(SELF, "    let d = pool_report()?.map_or(", "    let d = pool_report().ok().flatten().map_or(")],
        T_OOM,
        "a fault, not a panic",
    ),
]
