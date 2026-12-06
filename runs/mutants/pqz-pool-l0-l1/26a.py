# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 26a (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
# the gate's cth check (runs/ct.sh, memcheck) over WITHDRAW (mask bit 13: its fixture A1 C1 L1, the CREATOR change) at
# the design set; the report lines are printed, so the kill names memcheck's report
T26A = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} pqz-core/pqzh/ligero/runs/ct.sh mut-26a 8192 1"
    " n2304-kmax4096; rc=$?; grep -m3 -h 'depends on uninitialised\\|Use of uninitialised'"
    " pqz-core/pqzh/ligero/runs/ct-mut-26a.txt; rm -f pqz-core/pqzh/ligero/runs/ct-mut-26a.txt; exit $rc"
)

# L1 Task 26a (CTR-PQZ-09, PQP-111's clarification): the prover's witness generation never branches on a secret
MUTANTS = [
    (
        "ct-pool-branch-on-beta",
        [
            (
                REL,
                "    let z = 1 ^ ((beta2.v.0 | beta2.v.0.wrapping_neg()) >> 63);",
                "    let z = if beta2.v.0 == 0 { core::hint::black_box(1u64) } else { core::hint::black_box(0u64) };",
            )
        ],
        T26A,
        "Conditional jump or move depends on uninitialised value",
    ),
]
