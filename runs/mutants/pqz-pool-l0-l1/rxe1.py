# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx E-1 and of cx R-4's framed input (runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory)."""

from _common import T18

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
SELF = "pqz-core/ffi/src/selftest.rs"
OOM = T18.replace("--test pool_vectors", "--test pool_oom")

MUTANTS = [
    (
        # cx E-1: the precheck back to the largest single request (4 MiB), below a build's peak live bytes
        "rx-e1-reserve-4mib",
        [(REL, "pub const BUILD_RESERVE: usize = 24 << 20;", "pub const BUILD_RESERVE: usize = 1 << 22;")],
        OOM + " pool_verifier_out_of_memory_is_a_fault",
        "pool_verifier_out_of_memory_is_a_fault",
    ),
    (
        # cx R-4: op 15 (op 13 before 2026-12-08)'s framed input reserved infallibly (an abort under a refusing allocator)
        "rx-r4-frame-infallible",
        [
            (
                SELF,
                "        let mut inp = Vec::new();\n        inp.try_reserve_exact(5 + stmt.len() + proof.len())\n"
                "            .map_err(|_| NodeFault)?;",
                "        let mut inp = Vec::with_capacity(5 + stmt.len() + proof.len());",
            )
        ],
        OOM + " pool_digest_fault_not_cached",
        "pool_digest_fault_not_cached",
    ),
]
