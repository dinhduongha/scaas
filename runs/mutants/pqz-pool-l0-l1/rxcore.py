# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's core mutants: cx C-1, cx R-2, cx R-3, cx L-5, Fable R-1 / C-5
(runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import LIG, T18

CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
TR = "pqz-core/pqzh/ligero/src/transcript.rs"
SELF = "pqz-core/ffi/src/selftest.rs"
FFI = T18.replace(" --test pool_vectors", "")
# the gate's cth check over RAGEQUIT-PUB (mask bit 17) at the design set; memcheck's report lines printed
CT = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} pqz-core/pqzh/ligero/runs/ct.sh mut-rx 131072 1"
    " n2304-kmax4096; rc=$?; grep -m3 -h 'depends on uninitialised\\|Use of uninitialised'"
    " pqz-core/pqzh/ligero/runs/ct-mut-rx.txt; rm -f pqz-core/pqzh/ligero/runs/ct-mut-rx.txt; exit $rc"
)

MUTANTS = [
    (
        # cx C-1: a comparison leaves at its failure again (a branch on the secret witness)
        "rx-c1-early-exit",
        [
            (
                CS,
                "                bad |= ne(self.vals[x][c] * self.vals[y][c], self.vals[z][c]);",
                "                if ne(self.vals[x][c] * self.vals[y][c], self.vals[z][c]) != 0 {\n"
                '                    return Err("triple".into());\n'
                "                }",
            )
        ],
        CT,
        "depends on uninitialised",
    ),
    (
        # cx R-2: the streamed seed's length word in another byte order
        "rx-r2-len-le",
        [
            (
                TR,
                "&(stmt.len() as u32).to_be_bytes(),",
                "&(stmt.len() as u32).to_le_bytes(),",
            )
        ],
        LIG + " --test circuit_generic pool_seed_pinned",
        "pool_seed_pinned",
    ),
    (
        # cx R-3: op 15's panic not caught (the pool self-test, op 13 before the owner's numbering of 2026-12-08)
        "rx-r3-no-catch",
        [(SELF, "    match std::panic::catch_unwind(pool_report) {", "    match Ok::<_, ()>(pool_report()) {")],
        FFI + " --test pool_fault",
        "op15_panic_is_a_node_fault",
    ),
    (
        # cx L-5: the cache not read again under the lock (every waiter computes)
        "rx-l5-no-reread",
        [
            (
                SELF,
                "    let _g = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());\n"
                "    if let Some(d) = POOL_CACHE.get() {\n        return Ok(*d);\n    }\n",
                "    let _g = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());\n",
            )
        ],
        FFI + " --test pool_once",
        "pool_digest_computed_once",
    ),
    (
        # Fable R-1 / C-5: the witness words not checked
        "rx-r1-no-word-check",
        [
            (
                REL,
                "    if crate::ct::verdict(not_below_q(w) != 0) {",
                "    if false && crate::ct::verdict(not_below_q(w) != 0) {",
            )
        ],
        LIG + " --test pool_fixture witness_word_not_below_q_refused",
        "witness_word_not_below_q_refused",
    ),
]
