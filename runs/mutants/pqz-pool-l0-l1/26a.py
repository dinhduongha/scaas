# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 26a (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"


def ct(mask):
    """the gate's cth check (runs/ct.sh, memcheck) over the relations of `mask` at the design set; the report lines are
    printed, so the kill names memcheck's report"""
    return (
        f"CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${{CAPPED:-scripts/capped}} pqz-core/pqzh/ligero/runs/ct.sh mut-26a {mask} 1"
        " n2304-kmax4096; rc=$?; grep -m3 -h 'depends on uninitialised\\|Use of uninitialised'"
        " pqz-core/pqzh/ligero/runs/ct-mut-26a.txt; rm -f pqz-core/pqzh/ligero/runs/ct-mut-26a.txt; exit $rc"
    )


# WITHDRAW (mask bit 13: C0 and C1 over MDS and P2; C1 reaches the CREATOR change)
T26A = ct(8192)
# RAGEQUIT-PUB (mask bit 17: C0, the key-chain owner holding ask / nk, and C1, over MDS and P2; controller call 37)
T26A_RQ = ct(131072)

# L1 Task 26a (CTR-PQZ-09, PQP-111's clarification): the prover's witness generation never branches on a secret
MUTANTS = [
    (
        "ct-pool-branch-on-beta",
        [
            (
                CS,  # Fq::select_kept, which creator_change calls with β′
                "        let z = 1 ^ ((beta.0 | beta.0.wrapping_neg()) >> 63);",
                "        let z = if beta.0 == 0 { core::hint::black_box(1u64) } else { core::hint::black_box(0u64) };",
            )
        ],
        T26A,
        "Conditional jump or move depends on uninitialised value",
    ),
    # controller call 37: a C0-only path, the ragequit's key-chain owner, reads memory at an address set by the secret ask
    (
        "ct-pool-rq-owner-on-ask",
        [
            (
                REL,
                "            let (_, av, nkv) = key_chain(b, m, k);\n            (av, Some((k, nkv)))",
                "            let _ = core::hint::black_box(core::hint::black_box([0u8, 1])[(k.ask[0].0 & 1) as usize]);\n"
                "            let (_, av, nkv) = key_chain(b, m, k);\n            (av, Some((k, nkv)))",
            )
        ],
        T26A_RQ,
        "Use of uninitialised value",
    ),
]
