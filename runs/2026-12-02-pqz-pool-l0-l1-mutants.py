# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L0 / L1 plan's mutants (docs/superpowers/plans/2026-12-02-pqz-anonymity-l0-l1.md, Global Constraints):
one list per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: deadline, restore, a
dirty target refused); each mutant names the test that must kill it (`expect`: that test's failure text), so `killed
elsewhere` counts as a survivor. Record: runs/2026-12-02-pqz-pool-<n>-mutants.txt.
  POOL_TASK=<n> python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

GEN = "pqz-core/params/sets/gen_pool_hash.py"
T1 = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py"
HASH = "pqz-core/pqzh/ligero/src/pool/hash.rs"
# R-ligero at the design set
LIG = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096,test-hooks"
)
T2 = LIG + " --test pool_hash"
SOL = "smartcontracts/evm/src/pqz/pool/PqzPoolPermMds.sol"
LANES = "smartcontracts/evm/script/pqz/lanes.sh"
GS = "pqz-core/params/sets/gen_set.py"
T4 = "python3 -I pqz-core/params/sets/gen_set.py --all --check"
POOL = "pqz-core/stmt/src/pool.rs"
# R-stmt at the design set
T5 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 pool::"
)

# Task 6: the canonical decoder (R-stmt at the design set)
T6 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 --test pool_decode"
)
# Task R0: the set generator's pool controls (controller call 28)
TR0 = "python3 -I pqz-core/params/sets/test_gen_set.py 'pool:'"

TASKS = {
    "6": [
        ("dec-word-le-q", [(POOL, "            if *o >= crate::Q {", "            if *o > crate::Q {")], T6, "refuses_field_word_q"),
        ("dec-skip-token-pad", [(POOL, "    if tw[..12] != [0; 12] {", "    if false {")], T6, "refuses_token_leading_byte"),
        (
            "dec-idx-64",
            [(POOL, "u32::try_from(r.be8()).map_err(|_| Reject::Index)?", "r.be8() as u32")],
            T6,
            "refuses_idx_2_pow_32",
        ),
    ],
    "R0": [
        (
            "gs-skip-pool-check-on-check",
            [(GS, "    if check and not pool_check():", "    if False and not pool_check():")],
            TR0,
            "BAD  pool: a hash output edited: gen_set.py --all --check refuses",
        ),
        (
            "gs-skip-pool-check-on-write",
            [
                (
                    GS,
                    "    if not check and pool_rows and not pool_check():",
                    "    if False and pool_rows and not pool_check():",
                )
            ],
            TR0,
            "BAD  pool: a hash output edited and a pool row absent from id-digests.json: the write refuses",
        ),
        (
            "gs-pool-check-every-write",
            [
                (
                    GS,
                    "    if not check and pool_rows and not pool_check():",
                    "    if not check and not pool_check():",
                )
            ],
            TR0,
            "BAD  pool: a write that touches no pool row runs no hash check",
        ),
        (
            "gs-pool-check-all-sets",
            [
                (
                    GS,
                    '        if all(gen_pool_hash.main(["--check", "--set", s]) == 0 for s in names):',
                    '        if gen_pool_hash.main(["--check"]) == 0:',
                )
            ],
            TR0,
            "BAD  pool: a single-set --check covers no set it was not asked for",
        ),
    ],
    "1": [
        (
            "gen-rc-index",
            [
                (
                    GEN,
                    '    o.append("    " + row(c["RC_FULL"][k]) + ",\\n")',
                    '    o.append("    " + row(c["RC_FULL"][(k + 1) % c["RF"]]) + ",\\n")',
                )
            ],
            T1,
            "FAIL: test_rows_cross_checked",
        ),
        (
            "gen-skip-irreducible",
            [
                (
                    GEN,
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if True:",
                ),
                (
                    GEN,
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if True:",
                ),
            ],
            T1,
            "FAIL: test_design_set_rounds",
        ),
    ],
    "2": [
        (
            "hash-capacity-len",
            [(HASH, "        1 => Fq(len as u64),", "        1 => Fq(0),")],
            T2,
            "rows_match_mds",
        ),
        (
            "hash-tcompress-shift-x",
            [
                (
                    HASH,
                    "    compress(m, x, &std::array::from_fn(|i| y[i] + kappa[i]))",
                    "    compress(m, &std::array::from_fn(|i| x[i] + kappa[i]), y)",
                )
            ],
            T2,
            "nf_lineage_shift",
        ),
        (
            "hash-tree-full",
            [(HASH, "        let fits = self.next < 1u64 << DEPTH;", "        let fits = self.next <= 1u64 << DEPTH;")],
            T2,
            "tree_full_at_2_pow_32",
        ),
    ],
    "3": [
        (
            "sol-perm-sbox",
            [
                (
                    SOL,
                    "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), mod(mul(mul(x, x), x), q)) }",
                    "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), addmod(mul(mul(x, x), x), 1, q)) }",
                )
            ],
            # the mutants lane takes the work tree's src/pqz/pool/ copy (the default set's)
            'sh smartcontracts/evm/script/pqz/at-set.sh mutants "$PWD/scripts/capped" forge test --match-path "test/pqz/pool/*"',
            "test_permutationRows_mds",
        ),
        (
            # the install dropped: no exclude, no copy, so the lane keeps the work tree's default-set library
            "lanes-no-install",
            [
                (LANES, "    XP=--exclude=/src/pqz/pool/PqzPoolPerm*.sol\n", "    XP=\n"),
                (
                    LANES,
                    '            cp "$L/pqz-core/params/sets/$S/$f" "$LE/src/pqz/pool/$f"\n',
                    "            true\n",
                ),
            ],
            'sh smartcontracts/evm/script/pqz/at-set.sh n2560-kmax16384 test --match-path "test/pqz/pool/*"',
            "test_permutationRows_mds",
        ),
    ],
    "4": [
        (
            "gen-digest-skip-hash",
            [
                (
                    GS,
                    "    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()",
                    '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()',
                )
            ],
            T4,
            "pool_digest_row_moves",
        ),
        (
            "gen-label-matrix",
            [
                (
                    GS,
                    "-n{p['n']}k{p['k']}t{p['t']}-{m}-keccak256-zk-proven/v1\"",
                    "-n{p['n']}k{p['k']}t{p['t']}-mds-keccak256-zk-proven/v1\"",
                )
            ],
            T4,
            "pool_ids_are_labels_keccak",
        ),
    ],
    "5": [
        (
            "stmt-c1-ragequit",
            [
                (
                    POOL,
                    "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8,",
                    "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8 + memo,",
                )
            ],
            T5,
            "shared_lengths",
        ),
        (
            "stmt-letter-not-varying",
            [
                (
                    POOL,
                    "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u && v.u)",
                    "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u)",
                )
            ],
            T5,
            "thirty_one_tags",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-pqz-pool")
