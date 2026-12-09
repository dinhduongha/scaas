# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZH verifier's values-free constants pass (P1b) and interleaved chains (P2), owner 2026-12-09
(docs/research/2026-12-09-pqzh-p2-verify-profile.md). P1b's mutants are killed by pqzh-ligero's
pool::rel::pass_tests (the pass against the generic builder's pass and the full build, over the n2304-kmax4096 pool
vectors and fuzzed statements); P2's by fq::tests::interleaved_chains_equal_one_chain; the pass path taken by a
builder that carries the witness by pqzh-ligero's tests/pool_cs.rs perm_of_constants_keeps_values (two earlier runs
gave it to pqz-ffi's tests/pool_circuit_cache.rs and to tests/pool_gadgets.rs, where it survived: no relation or gadget
permutes only constants in a build that carries the witness, and the cache's factored build has no witness; the test
was added for it). p1b-partial-round-mix is equivalent: after the first full round every constant is
zero, so in the partial rounds `t + mu_i k_i` is zero whatever `mu_i` is (research note section 6); the pass keeps the
generic path's arithmetic, correct for any round schedule."""

CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
FQ = "pqz-core/pqzh/ligero/src/fq.rs"


def lib(filt):
    return (
        "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path"
        " pqz-core/pqzh/ligero/Cargo.toml --release --offline -j2 --lib --features set-n2304-kmax4096 -- " + filt
    )


P1B, P2 = lib("pool::rel::pass_tests"), lib("fq::tests::interleaved_chains_equal_one_chain")
PERMK = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096,test-hooks --test pool_cs perm_of_constants_keeps_values"
)
GEN = "the values-free pass differs from the generic builder's"

MUTANTS = [
    # a right-hand side: the S-box constraint's constant off by one
    (
        "p1b-rhs",
        [(CS, "        self.lin.push((vec![], k));", "        self.lin.push((vec![], k + Fq::ONE));")],
        P1B,
        GEN,
    ),
    # a full round's round constant dropped
    (
        "p1b-full-round-constant",
        [(CS, "                self.cube_pass(k[i] + Fq(c.rc_full[r][i]));", "                self.cube_pass(k[i]);")],
        P1B,
        GEN,
    ),
    # a partial round's round constant dropped
    (
        "p1b-partial-round-constant",
        [(CS, "                    self.cube_pass(k[0] + Fq(rc));", "                    self.cube_pass(k[0]);")],
        P1B,
        GEN,
    ),
    # a partial-round step: one partial round left out
    (
        "p1b-partial-round-skipped",
        [
            (
                CS,
                "                for &rc in c.rc_part {\n                    self.cube_pass",
                "                for &rc in c.rc_part.iter().skip(1) {\n                    self.cube_pass",
            )
        ],
        P1B,
        GEN,
    ),
    # a partial-round step: the mix without mu (equivalent: every constant is zero in the partial rounds)
    (
        "p1b-partial-round-mix",
        [(CS, "                        k[i] = t + Fq(c.mu[i]) * k[i];", "                        k[i] = t + k[i];")],
        P1B,
        GEN,
    ),
    # the partial rounds one full round late
    (
        "p1b-partial-rounds-late",
        [
            (
                CS,
                "            if r == c.rf / 2 {\n                for &rc in c.rc_part {\n                    self.cube_pass",
                "            if r == c.rf / 2 + 1 {\n                for &rc in c.rc_part {\n                    self.cube_pass",
            )
        ],
        P1B,
        GEN,
    ),
    # the first linear layer transposed
    (
        "p1b-first-layer",
        [
            (
                CS,
                "(0..16).fold(Fq::ZERO, |a, j| a + Fq(c.me[i][j]) * s[j].k)",
                "(0..16).fold(Fq::ZERO, |a, j| a + Fq(c.me[j][i]) * s[j].k)",
            )
        ],
        P1B,
        GEN,
    ),
    # a full round's output constants kept (not the S-box outputs' zero)
    (
        "p1b-round-output",
        [
            (
                CS,
                "            k = [Fq::ZERO; 16];\n        }\n        std::array::from_fn(|i| V {",
                "        }\n        std::array::from_fn(|i| V {",
            )
        ],
        P1B,
        GEN,
    ),
    # an S-box in the wrong column group
    (
        "p1b-sbox-group",
        [(CS, "        self.col(G::Cube);\n        self.lin.push", "        self.col(G::Mul);\n        self.lin.push")],
        P1B,
        GEN,
    ),
    # the dispatch inverted: the builds that carry the witness take the pass's path
    (
        "p1b-dispatch",
        [
            (
                CS,
                "        if X::PASS && s.iter().all(|x| x.t.is_empty()) && !generic_perm() {",
                "        if !X::PASS && s.iter().all(|x| x.t.is_empty()) && !generic_perm() {",
            )
        ],
        PERMK,
        "constants, ",
    ),
    # P2: lanes 2 and 3 of the inverse products swapped
    (
        "p2-lanes",
        [
            (
                FQ,
                "        t * a01 * acc[3],\n        t * a01 * acc[2],",
                "        t * a01 * acc[2],\n        t * a01 * acc[3],",
            )
        ],
        P2,
        "inverses",
    ),
    # P2: a lane's prefix product from the next lane
    ("p2-prefix-lane", [(FQ, "        pre.push(acc[i & 3]);", "        pre.push(acc[(i + 1) & 3]);")], P2, "inverses"),
    # P2: the power step x^4 taken as x^3
    ("p2-power-step", [(FQ, "    let x4 = x2 * x2;", "    let x4 = x2 * x;")], P2, "powers"),
    # P2: the fourth seed power x^4 instead of x^3
    ("p2-power-seed", [(FQ, "[Fq::ONE, x, x2, x2 * x]", "[Fq::ONE, x, x2, x2 * x2]")], P2, "powers"),
]
