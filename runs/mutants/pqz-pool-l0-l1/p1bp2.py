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
generic path's arithmetic, correct for any round schedule. It is retired from the list (code review G-1).
The code review's fixes (scratchpad adjudication, 2026-12-10) add: the pass's own circuit / combination and the `Val`
closures' bounds (pqzh-ligero's compile_fail doc tests on `Pass` and `Val`), the heap copy of the change's rho'
(tests/pool_wipe.rs), the differential's shared refusal and its cheat.json (pool::rel::pass_tests), and the cached path
in wasm32 (ffi/vectors/replay_wasm_cached.mjs on the on-demand module)."""

CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
FQ = "pqz-core/pqzh/ligero/src/fq.rs"
REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"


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
DOC = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 --doc pool::cs"
)
COMPILED = "Test compiled successfully, but it's marked `compile_fail`"
WIPE = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096,test-hooks --test pool_wipe"
)
# the on-demand wasm32 module (its own target under the ignored wasm/target) and the cached replay
WASMC = (
    "CAPPED_MEM=3G ${CAPPED:-scripts/capped} sh -c 'cd pqz-core/ffi/wasm && CARGO_TARGET_DIR=target/cached cargo build"
    " --release --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,cache-on-demand"
    " --target wasm32-unknown-unknown' && cd pqz-core/ffi"
    " && node vectors/replay_wasm_cached.mjs wasm/target/cached/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm"
)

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
    # p1b-partial-round-mix retired at the P1b + P2 code review (G-1): equivalent (the docstring), so a clean run
    # reported failure; it was `k[i] = t + Fq(c.mu[i]) * k[i];` -> `k[i] = t + k[i];` in perm_pass, a survivor in the
    # record at 3bf3b8d5e (runs/2026-12-02-pqz-pool-p1bp2-mutants.txt before this review)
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
    # review A-1 / C-2: a pass's own combination (without the cache) is back
    (
        "a1-pass-comb",
        [
            (
                CS,
                "impl Pass {\n    /// [`B::comb`] of a constants-only pass",
                "impl Pass {\n    pub fn comb(&self, rho: F4) -> Result<Comb, Oom> {\n        self.comb_in(None, rho, true)\n    }\n"
                "    /// [`B::comb`] of a constants-only pass",
            )
        ],
        DOC,
        COMPILED,
    ),
    # review A-2: map2's closure may borrow a local (no 'static), in the trait and both values
    (
        "a2-map2-not-static",
        [
            (CS, "    fn map2(self, o: Self, f: impl Fn(Fq, Fq) -> Fq + Copy + Sync + 'static) -> Self;",
             "    fn map2(self, o: Self, f: impl Fn(Fq, Fq) -> Fq + Copy + Sync) -> Self;"),
            (CS, "    fn map2(self, o: Fq, f: impl Fn(Fq, Fq) -> Fq + Copy + Sync + 'static) -> Fq {",
             "    fn map2(self, o: Fq, f: impl Fn(Fq, Fq) -> Fq + Copy + Sync) -> Fq {"),
            (CS, "    fn map2(self, _: NoVal, _: impl Fn(Fq, Fq) -> Fq + Copy + Sync + 'static) -> NoVal {",
             "    fn map2(self, _: NoVal, _: impl Fn(Fq, Fq) -> Fq + Copy + Sync) -> NoVal {"),
        ],
        DOC,
        COMPILED,
    ),
    # review A-2: derive's closure may hold a shared cell (no Copy, no Sync), in the trait and both values
    (
        "a2-derive-not-copy-sync",
        [
            (CS, "        xs: &[Self],\n        f: impl Fn(&[Fq]) -> [Fq; M] + Copy + Sync + 'static,",
             "        xs: &[Self],\n        f: impl Fn(&[Fq]) -> [Fq; M] + 'static,"),
            (CS, "        xs: &[Fq],\n        f: impl Fn(&[Fq]) -> [Fq; M] + Copy + Sync + 'static,",
             "        xs: &[Fq],\n        f: impl Fn(&[Fq]) -> [Fq; M] + 'static,"),
            (CS, "        _: impl Fn(&[Fq]) -> [Fq; M] + Copy + Sync + 'static,",
             "        _: impl Fn(&[Fq]) -> [Fq; M] + 'static,"),
        ],
        DOC,
        COMPILED,
    ),
    # review A-3 / B-1 / C-1: the change's a' and rho' collected on the heap again
    (
        "a3-heap-a2r",
        [
            (
                REL,
                "    let a2r: [X; 16] = std::array::from_fn(|i| if i < 8 { a2[i].v } else { rho2v[i - 8].v });",
                "    let a2r: Vec<X> = vals(&a2).into_iter().chain(vals(&rho2v)).collect();",
            )
        ],
        WIPE,
        "a freed heap buffer held a word of rho'",
    ),
    # review A-4 / C-3 / D-1 / G-2: LINK refused by the values-free builds only (a shared refusal of both)
    (
        "a4-link-refused-by-pass",
        [
            (
                REL,
                "    let m = matrix(&s.header.psid)?;\n    let z = zero_wit(s);",
                "    let m = matrix(&s.header.psid)?;\n    if X::PASS && matches!(s.body, Body::Link(_)) {\n        return None;\n"
                "    }\n    let z = zero_wit(s);",
            )
        ],
        P1B,
        "the values-free builds refuse a statement the full build builds",
    ),
    # review A-5 / B-3 / D-2 / G-3: cheat.json skipped at the design set
    (
        "a5-cheat-skipped",
        [(REL, '            if f == "cheat.json" && pqz_stmt::SET != "n2304-kmax4096" {', '            if f == "cheat.json" {')],
        P1B,
        "cheat.json only at n2304-kmax4096",
    ),
    # review B-2 / F-1: the pass's S-box right-hand side off by one, seen by the wasm32 cached replay (the off replay
    # never reaches the pass)
    (
        "b2-wasm-cached-rhs",
        [(CS, "        self.lin.push((vec![], k));", "        self.lin.push((vec![], k + Fq::ONE));")],
        WASMC,
        "pool_positive",
    ),
]
