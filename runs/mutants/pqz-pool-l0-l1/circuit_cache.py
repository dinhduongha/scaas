# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool circuit cache's mutants (owner 2026-12-07: the pool verifier over its variants' cached circuits); runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory. Each is killed by ffi/tests/pool_circuit_cache.rs, the differential test against the per-call build."""

CACHE = "pqz-core/pqzh/ligero/src/pool/circuit_cache.rs"
CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
T = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool_circuit_cache"
)

MUTANTS = [
    # a flag ignored in the key: an L1 statement takes its L0 variant's cached circuits
    (
        "circuit-cache-key-ignores-l",
        [(CACHE, "        .position(|x| x == (n, f))\n        .ok_or(CircuitCacheError::Build)?;", "        .position(|x| x == (n, Flags { l: false, ..f }))\n        .ok_or(CircuitCacheError::Build)?;")],
        T,
        "is not its variant's cached circuit",
    ),
    # the statement's words that scale a form (a C1 statement's salt, op 17's rates) dropped from the combination
    (
        "circuit-cache-no-salt",
        [(CS, "                        acc[s].add(&w, x[i] * c);", "                        acc[s].add(&w, Fq::ZERO * x[i] * c);")],
        T,
        "the combinations differ",
    ),
    # the ring rows' x forms from the pass, not the cached circuits (no term: the encryption rows unbound)
    (
        "circuit-cache-ring-own-terms",
        [
            (
                CS,
                "            let xt = |i: usize| cache.map_or(&r.x[i].t[..], |(kp, _)| &kp.rings[ri].0[i][..]);",
                "            let xt = |i: usize| &r.x[i].t[..];",
            )
        ],
        T,
        "the combinations differ",
    ),
    # the cached circuits of the matrix-blind key: a P2 statement takes the MDS variant's terms
    (
        "circuit-cache-key-ignores-matrix",
        [(CACHE, "    let j = (m == PoolMatrix::P2) as usize;", "    let j = 0;")],
        T,
        "is not its variant's cached circuit",
    ),
]

# the pool verify's readiness check dropped: a pool input before op 15 (the pool self-test) verifies (at the cost of a first build)
MUTANTS.append(
    (
        "circuit-cache-no-ready-check",
        [("pqz-core/ffi/src/pool.rs", "    if !ready() {\n        return Err(NodeFault);", "    if false {\n        return Err(NodeFault);")],
        T.replace("--test pool_circuit_cache", "--test pool_init"),
        "a pool input before op 15",
    )
)

# the exact dedup's lookup by length only: a constraint's form id points at another form of its length
MUTANTS.append(
    (
        "circuit-cache-form-wrong-id",
        [(CS, "    if let Some(f) = set.get(t) {", "    if let Some(f) = set.iter().find(|f| f.len() == t.len()) {")],
        T,
        "the combinations differ",
    )
)
