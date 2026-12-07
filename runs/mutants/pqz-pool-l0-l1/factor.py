# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The verifier-side factoring of the Merkle path forms (owner 2026-12-07, codex-2 section 2): the pool circuit
cache's virtual slots and the combination's scatter of their weights. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads
this directory. Each is killed by ffi/tests/pool_circuit_cache.rs: the cached combination against the reference (the
full flat build) on every vector row, at two challenges."""

CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
T = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool_circuit_cache"
)

MUTANTS = [
    # the virtual slots scattered first to last: a level's weight reaches the earlier level after it was scattered
    (
        "factor-scatter-forward",
        [(CS, "            for (x, f) in kp.virt.iter().enumerate().rev() {", "            for (x, f) in kp.virt.iter().enumerate() {")],
        T,
        "the combinations differ",
    ),
    # the scatter without the terms' coefficients
    (
        "factor-scatter-no-coefficient",
        [(CS, "                for &(s, c) in f.iter() {\n                    acc[s].add(&g, c);", "                for &(s, _c) in f.iter() {\n                    acc[s].add(&g, Fq::ONE);")],
        T,
        "the combinations differ",
    ),
    # the zero test inverted: only the virtual slots no constraint weighed are scattered
    (
        "factor-skip-inverted",
        [(CS, "                if a.is_zero() {\n                    continue;", "                if !a.is_zero() {\n                    continue;")],
        T,
        "the combinations differ",
    ),
    # an odd virtual slot moved onto the even one below it: a reference takes its neighbour's terms
    (
        "factor-remap-off-by-one",
        [(CS, "        let re = |s: usize| if s >= VIRT { top + (s - VIRT) } else { s };", "        let re = |s: usize| if s >= VIRT { top + (s - VIRT) / 2 * 2 } else { s };")],
        T,
        "the combinations differ",
    ),
]
