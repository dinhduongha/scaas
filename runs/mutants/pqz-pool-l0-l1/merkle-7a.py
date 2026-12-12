# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7a mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7a):
the Falcon vector file's generator (pqz-core/ffi/src/bin/fndsa-vectors.rs) against check.py and tests/fndsa_vectors.rs
over fresh output, and FnDsa.sol's checks against the file's wire rows (test/ua/FnDsaVectors.t.sol test_wire_rows,
which names every row whose word differs). forge must be on PATH. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this
directory."""

GEN = "pqz-core/ffi/src/bin/fndsa-vectors.rs"
FN = "smartcontracts/evm/src/ua/FnDsa.sol"
FEAT = "--no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
# R-ffi --test fndsa_vectors, one test
TV = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    f" --release --offline -j2 {FEAT} --test fndsa_vectors"
)
# the generator into a temp directory, then check.py on its output (the temp directory made at run time)
CHECK = (
    'T=$(mktemp -d) && mkdir -p "$T/ua" && cp smartcontracts/vectors/ua/pq_external.json'
    ' smartcontracts/vectors/ua/rs_signatures.json "$T/ua/" && CARGO_INCREMENTAL=0 CAPPED_MEM=3G'
    " ${CAPPED:-scripts/capped} cargo run --manifest-path pqz-core/ffi/Cargo.toml --release --offline -j2"
    f' {FEAT} --bin fndsa-vectors -- --dir "$T" && python3 -I smartcontracts/vectors/fndsa/check.py'
    ' "$T/fndsa/verify.json"; rc=$?; rm -rf "$T"; exit $rc'
)
# R-forge, the wire rows through the adapter over Falcon.verify
WIRE = (
    "cd smartcontracts/evm && CAPPED_MEM=3G ${CAPPED:-../../scripts/capped} forge test --match-path"
    " test/ua/FnDsaVectors.t.sol --match-test test_wire_rows"
)

MUTANTS = [
    # the equality row built at ⌊β²⌋ − 1, its recorded norm still ⌊β²⌋
    (
        "fv-norm-below",
        [
            (GEN, "    let s1 = s1_of(n, k.bound - 1);", "    let s1 = s1_of(n, k.bound - 2);"),
            (GEN, "    assert_eq!(norm, k.bound);\n", "    let norm = k.bound;\n"),
        ],
        CHECK,
        "fndsa512-norm-eq: norm",
    ),
    # the twin equal to the positive (the generator's falcon-rs check of the twin dropped with it)
    (
        "fv-probe-twin-equal",
        [
            (GEN, "    twin[31] ^= 0x01;", "    twin[31] ^= 0x00;"),
            (
                GEN,
                '    if falcon_word(k, &input) != 0 {\n        return Err(format!("{name}-ua-probe-twin',
                '    if false {\n        return Err(format!("{name}-ua-probe-twin',
            ),
        ],
        TV + " fndsa_probe_rows_pair",
        "the twin is one byte apart",
    ),
    # rs_signatures.json left out of "inputs" (and so of --check's digest step)
    (
        "fv-input-unhashed",
        [(GEN, "const INPUTS: &[&str] = &[PQ_EXTERNAL, RS_SIGNATURES];", "const INPUTS: &[&str] = &[PQ_EXTERNAL];")],
        TV + " fndsa_inputs_digest",
        "changed: --check passed",
    ),
    # FnDsa.sol: the norm bound strict (EIP-8052's text)
    (
        "fs-norm-strict",
        [(FN, "        return norm <= bound;", "        return norm < bound;")],
        WIRE,
        "fndsa512-norm-eq",
    ),
    # FnDsa.sol: the decoder takes |v| = 2048
    (
        "fs-dec-2048",
        [(FN, "                    if gt(m, 2047) {", "                    if gt(m, 2048) {")],
        WIRE,
        "fndsa512-dec-2048",
    ),
    # FnDsa.sol: the decoder takes "−0"
    (
        "fs-dec-minus-zero",
        [(FN, "                if and(b, iszero(m)) {", "                if and(b, iszero(add(m, 1))) {")],
        WIRE,
        "fndsa512-dec-minus-zero",
    ),
    # FnDsa.sol: h's `< q` check dropped
    (
        "fs-pk-coeff-q",
        [(FN, "                if iszero(lt(v, Q)) { ok := 0 }", "                if 0 { ok := 0 }")],
        WIRE,
        "fndsa512-pk-coeff-q",
    ),
]
# superseded, kept and not run (Codex E-6, 2026-12-10): revision 10's TIMED ends in 65,536, so the text no longer occurs;
# the successor is merkle-fndsa-rev10's fv-timed-short-lengths
SUPERSEDED = [
    # the long timed rows at one length
    (
        "fv-timed-one-length",
        [(GEN, "231, 232, 1024, 2048, 4096];", "231, 232, 4096, 4096, 4096];")],
        TV + " fndsa_timed_rows_cover_fit",
        "word counts of at least 1 KiB",
    ),
]
