# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants' shared paths and test commands (each task file imports what it uses). The heavy commands take
`$CAPPED` when set (the main checkout's slot-pinning scripts/capped by absolute path, coordinator 2026-12-06), else
the branch's scripts/capped."""

GEN = "pqz-core/params/sets/gen_pool_hash.py"
T1 = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py"
HASH = "pqz-core/pqzh/ligero/src/pool/hash.rs"
# R-ligero at the design set
LIG = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096,test-hooks"
)
T2 = LIG + " --test pool_hash"
SOL = "smartcontracts/evm/src/pqz/pool/PqzPoolPermMds.sol"
LANES = "smartcontracts/evm/script/pqz/lanes.sh"
GS = "pqz-core/params/sets/gen_set.py"
T4 = "python3 -I pqz-core/params/sets/gen_set.py --all --check"
# the pool digest row's hash line (Task 4's mutants of it, one at a time)
LINE = "    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()"
POOL = "pqz-core/stmt/src/pool.rs"
# R-stmt at the design set
T5 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 pool::"
)

# Task 19: clientkeys stage typed (R-ck); the one EIP-712 encoder
CKE = "clients/clientkeys/src/evm.js"
T19 = "cd clients/clientkeys && node --test test/pqz-pool-typed.test.js"
# Task 18: pqz-core stage notes (R-ffi --test pool_vectors)
VBIN = "pqz-core/ffi/src/bin/pqz-pool-vectors.rs"
T18 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool_vectors"
)
# Task 20: pqz-core stage proofs (R-ffi --test pool_vectors, the selection test alone)
T20 = T18 + " proof_rows_follow_selection"
FXC = "pqz-core/pqzh/ligero/src/pool/fixture/cheats.rs"
T20C = T18 + " cheats_refused"
# step1.json: step1_rows reads the committed file; proofs_check regenerates it (a generator mutant differs there)
T20D = T18 + " -- step1_rows proofs_check"
# Task 21: the pool self-test digest (R-ffi --test ffi, the pool self-test tests)
SELF = "pqz-core/ffi/src/selftest.rs"
T21 = T18.replace("--test pool_vectors", "--test ffi") + " pool_selftest"
# Task 20e: pqz_kat.py --check --pool over a generator stage written into a temp copy of the set's pool inputs (pqz/
# linked beside it), so a generator mutant reaches the Python check; the temp directory is made at run time
GEN20 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo run --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --bin pqz-pool-vectors --"
)


def kat_pool(stage, s="n2304-kmax4096"):
    return (
        f'T=$(mktemp -d) && mkdir -p "$T/pqz-pool/{s}" && for f in hash-mds hash-p2 derive notes typed stmts step1 merkle-op; do'
        f' cp "smartcontracts/vectors/pqz-pool/{s}/$f.json" "$T/pqz-pool/{s}/" || exit 1; done'
        f' && ln -s "$PWD/smartcontracts/vectors/pqz" "$T/pqz" && {GEN20} {stage} --dir "$T/pqz-pool"'
        f' && python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool {s} --dir "$T/pqz-pool/{s}";'
        ' rc=$?; rm -rf "$T"; exit $rc'
    )


# Task 17: clientkeys stage derive (R-ck)
CKP = "clients/clientkeys/src/pqz-pool.js"
CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
T17 = "cd clients/clientkeys && node --test 'test/pqz-pool*.test.js'"
# Task 16: pqz-ffi's one pool dispatch (R-ffi at the design set)
FFIP = "pqz-core/ffi/src/pool.rs"
T16 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool"
)
# the relation picked from the length table alone: the first variant of the op at the statement's length, its opTag
# written over the statement's before the decode (the transcript keeps the original bytes)
BY_LEN = (
    "    let Ok(s) = pqz_stmt::pool::decode_pool(op, &{ let mut b = stmt.to_vec(); if let Some(&(n, f)) ="
    " pqz_stmt::pool::OP_TAGS.iter().find(|(n, f)| n.op() == op && pqz_stmt::pool::stmt_len(*n, *f) == stmt.len())"
    " { b[..32].copy_from_slice(&pqz_stmt::pool::op_tag(n, f)); } b }) else {"
)
# Task 15: max_proof_len per relation, set and matrix
MODF = "pqz-core/pqzh/ligero/src/pool/mod.rs"
T15 = LIG + " --test pool_bounds"
# Task 14: op 12 ragequit, op 14 the link
T14 = LIG + " --test pool_ragequit_link"
# Task 13: op 10 merged hidden withdraw, op 11 R_NOTE_OUT
T13 = LIG + " --test pool_hidden"
# Task 12: op 8, R_NOTE_IN
T12 = LIG + " --test pool_note_in"
# Task 11: CREATOR on op 9
T11 = LIG + " --test pool_creator"
# Task 10: op 9 under C0 (pool/rel.rs)
RF = "pqz-core/pqzh/ligero/src/pool/rel.rs"
T10 = LIG + " --test pool_withdraw"
# Task 9: the pool gadgets
GF = "pqz-core/pqzh/ligero/src/pool/gadgets.rs"
T9 = LIG + " --test pool_gadgets"
# Task 8: the pool constraint builder
CSF = "pqz-core/pqzh/ligero/src/pool/cs.rs"
T8 = LIG + " --test pool_cs"
# Task 7: Ligero generic over the circuit
LIGF = "pqz-core/pqzh/ligero/src/ligero.rs"
TRF = "pqz-core/pqzh/ligero/src/transcript.rs"
T7 = LIG + " --test circuit_generic"
# Task 6: the canonical decoder (R-stmt at the design set)
T6 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 --test pool_decode"
)
# Task R0: the set generator's pool controls (controller call 28)
TR0 = "python3 -I pqz-core/params/sets/test_gen_set.py 'pool:'"

TGS = "pqz-core/params/sets/test_gen_set.py"
TGS_RUN = "python3 -I pqz-core/params/sets/test_gen_set.py"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"


def run_tests(name):
    """the plugin's suite (pqz-core/nethermind/run-tests.sh, the pinned SDK image) filtered to one test, run directly:
    its exit status is dotnet test's (a build failure included; 1 when the filter ran no test) and it prints the failed
    tests' lines of its own log, so the kill names the test (pqz-pool Merkle hash plan Task 0: the helper of list 27
    read the newest *-test-filtered.txt, another run's log once PQZ_SET is exported); the design set's artifacts"""
    return f"CAPPED_MEM=3G PQZ_TEST_FILTER='Name~{name}' ${{CAPPED:-scripts/capped}} pqz-core/nethermind/run-tests.sh"
