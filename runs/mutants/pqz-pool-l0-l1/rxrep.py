# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of the wasm32 replay's new checks (cx L-8, L-9, L-10) and the exported table's
test (Fable X-6) (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory). The replay's command builds the
wasm32 module of the mutated tree and runs vectors/replay_wasm.mjs at n2304-kmax4096, as ffi/vectors/run.sh does."""

from _common import T18

SEL = "pqz-core/ffi/src/selftest.rs"
LIB = "pqz-core/ffi/src/lib.rs"
WASM = "pqz-core/ffi/wasm/lib.rs"
REPLAY = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} sh -c"
    " 'cd pqz-core/ffi/wasm && cargo build -q --release --offline -j2 --target wasm32-unknown-unknown'"
    " && cd pqz-core/ffi && node vectors/replay_wasm.mjs wasm/target/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm"
    " ../../smartcontracts/vectors/pqz/n2304-kmax4096"
)

MUTANTS = [
    # cx L-8: op 15 (op 13 before 2026-12-08)'s word one bit off (status 0 still): the old `precompile_v === 2` passed it
    (
        "rx-l8-digest-bit",
        [
            (
                SEL,
                "Ok(Ok(r)) => Ok(*POOL_CACHE.get_or_init(|| r.map_or([0; 32], |r| r.digest))),",
                "Ok(Ok(r)) => Ok(*POOL_CACHE.get_or_init(|| r.map_or([0; 32], |r| { let mut d = r.digest; d[31] ^= 1; d }))),",
            )
        ],
        REPLAY,
        '"pool_selftest"',
    ),
    # cx L-9: the C ABI table empty beside the set's vectors (the old replay then ran nothing and passed)
    (
        "rx-l9-export-empty",
        [(LIB, "    let b = pool_rows_bytes();", "    let b: Vec<u8> = Vec::new();")],
        REPLAY,
        "0 pool rows and",
    ),
    # cx L-10: the wasm32 off-chain entry accepts what it refuses (the cheat rows reached it in no replay)
    ("rx-l10-offchain-accepts", [(WASM, "Ok(false) => 0,", "Ok(false) => 1,")], REPLAY, '"pool_cheat"'),
    # Fable X-6: the exported table one row short
    (
        "rx-x6-row-dropped",
        [(LIB, "    pool::rows()\n        .iter()", "    pool::rows()\n        .iter()\n        .skip(1)")],
        T18 + " exported_rows_are_the_vector_keys",
        "exported_rows_are_the_vector_keys",
    ),
]
