# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L0 + L1 fix re-review's rows (Codex areas X and Y, 2026-12-13), one per new check; run with
POOL_TASK=rereview runs/2026-12-02-pqz-pool-l0-l1-mutants.py run [name...]."""

from _common import LIG, T18, run_tests
from final import forge

CACHE = "pqz-core/pqzh/ligero/src/pool/circuit_cache.rs"
CCT = "pqz-core/ffi/tests/pool_circuit_cache.rs"
FUZZ = "pqz-core/fuzz/run.sh"
POOL = "pqz-core/nethermind/Calibrate/Pool.cs"
ADD = "pqz-core/nethermind/chain/add-schedule.py"
BT = "pqz-core/nethermind/pool-evm-bounds/test/Bounds.t.sol"
FFI = T18.replace(" --test pool_vectors", "")
# the Ligero crate's doctests under the file provider, without test-hooks (a production file-mode build)
DOC = LIG.replace(",test-hooks", ",circuit-cache-file") + " --doc"
# the file reader's test where a usize has 32 bits: wasm32-wasip1 under Node's WASI (wasi_run.mjs beside this file);
# --nocapture: a panic aborts there, and a captured panic message would be lost with the process
WASM = (
    'CARGO_TARGET_WASM32_WASIP1_RUNNER="node --no-warnings $PWD/runs/mutants/pqz-pool-l0-l1/wasi_run.mjs" '
    + LIG.replace(",test-hooks", "")
    + " --target wasm32-wasip1 --test pool_circuit_file -- --nocapture"
)
# X-6: fuzz/run.sh pool_op15 over a copy of the design set's pool vectors without selftest.json must fail its seed check
# (its own runs/ directory: nothing written into the work tree)
NO_SELFTEST = (
    'R=$PWD; T=$(mktemp -d); trap \'rm -rf "$T"\' EXIT; mkdir -p "$T/pqz-core/fuzz/runs" "$T/pqz-core/params/sets"'
    ' "$T/smartcontracts/vectors/pqz-pool/n2304-kmax4096"; for f in "$R"/pqz-core/fuzz/*; do [ "${f##*/}" = runs ]'
    ' || ln -s "$f" "$T/pqz-core/fuzz/"; done; ln -s "$R"/pqz-core/params/sets/* "$T/pqz-core/params/sets/";'
    ' for d in pqz fndsa fndsa-multi ua; do ln -s "$R/smartcontracts/vectors/$d" "$T/smartcontracts/vectors/"; done;'
    ' for f in "$R"/smartcontracts/vectors/pqz-pool/n2304-kmax4096/*; do [ "${f##*/}" = selftest.json ]'
    ' || ln -s "$f" "$T/smartcontracts/vectors/pqz-pool/n2304-kmax4096/"; done;'
    ' PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=x6 sh "$T/pqz-core/fuzz/run.sh" pool_op15 1 x6 >"$T/out" 2>&1;'
    ' if grep -q "pool_op15_seed_digest: FAILED" "$T/out"; then exit 0; fi; cat "$T/out";'
    ' echo "X-6: op 15 ran without selftest.json"; exit 1'
)

MUTANTS = [
    # X-2: preload records no row count again (the first oversized proof reserves before its length refusal)
    (
        "rr-x2-preload-rows-unrecorded",
        [(CACHE, "            super::super::rel::rows_record_all(&all, ell);\n", "")],
        FFI + " --test pool_preload_rows",
        "refused by its length, no reservation",
    ),
    # X-5: one positive's whole mutation group dropped
    (
        "rr-x5-one-group-dropped",
        [
            (
                CCT,
                '    for r in both_files("negatives", "\\"edits\\":") {',
                '    for r in both_files("negatives", "\\"edits\\":").into_iter().filter(|r| !r.contains('
                '"\\"relation\\":\\"LINK\\",\\"flags\\":\\"A0C0L0U0\\",\\"matrix\\":\\"p2\\"")) {',
            )
        ],
        FFI + " --test pool_circuit_cache cached_answers_are_the_rebuild_answers",
        "each positive mutated",
    ),
    # X-6: a caller's pin exported by a production file-mode build
    (
        "rr-x6-load-pinned-exported",
        [
            (
                CACHE,
                '#[cfg(all(feature = "circuit-cache-file", feature = "test-hooks"))]\npub fn load_pinned(',
                '#[cfg(feature = "circuit-cache-file")]\npub fn load_pinned(',
            )
        ],
        DOC,
        "circuit_cache::load",
    ),
    # X-6: the row count truncated where a usize has 32 bits
    (
        "rr-x6-row-count-truncated",
        [
            (
                CACHE,
                "let m = usize::try_from(r.u64()?).map_err(|_| CircuitCacheError::FileFormat)?;",
                "let m = r.u64()? as usize;",
            )
        ],
        WASM,
        "a row count above usize",
    ),
    # X-6: pool support at op 15 read from selftest.json's presence (B-4's rule, the run.sh side)
    (
        "rr-x6-op15-from-file",
        [
            (
                FUZZ,
                "    if grep -q 'const HAS_POOL: bool = true;' \"../params/sets/$PQZ_SET/rust/set.rs\"; then",
                '    if [ -f "$SJ" ]; then',
            )
        ],
        NO_SELFTEST,
        "X-6: op 15 ran without selftest.json",
    ),
    # Y-2: a shape under another key no longer refused
    (
        "rr-y2-keys-unchecked",
        [(POOL, "        if (bad.Length > 0)\n            throw", "        if (bad.Length < 0)\n            throw")],
        run_tests("PoolCeilings_shapes_under_their_keys"),
        "PoolCeilings_shapes_under_their_keys",
    ),
    # Y-3: selftestGas the calibration's minimum, not the new schedule's
    (
        "rr-y3-selftest-from-calibration",
        [(ADD, '        s["selftestGas"] = min(r["gas"] for r in s["pqz"] if r["op"] <= 7)', '        s["selftestGas"] = low')],
        "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
        '["selftestGas"] == 5',
    ),
    # Y-4: the hash figure with the meter's own cost again
    (
        "rr-y4-hash-meter-kept",
        [(BT, "            if (g - mc > f.measured) f = Fig(g - mc, 0, 0,", "            if (g > f.measured) f = Fig(g, 0, 0,")],
        forge("test_hash_figure_less_meter"),
        "the hash figure less the meter",
    ),
]
