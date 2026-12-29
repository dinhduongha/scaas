#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Plan 2026-12-13-fndsa-multi-l01 Task 9 (spec CTR-PQZ-0050, 0051): one verdict on every back-end and target.
#   backends.sh native    every row of smartcontracts/vectors/fndsa-multi/vectors.json gives its word and named refusal
#                         (tests/vectors.rs) and every proof regenerates byte for byte (fndsa-multi-vectors --check), once
#                         per back-end this CPU has: x86-64 scalar, avx2; AArch64 scalar, neon (CI's arm64 job).
#                         AVX-512 path: upstream selection kept; not tested (owner 2026-12-14).
#                         The runs read the same fixed file: the NEON (or AVX) run against the scalar one is the
#                         differential. AERIE_SIMD_BACKEND and AERIE_KECCAK_BACKEND pick the back-end (feature
#                         backend-override); tests/vectors.rs checks the pick took. The override picks Aerie's kernels
#                         only; Akita's scalar path is the wasm32 run without simd128 (review A-3).
#   backends.sh wasm32    wasm32-unknown-unknown under Node (wasm-bindgen 0.2.130 CLI, nodejs glue), with simd128 and
#                         without (the scalar path of every run-time detection site): the report of each row equals the
#                         native one; kat-8 proved in wasm32 is kat-8's bytes and verifies natively.
#   backends.sh peak      peak resident memory of one verify and one prove at N = 1, 64, 512, 1,024 (/usr/bin/time; not a
#                         timing).
#   backends.sh red       wasm32 without the clock patch of Task 4 (a copy of the tree whose wasm32 clock panics, as
#                         std's does there, naming its caller): verify, then prove, must panic; prints each first read.
#   backends.sh locks     spec CTR-PQZ-0049 on every workspace that builds the vendored Aerie (this crate, wasm32/,
#                         ../fuzz, ../ffi): no akita-* package from git, and below Aerie / Akita the lock's packages are upstream's
#                         but for the tables of vendor/aerie-49b6c21.VENDORED.md (scripts/aerie_lock_check.py).
#   backends.sh tests     the crate's tests (the negatives among them), default features and --features test-hooks.
#   backends.sh grid      wasm32/run.sh: the Akita entropy grid, native = wasm32.
#   backends.sh gate      locks, tests, native, grid, wasm32: pqz-core/gate.sh's step fndsa-multi (spec CTR-PQZ-0055;
#                         gate.sh runs the five as resumable parts) and CI's pqz job.
#   backends.sh           native, then wasm32.
# Locally through scripts/capped, foreground: scripts/capped pqz-core/fndsa-multi/backends.sh <mode>. Progress lines here,
# the full output in target/backends/<mode>.log (git-ignored).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.100.1}
cd "$here"
mkdir -p target/backends
vectors=$here/../../smartcontracts/vectors/fndsa-multi/vectors.json
# wasm-bindgen's CLI at the lock's version (the glue of getrandom's `js` backend, which Aerie's prover reaches)
bindgen=${WASM_BINDGEN:-wasm-bindgen}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

step() { echo "backends: $*"; }
fail() {
    echo "backends: FAIL: $*"
    exit 1
}
# run [-o FILE] <log> <cmd...>: the command's output to the log (its stdout to FILE with -o); a heartbeat every 30 s;
# the log's last lines on a failure
run() {
    local out=/dev/null
    if [ "$1" = -o ]; then
        out=$2
        shift 2
    fi
    local log=$1
    shift
    if [ "$out" = /dev/null ]; then ("$@" >>"$log" 2>&1) & else ("$@" >"$out" 2>>"$log") & fi
    local pid=$! t=0
    while kill -0 "$pid" 2>/dev/null; do
        sleep 1
        t=$((t + 1))
        [ $((t % 30)) -ne 0 ] || step "  ... ${t}s"
    done
    if ! wait "$pid"; then
        tail -20 "$log"
        fail "$* (log $log)"
    fi
}

# the back-ends of this CPU: name simd keccak
backends() {
    case $(uname -m) in
        x86_64)
            echo "scalar scalar platform"
            ! grep -qw avx2 /proc/cpuinfo || echo "avx2 avx2 avx2"
            ;;
        aarch64)
            echo "scalar scalar platform"
            if grep -qw sha3 /proc/cpuinfo; then echo "neon neon hybrid"; else echo "neon neon platform"; fi
            ;;
        *) fail "no back-end list for $(uname -m)" ;;
    esac
}

native() {
    local log=$here/target/backends/native.log features=test-hooks,backend-override
    : >"$log"
    step "native ($(uname -m)): build"
    run "$log" cargo build --locked --release --features "$features" --bin fndsa-multi-vectors
    run "$log" cargo test --locked --release --features "$features" --test vectors --no-run
    local n=0 name simd keccak
    while read -r name simd keccak; do
        step "native $name (AERIE_SIMD_BACKEND=$simd AERIE_KECCAK_BACKEND=$keccak)"
        export AERIE_SIMD_BACKEND=$simd AERIE_KECCAK_BACKEND=$keccak
        run "$log" cargo test --locked --release --features "$features" --test vectors
        run "$log" target/release/fndsa-multi-vectors --check
        unset AERIE_SIMD_BACKEND AERIE_KECCAK_BACKEND
        n=$((n + 1))
        step "native $name: ok (every row its word and refusal; every proof byte-identical)"
    done < <(backends)
    step "native: ok, $n back-ends"
}

wasm32() {
    local log=$here/target/backends/wasm32.log t
    : >"$log"
    t=$tmp/${FUNCNAME[0]}
    mkdir -p "$t"
    cd wasm32
    export CARGO_TARGET_DIR=$here/target/wasm32-check
    step "wasm32: native reports"
    run "$log" cargo build --locked --release --bin grid
    "$CARGO_TARGET_DIR"/release/grid verify-report "$vectors" >"$t/verify.native"
    "$CARGO_TARGET_DIR"/release/grid prove-report "$vectors" >"$t/prove.native"
    ! grep -q MISMATCH "$t/verify.native" "$t/prove.native" || fail "native report: $(grep -h MISMATCH "$t"/*.native | head -3)"
    local variant
    for variant in simd128 scalar; do
        local flags="" dir=$here/target/wasm32-$variant
        [ "$variant" = scalar ] || flags="-C target-feature=+simd128"
        step "wasm32 $variant: build"
        run "$log" env CARGO_TARGET_DIR="$dir" RUSTFLAGS="$flags" \
            cargo build --locked --release --lib --target wasm32-unknown-unknown
        local module=$dir/pkg/fndsa_multi_wasm32.js mode
        run "$log" "$bindgen" --target nodejs --out-dir "$dir/pkg" "$dir/wasm32-unknown-unknown/release/fndsa_multi_wasm32.wasm"
        for mode in verify prove; do
            step "wasm32 $variant: $mode"
            run -o "$t/$mode.$variant" "$log" node vectors.mjs "$module" "$vectors" "$mode" "$t/kat8.$variant"
            cmp -s "$t/$mode.native" "$t/$mode.$variant" ||
                fail "wasm32 $variant $mode differs from native: $(diff "$t/$mode.native" "$t/$mode.$variant" | head -3)"
        done
        local word
        word=$("$CARGO_TARGET_DIR"/release/grid verify-input "$t/kat8.$variant") ||
            fail "wasm32 $variant: kat-8 proved in wasm32 does not verify natively: $word"
        step "wasm32 $variant: kat-8 proved in wasm32, verified natively: $word"
        step "wasm32 $variant: ok, $(wc -l <"$t/verify.native") verify rows and $(wc -l <"$t/prove.native") prove rows identical to native"
    done
    cd "$here"
}

peak() {
    local log=$here/target/backends/peak.log t n op kb
    : >"$log"
    t=$tmp/${FUNCNAME[0]}
    mkdir -p "$t"
    step "peak: build"
    run "$log" cargo build --locked --release --features prove --bin fndsa-multi-vectors
    for n in 1 64 512 1024; do
        run "$log" target/release/fndsa-multi-vectors --peak-input "$n" "$t/n$n"
        for op in verify prove; do
            /usr/bin/time -f "%M" -o "$t/kb" target/release/fndsa-multi-vectors --peak "$op" "$t/n$n" >>"$log" 2>&1 ||
                fail "peak $op N = $n (log $log)"
            kb=$(cat "$t/kb")
            step "peak: $op N = $n: $kb KB max resident"
        done
    done
}

red() {
    local log=$here/target/backends/red.log t v=$here/../../vendor
    : >"$log"
    t=$tmp/${FUNCNAME[0]}
    mkdir -p "$t"
    step "red: a copy of the tree whose wasm32 clock panics"
    mkdir -p "$t/vendor" "$t/pqz-core/fndsa-multi/wasm32"
    cp -r "$v/aerie-49b6c21" "$v/akita-e023b6a" "$t/vendor/"
    ln -s "$(readlink -f "$v/falcon-rs-0.4.0")" "$t/vendor/falcon-rs-0.4.0"
    ln -s "$(readlink -f "$v/falcon-rs-0.3.1")" "$t/vendor/falcon-rs-0.3.1"
    cp -r Cargo.toml Cargo.lock src tests "$t/pqz-core/fndsa-multi/"
    cp -r wasm32/Cargo.toml wasm32/Cargo.lock wasm32/src wasm32/vectors.mjs "$t/pqz-core/fndsa-multi/wasm32/"
    # the three files of the clock patch (aerie 0004-round3, akita 0002-wasm32): on wasm32 a clock read panics, as std's
    # does there ("time not implemented on this platform"), and names its caller (#[track_caller])
    python3 -I - "$t/vendor" <<'EOF'
import sys
root = sys.argv[1]
for f in [
    "aerie-49b6c21/crates/aerie-falcon-statement/src/timing.rs",
    "akita-e023b6a/crates/akita-pcs/src/scheme/mod.rs",
    "akita-e023b6a/crates/akita-cpu-backend/src/opaque/compression.rs",
]:
    p = f"{root}/{f}"
    s = open(p).read()
    now = "pub fn now() -> Self {"
    assert s.count(now) == 1, f
    open(p, "w").write(s.replace(now, "#[track_caller]\n" + now + '\npanic!("a clock read on wasm32");'))
EOF
    cd "$t/pqz-core/fndsa-multi/wasm32"
    step "red: wasm32 build"
    run "$log" env CARGO_TARGET_DIR="$t/target" cargo build --locked --release --lib --target wasm32-unknown-unknown
    run "$log" "$bindgen" --target nodejs --out-dir "$t/pkg" "$t/target/wasm32-unknown-unknown/release/fndsa_multi_wasm32.wasm"
    local module=$t/pkg/fndsa_multi_wasm32.js mode rc
    for mode in verify prove; do
        rc=0
        node vectors.mjs "$module" "$vectors" "$mode" >"$t/out" 2>"$t/err" || rc=$?
        cat "$t/err" >>"$log"
        [ "$rc" = 2 ] || fail "red: wasm32 $mode did not panic (rc $rc)"
        step "red: $(grep -m1 panic: "$t/err" | sed "s#$t/##")"
    done
    cd "$here"
    step "red: ok, verify and prove panic at a clock read without the patch"
}

locks() {
    local log=$here/target/backends/locks.log w
    : >"$log"
    for w in . wasm32 ../fuzz ../ffi; do
        run "$log" python3 -I ../../scripts/aerie_lock_check.py sources "$w"
        run "$log" python3 -I ../../scripts/aerie_lock_check.py lock "$w/Cargo.lock"
        step "locks: $w: $(grep '^lock: ' "$log" | tail -1)"
    done
}

grid() {
    local log=$here/target/backends/grid.log
    : >"$log"
    run "$log" wasm32/run.sh
    step "grid: ok, $(tail -1 "$log")"
}

tests() {
    local log=$here/target/backends/tests.log f
    : >"$log"
    for f in "" test-hooks; do
        step "tests: cargo test --locked --release${f:+ --features $f}"
        run "$log" cargo test --locked --release ${f:+--features "$f"}
    done
    step "tests: ok ($(grep -c '^test result: ok' "$log") test binaries passed)"
}

case ${1:-all} in
    native) native ;;
    locks) locks ;;
    tests) tests ;;
    grid) grid ;;
    gate)
        locks
        tests
        native
        grid
        wasm32
        ;;
    wasm32) wasm32 ;;
    peak) peak ;;
    red) red ;;
    all)
        native
        wasm32
        ;;
    *)
        echo "usage: $0 [native|wasm32|peak|red|locks|tests|grid|gate]" >&2
        exit 2
        ;;
esac
