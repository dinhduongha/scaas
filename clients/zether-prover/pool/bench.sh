#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The prove-cost harness (ZAP-0034, review Z-7): prove time and peak memory per circuit, native and wasm32, on the
# test-hooks build (the INSECURE test string; product provers, fresh randomness).
#   ./bench.sh [--dry] [--n N] [id...]     ids default 0-18, N default 20
# Builds zether-pool-bench and the wasm32 test-hooks build (wasm-bindgen 0.2.130, nodejs), runs the native batch
# (src/bin/zether-pool-bench.rs) and the wasm32 batch (smoke/bench.cjs), then verifies every wasm32 case's last proof
# natively from its bytes (ZAP-0035). A timed run refuses to start a batch at a 1-minute load of 6 or more. Lines go to
# $BENCH_OUT (default: a new temp dir), native.jsonl and wasm32.jsonl. A timing run only with the owner's go. CAPPED: the
# wrapper of each heavy step (default scripts/capped; `env` for none); BENCH_SMOKE=1: any load, the figures mean nothing.
set -euo pipefail
cd "$(dirname "$0")"
CAPPED=${CAPPED:-../../../scripts/capped}
TARGET_DIR=$(cargo metadata --locked --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
BINDGEN="${WASM_BINDGEN:-$HOME/.cargo/bin/wasm-bindgen}"
OUT=${BENCH_OUT:-$(mktemp -d)}
mkdir -p "$OUT"
dry=0
for a in "$@"; do [ "$a" = --dry ] && dry=1; done
quiet() {
    [ $dry = 1 ] || [ "${BENCH_SMOKE:-}" = 1 ] && return
    read -r l _ </proc/loadavg
    awk -v l="$l" 'BEGIN { exit !(l < 6) }' || { echo "[bench] load $l >= 6: not timing" >&2 && exit 3; }
    echo "[bench] load $l" >&2
}
CARGO_INCREMENTAL=0 $CAPPED cargo build --locked --release -j2 --features test-hooks --bin zether-pool-bench
CARGO_INCREMENTAL=0 $CAPPED cargo build --locked --release -j2 --lib --target wasm32-unknown-unknown \
    --features test-hooks --target-dir "$TARGET_DIR/hooks"
PKG=$(mktemp -d)
trap 'rm -rf "$PKG"' EXIT
"$BINDGEN" --target nodejs --out-dir "$PKG" "$TARGET_DIR/hooks/wasm32-unknown-unknown/release/zether_pool.wasm"
quiet
$CAPPED "$TARGET_DIR/release/zether-pool-bench" "$@" >"$OUT/native.jsonl"
quiet
$CAPPED "${NODE:-node}" smoke/bench.cjs "$PKG/zether_pool.js" "$@" >"$OUT/wasm32.jsonl"
$CAPPED "$TARGET_DIR/release/zether-pool-bench" --check "$OUT/wasm32.jsonl"
cat "$OUT/native.jsonl"
sed 's/,"bytes":.*/}/' "$OUT/wasm32.jsonl"
echo "[bench] ok: $OUT" >&2
