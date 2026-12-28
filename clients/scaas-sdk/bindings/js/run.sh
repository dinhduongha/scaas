#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# scaas-sdk plan T20g: the JS / TS binding's smoke test (gate `bind-js`, CI cell `scaas-sdk-bindings` [js]), from this directory: builds
# this crate (the SDK with feature `wasm`) for wasm32-unknown-unknown, runs the wasm-bindgen CLI (WASM_BINDGEN, else
# `wasm-bindgen` on PATH; the crate's pin 0.2.130 exactly) over it twice into git-ignored pkg/, and runs test/ under `node --test`:
# pkg/node/ is the smoke's own glue for Node, whose memory a test-only probe scans, never shipped; pkg/web/ is the browser
# package, web/'s entry over the generated glue, held to give no way to the instance or its memory (CLI-SDK-0002, test/pool.test.mjs).
# The .wasm and its glue are build output, never committed. Through scripts/capped, in the foreground (on CI, which sets `CI`,
# directly). Both pools are in the build under test; the crate links the PQZ pool, and the Zether pool for good with that round's L6
# Task 16. Until then the smoke runs once more, over the crate as it declares its features: the package that would ship today.
set -euo pipefail
cd "$(dirname "$0")"
W=$(git rev-parse --show-toplevel)
cap=("$W/scripts/capped")
[ -n "${CI:-}" ] && cap=()
want=0.2.130
have=$("${WASM_BINDGEN:-wasm-bindgen}" --version | awk '{print $2}')
[ "$have" = "$want" ] || { echo "[js] FAIL wasm-bindgen CLI $have, the crate's pin is $want" >&2 && exit 2; }
wasm=target/wasm32-unknown-unknown/release/scaas_sdk_js.wasm
build() {
    echo "[js] start: cargo build (wasm32) $*"
    "${cap[@]}" cargo build --locked ${J:--j2} --release --target wasm32-unknown-unknown "$@"
    rm -rf pkg
    "${WASM_BINDGEN:-wasm-bindgen}" --target nodejs --out-dir pkg/node "$wasm"
    echo "[js] ok: cargo build"
}
# a run of named tests (a mutant's) is over the build with both pools alone
if [ $# = 0 ]; then
    build
    "${cap[@]}" node --test test/smoke.test.mjs
    echo "[js] ok: the smoke on the declared features"
fi
build --features scaas-sdk/zether-anon
"${WASM_BINDGEN:-wasm-bindgen}" --target web --out-dir pkg/web "$wasm"
cp web/index.js web/index.d.ts web/package.json pkg/web/
echo "[js] ok: wasm-bindgen"
"${cap[@]}" node --test "$@" test/*.test.mjs
