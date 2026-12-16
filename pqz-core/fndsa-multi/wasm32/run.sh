#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The Akita entropy check (patch 0001-integer-min-entropy, owner 2026-12-14) natively and in wasm32-unknown-unknown under
# Node: the two grids must be byte-identical. Run through scripts/capped, foreground:
#   scripts/capped pqz-core/fndsa-multi/wasm32/run.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.100.1} CARGO_TARGET_DIR=$here/../target/wasm32-check
cd "$here"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "wasm32-check: native build"
cargo run --locked --release -q --bin grid >"$t/native.txt"
echo "wasm32-check: wasm32 build"
cargo build --locked --release -q --lib --target wasm32-unknown-unknown
node run.mjs "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/fndsa_multi_wasm32.wasm" >"$t/wasm32.txt"
n=$(wc -l <"$t/native.txt")
if cmp -s "$t/native.txt" "$t/wasm32.txt"; then
    echo "wasm32-check: ok, $n rows identical (sha256 $(sha256sum <"$t/native.txt" | cut -c1-16))"
else
    echo "wasm32-check: FAIL, the grids differ"
    diff "$t/native.txt" "$t/wasm32.txt" | head -5
    exit 1
fi
