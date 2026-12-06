#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Build the pool crate for wasm32-unknown-unknown, bind it with wasm-bindgen 0.2.130 (nodejs target) and run the headless
# Node smokes (smoke/smoke.cjs on the product build, smoke/kat.cjs on the test-hooks build). Needs: rustup target
# wasm32-unknown-unknown, `cargo install wasm-bindgen-cli --version 0.2.130`, node >= 18.
set -euo pipefail
cd "$(dirname "$0")"
# the artifact from Cargo's effective target directory (CARGO_TARGET_DIR, a config's build.target-dir), never a fixed
# ./target that may hold an older build (review Z-32, Codex A-18)
TARGET_DIR=$(cargo metadata --locked --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
WASM="$TARGET_DIR/wasm32-unknown-unknown/release/zether_pool.wasm"
BINDGEN="${WASM_BINDGEN:-$HOME/.cargo/bin/wasm-bindgen}"
# the test-hooks build first: circuit 17's key and seeded proof made on wasm32 equal the native rows (review Z-26);
# its bindings removed after, and the product build last, so the artifact left at $WASM is the product's (review R2-6)
cargo build --locked --release --lib --target wasm32-unknown-unknown --features test-hooks
rm -rf pkg/hooks
"$BINDGEN" --target nodejs --out-dir pkg/hooks "$WASM"
"${NODE:-node}" smoke/kat.cjs "$PWD/pkg/hooks/zether_pool.js"
rm -rf pkg/hooks
# the product build: the KATs
cargo build --locked --release --lib --target wasm32-unknown-unknown
"$BINDGEN" --target nodejs --out-dir pkg "$WASM"
"${NODE:-node}" smoke/smoke.cjs
