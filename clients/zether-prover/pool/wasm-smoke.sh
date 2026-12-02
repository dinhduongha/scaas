#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Build the pool crate for wasm32-unknown-unknown, bind it with wasm-bindgen 0.2.130 (nodejs target) and run the headless
# Node smoke (smoke/smoke.cjs). Needs: rustup target wasm32-unknown-unknown, `cargo install wasm-bindgen-cli --version
# 0.2.130`, node >= 18.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --locked --release --lib --target wasm32-unknown-unknown
"${WASM_BINDGEN:-$HOME/.cargo/bin/wasm-bindgen}" --target nodejs --out-dir pkg \
    target/wasm32-unknown-unknown/release/zether_pool.wasm
"${NODE:-node}" smoke/smoke.cjs
