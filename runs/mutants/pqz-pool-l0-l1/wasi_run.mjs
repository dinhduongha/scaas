// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A cargo runner for wasm32-wasip1 test binaries under Node's WASI (re-review X-6: a test where a `usize` has 32 bits):
//   CARGO_TARGET_WASM32_WASIP1_RUNNER="node --no-warnings <this file>" cargo test --target wasm32-wasip1 ...
// The binary gets its arguments and no environment, file system or network; its exit status is the process'.
import { WASI } from "node:wasi";
import { readFileSync } from "node:fs";

const wasi = new WASI({ version: "preview1", args: process.argv.slice(2), env: {}, returnOnExit: true });
const m = await WebAssembly.compile(readFileSync(process.argv[2]));
process.exit(wasi.start(await WebAssembly.instantiate(m, wasi.getImportObject())));
