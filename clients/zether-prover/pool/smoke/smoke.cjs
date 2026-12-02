// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Headless Node smoke of the pool crate's wasm32 build (run by ../wasm-smoke.sh, which builds pkg/ first).
const assert = require("node:assert/strict");
const pool = require("../pkg/zether_pool.js");

assert.ok(pool.version().length > 0, "version");
console.log("zether-pool wasm32 smoke: ok");
