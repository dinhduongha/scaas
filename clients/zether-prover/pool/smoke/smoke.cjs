// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Headless Node smoke of the pool crate's wasm32 build (run by ../wasm-smoke.sh, which builds pkg/ first).
const assert = require("node:assert/strict");
const pool = require("../pkg/zether_pool.js");

assert.ok(pool.version().length > 0, "version");
// ZAP-27 on wasm32: hash2(0, 1, 2) is word 1 of the reference KAT perm([0, 1, 2]) (tests/poseidon.rs kat_reference)
const w = (n) => n.toString(16).padStart(64, "0");
assert.equal(pool.poseidonHash2(0, w(1), w(2)), "51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4");
assert.throws(() => pool.poseidonHash2(0, "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", w(2)));
// ZAP-35 / A-1 on wasm32: the transcript header keeps u64 widths (tests/plonk.rs header_widths_kat)
assert.equal(pool.plonkHeader(255, 8192n, 6n), "000000ff00000000000020000000000000000006000000000000000000000000");
console.log("zether-pool wasm32 smoke: ok");
