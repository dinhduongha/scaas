// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Headless Node smoke of the pool crate's wasm32 build (run by ../wasm-smoke.sh, which builds pkg/ first).
const assert = require("node:assert/strict");
const pool = require("../pkg/zether_pool.js");

assert.ok(pool.version().length > 0, "version");
// ZAP-0027 on wasm32: hash2(0, 1, 2) is word 1 of the reference KAT perm([0, 1, 2]) (tests/poseidon.rs kat_reference)
const w = (n) => n.toString(16).padStart(64, "0");
assert.equal(pool.poseidonHash2(0, w(1), w(2)), "51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4");
assert.throws(() => pool.poseidonHash2(0, "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", w(2)));
// ZAP-0035 / A-1 on wasm32: the transcript header keeps u64 widths (tests/plonk.rs header_widths_kat)
assert.equal(pool.plonkHeader(255, 8192n, 6n), "000000ff00000000000020000000000000000006000000000000000000000000");
// ZAP-0070 on wasm32: the Σ / PoK transcripts' state after the header absorbs (tests/sigma.rs st_after_every_absorb)
assert.deepEqual(pool.sigmaHeaderStates("24".repeat(32), 22779n, "5f".repeat(20), "d5".repeat(32)), [
  "cc2595b582859e7b04c25bef5f3cbb66bf78a4c743117a30b4c0868e0a8ba383",
  "ce645468e1def5edd171d637b2e5b38c189c234429233b5a12a39b08cb9140b8",
  "6753e124d673841cedc267790e4b34dc0197e59290027548b94c237e9e0c941f",
  "4a66e7087ed960174462c53d768a050e1df863963d15eb7635b48b8e07a8de53",
]);
// the product build carries no test-hooks export (the seeded circuit-17 prover; reviews R2-6, CX3 X-4)
assert.equal(pool.ragequit17, undefined, "the product wasm exports ragequit17");
console.log("zether-pool wasm32 smoke: ok");
