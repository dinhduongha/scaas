// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// pqz-pool L3 Task 24 (PQP-0115): the PQZ pool's readers in wasm32 (run.sh builds pkg/ at the set given as argument).
const { pqz_pool } = require("./pkg/scaas_ua_fndsa_wasm.js");
const set = process.argv[2];
let out;
try {
  out = pqz_pool();
} catch (e) {
  out = "FAIL pqz_pool: " + e;
}
console.log("[pqz-pool-wasm] " + out);
process.exit(out.startsWith("ok " + set + ":") ? 0 : 1);
