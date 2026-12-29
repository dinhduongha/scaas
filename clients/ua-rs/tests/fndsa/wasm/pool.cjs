// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 24 (ZAP-0076): the pool's derivation and delivery readers in wasm32 (run.sh builds pkg/).
const { pool } = require("./pkg/scaas_ua_fndsa_wasm.js");
let out;
try {
  out = pool();
} catch (e) {
  out = "FAIL pool: " + e;
}
console.log("[pool-wasm] " + out);
process.exit(out.startsWith("ok ") ? 0 : 1);
