// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// node vectors.mjs <glue.js> <vectors.json> verify|prove [kat8-input-out]: the wasm32 side of ../backends.sh (plan
// Task 9). <glue.js> is wasm-bindgen's nodejs output for the module. Prints the module's report (one line per row);
// with prove and a path, writes kat-8's precompile input carrying the proof the wasm32 prover made (the native side
// verifies it). A panic prints its message and place and the run exits 2.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
const [glue, vectors, mode, out] = process.argv.slice(2);
if (mode !== "verify" && mode !== "prove") throw new Error("mode: verify or prove");
const m = createRequire(import.meta.url)(resolve(glue));
const json = readFileSync(vectors, "utf8");
let report;
try {
  report = mode === "verify" ? m.run_verify(json) : m.run_prove(json);
} catch (err) {
  process.stderr.write(
    `wasm32 ${mode}: panic: ${m.panic_message() || "(none)"}\nwasm32 ${mode}: trapped (${err.message})\n`,
  );
  process.exit(2);
}
process.stdout.write(report);
if (mode === "prove" && out) {
  const kat8 = JSON.parse(json).kat.find((r) => r.id === "kat-8");
  const prefix = Buffer.from(kat8.input.slice(2), "hex").subarray(0, 35 + 897 * kat8.count);
  writeFileSync(out, Buffer.concat([prefix, Buffer.from(m.kat8_proof())]));
}
