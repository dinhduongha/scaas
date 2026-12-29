// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The wasm32 prover smoke (review Z-26), run by ../wasm-smoke.sh on the test-hooks build: circuit 17's key and seeded
// proof made and verified on wasm32 equal keys.json row 17's digest and proofs.json's circuit 17 proof (the native rows).
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const pool = require(process.argv[2]);
const dir = path.join(__dirname, "../../../../smartcontracts/vectors/zether-pool");
const row = (f) => JSON.parse(fs.readFileSync(path.join(dir, f))).rows.find((r) => r.circuitId === 17);
const [digest, proof] = pool.ragequit17();
assert.equal("0x" + digest, row("keys.json").digest, "key digest");
assert.equal("0x" + proof, row("proofs.json").proof, "proof bytes");
// the taxed credit's link, range proofs and merged check on wasm32 give tax_pool_transcript.json's rows
const { comment, ...tax } = JSON.parse(fs.readFileSync(path.join(dir, "tax_pool_transcript.json")));
assert.deepEqual(JSON.parse(pool.taxPoolTranscripts()), tax, "tax_pool_transcript.json");
// the same with a second auditor gives aud2_tax_transcript.json's rows
const { comment: _, ...second } = JSON.parse(fs.readFileSync(path.join(dir, "aud2_tax_transcript.json")));
assert.deepEqual(JSON.parse(pool.secondTaxPoolTranscripts()), second, "aud2_tax_transcript.json");
console.log("zether-pool wasm32 prover smoke: ok");
