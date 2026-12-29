// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The prove-cost harness on wasm32 (ZAP-0034, review Z-7), run by ../bench.sh on the test-hooks build:
//   node bench.cjs <zether_pool.js> [--dry] [--n N] [id...]
// Each circuitId (default 0-18) in its own Node process, so a fresh wasm instance per case; one JSON line each: gates,
// domain, p50 / p99 over N proofs (default 20, nearest rank), the wasm memory after the keys were made and at the end
// (its peak: wasm memory never shrinks), the process's peak RSS and the JS heap at the end. Every proof is made by
// the product entry from fresh randomness and verified in the instance, outside that clock (verifyP50Ms, verifyP99Ms; the
// verifier has no instance of its own here, so no memory figure of its own); the last one's bytes go in
// the line for the native check (zether-pool-bench --check). --dry: one proof each, verified, no clock, no memory.
// A timing run only with the owner's go. UNAUDITED.
"use strict";
const { spawnSync } = require("node:child_process");
const v8 = require("node:v8");

const [glue, ...args] = process.argv.slice(2);
const dry = args.includes("--dry");
const at = (f) => (args.includes(f) ? args[args.indexOf(f) + 1] : undefined);
const n = dry ? 1 : Number(at("--n") ?? 20);
if (!glue || !(n >= 1)) throw new Error("usage: bench.cjs <zether_pool.js> [--dry] [--n N] [id...]");

const child = at("--child");
if (child === undefined) {
  const ids = args.filter((a, i) => /^\d+$/.test(a) && args[i - 1] !== "--n");
  const list = ids.length ? ids : Array.from({ length: 19 }, (_, i) => String(i));
  list.forEach((id, k) => {
    console.error(`[bench] wasm32 ${k + 1}/${list.length}: circuit ${id}`);
    const pass = [glue, "--child", id, "--n", String(n)].concat(dry ? ["--dry"] : []);
    const r = spawnSync(process.execPath, [__filename, ...pass], { stdio: ["ignore", "pipe", "inherit"] });
    if (r.status !== 0) throw new Error(`[bench] FAIL wasm32 case ${id}: ${r.status ?? r.signal}`);
    process.stdout.write(r.stdout);
  });
  return;
}

const pool = require(require("node:path").resolve(glue));
const id = Number(child);
console.error(`[bench] wasm32 case ${id}: keys`);
const c = new pool.BenchCase(id);
const setup = pool.wasmMemoryBytes();
const ms = [];
const verifyMs = [];
let bytes;
for (let i = 0; i < n; i++) {
  const t = performance.now();
  c.prove();
  const u = performance.now();
  ms.push(u - t);
  bytes = c.verify();
  verifyMs.push(performance.now() - u);
}
const o = { target: "wasm32", circuitId: id, gates: c.gates(), domain: c.domain() };
if (dry) {
  Object.assign(o, { dry: true, verified: n });
} else {
  ms.sort((a, b) => a - b);
  verifyMs.sort((a, b) => a - b);
  const rank = (q, x = ms) => x[Math.max(1, Math.ceil(q * x.length)) - 1];
  const h = v8.getHeapStatistics();
  Object.assign(o, {
    proofs: n,
    p50Ms: Math.round(rank(0.5) * 10) / 10,
    p99Ms: Math.round(rank(0.99) * 10) / 10,
    verifyP50Ms: Math.round(rank(0.5, verifyMs) * 10) / 10,
    verifyP99Ms: Math.round(rank(0.99, verifyMs) * 10) / 10,
    setupWasmMemBytes: setup,
    wasmMemBytes: pool.wasmMemoryBytes(),
    maxRssKiB: process.resourceUsage().maxRSS,
    jsHeapUsedBytes: h.used_heap_size,
    jsHeapTotalBytes: h.total_heap_size,
  });
}
o.bytes = { public: bytes[0], ccp: bytes[1], proof: bytes[2] };
console.log(JSON.stringify(o));
console.error(`[bench] wasm32 case ${id}: ok`);
