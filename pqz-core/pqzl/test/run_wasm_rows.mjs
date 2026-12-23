// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The native tests' taxed statements and proofs through a wasm32 module's generic and specialised verifier: each verdict equal
// to the native one, the honest payments, the arithmetic negatives and the boundary cases of pqzl/rust/tests/tax.rs alike.
//   PQZL_TAX_ROWS=<rows> cargo test ... --test tax        (in pqzl/rust, features test-hooks: writes the rows)
//   node test/run_wasm_rows.mjs <rows> <pqz.wasm | pqzl_wasm.wasm>
// A row: u8(verdict) ‖ u8(op) ‖ be4(len stmt) ‖ be4(len proof) ‖ stmt ‖ proof. Exit 1 on a difference, or without rows of both
// verdicts. UNAUDITED.
import { readFileSync } from "node:fs";

const [rows, module] = process.argv.slice(2);
const b = readFileSync(rows);
const { instance } = await WebAssembly.instantiate(readFileSync(module), {});
const x = instance.exports;
let put, verify;
if (x.verify_v) {
  // the Rust core (rust/wasm)
  const cap = 1 << 20;
  const [s, p] = [x.alloc(cap), x.alloc(cap)];
  put = (at, v) => new Uint8Array(x.memory.buffer).set(v, at ? p : s);
  verify = (op, n, m, fast) => x.verify_v(op, s, n, p, m, fast);
} else {
  // the C core: its arena first (2 GiB: the keys of all eight forms; short of it the module traps, no verdict), then the two
  // buffers above it
  const arena = Number(process.env.PQZ_ARENA_MB || 2048) * 2 ** 20;
  const page = 65536;
  const base = x.memory.buffer.byteLength;
  if (x.memory.grow((arena + 2 * 2 ** 20) / page) < 0) throw new Error("memory");
  if (x.pqz_init(base, arena) !== 0) throw new Error("pqz_init");
  const [s, p] = [base + arena, base + arena + 2 ** 20];
  put = (at, v) => new Uint8Array(x.memory.buffer).set(v, at ? p : s);
  verify = (op, n, m, fast) => (fast ? x.pqz_verify_fast : x.pqz_verify)(op, s, n, p, m);
}
const n = [0, 0];
let fails = 0;
for (let at = 0; at < b.length;) {
  const [want, op, sl, pl] = [b[at], b[at + 1], b.readUInt32BE(at + 2), b.readUInt32BE(at + 6)];
  at += 10;
  put(0, b.subarray(at, at + sl));
  put(1, b.subarray(at + sl, at + sl + pl));
  at += sl + pl;
  const got = [verify(op, sl, pl, 0), verify(op, sl, pl, 1)];
  n[want]++;
  if (got.some((g) => g !== want)) {
    console.log(JSON.stringify({ row: n[0] + n[1], op, want, generic: got[0], fast: got[1] }));
    fails++;
  }
}
const ok = fails === 0 && n[0] > 0 && n[1] > 0;
console.log(JSON.stringify({ accepted: n[1], rejected: n[0], differences: fails, ok }));
process.exit(ok ? 0 : 1);
