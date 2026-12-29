// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The native tests' taxed statements and proofs through a wasm32 module's generic and specialised verifier: each verdict equal
// to the native one, the honest payments, the arithmetic negatives and the boundary cases of pqzl/rust/tests/tax.rs alike.
//   PQZL_TAX_ROWS=<rows> cargo test ... --test tax        (in pqzl/rust, features test-hooks: writes the rows)
//   node test/run_wasm_rows.mjs <rows> <pqz.wasm | pqzl_wasm.wasm>
// A row: u8(verdict) ‖ u8(op) ‖ be4(len stmt) ‖ be4(len proof) ‖ stmt ‖ proof. Exit 1 on a difference, or without rows of both
// verdicts. The accepted rows run first, and every rejected row must be of a form (id, length) one of them had: the C core's
// fast verifier also answers 0 when the arena is too small for a form's tables, which an accepted row of that form rules out.
// (A taxed statement under another op is refused by the decoder, before any table; so is one whose id has a flipped bit, which
// counts as of the form it is one bit from.) UNAUDITED.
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
const all = [];
for (let at = 0; at < b.length;) {
  const [want, op, sl, pl] = [b[at], b[at + 1], b.readUInt32BE(at + 2), b.readUInt32BE(at + 6)];
  const [st, pf] = [b.subarray(at + 10, at + 10 + sl), b.subarray(at + 10 + sl, at + 10 + sl + pl)];
  all.push({ want, op, st, pf, form: `${st.toString("hex", 32, 64)}:${sl}` });
  at += 10 + sl + pl;
}
const n = [0, 0];
let fails = 0;
const seen = new Set();
/// one id bit apart, the length equal
const near = (x, y) => {
  const d = BigInt("0x" + x.slice(0, 64)) ^ BigInt("0x" + y.slice(0, 64));
  return x.slice(64) === y.slice(64) && (d & (d - 1n)) === 0n;
};
for (const { want, op, st, pf, form } of all.sort((x, y) => y.want - x.want)) {
  const [sl, pl] = [st.length, pf.length];
  put(0, st);
  put(1, pf);
  if (want) seen.add(form);
  else if (![...seen].some((s) => near(s, form))) {
    console.log(JSON.stringify({ op, form, error: "a rejected row of a form without an accepted one" }));
    fails++;
  }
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
