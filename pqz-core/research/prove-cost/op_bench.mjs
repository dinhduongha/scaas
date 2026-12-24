// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// scripts/bench: node op_bench.mjs <prove_cost.wasm> <proves> <verifies> [case...]: per case one JSON line, as op_prove's and
// op_verify's, on wasm32. The peak is the instance's linear memory, which never shrinks, so prove and verify each run in
// an instance of their own; the verifying one only gets the precompile input. UNAUDITED.
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";

const [file, np, nv, ...cases] = process.argv.slice(2);
const mod = new WebAssembly.Module(readFileSync(file));
const instance = () => {
  let x = null;
  const random32 = (p) => (webcrypto.getRandomValues(new Uint8Array(x.memory.buffer, p, 32)), 1);
  x = new WebAssembly.Instance(mod, { host: { random32 } }).exports;
  return x;
};
const bytes = (x, p, n) => new Uint8Array(x.memory.buffer, p, n).slice();
const mib = (x) => x.memory.buffer.byteLength / 1048576;
const run = (n, x, f) => {
  const ms = [];
  for (let i = 0; i < Math.max(1, n); i++) {
    const t = performance.now();
    if (!f()) throw new Error("refused");
    ms.push(performance.now() - t);
  }
  const first = ms[0];
  ms.sort((a, b) => a - b);
  const q = (p) => ms[Math.round((ms.length - 1) * p)];
  return {
    n: ms.length,
    first_ms: first,
    p50_ms: q(0.5),
    p95_ms: q(0.95),
    p99_ms: q(0.99),
    max_ms: q(1),
    memory_mib: mib(x),
  };
};

const all = () => Array.from({ length: instance().count() }, (_, i) => i);
for (const i of cases.length ? cases.map(Number) : all()) {
  const p = instance();
  const named = p.load(i);
  const op = new TextDecoder().decode(bytes(p, p.name_ptr(), named));
  let len = 0;
  const prove = run(Number(np), p, () => (len = p.prove()) > 0);
  const stmt = bytes(p, p.stmt_ptr(), p.stmt_len());
  const input = new Uint8Array(5 + stmt.length + len);
  input[0] = p.op();
  new DataView(input.buffer).setUint32(1, stmt.length);
  input.set(stmt, 5);
  input.set(bytes(p, p.proof_ptr(), len), 5 + stmt.length);
  const v = instance();
  const at = v.input_ptr(input.length);
  new Uint8Array(v.memory.buffer, at, input.length).set(input);
  if (v.verify_input() !== 1) throw new Error(`case ${i} ${op}: not valid`);
  const verify = run(Number(nv), v, () => v.verify_input() === 1);
  console.log(
    JSON.stringify({
      op,
      target: "wasm32",
      prove,
      verify,
      case: i,
      code: p.op(),
      proof_bytes: len,
      stmt_bytes: stmt.length,
    }),
  );
}
