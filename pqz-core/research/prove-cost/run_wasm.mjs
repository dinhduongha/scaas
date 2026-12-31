// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// wasm32 prover cost per case (see src/lib.rs): node run_wasm.mjs <prove_cost.wasm> [--dry] [--n 10] [--from a] [--to b]
//   [--cases i,j,...] [--emit <dir>] [--rnd-fails | --rnd-unfilled] [--record <json> | --expect <json> [--margin <MiB>]]
// A fresh instance per case: its linear memory after the fixture (load) and after its first proof, before the verify
// (wasm memory only grows, so the latter is the prover's peak). --record: those peaks to <json> ({name: MiB}); --expect:
// each case's peak must be within --margin (default 0: equal) of <json>'s figure for its name, else the run fails, a name without a figure too (PQP-0052's wasm32 peak per relation,
// owner 2026-12-09; peak_check.sh shows a wrong figure failing). Every proof's randomness: the module asks its import
// host.random32 once per proof, 32 fresh bytes from crypto.getRandomValues (inside the timed call); a throw there is reported as a failure (0), which
// the prove entry answers with its error. --dry: proved once and verified, no clock read. --rnd-fails, --rnd-unfilled
// (negative controls): the import reports failure, or success without writing; every case must end in the entry's error. --emit: the first proof's precompile input per case to <dir>/case<i>.bin (op, u32 length, statement,
// proof), for a native check (research/pool-gap --dearest ... --dry --input). UNAUDITED.
import { readFileSync, writeFileSync } from "node:fs";
import { webcrypto } from "node:crypto";

const [file, ...rest] = process.argv.slice(2);
const arg = (k, d) => (rest.includes(k) ? Number(rest[rest.indexOf(k) + 1]) : d);
const dry = rest.includes("--dry");
const n = arg("--n", 10);
const mod = new WebAssembly.Module(readFileSync(file));
const broken = rest.includes("--rnd-fails") ? 0 : rest.includes("--rnd-unfilled") ? 1 : null;
const inst = () => {
  let x = null;
  const random32 = (p) => {
    if (broken !== null) return broken;
    try {
      webcrypto.getRandomValues(new Uint8Array(x.memory.buffer, p, 32));
      return 1;
    } catch {
      return 0;
    }
  };
  x = new WebAssembly.Instance(mod, { host: { random32 } }).exports;
  return x;
};
const total = inst().count();
const from = arg("--from", 0),
  to = Math.min(arg("--to", total - 1), total - 1);
const emit = rest.includes("--emit") ? rest[rest.indexOf("--emit") + 1] : null;
const opt = (k) => (rest.includes(k) ? rest[rest.indexOf(k) + 1] : null);
const record = opt("--record"),
  expect = opt("--expect") && JSON.parse(readFileSync(opt("--expect"), "utf8"));
const margin = arg("--margin", 0);
const peaks = {};
const only = rest.includes("--cases") ? new Set(rest[rest.indexOf("--cases") + 1].split(",").map(Number)) : null;
const text = (x, n) => new TextDecoder().decode(new Uint8Array(x.memory.buffer, x.name_ptr(), n));
let ran = 0;
if (broken !== null) {
  let proofs = 0;
  for (let i = from; i <= to; i++) {
    if (only && !only.has(i)) continue;
    ran++;
    const x = inst();
    const name = text(x, x.load(i));
    const len = x.prove();
    if (len > 0 || x.err_len() === 0) proofs++;
    console.log(`case ${i} ${name}: proof ${len} B, error ${text(x, x.err_len())}`);
  }
  console.log(`broken source (${broken ? "unfilled" : "fails"}): cases ${ran}, proofs ${proofs}`);
  process.exit(proofs > 0 || ran === 0 ? 1 : 0);
}
const MiB = (x) => (x.memory.buffer.byteLength / 1048576).toFixed(1);
console.log(
  `# prove-cost wasm32; cases ${from}..=${to} of ${total}; ${dry ? "dry: proved once and verified, no clock read" : `timed, n ${n} per case`}`,
);
console.log(
  "| case | name | proof B | verifies | p50 ms | p99 ms | memory after fixture MiB | peak MiB (after the first proof) |",
);
console.log("|---|---|---|---|---|---|---|---|");
let bad = 0,
  wrong = 0;
for (let i = from; i <= to; i++) {
  if (only && !only.has(i)) continue;
  ran++;
  const x = inst();
  const name = text(x, x.load(i));
  const fixture = MiB(x);
  const len = x.prove();
  const peak = MiB(x);
  const ok = len > 0 && x.verify() === 1;
  peaks[name] = peak;
  // in tenths, the figures' own unit; no figure gives NaN, which is within nothing
  if (expect && !(Math.abs(Math.round((expect[name] - peak) * 10)) <= margin * 10)) {
    wrong++;
    console.log(`FIGURE case ${i} ${name}: peak ${peak} MiB, expected ${expect[name]} (margin ${margin})`);
  }
  if (emit && ok) {
    const st = new Uint8Array(x.memory.buffer, x.stmt_ptr(), x.stmt_len());
    const pf = new Uint8Array(x.memory.buffer, x.proof_ptr(), len);
    const b = new Uint8Array(5 + st.length + len);
    b[0] = x.op();
    new DataView(b.buffer).setUint32(1, st.length);
    b.set(st, 5);
    b.set(pf, 5 + st.length);
    writeFileSync(`${emit}/case${i}.bin`, b);
  }
  if (!ok) bad++;
  let p50 = "-",
    p99 = "-";
  if (!dry && ok) {
    const t = [];
    for (let k = 0; k < n; k++) {
      const t0 = performance.now();
      if (x.prove() === 0) throw new Error(`case ${i}: refused while timing`);
      t.push(performance.now() - t0);
    }
    t.sort((a, b) => a - b);
    const q = (p) => t[Math.round((t.length - 1) * p)].toFixed(1);
    [p50, p99] = [q(0.5), q(0.99)];
  }
  console.log(`| ${i} | ${name} | ${len} | ${ok ? "yes" : "NO"} | ${p50} | ${p99} | ${fixture} | ${peak} |`);
}
if (record) writeFileSync(record, JSON.stringify(peaks, null, 1) + "\n");
console.log(`cases ${ran}, not verified ${bad}${expect ? `, peak not the expected figure ${wrong}` : ""}`);
process.exit(bad > 0 || wrong > 0 || ran === 0 ? 1 : 0);
