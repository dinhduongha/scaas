// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Executed wasm operators, heap and linear memory of the pqzl verifier (guest/, instrumented by count/) on the set's
// committed vectors. Each case on a fresh instance (a chain call builds every cache); TRANSFER also verified a second
// time on the same Ctx (warm). Then the TRANSFER cold run per function (self counts) and by name group.
//   node count.mjs <instrumented.wasm> <vectors dir of the set>
import { readFileSync } from "node:fs";

const [file, dir] = process.argv.slice(2);
const bytes = readFileSync(file);
const names = Object.fromEntries(
  readFileSync(file + ".names", "utf8")
    .trim()
    .split("\n")
    .map((l) => l.split("\t")),
);
const json = (f) => JSON.parse(readFileSync(`${dir}/${f}`, "utf8"));
const unhex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
const pid = unhex(json("proof_pqzl.json").proof_system_id);
const row = (sf, form) => {
  const st = unhex(json(sf).rows.find((r) => r.form === form).stmt);
  st.set(pid, 32);
  const r = json("proof_pqzl.json").rows.find((r) => r.form === form && !r.case);
  return { op: r.op, st, pf: unhex(r.proof) };
};

const counters = (x) => Object.keys(names).map((k) => x[k].value);
const sum = (a) => a.reduce((s, v) => s + v, 0n);

async function run(name, { op, st, pf }, warm) {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  const sp = x.alloc(st.length),
    pp = x.alloc(pf.length);
  new Uint8Array(x.memory.buffer, sp, st.length).set(st);
  new Uint8Array(x.memory.buffer, pp, pf.length).set(pf);
  const out = [];
  for (const fresh of warm ? [1, 0] : [1]) {
    const a0 = x.acct.value,
      c0 = counters(x),
      m0 = x.memory.buffer.byteLength;
    x.heap_reset();
    const t0 = x.heap_total();
    const ok = x.verify(op, sp, st.length, pp, pf.length, fresh);
    const d = counters(x).map((v, i) => v - c0[i]);
    out.push(d);
    console.log(
      [
        name + (fresh ? " cold" : " warm"),
        `verdict ${ok}`,
        `insns ${sum(d)}`,
        `of which loop/end/if/else/br*/call*/return ${x.acct.value - a0}`,
        `heap peak ${x.heap_peak()}`,
        `heap allocated ${x.heap_total() - t0}`,
        `heap live after ${x.heap_live()} (inputs ${st.length + pf.length})`,
        `linear memory ${x.memory.buffer.byteLength} (grew ${x.memory.buffer.byteLength - m0})`,
      ].join(" | "),
    );
  }
  return out[0];
}

const tr = row("statement_transfer.json", "TRANSFER");
const cold = await run("TRANSFER", tr, true);
await run("BURN", row("statement_burn.json", "BURN"), false);
await run("REGISTER", row("statement_register.json", "REGISTER"), false);
const neg = json("negative.json").rows.find(
  (r) => r.id === "pqzl" && r.name === "TRANSFER: proof middle byte bit 3 flipped",
);
const [pos, bit] = neg.edits[0].proof_flip;
const bad = { ...tr, pf: tr.pf.slice() };
bad.pf[pos] ^= 1 << bit;
await run("NEGATIVE " + neg.name, bad, false);

// TRANSFER cold, per function
const total = sum(cold);
const fns = Object.keys(names)
  .map((k, i) => [names[k], cold[i]])
  .filter(([, v]) => v > 0n)
  .sort((a, b) => (b[1] > a[1] ? 1 : -1));
console.log(`\nTRANSFER cold: ${fns.length} functions ran; top 30 by self count (share of ${total})`);
for (const [n, v] of fns.slice(0, 30)) console.log(`${((Number(v) * 100) / Number(total)).toFixed(2)} % | ${v} | ${n}`);
const groups = [
  ["Keccak-f[1600] (SHAKE128/256)", /keccak|shake/],
  ["AES-256-CTR software (aes_ctr stream, fixslice)", /aes::|aes_ctr/],
  ["NTT (sv:: and arith::)", /ntt/],
  ["sampling / expansion (keys::expand_a, urandom, tocrt)", /expand_a|urandom|tocrt/],
  ["other specialised verifier (sv::)", /pqzl::sv::|pqzl::sv>|sv::Ar/],
  ["other arith (int, poly, polyvec)", /pqzl::arith::/],
  ["proof decode (coder)", /pqzl::coder|pqzl::proof::Coder/],
  ["proof / rel other", /pqzl::(proof|rel)::/],
  ["u128 multiply (__multi3)", /__multi3/],
  ["mem / alloc / builtins", /memcpy|memset|memmove|compiler_builtins|alloc::|Bump/],
];
console.log("\nTRANSFER cold by name group (first match; self counts, inlined code counts in its caller)");
const g = new Map(groups.map(([n]) => [n, 0n]));
let rest = 0n;
for (const [n, v] of fns) {
  const hit = groups.find(([, re]) => re.test(n));
  if (hit) g.set(hit[0], g.get(hit[0]) + v);
  else rest += v;
}
for (const [n, v] of [...g, ["other", rest]])
  console.log(`${((Number(v) * 100) / Number(total)).toFixed(2)} % | ${v} | ${n}`);
