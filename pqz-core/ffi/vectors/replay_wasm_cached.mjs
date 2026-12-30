// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The pool verifier's cached path in wasm32 (P1b + P2 code review B-2 / F-1): the values-free pass over a cached circuit
// (pqzh-ligero `pool::rel::verify_cached`), which replay_wasm.mjs never reaches (its module's provider is off). The module
// (../wasm built with --no-default-features --features pqzl-<backend>,set-<set>,cache-on-demand) must report the
// on-demand provider (the positive control); then through the wasm32 precompile every stored positive of the set's
// pool stmts.json is valid (both matrices, each variant's shape built at its first use), every forced.json row refused,
// and at n2304-kmax4096 every cheat.json and cheat-aud2.json row refused (cheat.json required there, refused at another set); each fixture
// counted apart (code review round 2 B-4). Prints JSON lines; exit 1 on any difference or a fixture with no row.
//   [PQZ_SET=<set>] node replay_wasm_cached.mjs <pqz_ffi_wasm.wasm>
import { existsSync, lstatSync, readFileSync } from "node:fs";

const SET = process.env.PQZ_SET || "n2304-kmax4096";
const POOL = new URL(`../../../smartcontracts/vectors/pqz-pool/${SET}/`, import.meta.url).pathname;
const { instance } = await WebAssembly.instantiate(readFileSync(process.argv[2]), {});
const x = instance.exports;
const out = (o) => console.log(JSON.stringify(o));
const P = (n) => JSON.parse(readFileSync(`${POOL}/${n}`, "utf8"));
const h0 = (v) =>
  Uint8Array.from(
    v
      .replace(/^0x/, "")
      .match(/../g)
      .map((b) => parseInt(b, 16)),
  );
const put = (bytes) => {
  const p = x.alloc(bytes.length);
  new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  return p;
};
const verdict = (op, s, p) => {
  const inp = new Uint8Array(5 + s.length + p.length);
  inp[0] = op;
  new DataView(inp.buffer).setUint32(1, s.length);
  inp.set(s, 5);
  inp.set(p, 5 + s.length);
  return x.precompile_v(put(inp), inp.length);
};
// the export exists in the cache-on-demand build only (code review round 2 F-2)
const mode = typeof x.pool_cache_mode === "function" ? x.pool_cache_mode() : null;
const CHEATS = SET === "n2304-kmax4096";
const r = { set: SET, mode, positives: 0, forced: 0, cheats: 0, matrices: [], fails: 0 };
if (r.mode !== 1) {
  out({ pool_cache_mode: r.mode, want: "1 (on-demand)" });
  r.fails++;
} else if (!existsSync(`${POOL}/stmts.json`)) {
  out({ pool: `${SET}: no stmts.json` });
  r.fails++;
} else {
  const m = new Set();
  const served = [...P("stmts.json").rows, ...P("stmts-aud2.json").rows.filter((row) => !row.openingOnly)];
  for (const row of served.filter((row) => row.proofFile)) {
    const v = verdict(Number(row.op), h0(row.stmt), h0(P(row.proofFile).proof));
    r.positives++;
    m.add(row.matrix);
    if (v !== 1) {
      r.fails++;
      out({ pool_positive: `${row.relation} ${row.flags} ${row.matrix}`, wasm_precompile: v });
    }
  }
  const refuse = (key, name, op, s, p) => {
    const v = verdict(Number(op), h0(s), h0(p));
    r[key]++;
    if (v !== 0) {
      r.fails++;
      out({ pool_refused: name, wasm_precompile: v });
    }
  };
  for (const row of P("forced.json").rows) refuse("forced", row.circuit, row.op, row.stmt, row.proof);
  if (CHEATS)
    for (const row of [...P("cheat.json").rows, ...P("cheat-aud2.json").rows])
      refuse("cheats", row.name, row.op, row.stmt, row.proof ?? P(row.proofFile).proof);
  // not even a dangling link (round 2 D-4: existsSync follows links)
  else if (lstatSync(`${POOL}/cheat.json`, { throwIfNoEntry: false })) {
    out({ pool: `${SET}: cheat.json only at n2304-kmax4096` });
    r.fails++;
  }
  r.matrices = [...m].sort();
  if (r.positives === 0 || r.forced === 0 || (CHEATS && r.cheats === 0) || r.matrices.length !== 2) r.fails++;
}
out({ pool_cached: r });
process.exit(r.fails ? 1 : 0);
