// wasm32 replay of the vectors (P6e Task 11): every proof of proof_pqzl.json, proof_pqzh.json and
// worstcase_noise.json proved again in wasm32 (pqz-ffi's prove feature, ../wasm: the C core freestanding, Ligero)
// from the same statement, witness and rnd32 must give the same bytes and be valid through pqz_ffi::precompile.
// Op 7 rows (P6-ANON S4, statement_transfer_multi.json): the same. proof_pqzl_split.json (three-key spec K3-0004,
// PQZL_SPLIT_ID's op 1, statement and witness in the row): the same bytes, refused by the precompile (it never serves
// the split id) and valid through pqz_ffi::verify_offchain (the off-chain verifier's entry); every other row is valid
// through both (core-l0 PQP-0003: the off-chain entry accepts what the precompile accepts). negative.json's split_rows
// (the split forms and TRANSFER / TRANSFER0 edited, pqz_kat.py's apply_edits; their input_bytes / input_sha3 checked)
// must give 0 through the off-chain entry, never 2 (a fault). The C backend (opt-in) does not prove PQZL M above
// its per-set limit in wasm32 (pqzl::WASM_PQZL_MAX_LEGS = C_WASM_MAX_LEGS, 1 or 2; one 512 MiB arena): there the native
// proof is verified through the wasm32 precompile and the prover must refuse (proof length 0). The Rust backend
// (default) proves M = 8 too (port plan Task 12). The module's pqzl_max_legs() gives the limit (review 3w Codex u3-2).
// The pool's vector rows (pqz-pool L1 Task 24): smartcontracts/vectors/pqz-pool/<set>/ through the same module; op 13's
// rows (merkle-op.json, the Merkle hash plan's Task 8) through the counted entry pqz_precompile_bytes.
// Prints JSON lines; exit 1 on any difference.
//   [PQZ_SET=<set>] node replay_wasm.mjs <pqz_ffi_wasm.wasm> [vector dir]
// default dir: the set's vectors, PQZ_SET default n2304-kmax4096 (the builds' default, plan 5h Task 8d; n2048-kmax1024:
// smartcontracts/vectors/pqz/ itself)
// A parameter set without PQZH (none of the sets with pqz-ffi since plan 5h Task 8c part 2): its directory has no
// proof_pqzh.json, and only the PQZL id is replayed.
import { existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const SET = process.env.PQZ_SET || "n2304-kmax4096";
const [
  file,
  dir = new URL(`../../../smartcontracts/vectors/pqz/${SET === "n2048-kmax1024" ? "" : SET + "/"}`, import.meta.url)
    .pathname,
] = process.argv.slice(2);
const J = (n) => JSON.parse(readFileSync(`${dir}/${n}`, "utf8"));
const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const out = (o) => console.log(JSON.stringify(o));
// cx A-7: negative.json's split_rows are required and non-empty (a copied directory without them would pass unchecked);
// refused by name before any replay
const NEG = existsSync(`${dir}/negative.json`) ? J("negative.json").split_rows : undefined;
if (!Array.isArray(NEG) || NEG.length === 0) {
  console.error(`${dir}: no split_rows in negative.json (cx A-7: the off-chain split negatives must run)`);
  process.exit(1);
}
const TNEG = J("negative.json").tax_rows; // op 16: required the same way
if (!Array.isArray(TNEG) || TNEG.length === 0) {
  console.error(`${dir}: no tax_rows in negative.json`);
  process.exit(1);
}
const IDS = ["pqzl", "pqzh"].filter((id) => existsSync(`${dir}/proof_${id}.json`));
const ID = Object.fromEntries(IDS.map((id) => [id, J(`proof_${id}.json`).proof_system_id]));
const withId = (s, id) => hex(s.slice(0, 64) + ID[id] + s.slice(128));
const stmts = {};
for (const f of [
  "statement_transfer.json",
  "statement_burn.json",
  "statement_refresh.json",
  "statement_register.json",
  "statement_disclose.json",
])
  for (const r of J(f).rows) stmts[r.form] = r.stmt;
const multi = {};
for (const r of J("statement_transfer_multi.json").rows) multi[r.case] = r;
// the op 7 disclosures (R0-1) by case, under their own op
for (const r of J("statement_transfer_multi.json").disclosures || []) stmts[r.case] = r.stmt;

const cases = [];
const add = (name, op, stmt, wit, rnd, o) => {
  for (const id of IDS)
    cases.push({ id, form: name, op, stmt: withId(stmt, id), wit: hex(wit), rnd: hex(rnd), proof: o[id].proof });
};
for (const id of IDS)
  for (const r of J(`proof_${id}.json`).rows) {
    const m = r.case && multi[r.case];
    cases.push({
      id,
      form: r.case ? `${r.form} ${r.case}` : r.form,
      op: r.op,
      stmt: withId(m ? m.stmt : stmts[r.case || r.form], id),
      wit: hex(r.wit),
      rnd: hex(r.rnd32),
      proof: r.proof,
      pqzlM: m && id === "pqzl" ? m.M : 0,
    });
  }
// the split transfer (K3-0004): its own statement under its own id
const SPLIT = existsSync(`${dir}/proof_pqzl_split.json`) ? J("proof_pqzl_split.json").rows : [];
for (const r of SPLIT)
  cases.push({
    id: "pqzl_split",
    form: r.form,
    op: r.op,
    stmt: hex(r.stmt),
    wit: hex(r.wit),
    rnd: hex(r.rnd32),
    proof: r.proof,
    split: true,
  });
// the taxed payment (op 16, spec 2026-12-22-pqz-taxed-payment): the eight forms; the split id's are never the precompile's
const TAX = J("proof_pqzl_tax.json").rows;
for (const r of TAX)
  cases.push({
    id: r.id,
    form: `TRANSFER-TAX ${r.case}`,
    op: r.op,
    stmt: hex(r.stmt),
    wit: hex(r.wit),
    rnd: hex(r.rnd32),
    proof: r.proof,
    split: r.split === 1,
  });
// the payments with the second auditor and C's disclosures (ops 18, 19 and 5; spec 2026-12-27-second-auditor), the same way
const AUD2 = J("proof_pqzl_aud2.json");
const AUD2_ROWS = [...AUD2.rows, ...AUD2.disclosures];
for (const r of AUD2_ROWS)
  cases.push({
    id: r.id,
    form: r.case,
    op: r.op,
    stmt: hex(r.stmt),
    wit: hex(r.wit),
    rnd: hex(r.rnd32),
    proof: r.proof,
    split: r.split === 1,
    pqzlM: r.leg_keys ? r.leg_keys.length : 0,
  });
const ANEG = J("negative_aud2.json").rows; // required the same way
if (!Array.isArray(ANEG) || ANEG.length === 0) {
  console.error(`${dir}: no rows in negative_aud2.json`);
  process.exit(1);
}
const w = J("worstcase_noise.json");
// the register statement: opTag || id || message || pk; pk comes from the receiver's R_REG witness only in C, so take
// it from the bound debit's statement (pk_f at 640)
const b = w.bound;
const pkBytes = J("statement_register.json").rows[0].stmt_bytes - 96; // the set's pk (v3: 16,384 B)
const pk = b.debit.stmt.slice(2 * 640, 2 * (640 + pkBytes));
const regTag = J("statement_register.json").rows[0].stmt.slice(0, 64);
add(
  "bound R_REG",
  3,
  regTag + ID.pqzl + b.receiver.register.message + pk,
  b.receiver.register.wit,
  b.receiver.register.rnd32,
  b.receiver.register,
);
for (const r of b.sender.rows) add(`bound sender R_TX credit ${r.credit}`, 1, r.stmt, b.sender.wit, r.rnd32, r);
add("bound debit", 1, b.debit.stmt, b.debit.wit, b.debit.rnd32, b.debit);
add(
  "illustrative debit",
  1,
  w.illustrative.debit.stmt,
  w.illustrative.debit.wit,
  w.illustrative.debit.rnd32,
  w.illustrative.debit,
);

for (const r of J("fee0.json").rows) add(`fee 0 ${r.form}`, r.op, r.stmt, r.wit, r.rnd32, r);

const mod = await WebAssembly.compile(readFileSync(file));
let x = new WebAssembly.Instance(mod, {}).exports;
const maxLegs = x.pqzl_max_legs();
// the C backend keeps every loaded relation's keys in its one 512 MiB arena (pqz-ffi pqzl/c.rs): a fresh instance per
// case, so a case's arena is the one the per-set limit was measured with, not the sum over every relation replayed
const fresh = maxLegs < 8;
for (const c of cases) c.verifyOnly = c.pqzlM > maxLegs;
const put = (bytes) => {
  const p = x.alloc(bytes.length);
  new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  return p;
};
let fails = 0;
let verifyOnly = 0;
for (const c of cases) {
  if (fresh) x = new WebAssembly.Instance(mod, {}).exports;
  const t = performance.now();
  const n = c.verifyOnly
    ? c.proof.length / 2
    : x.prove_v(c.op, put(c.stmt), c.stmt.length, put(c.wit), c.wit.length, put(c.rnd));
  const p = c.verifyOnly ? hex(c.proof) : new Uint8Array(x.memory.buffer, x.proof_ptr(), n).slice();
  verifyOnly += !!c.verifyOnly;
  const got = Buffer.from(p).toString("hex");
  const inp = new Uint8Array(5 + c.stmt.length + n);
  inp[0] = c.op;
  new DataView(inp.buffer).setUint32(1, c.stmt.length);
  inp.set(c.stmt, 5);
  inp.set(p, 5 + c.stmt.length);
  const pre = x.precompile_v(put(inp), inp.length);
  // the split transfer: the precompile refuses it, the off-chain entry accepts it
  const off = x.offchain_v(put(inp), inp.length);
  const ok = c.split ? (pre === 0 && off === 1 ? 1 : 0) : pre === 1 && off === 1 ? 1 : 0;
  const equal = n > 0 && got === c.proof;
  // above the limit the prover must refuse before any core work
  const refused = c.verifyOnly
    ? x.prove_v(c.op, put(c.stmt), c.stmt.length, put(c.wit), c.wit.length, put(c.rnd)) === 0
    : true;
  fails += (!c.verifyOnly && !equal) || ok !== 1 || !refused;
  out({
    id: c.id,
    form: c.form,
    proof_bytes: n,
    wasm_equal_native: c.verifyOnly ? "native proof (verify only)" : equal,
    ...(c.verifyOnly && { wasm_prover_refused: refused }),
    wasm_precompile: pre,
    wasm_offchain: off,
    ms: Math.round(performance.now() - t),
  });
}
const BY_CASE = [...TAX, ...AUD2_ROWS];
// negative.json split_rows and tax_rows and negative_aud2.json through the off-chain entry (PQP-0003): each row's input from its edits, as pqz_kat.py builds it
const base = (r) => {
  if (!r.form || r.form === "TRANSFER-TAX") {
    const s = BY_CASE.find((x) => x.case === r.case); // the two files' case names differ
    return [s.op, hex(s.stmt), hex(s.proof)];
  }
  if (r.id === "pqzl_split") {
    const s = SPLIT.find((x) => x.form === r.form);
    return [s.op, hex(s.stmt), hex(s.proof)];
  }
  const pr = J("proof_pqzl.json").rows.find((x) => x.form === r.form && !x.case);
  return [pr.op, withId(stmts[r.form], "pqzl"), hex(pr.proof)];
};
let negFails = 0;
for (const r of [...NEG, ...TNEG, ...ANEG]) {
  let [op, s, p] = base(r);
  s = Array.from(s);
  p = Array.from(p);
  for (const e of r.edits) {
    const [[k, v]] = Object.entries(e);
    if (k === "op") op = v;
    else if (k === "tax_proof_from") p = Array.from(hex(BY_CASE.find((x) => x.case === v).proof));
    else if (k === "stmt_set") s.splice(v[0], v[1].length / 2, ...hex(v[1]));
    else if (k === "stmt_resize" || k === "proof_resize") {
      const a = k === "stmt_resize" ? s : p;
      a.length = Math.min(a.length, v);
      while (a.length < v) a.push(0);
    } else if (k === "stmt_flip") s[v[0]] ^= 1 << v[1];
    else if (k === "proof_flip") p[v[0]] ^= 1 << v[1];
    else throw new Error(`split row ${r.name}: edit ${k}`);
  }
  const inp = new Uint8Array(5 + s.length + p.length);
  inp[0] = op;
  new DataView(inp.buffer).setUint32(1, s.length);
  inp.set(s, 5);
  inp.set(p, 5 + s.length);
  const sha = createHash("sha3-256").update(inp).digest("hex");
  if (fresh) x = new WebAssembly.Instance(mod, {}).exports;
  const off = x.offchain_v(put(inp), inp.length);
  const bad = inp.length !== r.input_bytes || sha !== r.input_sha3 || off !== 0;
  negFails += bad;
  out({ split_row: r.name, input_equal: inp.length === r.input_bytes && sha === r.input_sha3, wasm_offchain: off });
}
fails += negFails;
// the pool's rows (pqz-pool L1 Task 24, PQP-0119): every stored positive of the set's stmts.json valid through the wasm32
// precompile and the off-chain entry, every forced row and negatives.json row (its input_bytes / input_sha3 checked)
// refused by both, every cheat.json row (n2304-kmax4096) refused by both (L0+L1 review cx L-10), op 15's exact input
// answered by the C ABI pqz_precompile with status 0 and selftest.json's digest (cx L-8). The vector directory decides
// whether the set has a pool (cx L-9): with stmts.json the module's pool table (pqz_pool_rows) must hold rows, without
// it the table must be empty. Op 13's rows (the Merkle hash plan, Task 8; PQP-0111): every row of merkle-op.json, by its
// position, through the counted entry pqz_precompile_bytes with room for 2,048 bytes (and a 16-byte tail, all prefilled
// with 0xee): its status, the count written and the bytes against the row's, and nothing past the count written. A row
// counts once the three are compared; the inputs replayed are hashed in order against the file's (hashed beforehand),
// so a harness that replays one row for every position fails: {"merkle": rows completed, rows expected}.
const POOL = new URL(`../../../smartcontracts/vectors/pqz-pool/${SET}/`, import.meta.url).pathname;
const poolRows = -x.pqz_pool_rows(0, 0) / 37;
const pool = { rows: poolRows, positives: 0, forced: 0, negatives: 0, cheats: 0, fails: 0 };
const hasPool = existsSync(`${POOL}/stmts.json`);
if (hasPool !== poolRows > 0) {
  out({ pool: `${SET}: ${poolRows} pool rows and ${hasPool ? "" : "no "}${POOL}stmts.json` });
  pool.fails++;
} else if (hasPool) {
  const P = (n) => JSON.parse(readFileSync(`${POOL}/${n}`, "utf8"));
  const h0 = (v) => hex(v.replace(/^0x/, ""));
  const input = (op, s, p) => {
    const inp = new Uint8Array(5 + s.length + p.length);
    inp[0] = op;
    new DataView(inp.buffer).setUint32(1, s.length);
    inp.set(s, 5);
    inp.set(p, 5 + s.length);
    return inp;
  };
  const both = (inp) => [x.precompile_v(put(inp), inp.length), x.offchain_v(put(inp), inp.length)];
  const key = (r) => `${r.relation} ${r.flags} ${r.matrix}`;
  // the bytes pqz_pool_rows writes are the set of stmts.json's (op, proofSystemId, stmtLen), row for row (L0+L1
  // review Fable X-6)
  const tb = x.alloc(37 * poolRows);
  const wrote = x.pqz_pool_rows(tb, 37 * poolRows);
  const table = new Uint8Array(x.memory.buffer, tb, 37 * poolRows).slice();
  const rowKey = (op, id, n) => `${op} ${id} ${n}`;
  const got = new Set();
  for (let i = 0; i < poolRows; i++) {
    const r = table.subarray(37 * i, 37 * i + 37);
    got.add(
      rowKey(
        r[0],
        "0x" + Buffer.from(r.subarray(1, 33)).toString("hex"),
        new DataView(r.buffer, r.byteOffset + 33, 4).getUint32(0),
      ),
    );
  }
  // the payouts with the second auditor (ops 20 to 22) in files of their own; the precompile refuses the opening-only ones
  const stmts = [...P("stmts.json").rows, ...P("stmts-aud2.json").rows];
  const served = stmts.filter((r) => !r.openingOnly);
  const want = new Set(served.map((r) => rowKey(Number(r.op), r.psid, Number(r.stmtLen))));
  if (
    wrote !== 37 * poolRows ||
    got.size !== poolRows ||
    got.size !== want.size ||
    [...want].some((k) => !got.has(k))
  ) {
    pool.fails++;
    out({ pool_table: `${wrote} bytes, ${got.size} distinct rows of ${poolRows}; stmts.json keys ${want.size}` });
  }
  const pos = {};
  for (const r of stmts.filter((r) => r.proofFile)) {
    pos[r.proofFile] = pos[key(r)] = [r.op, h0(r.stmt), h0(P(r.proofFile).proof)];
    const [pre, off] = both(input(...pos[key(r)]));
    pool.positives++;
    if (pre !== (r.openingOnly ? 0 : 1) || off !== 1) {
      pool.fails++;
      out({ pool_positive: key(r), wasm_precompile: pre, wasm_offchain: off });
    }
  }
  for (const r of P("forced.json").rows) {
    const [pre, off] = both(input(r.op, h0(r.stmt), h0(r.proof)));
    pool.forced++;
    if (pre !== 0 || off !== 0) {
      pool.fails++;
      out({ pool_forced: r.circuit, wasm_precompile: pre, wasm_offchain: off });
    }
  }
  for (const r of [...P("negatives.json").rows, ...P("negatives-aud2.json").rows]) {
    let [op, s, p] = pos[r.proofFile ?? key(r)];
    s = Array.from(s);
    p = Array.from(p);
    for (const e of r.edits) {
      const [[k, v]] = Object.entries(e);
      if (k === "op") op = v;
      else if (k === "stmt_set") s.splice(v[0], (v[1].length - 2) / 2, ...h0(v[1]));
      else if (k === "stmt_resize" || k === "proof_resize") {
        const a = k === "stmt_resize" ? s : p;
        a.length = Math.min(a.length, v);
        while (a.length < v) a.push(0);
      } else if (k === "stmt_flip") s[v[0]] ^= 1 << v[1];
      else if (k === "proof_flip") p[v[0]] ^= 1 << v[1];
      else throw new Error(`pool row ${r.name}: edit ${k}`);
    }
    const inp = input(op, s, p);
    const sha = "0x" + createHash("sha3-256").update(inp).digest("hex");
    const [pre, off] = both(inp);
    pool.negatives++;
    if (inp.length !== r.inputBytes || sha !== r.inputSha3 || pre !== 0 || off !== 0) {
      pool.fails++;
      out({ pool_negative: r.name, input_equal: inp.length === r.inputBytes && sha === r.inputSha3, pre, off });
    }
  }
  if (existsSync(`${POOL}/cheat.json`)) {
    const rows = [...P("cheat.json").rows, ...P("cheat-aud2.json").rows];
    for (const r of rows) {
      const [pre, off] = both(input(Number(r.op), h0(r.stmt), h0(r.proof ?? P(r.proofFile).proof)));
      pool.cheats++;
      if (pre !== 0 || off !== 0) {
        pool.fails++;
        out({ pool_cheat: r.name, wasm_precompile: pre, wasm_offchain: off });
      }
    }
    if (pool.cheats === 0 || pool.cheats !== rows.length) {
      pool.fails++;
      out({ pool_cheats: `${pool.cheats} replayed of ${rows.length}` });
    }
  }
  const M = P("merkle-op.json").rows;
  const wantIn = createHash("sha256");
  for (const r of M) wantIn.update(h0(r.input));
  const seenIn = createHash("sha256");
  const merkle = { rows: 0, expected: M.length, inputs_equal: false, fails: 0 };
  const CAP = 2048;
  const mo = x.alloc(CAP + 16);
  const mw = x.alloc(4);
  for (let i = 0; i < M.length; i++) {
    const r = M[i];
    const inp = h0(r.input);
    seenIn.update(inp);
    new Uint8Array(x.memory.buffer, mo, CAP + 16).fill(0xee);
    const st = x.pqz_precompile_bytes(put(inp), inp.length, mo, CAP, mw);
    const n = new DataView(x.memory.buffer).getUint32(mw, true);
    const buf = new Uint8Array(x.memory.buffer, mo, CAP + 16);
    const got = "0x" + Buffer.from(buf.subarray(0, Math.min(n, CAP))).toString("hex");
    const ok =
      st === Number(r.status) && n === Number(r.len) && got === r.output && buf.subarray(n).every((b) => b === 0xee);
    merkle.rows++;
    if (!ok) {
      merkle.fails++;
      out({
        merkle_row: i,
        name: `${r.matrix} ${r.name}`,
        status: st,
        written: n,
        want_len: Number(r.len),
        bytes_equal: got === r.output,
      });
    }
  }
  merkle.inputs_equal = seenIn.digest("hex") === wantIn.digest("hex");
  if (!merkle.inputs_equal || merkle.rows !== merkle.expected || merkle.expected === 0) merkle.fails++;
  pool.fails += merkle.fails;
  out({ merkle });
  const o = x.alloc(32);
  const st = x.pqz_precompile(put(Uint8Array.from([15, 0, 0, 0, 0])), 5, o, 32);
  const word = "0x" + Buffer.from(new Uint8Array(x.memory.buffer, o, 32)).toString("hex");
  const digest = P("selftest.json").digest;
  if (st !== 0 || word !== digest) {
    pool.fails++;
    out({ pool_selftest: st, word, want: digest });
  }
}
fails += pool.fails;
out({ pool });
out({
  cases: cases.length,
  split: SPLIT.length,
  split_rows: NEG.length,
  tax_rows: TNEG.length,
  aud2_rows: ANEG.length,
  split_row_fails: negFails,
  verify_only: verifyOnly,
  pqzl_max_legs: maxLegs,
  fails,
  node: process.version,
});
process.exit(fails ? 1 : 0);
