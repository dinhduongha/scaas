// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The taxed payment's rule block and its known answers (PTX-0001 to PTX-0004, PTX-0010, PTX-0012, PTX-0013):
// smartcontracts/vectors/tax/rule.json, written by scripts/tax-vectors.mjs, through src/tax.js. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { TAX_BLOCK_WORDS, taxBlock, taxRefusal, publicFeeFloor, taxClassRefusal } from "../src/tax.js";
import { metaPayId } from "../src/evm.js";
import { hex } from "../src/bytes.js";
import { failedRules, selfTest } from "../scripts/tax-vectors.mjs";

const rule = JSON.parse(readFileSync(new URL("../../../smartcontracts/vectors/tax/rule.json", import.meta.url)));
const answer = (r) => taxRefusal(r) ?? "accept";

test("blockOrder: the layout row's twelve words, pairwise different, are its 384 bytes, word for word", () => {
  const { words, block } = rule.layout;
  assert.deepEqual(Object.keys(words), TAX_BLOCK_WORDS);
  assert.deepEqual(TAX_BLOCK_WORDS, [
    "payee",
    "taxAccount",
    "feePayee",
    "taxRateLo",
    "taxFloor",
    "taxRateHi",
    "taxCap",
    "minAmt",
    "feeRateLo",
    "feeFloor",
    "payId",
    "envHash",
  ]);
  const b = taxBlock(words);
  assert.equal(b.length, 384);
  assert.equal(hex(b), block);
  assert.equal(new Set(TAX_BLOCK_WORDS.map((_, i) => hex(b.subarray(32 * i, 32 * i + 32)))).size, 12);
});

test("taxBlock refuses a word outside its range, each beside the row that passes", () => {
  const w = rule.layout.words;
  for (const k of ["taxRateLo", "taxRateHi", "feeRateLo"]) {
    taxBlock({ ...w, [k]: "1000000" });
    assert.throws(() => taxBlock({ ...w, [k]: "1000001" }), new RegExp(k));
  }
  for (const k of ["taxFloor", "taxCap", "minAmt", "feeFloor"]) {
    taxBlock({ ...w, [k]: String(2n ** 64n - 1n) });
    assert.throws(() => taxBlock({ ...w, [k]: String(2n ** 64n) }), new RegExp(k));
  }
  const none = { ...w, feePayee: "0x" + "00".repeat(32), feeRateLo: "0", feeFloor: "0" };
  taxBlock(none);
  for (const k of ["feeRateLo", "feeFloor"]) assert.throws(() => taxBlock({ ...none, [k]: "1" }), /fee words/);
  const { minAmt: _, ...short } = w;
  assert.throws(() => taxBlock(short), /minAmt/);
});

test("every row of rule.json: its answer and its public fee floor", () => {
  assert.ok(rule.rows.length >= 30);
  for (const r of rule.rows) {
    assert.equal(answer(r), r.answer, r.id);
    assert.equal(String(publicFeeFloor(r.words)), r.publicFeeFloor, r.id);
  }
  for (const n of ["accept", "TAX_BELOW_FLOOR", "TAX_ABOVE_CAP", "NET_BELOW_MIN", "FEE_BELOW_FLOOR", "AMOUNT_RANGE"])
    assert.ok(
      rule.rows.some((r) => r.answer === n),
      n,
    );
});

test("every negative row fails exactly one of (L), (U), (M), (F), (R), by the floor forms", () => {
  for (const r of rule.rows) assert.equal(failedRules(r).length, r.answer === "accept" ? 0 : 1, r.id);
});

test("width rows: AMOUNT_RANGE before any rule", () => {
  assert.equal(rule.width.length, 7); // fourth review fable X1-3: 6 -> 7
  for (const r of rule.width) assert.equal(answer(r), "AMOUNT_RANGE", r.id);
  // a width of one amount decides before a rule that also fails: T = 2^64 with N below minAmt is not NET_BELOW_MIN
  const m = rule.rows.find((r) => r.answer === "NET_BELOW_MIN");
  assert.equal(answer(m), "NET_BELOW_MIN");
  assert.equal(answer({ ...m, T: String(2n ** 64n) }), "AMOUNT_RANGE");
});

test("the balance: the total, one short, and (R) named before it", () => {
  const r = rule.rows.find((x) => x.id === "fee (c) 10 %, floor 7: F = 7");
  const total = BigInt(r.N) + BigInt(r.T) + BigInt(r.F) + BigInt(r.fee);
  assert.equal(taxRefusal(r, total), null);
  assert.equal(taxRefusal(r, total - 1n), "BALANCE_BELOW_TOTAL");
  const over = rule.rows.find((x) => x.answer === "AMOUNT_RANGE");
  assert.equal(taxRefusal(over, 0n), "AMOUNT_RANGE");
});

test("a malformed row is an error, never an answer: F without a fee leg, a fee word without a fee payee", () => {
  const r = rule.rows[0];
  assert.equal(taxRefusal(r), null);
  assert.throws(() => taxRefusal({ ...r, F: "1" }), /fee leg/);
  assert.throws(() => taxRefusal({ ...r, words: { ...r.words, feeFloor: "1" } }), /fee words/);
  assert.throws(() => taxRefusal({ ...r, N: "-1" }), /N/);
  assert.throws(() => taxRefusal({ ...r, N: -1n }), /negative/);
});

test("class rows: the token's answer by name, the builder's where the token's words hold", () => {
  assert.equal(rule.classes.rows.length, 6);
  for (const r of rule.classes.rows) {
    const got = taxClassRefusal(
      rule.classes.classes.map((c) => ({ ...c, retired: r.retired.includes(c.taxClass) })),
      r.call,
    );
    assert.deepEqual(got, r.token, r.id);
    if (r.token === null) assert.equal(answer({ ...r.call, F: "0", fee: "0" }), r.builder, r.id);
  }
});

test("metaPayId rows: the public commitment with save = false", () => {
  assert.ok(rule.metaPayId.length >= 2);
  for (const r of rule.metaPayId) {
    assert.equal(r.meta.save, false);
    assert.equal(metaPayId(r.meta), r.payId, r.id);
  }
});

test("the generator: --check regenerates the file; its two self-test controls are refused", () => {
  assert.deepEqual(selfTest(), ["two rules fail", "a width row among the negatives"]);
  const p = spawnSync(process.execPath, [
    fileURLToPath(new URL("../scripts/tax-vectors.mjs", import.meta.url)),
    "--check",
  ]);
  assert.equal(p.status, 0, String(p.stderr));
});

test("one changed cell turns the reader red", () => {
  const r = structuredClone(rule.rows.find((x) => x.answer === "accept" && x.N === "1000"));
  assert.equal(answer(r), r.answer);
  r.T = String(BigInt(r.T) - 1n);
  assert.notEqual(answer(r), r.answer);
});
