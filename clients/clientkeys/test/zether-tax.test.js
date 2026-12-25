// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The Zether taxed payment's ids, statement bytes and range list (ZTX-0010, ZTX-0011, ZTX-0013) through src/zether-tax.js,
// against smartcontracts/vectors/zether/tax_{ids,ranges}.json, which zether-prover writes. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { zetherTaxOpTag, zetherTaxProofSystemId, zetherTaxRanges, zetherTaxStatement } from "../src/zether-tax.js";
import { hex, word } from "../src/bytes.js";

const load = (n) => JSON.parse(readFileSync(new URL(`../../../smartcontracts/vectors/zether/${n}`, import.meta.url)));
const ids = load("tax_ids.json");
const ranges = load("tax_ranges.json");

test("the two constants", () => {
  assert.equal(hex(zetherTaxProofSystemId()), ids.proofSystemIdTax);
  assert.equal(hex(zetherTaxOpTag()), ids.opTag);
  assert.equal(ids.proofSystemIdTax, "0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534");
  assert.equal(ids.opTag, "0x4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea");
});

test("the statement's bytes, four forms", () => {
  assert.equal(ids.statements.length, 4);
  for (const s of ids.statements) assert.equal(hex(zetherTaxStatement(s)), s.statement);
  const s = ids.statements[3];
  const out = (o) => () => zetherTaxStatement({ ...s, ...o });
  assert.throws(out({ taxClass: 0 }), /taxClass/);
  assert.throws(out({ taxClass: 17 }), /taxClass/);
  assert.throws(out({ legs: s.legs.slice(0, 2) }), /legs/);
  // a hole counts in `length` and is skipped by `flatMap` (Codex U2-4)
  for (const x of ids.statements)
    for (let j = 0; j < x.legs.length; j++) {
      const legs = x.legs.slice();
      delete legs[j];
      assert.throws(() => zetherTaxStatement({ ...x, legs }), /legs/, `leg ${j} missing`);
    }
  assert.throws(out({ words: { ...s.words, taxRateLo: "1000001" } }), /taxRateLo/);
  assert.throws(out({ header: { ...s.header, fee: String(2n ** 64n) } }), /fee/);
  // ABS-0011: a direct call's word is 0 exactly without the auditor's copies; both forms encode above
  const [plain, copies] = ids.statements;
  for (const [x, envelopeBinding] of [
    [plain, copies.header.envelopeBinding],
    [copies, plain.header.envelopeBinding],
  ])
    assert.throws(
      () => zetherTaxStatement({ ...x, header: { ...x.header, envelopeBinding } }),
      /envelopeBinding/,
    );
  assert.throws(out({ dOut: s.dOut.slice(0, -2) }), /dOut/);
});

test("the range list of every setting", () => {
  assert.equal(ranges.rows.length, 24);
  const R = bls12_381.fields.Fr.ORDER;
  for (const r of ranges.rows) {
    const got = zetherTaxRanges(r.words);
    assert.equal(got.wide, r.wide, r.id);
    const text = got.ranges.map(({ row, width, on }) => ({
      row,
      width,
      on: on.map(String),
      scalars: on.map((v) => hex(word(((v % R) + R) % R))),
    }));
    assert.deepEqual(text, r.ranges, r.id);
  }
});

test("one changed cell turns the reader red", () => {
  const r = structuredClone(ranges.rows[0]);
  r.words.taxRateLo = String(BigInt(r.words.taxRateLo) + 1n);
  assert.notDeepEqual(
    zetherTaxRanges(r.words).ranges.map((x) => x.on.map(String)),
    r.ranges.map((x) => x.on),
  );
});
