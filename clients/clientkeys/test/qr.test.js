// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The QR payloads of a `pay-request` (CLI-QR-0002 to 0005, CLI-QR-0008): the committed rows are the generator's, the chain keys are the
// one table every reader loads, and a signed row's digest is the message its payee's key signed. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { qrVectors } from "../scripts/qr-vectors.mjs";
import { QR, checkChainKeys, payRequestDigest, qrAssemble, qrFromReadable, qrFromText } from "../src/qr.js";
import { fromHex, hex } from "../src/bytes.js";

const DIR = new URL("../../../smartcontracts/vectors/qr/", import.meta.url);
const file = (name) => JSON.parse(readFileSync(new URL(name, DIR), "utf8"));

test("the committed rows are the generator's", () => {
  for (const [name, v] of Object.entries(qrVectors()))
    assert.equal(readFileSync(new URL(name, DIR), "utf8"), JSON.stringify(v, null, 1) + "\n", name);
});

test("every row reads back from each of its forms", () => {
  const { rows } = file("pay_request.json");
  const keys = file("chain_keys.json").rows;
  assert.ok(rows.length > 30);
  for (const r of rows) {
    const p = qrAssemble(r.parts.map(fromHex));
    assert.deepEqual(p.request, r.request, r.id);
    assert.deepEqual(p.signature, r.signature, r.id);
    assert.equal(hex(payRequestDigest(p)), r.digest, r.id);
    assert.deepEqual(qrFromText(r.text), p, r.id);
    if (r.readable) assert.deepEqual(qrFromReadable(r.readable, keys), p, r.id);
  }
});

test("a chain key names one pair and a pair one key", () => {
  const keys = file("chain_keys.json").rows;
  const [a, b] = keys;
  assert.throws(() => checkChainKeys([a, { ...b, key: a.key }]));
  assert.throws(() => checkChainKeys([a, { ...a, key: "another" }]));
  assert.deepEqual(checkChainKeys(keys), keys);
  assert.equal(QR.PART, 2953);
});
