// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L2 Task 15 (ZAP-0011, ZAP-0055): smartcontracts/vectors/zether-pool/delivery.json is what
// scripts/zether-pool-delivery-vectors.mjs gives today; the empty form hashes to 0 and a populated record to the keccak of
// its ABI encoding, which moves with any byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { deliveryHash, deliveryRows, deliveryWellFormed } from "../scripts/zether-pool-delivery-vectors.mjs";
import { fromHex } from "../src/bytes.js";

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/delivery.json", import.meta.url))),
);
const ZERO = `0x${"00".repeat(32)}`;
const of = (r) => ({
  kemScheme: r.kemScheme,
  kemCt: fromHex(r.kemCt),
  sealedNote: fromHex(r.sealedNote),
  creatorMemo: fromHex(r.creatorMemo),
});

test("delivery vectors regenerate byte for byte", () => {
  assert.deepEqual(file.rows, deliveryRows());
});

test("the empty form hashes to zero; a populated record does not, and one byte moves it", () => {
  const rows = Object.fromEntries(file.rows.map((r) => [r.name, r]));
  assert.equal(rows.empty.deliveryHash, ZERO);
  for (const name of ["populated/creator", "populated/lineage"]) {
    const d = of(rows[name]);
    assert.notEqual(deliveryHash(d), ZERO, name);
    d.sealedNote[0] ^= 1;
    assert.notEqual(deliveryHash(d), rows[name].deliveryHash, name);
  }
});

test("well-formedness: the populated rows pass, every malformed row fails, each under its own mode", () => {
  for (const r of file.rows) assert.equal(deliveryWellFormed(of(r), r.creator), r.result === "ok", r.name);
  assert.equal(file.rows.filter((r) => r.result === "ok").length, 4);
});
