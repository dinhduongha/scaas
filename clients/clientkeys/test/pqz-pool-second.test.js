// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// SAU-0033: the pool's structs with a second auditor: their type strings are the contracts', the rows of
// smartcontracts/vectors/pqz-pool/typed-second-auditor.json recompute, and every field is bound, the relayer and the fee recipient
// too. `clients/ua-rs` holds its builders to the same rows. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as P from "../src/pqz-pool.js";
import { rows } from "../scripts/pqz-pool-second-vectors.mjs";

const read = (f) => readFileSync(new URL(`../../../smartcontracts/${f}`, import.meta.url), "utf8");

test("the type strings are the contracts'", () => {
  const sol = read("evm/src/pqz/pool/PqzPoolSecondAuditorTypes.sol");
  const theirs = [...sol.matchAll(/"(PqzPool\w+SecondAuditor\([^"]+)"/g)].map((m) => m[1]);
  assert.equal(theirs.length, 4);
  assert.deepEqual(Object.values(P.POOL_SECOND_AUDITOR_TYPES).sort(), theirs.sort());
  for (const [name, str] of Object.entries(P.POOL_SECOND_AUDITOR_TYPES)) assert.equal(P.typeString(name), str, name);
});

test("the rows recompute and bind every field", () => {
  const file = JSON.parse(read("vectors/pqz-pool/typed-second-auditor.json"));
  assert.deepEqual(file.rows, rows());
  const last = (v) => (typeof v === "object" ? { ...v, [Object.keys(v)[0]]: last(Object.values(v)[0]) } : flip(v));
  const flip = (v) => (String(v).startsWith("0x") ? v.slice(0, -1) + (v.endsWith("0") ? "1" : "0") : BigInt(v) ^ 1n);
  for (const r of file.rows) {
    assert.equal(P.ctxOf(r.struct, r.value), r.ctx, r.struct);
    for (const [k, v] of Object.entries(r.value))
      assert.notEqual(P.ctxOf(r.struct, { ...r.value, [k]: last(v) }), r.ctx, `${r.struct}.${k}`);
  }
});
