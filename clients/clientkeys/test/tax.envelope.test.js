// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The payment envelope (PTX-0011) and an opening token's sealed reference (PTX-0016): smartcontracts/vectors/tax/envelope.json,
// written by scripts/tax-vectors.mjs, through src/tax.js. Every negative changes one thing of a row that opens. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  payEnvelopeSeal,
  payEnvelopeOpen,
  payEnvelopesHash,
  payRefKey,
  payRefSeal,
  payRefOpen,
  payRefHash,
} from "../src/tax.js";
import { ephemeralVector } from "../src/kem.js";
import { fromHex, hex } from "../src/bytes.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { concatBytes, utf8ToBytes } from "../src/bytes.js";

const v = JSON.parse(readFileSync(new URL("../../../smartcontracts/vectors/tax/envelope.json", import.meta.url)));
const open = (r) => payEnvelopeOpen({ ...r, key: ephemeralVector(fromHex(r.kemSeed)) });
const plain = (r) => ({ salt: r.salt, payNo: r.payNo });

test("envelope: every row seals to its bytes and opens to the payId it names, both roles at both families", () => {
  assert.deepEqual(new Set(v.rows.map((r) => `${r.family}/${r.role}`)), new Set(["1/0", "1/1", "2/0", "2/1"]));
  for (const r of v.rows) {
    assert.equal(fromHex(r.envelope).length, 1680);
    assert.equal(hex(payEnvelopeSeal(r)), r.envelope, r.id);
    assert.deepEqual(open(r), plain(r), r.id);
  }
  assert.equal(new Set(v.rows.map((r) => r.envelope)).size, v.rows.length);
});

test("envelope: one change of a row opens nothing", () => {
  const names = new Set();
  for (const n of v.negatives) {
    const r = v.rows.find((x) => x.id === n.of);
    assert.deepEqual(open(r), plain(r), `${n.id}: the control`);
    assert.equal(open({ ...r, ...n.change }), null, n.id);
    names.add(n.id.split(":")[1].trim());
  }
  for (const what of ["payId", "token", "chainUid", "recipientUA", "kemVersion", "role", "family", "kemSeed"])
    assert.ok(names.has(what), `no negative changes ${what}`);
  assert.ok(names.has("another commitment") && names.has("a pool delivery's key"));
});

test("envelope: a plaintext the payId does not commit to is not sealed", () => {
  const r = v.rows[0];
  assert.throws(() => payEnvelopeSeal({ ...r, payNo: v.rows[2].payNo }), /payId/);
});

test("envHash: none, one of each role, both in role order", () => {
  for (const h of v.envHash) {
    const list = h.envelopes.map(({ of, kemVersion }) => {
      const r = v.rows.find((x) => x.id === of);
      return { role: r.role, envelope: r.envelope, kemVersion };
    });
    assert.equal(hex(payEnvelopesHash(list)), h.envHash, h.id);
    assert.equal(hex(payEnvelopesHash([...list].reverse())), h.envHash, `${h.id}: the order given does not matter`);
  }
  assert.equal(v.envHash.find((h) => h.envelopes.length === 0).envHash, "0x" + "00".repeat(32));
  assert.equal(new Set(v.envHash.map((h) => h.envHash)).size, v.envHash.length);
  const e = v.rows[0].envelope;
  assert.throws(() =>
    payEnvelopesHash([
      { role: 0, envelope: e, kemVersion: 1 },
      { role: 0, envelope: e, kemVersion: 1 },
    ]),
  );
  assert.throws(() => payEnvelopesHash([{ role: 0, envelope: e.slice(0, -2), kemVersion: 1 }]));
});

test("groupRef: every row seals to its bytes and opens; one change opens nothing", () => {
  for (const r of v.groupRef.rows) {
    assert.equal(fromHex(r.sealedRef).length, 80);
    assert.equal(hex(payRefKey(r)), r.key, r.id);
    assert.equal(hex(payRefSeal(r)), r.sealedRef, r.id);
    assert.equal(hex(payRefHash(r.sealedRef)), r.envHash, r.id);
    assert.deepEqual(payRefOpen(r), plain(r), r.id);
  }
  const names = new Set();
  for (const n of v.groupRef.negatives) {
    const r = v.groupRef.rows.find((x) => x.id === n.of);
    assert.deepEqual(payRefOpen(r), plain(r), `${n.id}: the control`);
    assert.equal(payRefOpen({ ...r, ...n.change }), null, n.id);
    names.add(n.id.split(":")[1].trim());
  }
  for (const what of [
    "payId",
    "token",
    "chainUid",
    "payee",
    "taxAccount",
    "auditorUA",
    "seedGrp",
    "another commitment",
  ])
    assert.ok(names.has(what), `no negative changes ${what}`);
});

test("groupRef: the key is apart from the seed's other streams and per payId", () => {
  const [a, b] = v.groupRef.rows;
  assert.equal(a.seedGrp, b.seedGrp, "two references under one seed");
  assert.notEqual(a.payId, b.payId);
  assert.notEqual(a.key, b.key);
  const enc = shake256(concatBytes(utf8ToBytes("SCAAS-PQZ-ENC-V1"), fromHex(a.seedGrp), new Uint8Array(4)), {
    dkLen: 32,
  });
  assert.notEqual(a.key, hex(enc), "Enc's stream");
});
