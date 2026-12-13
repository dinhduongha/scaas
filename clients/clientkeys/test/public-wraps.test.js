// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// PWR-0015 (public wraps plan A6): the public wrap's address, the entry's calldata and the two decoders against forge's
// smartcontracts/vectors/factory/public_wraps.json (PWR-0016), as ua-rs reads it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  publicWrapSalt,
  publicWrapAddress,
  createPublicWrapsCalldata,
  decodePublicWraps,
  decodeCreatedPublicWraps,
} from "../src/factory.js";

const PW = JSON.parse(
  readFileSync(new URL("../../../smartcontracts/vectors/factory/public_wraps.json", import.meta.url)),
);
const KIND = ["zether", "pqz"];
const lower = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, v.toLowerCase()]));
const refused = (f, name) => assert.throws(f, (e) => e.message.startsWith(name), name);

test("every row: the salt and the address, both kind numbers", () => {
  assert.equal(PW.rows.length, 12);
  for (const r of PW.rows) {
    const wrapKind = KIND[r.wrap_kind];
    assert.equal({ zether: 3, pqz: 5 }[wrapKind], r.token_kind);
    assert.equal(publicWrapSalt({ underlying: r.underlying, d: r.d }), r.salt);
    assert.equal(
      publicWrapAddress({ factory: PW.factory, underlying: r.underlying, wrapKind, d: r.d }),
      r.address.toLowerCase(),
    );
  }
  for (const d of [1, 3, 7])
    refused(
      () => publicWrapAddress({ factory: PW.factory, underlying: PW.rows[0].underlying, wrapKind: "zether", d }),
      "PublicWrapD",
    );
  refused(
    () => publicWrapAddress({ factory: PW.factory, underlying: PW.rows[0].underlying, wrapKind: 0, d: 0 }),
    "PublicWrapKind",
  );
  publicWrapAddress({ factory: PW.factory, underlying: PW.rows[0].underlying, wrapKind: "pqz", d: 6 }); // the control
});

test("the calldata column, byte for byte", () => {
  assert.equal(PW.calls.length, 4);
  for (const c of PW.calls)
    assert.equal(createPublicWrapsCalldata({ underlying: c.underlying, wrapKind: KIND[c.wrap_kind] }), c.calldata);
});

test("the answer and returned columns into their named places; each decoder refuses the other's length", () => {
  const { answer: a, returned: r } = PW;
  const w = decodePublicWraps(a.bytes);
  const flat = Object.fromEntries(
    ["zether", "pqz"].flatMap((k) => ["d0", "d2", "d6"].map((d) => [`${k}_${d}`, w[k][d]])),
  );
  assert.deepEqual(flat, lower(a.places));
  assert.deepEqual(decodeCreatedPublicWraps(r.bytes), lower(r.places));
  const cut = (h, n) =>
    "0x" +
    h
      .slice(2)
      .padEnd(n * 2, "0")
      .slice(0, n * 2);
  for (const n of [191, 193]) refused(() => decodePublicWraps(cut(a.bytes, n)), "PublicWrapLength");
  refused(() => decodePublicWraps(r.bytes), "PublicWrapLength");
  for (const n of [95, 97]) refused(() => decodeCreatedPublicWraps(cut(r.bytes, n)), "PublicWrapLength");
  refused(() => decodeCreatedPublicWraps(a.bytes), "PublicWrapLength");
  for (const i of [0, 11]) {
    const hi = (h, w) => {
      const b = h.slice(2).split("");
      b.splice((32 * w + i) * 2, 2, "0", "1");
      return "0x" + b.join("");
    };
    refused(() => decodePublicWraps(hi(a.bytes, 2)), "PublicWrapNotAnAddress");
    refused(() => decodeCreatedPublicWraps(hi(r.bytes, 1)), "PublicWrapNotAnAddress");
  }
});
