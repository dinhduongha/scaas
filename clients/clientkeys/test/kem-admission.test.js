// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// CTR-UA-0079: every record builder that names a KEM key and both encapsulations run the public admission check, over the `admission` rows
// of smartcontracts/vectors/pqchat/tree.json (each refused key has one fault and an accepted twin). UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as ua from "../src/ua.js";
import * as pc from "../src/pqchat.js";
import { paymentKemRecordHash } from "../src/payment-request.js";
import { kemEncapsVector } from "../src/kem.js";
import { fromHex, hex, keccak_256 } from "../src/bytes.js";

const { accepted, refused } = JSON.parse(
  readFileSync(new URL("../../../smartcontracts/vectors/pqchat/tree.json", import.meta.url)),
).admission;
const UA = "0x" + "11".repeat(32);
const ML = 0x0131;
const CODE = { "wrong scheme byte": "UAKemScheme", "wrong length": "UAKemKeyLength" };
const split = (h) => ({
  scheme: fromHex(h)[0],
  mlkemEk: hex(fromHex(h).subarray(1, -32)),
  x25519: "0x" + h.slice(-64),
});
const e = new Uint8Array(32).fill(7);

/** name -> [build from a kemPk (hex), the refusal's code of a row] */
const PATHS = {
  kemRecordMessage: [(k) => ua.kemRecordMessage(ML, { ua: UA, version: 1, kemPk: k })],
  "holderPopMessage (full or committed)": [(k) => ua.holderPopMessage(ML, { ua: UA, kemPk: k })],
  registrationAttrsDigest: [(k) => ua.registrationAttrsDigest(ML, { ua: UA, attrs: { kem: split(k) } })],
  kemKeyOf: [(k) => ua.kemKeyOf(k)],
  paymentKemRecordHash: [(k) => paymentKemRecordHash({ ua: UA, family: 2, version: 1, kemPk: k })],
  "kem.js encaps": [(k) => kemEncapsVector(fromHex(k), e, e), () => "KemCheck"],
  "pqchat.js encaps": [(k) => pc.encaps(k, e, e), (r) => r.error],
};

for (const [name, [build, code = (r) => CODE[r.error] ?? "UAKemCheck"]] of Object.entries(PATHS))
  test(`${name}: every admission row`, () => {
    assert.ok(accepted.length >= 7 && refused.length >= 17);
    for (const a of accepted) {
      assert.equal(hex(keccak_256(fromHex(a.kemPk))), a.kemHash);
      assert.doesNotThrow(() => build(a.kemPk), a.name);
    }
    for (const r of refused)
      assert.throws(
        () => build(r.kemPk),
        (x) => (x.code ?? x.message.split(":")[0]) === code(r),
        r.name,
      );
  });
