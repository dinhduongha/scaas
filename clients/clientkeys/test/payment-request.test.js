// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25b): the published payment request's typed record against
// smartcontracts/vectors/ua/payment_request.json (forge reproduces the same rows, test/ua/PaymentRequest.t.sol).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { fromHex, hex, keccak_256, utf8ToBytes } from "../src/bytes.js";
import {
  PAYMENT_REQUEST_TYPE,
  PAYMENT_REQUEST_TYPEHASH,
  paymentRequestHash,
  paymentRequestDigest,
  paymentRequestMessage,
  PAYMENT_KEM_RECORD_TYPEHASH,
  paymentKemRecordHash,
  paymentKemRecordDigest,
  paymentKemRecordMessage,
  PURPOSE_PAYMENT_KEM,
} from "../src/payment-request.js";
import { paymentRows } from "../scripts/ua-payment-vectors.mjs";
import { dir } from "./ua-vectors-dir.js";

const V = JSON.parse(readFileSync(new URL("payment_request.json", dir)));

test("the file is the generator's", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(paymentRows())), V);
});

test("UAPaymentRequestRecord typehash pinned", () => {
  // Task 25d: 0xa02d6f3b…e629 -> 0xb0a40e7b…2f8a; the old value reproduced from the old type string
  const old =
    "UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,uint32 k,bytes aK)";
  assert.equal(hex(keccak_256(utf8ToBytes(old))), "0xa02d6f3b1d5c7d39fa8797c4ba23c510b170dac6df64637e9cb0aec11b03e629");
  assert.equal(
    PAYMENT_REQUEST_TYPE,
    "UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)",
  );
  assert.equal(hex(PAYMENT_REQUEST_TYPEHASH), "0xb0a40e7b288cdbf3f6ea996e441604a4d80979a33e50a4048297c0a058a02f8a");
  assert.equal(V.typehash, hex(PAYMENT_REQUEST_TYPEHASH));
});

test("each row: hashStruct, digest, message, a signature by the row's key", () => {
  assert.deepEqual(
    V.rows.map((r) => r.record.family),
    [1, 1, 2, 2],
  );
  // per family the word zero, then set to the hash of the family's kemRecords key at that record's version (Task 25d)
  V.rows.forEach((r, i) => {
    const kr = V.kemRecords[i >> 1].record;
    if (i % 2 === 0) assert.equal(r.record.kemPkHash, "0x" + "00".repeat(32));
    else {
      assert.equal(r.record.kemPkHash, hex(keccak_256(fromHex(kr.kemPk))));
      assert.equal(r.record.kemVersion, kr.version);
    }
  });
  for (const r of V.rows) {
    assert.equal(hex(paymentRequestHash(r.record)), r.hashStruct);
    assert.equal(hex(paymentRequestDigest(r.record)), r.digest);
    const m = paymentRequestMessage(V.signer.kind, r.record);
    assert.equal(hex(m), r.message);
    const sig = fromHex(r.signature);
    const pub = secp256k1.Signature.fromBytes(sig.subarray(0, 64), "compact")
      .addRecoveryBit(sig[64] - 27)
      .recoverPublicKey(m)
      .toBytes(false)
      .subarray(1);
    assert.equal(hex(pub), V.signer.keyData);
  }
});

test("every field is bound; the family's aK length and a non-zero token are required", () => {
  const r = V.rows[3].record;
  const h = hex(paymentRequestHash(r));
  const bump = {
    ua: "0x" + "11".repeat(32),
    family: 1,
    chainUid: "0x" + "22".repeat(32),
    seq: 5,
    kemVersion: 10,
    kemPkHash: "0x" + "00".repeat(32),
    k: 6,
  };
  for (const [f, v] of Object.entries(bump)) {
    const x = { ...r, [f]: v };
    if (f === "family") x.aK = V.rows[0].record.aK;
    assert.notEqual(hex(paymentRequestHash(x)), h, f);
  }
  assert.notEqual(hex(paymentRequestHash({ ...r, token: "0x" + "33".repeat(20) })), h);
  assert.notEqual(hex(paymentRequestHash({ ...r, aK: "0x" + "44".repeat(64) })), h);
  assert.throws(() => paymentRequestHash({ ...r, aK: "0x" + "44".repeat(32) }), /UAPaymentRequestLength/);
  assert.throws(
    () => paymentRequestHash({ ...V.rows[0].record, aK: "0x" + "44".repeat(64) }),
    /UAPaymentRequestLength/,
  );
  assert.throws(() => paymentRequestHash({ ...r, token: "0x" + "00".repeat(20) }), /UAPaymentRequestToken/);
  assert.throws(() => paymentRequestHash({ ...r, family: 0 }), /PaymentKemFamily/);
  assert.throws(() => paymentRequestHash({ ...r, family: 3 }), /PaymentKemFamily/);
  // Task 25d: kemPkHash is required, 32 bytes (zero written out when the request names no key)
  const { kemPkHash, ...absent } = r;
  assert.ok(kemPkHash);
  assert.throws(() => paymentRequestHash(absent), /kemPkHash must be 32 bytes/); // the named error, not a hex one (review B-2)
  assert.throws(() => paymentRequestHash({ ...r, kemPkHash: "0x" + "55".repeat(31) }), /kemPkHash must be 32 bytes/);
  const one = fromHex(r.kemPkHash);
  one[31] ^= 1;
  assert.notEqual(hex(paymentRequestHash({ ...r, kemPkHash: hex(one) })), h, "one bit of kemPkHash");
});

const recover = (sig, m) =>
  hex(
    secp256k1.Signature.fromBytes(fromHex(sig).subarray(0, 64), "compact")
      .addRecoveryBit(fromHex(sig)[64] - 27)
      .recoverPublicKey(m)
      .toBytes(false)
      .subarray(1),
  );

test("review C-1: UAPaymentKemRecord rows, both families; every field bound", () => {
  assert.equal(
    V.kemRecordType,
    "UAPaymentKemRecord(bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash)",
  );
  assert.equal(V.kemRecordTypehash, hex(PAYMENT_KEM_RECORD_TYPEHASH));
  assert.deepEqual(
    V.kemRecords.map((r) => r.record.family),
    [1, 2],
  );
  for (const r of V.kemRecords) {
    assert.equal(hex(paymentKemRecordHash(r.record)), r.hashStruct);
    assert.equal(hex(paymentKemRecordDigest(r.record)), r.digest);
    const m = paymentKemRecordMessage(V.signer.kind, r.record);
    assert.equal(hex(m), r.message);
    assert.equal(recover(r.signature, m), V.signer.keyData);
  }
  const r = V.kemRecords[0].record;
  const h = hex(paymentKemRecordHash(r));
  const pk = fromHex(r.kemPk);
  pk[100] ^= 1;
  for (const x of [{ ua: "0x" + "11".repeat(32) }, { family: 2 }, { version: 10 }, { kemPk: hex(pk) }])
    assert.notEqual(hex(paymentKemRecordHash({ ...r, ...x })), h, Object.keys(x)[0]);
  assert.equal(hex(paymentKemRecordHash({ ...r, version: 0 })).length, 66, "version 0 is a payment KEM version");
  assert.throws(() => paymentKemRecordHash({ ...r, family: 3 }), /PaymentKemFamily/);
  assert.throws(() => paymentKemRecordHash({ ...r, kemPk: "0x02" + r.kemPk.slice(4) }), /UAKemScheme/);
  assert.throws(() => paymentKemRecordHash({ ...r, kemPk: r.kemPk.slice(0, -2) }), /UAKemKeyLength/);
  assert.throws(() => paymentKemRecordHash({ ...r, kemPk: "0x" }), /UAKemKeyLength/);
});

test("review C-1: the registration row carries family 1's entry, signed as its record", () => {
  const g = V.registration;
  assert.equal(g.attrs.paymentKems.length, 1);
  const e = g.attrs.paymentKems[0];
  assert.equal(e.family, V.kemRecords[0].record.family);
  assert.equal(e.version, String(V.kemRecords[0].record.version), "a uint64 as decimal digits (the node's form)");
  assert.equal(e.sig.signature, V.kemRecords[0].signature);
  assert.deepEqual(e.sig.members, []);
});

test("review Codex F-1: the ML-DSA-65 registration row; its entry signed by the registering key over its record", async () => {
  const { verifyUA } = await import("../src/pq.js");
  const { POP_V2_TAG, registrationAttrsDigest, deriveUA } = await import("../src/ua.js");
  const g = V.mldsaRegistration;
  const pk = fromHex(g.keyData);
  assert.equal(g.kind, 0x0131);
  assert.equal(hex(deriveUA(g.kind, pk)), g.ua);
  const { paymentKems, ...attrs } = g.attrs;
  const rd = registrationAttrsDigest(g.kind, { ua: g.ua, keyData: pk, attrs });
  assert.ok(verifyUA("mldsa65", pk, POP_V2_TAG, rd, fromHex(g.pop)), "pop");
  const e = paymentKems[0];
  assert.equal(e.family, 2);
  const kemPk = V.kemRecords[1].record.kemPk;
  const d = paymentKemRecordDigest({ ua: g.ua, family: 2, version: 0, kemPk });
  assert.equal(hex(d), g.entryDigest);
  assert.ok(verifyUA("mldsa65", pk, PURPOSE_PAYMENT_KEM, d, fromHex(e.sig.signature)), "entry");
  assert.ok(!verifyUA("mldsa65", pk, PURPOSE_PAYMENT_KEM, d, fromHex(g.pop)), "the pop is not the entry's");
});

test("review Codex F-3: a field is a bigint, a safe integer or decimal digits; anything else refused, never changed", () => {
  const r = { ...V.rows[0].record };
  for (const [f, v] of [
    ["seq", ""],
    ["family", true],
    ["kemVersion", 9007199254740993],
    ["k", " 7 "],
    ["kemVersion", "0x10"],
  ])
    assert.throws(() => paymentRequestHash({ ...r, [f]: v }), /not an integer/, `${f} ${JSON.stringify(v)}`);
  assert.throws(() => paymentKemRecordHash({ ...V.kemRecords[0].record, version: "" }), /not an integer/);
  // above 2^53 as exact decimal digits: accepted, and equal to the bigint
  assert.equal(
    hex(paymentRequestHash({ ...r, kemVersion: "9007199254740993" })),
    hex(paymentRequestHash({ ...r, kemVersion: 9007199254740993n })),
  );
});
