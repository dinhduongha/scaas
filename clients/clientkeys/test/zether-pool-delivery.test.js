// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L2 Task 15 (ZAP-0011, ZAP-0055): smartcontracts/vectors/zether-pool/delivery.json is what
// scripts/zether-pool-delivery-vectors.mjs gives today; the empty form hashes to 0 and a populated record to the keccak of
// its ABI encoding, which moves with any byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  deliveryHash,
  deliveryRows,
  deliveryWellFormed,
  sealingVectors,
} from "../scripts/zether-pool-delivery-vectors.mjs";
import { fromHex, hex, keccak_256 } from "../src/bytes.js";
import * as zp from "../src/zether-pool.js";
import { gcmsiv } from "@noble/ciphers/aes.js";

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

// --- zether-pool L3 Task 6 (ZAP-0055, ZAP-0054's delivery KDF and AAD, ZAP-0076's wire forms) ---

const S = file.sealing;
const B = fromHex;
const tryCode = (fn) => {
  try {
    fn();
    return "accept";
  } catch (e) {
    if (!e.code) throw e;
    return e.code;
  }
};

test("the sealing lists regenerate byte for byte; L2's rows untouched", () => {
  assert.deepEqual(S, JSON.parse(JSON.stringify(sealingVectors())));
  assert.deepEqual(Object.keys(file), ["note", "version", "rows", "sealing"]);
});

test("each sealed row opens again from its key and AAD; each kemCt decapsulates to its kemSecret", () => {
  assert.equal(S.sealed.length, 3);
  for (const r of S.sealed) {
    const ct = B(r.kemCt);
    assert.equal(ct.length, 1600, r.name);
    assert.equal(hex(ct.subarray(0, 1568)), r.mlkemCt);
    assert.equal(hex(ct.subarray(1568)), r.x25519Eph);
    assert.equal(B(r.sealedNote).length, 93);
    assert.equal(B(r.plaintext).length, 77);
    const key = zp.paymentKem(B(r.kemSeed));
    assert.equal(hex(key.kemPkHash), r.kemPkHash);
    assert.equal(hex(key.key.decaps(ct.subarray(0, 1568), ct.subarray(1568))), r.kemSecret, r.name);
    const dk = zp.deliveryKey(1, B(r.kemSecret), B(r.chainUid), B(r.token), B(r.leaf));
    assert.equal(hex(dk), r.key);
    assert.equal(r.aad, hex(Uint8Array.of(1)) + r.chainUid.slice(2) + r.token.slice(2) + r.leaf.slice(2));
    const pt = gcmsiv(B(r.key), new Uint8Array(12), B(r.aad)).decrypt(B(r.sealedNote));
    assert.equal(hex(pt), r.plaintext, r.name);
    assert.equal(
      BigInt(r.leaf),
      zp.leafOf(
        { ...r.note, v: BigInt(r.note.v), label: BigInt(r.note.label), rho: BigInt(r.note.rho) },
        BigInt(r.owner),
      ),
    );
    let memo = new Uint8Array(0);
    if (r.creator) {
      const c = r.creatorMemo;
      memo = B(c.memo);
      assert.equal(memo.length, 49);
      assert.equal(hex(zp.creatorMemoKey(B(c.fvkSeed), B(r.chainUid), B(r.token), BigInt(r.leaf))), c.key);
      assert.equal(c.aad, r.chainUid + r.token.slice(2) + r.leaf.slice(2));
      const m = gcmsiv(B(c.key), new Uint8Array(12), B(c.aad)).decrypt(memo);
      assert.equal(hex(m), c.plaintext);
      assert.equal(m.length, 33);
      assert.equal(m[32], r.note.passed);
    }
    const d = { kemScheme: 1, kemCt: ct, sealedNote: B(r.sealedNote), creatorMemo: memo };
    assert.ok(deliveryWellFormed(d, r.creator), r.name);
    assert.equal(deliveryHash(d), r.deliveryHash, `${r.name}: L2's deliveryHash`);
  }
  const p0 = S.sealed.find((r) => r.name === "creator/passed0");
  assert.equal(p0.creator, true);
  assert.equal(p0.note.passed, 0, "a passed = 0 record under CREATOR");
});

test("the openings: the right key opens; another version's key, token, chain word, family and order do not", () => {
  assert.equal(S.openings.length, 26, "openings: every row run (RFP-0004)");
  for (const r of S.openings) {
    let got;
    if (r.mode === "delivery") {
      const key = zp.paymentKem(B(r.kemSeed)).key;
      got = tryCode(() =>
        zp.openDelivery({
          kemKey: key,
          kemCt: B(r.kemCt),
          sealedNote: B(r.sealedNote),
          chainUid: B(r.chainUid),
          token: B(r.token),
          leaf: BigInt(r.leaf),
          addressOf: () => BigInt(r.owner),
        }),
      );
    } else if (r.mode === "aead") {
      const aad = zp.deliveryAad(r.family, B(r.chainUid), B(r.token), B(r.anchor));
      assert.equal(hex(aad), r.aad, `${r.name}: the AAD of its fields`);
      got = tryCode(() => zp.aeadOpen(B(r.key), aad, B(r.sealedNote)));
    } else {
      got = tryCode(() => zp.openCreatorMemo(B(r.fvkSeed), B(r.chainUid), B(r.token), BigInt(r.leaf), B(r.memo)));
    }
    assert.equal(got, r.outcome, r.name);
  }
  const by = Object.fromEntries(S.openings.map((r) => [r.name, r.outcome]));
  assert.deepEqual(
    [by["right-key"], by["other-version-key"], by["other-token"], by["other-chain"], by["kemCt-reversed"]],
    ["accept", "Aead", "Aead", "Aead", "Aead"],
  );
  assert.deepEqual(
    [by["aad/right"], by["aad/other-token"], by["aad/other-chain"], by["aad/other-family"]],
    ["accept", "Aead", "Aead", "Aead"],
  );
  // R2-7: two deliveries under one anchor leaf, both tags verifying, one rebuilding the leaf and one not
  assert.equal(by["leaf/other"], "LeafMismatch");
  const [a, b] = ["right-key", "leaf/other"].map((n) => S.openings.find((r) => r.name === n));
  assert.equal(a.leaf, b.leaf);
  assert.deepEqual([by["memo/passed"], by["memo/passed0"], by["memo/other-token"]], ["accept", "accept", "Aead"]);
  // C-1: the malformed forms ua-rs refuses, refused here too (a passed byte 2, a word + r; lengths and leaf >= r first)
  assert.deepEqual(
    ["passed/2", "passed/2-unpassed", "label/+r", "rho/+r", "memo/passed2"].map((n) => by[n]),
    ["LeafMismatch", "LeafMismatch", "LeafMismatch", "LeafMismatch", "Aead"],
  );
  for (const n of ["kemCt/1599", "kemCt/1601", "sealedNote/92", "sealedNote/94", "leaf/r", "memo/48", "memo/50"])
    assert.equal(by[n], "Argument", n);
});

const fieldsOf = (f) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, B(v)]));

test("the payment request and the resend: fixed lengths before any parse, a_k < r, the key's hash, the pool", () => {
  assert.equal(S.requests.length, 30, "requests: every row run (RFP-0004)");
  assert.equal(S.resends.length, 14, "resends: every row run (RFP-0004)");
  for (const r of S.requests)
    assert.equal(
      tryCode(() => zp.requestCheck(fieldsOf(r.fields), fieldsOf(r.paying))),
      r.outcome,
      r.name,
    );
  for (const r of S.resends)
    assert.equal(
      tryCode(() => zp.resendCheck(fieldsOf(r.fields))),
      r.outcome,
      r.name,
    );
  const by = Object.fromEntries(S.requests.map((r) => [r.name, r]));
  for (const [n] of zp.REQUEST)
    for (const x of ["short", "long"]) assert.equal(by[`${n}/${x}`].outcome, "Argument", `${n}/${x}`);
  assert.equal(by["kemPk/long"].outcome, "Argument", "the length before the key's hash");
  assert.equal(by["aK/r"].outcome, "Argument");
  assert.equal(by["aK/r-1"].outcome, "accept");
  assert.equal(by["kemPk/not-its-hash"].outcome, "KemHashMismatch");
  assert.equal(by["foreign/token"].outcome, "AnonRequestForeign");
  assert.equal(by["foreign/chain"].outcome, "AnonRequestForeign");
  assert.equal(by.genuine.outcome, "accept");
  for (const n of ["family/2", "family/0", "fields/missing-aK", "fields/extra"])
    assert.equal(by[n].outcome, "Argument", n);
  assert.equal(by["kemVersion/0x0102030405060708"].kemVersion, 0x0102030405060708n.toString());
  const rs = Object.fromEntries(S.resends.map((r) => [r.name, r]));
  for (const [n] of zp.RESEND)
    for (const x of ["short", "long"]) assert.equal(rs[`${n}/${x}`].outcome, "Argument", `${n}/${x}`);
  assert.equal(rs["kemVersion/0x0102030405060708"].fields.kemVersion, "0x0102030405060708");
  assert.equal(rs.genuine.fields.kemCt, S.sealed[0].kemCt, "split as a delivery record's");
});

test("the control: a request from the seed's family-1 key and address, sealed to and opened by that seed", () => {
  const c = S.control;
  const d = JSON.parse(
    readFileSync(
      fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/derivations.json", import.meta.url)),
    ),
  );
  const seed = d.seeds.find((x) => x.id === c.seed);
  const v = seed.versions.find((x) => x.version === c.kemVersion);
  const addr = v.addresses.find((x) => x.k === c.note.k);
  assert.equal(c.request.aK, addr.a, "a_k of derivations.json");
  assert.equal(c.request.kemPkHash, v.kemPkHash);
  assert.equal(hex(keccak_256(B(c.request.kemPk))), v.kemPkHash);
  assert.equal(c.request.recipient, seed.ua);
  const kem = d.paymentKem[0].versions.find((x) => x.version === c.kemVersion);
  const opened = zp.openDelivery({
    kemKey: zp.paymentKem(B(kem.seed)).key,
    kemCt: B(c.kemCt),
    sealedNote: B(c.sealedNote),
    chainUid: B(c.request.chainUid),
    token: B(c.request.token),
    leaf: BigInt(c.leaf),
    addressOf: () => BigInt(addr.a),
  });
  assert.equal(opened.v.toString(), c.note.v);
  assert.deepEqual(c.opened, c.note);
});
