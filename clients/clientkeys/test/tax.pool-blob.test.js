// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The blobs of a taxed pool payout read by their record (spec 2026-12-22-pqz-pool-taxed-payment PPX-0043, PPX-0044): the ones the
// contract wrote, of each of its forms (smartcontracts/vectors/pqz-pool/<set>/entries.json), against the call's own fields.
// UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { concatBytes, fromHex, hex } from "../src/bytes.js";
import { poolTaxBlob } from "../src/tax.js";

const SET = { n: 2304, qBits: 46 };
// the lengths of an envelope, an opening and a sealed reference (CTR-PQZ-0040, PTX-0016), not read from the module
const [ENVELOPE, OPENING, SEALED_REF] = [1568 + 32 + 80, 1568 + 32 + 48, 80];
const read = (f) =>
  JSON.parse(readFileSync(new URL(`../../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/${f}`, import.meta.url)));
const find = (v) =>
  v === null || typeof v !== "object" ? [] : v.entry === "mtxPoolPayWithTax" ? [v] : Object.values(v).flatMap(find);

test("every object of the contract's blobs at its place", () => {
  const rows = find(read("entries.json"));
  assert.equal(rows.length, 6);
  for (const e of rows) {
    const { out, mainBlob, feeBlob } = read(e.rowFile);
    const [a, r] = [e.args, { ...e.record, part: Number(e.record.part) }];
    const b = poolTaxBlob(fromHex(mainBlob), r, SET);
    const same = (got, want, k) => assert.equal(got === null ? "0x" : hex(got), want, `${e.relation}: ${k}`);
    const opening = (k) => hex(concatBytes(...["mlkemCt", "x25519Eph", "sealedSeed"].map((f) => fromHex(out[k][f]))));
    const legOf = (l, v, copy, ua) => (same(l.v, out[v], v), same(l.vAuditor, out[copy], copy), same(l.ua, ua, v));
    same(b.salt, a.salt, "salt");
    same(b.uPay, out.uPay, "uPay");
    legOf(b.net, "vNet", "vNetAuditor", e.payee);
    legOf(b.tax, "vTax", "vTaxAuditor", a.taxAccount);
    same(b.payId, a.payId, "payId");
    for (const [k, v] of Object.entries(b.terms)) assert.equal(v, BigInt(a[k]), k);
    assert.ok(b.ownTag.every((x) => x === 0));
    assert.deepEqual(b.envelopes, [null, null]);
    assert.equal(b.keyVersions.length, 2 + Number(r.feeShared) + Number(r.auditorOn));
    const nf = hex(concatBytes(fromHex(a.nullifier.w0), fromHex(a.nullifier.w1)));
    assert.equal(b.nullifier, nf);
    const want = r.opening ? ["openingPayee", "openingTax", ...(r.auditorOn ? ["openingAuditor"] : [])] : [];
    assert.deepEqual(b.openings.map(hex), want.map(opening));
    assert.equal(b.fee !== null, r.feeShared);
    if (b.fee) legOf(b.fee, "vFee", "vFeeAuditor", a.feePayee);
    const fr = { ...r, part: 2, envelope0: false, envelope1: false, sealedRef: false };
    if (fromHex(feeBlob).length) {
      const f = poolTaxBlob(fromHex(feeBlob), fr, SET);
      same(f.uFee, out.uFee, "uFee");
      assert.equal(f.nullifier, nf);
      legOf(f.fee, "vFee", "vFeeAuditor", a.feePayee);
      const want = r.opening ? ["openingFee", ...(r.auditorOn ? ["openingFeeAuditor"] : [])] : [];
      assert.deepEqual(f.openings.map(hex), want.map(opening));
      assert.equal(f.keyVersions.length, 1 + Number(r.auditorOn));
    }
    // the record alone says what it is: another one, or a byte more or less, is refused
    for (const k of ["pool", "feeShared", "auditorOn", "opening", "envelope0"])
      assert.throws(() => poolTaxBlob(fromHex(mainBlob), { ...r, [k]: !r[k] }, SET), /taxed pool blob/, k);
    assert.throws(() => poolTaxBlob(fromHex(mainBlob), fr, SET), /taxed pool blob/);
    const m = fromHex(mainBlob);
    assert.throws(() => poolTaxBlob(m.slice(0, -1), r, SET), /taxed pool blob|BLOB_ORIGIN/);
    assert.throws(() => poolTaxBlob(concatBytes(m, Uint8Array.of(0)), r, SET), /taxed pool blob|BLOB_ORIGIN/);
    // PFS-0003: a balance's origin, a kind nobody writes, and the built layout, which had none
    const [body, count] = [m.slice(0, -66), m.slice(-1)];
    const ends = [concatBytes(new Uint8Array(40), Uint8Array.of(1)), concatBytes(new Uint8Array(64), Uint8Array.of(3))];
    for (const o of [...ends, new Uint8Array(0)])
      assert.throws(() => poolTaxBlob(concatBytes(body, o, count), r, SET), /BLOB_ORIGIN/);
    const long = concatBytes(body, Uint8Array.of(0), m.slice(-66));
    assert.throws(() => poolTaxBlob(long, r, SET), /taxed pool blob: its tail/);
  }
});

// PPX-0043: the forms no contract row holds. Each field is filled with a byte of its own, so a field read at another place or at
// another length shows: the contract's order is written here, once more, from the spec.
test("the envelopes and the sealed reference at their places", () => {
  const [pu, pv] = [(SET.n * SET.qBits) / 8, (16 * SET.qBits) / 8];
  const base = { pool: true, part: 1, feeShared: false, feeLeg: false, auditorOn: false };
  const at = (len, x) => new Uint8Array(len).fill(x);
  const leg = (x) => [at(pv, x), at(32, x + 1)];
  const head = [at(16, 1), at(pu, 2), ...leg(3), ...leg(5), at(32, 7), at(44, 8)];
  const versions = (v) => at(8, v);
  const last = [versions(20), versions(21), at(64, 22), Uint8Array.of(2, 2)];

  const envelopes = [at(ENVELOPE, 9), versions(10), at(ENVELOPE, 11), versions(12)];
  const forms = [
    [true, true, envelopes],
    [true, false, envelopes.slice(0, 2)],
    [false, true, envelopes.slice(2)],
  ];
  for (const [envelope0, envelope1, parts] of forms) {
    const blob = concatBytes(...head, ...parts, at(32, 0), ...last);
    const b = poolTaxBlob(blob, { ...base, opening: false, envelope0, envelope1, sealedRef: false }, SET);
    const want = [
      envelope0 ? { envelope: at(ENVELOPE, 9), kemVersion: BigInt(`0x${"0a".repeat(8)}`) } : null,
      envelope1 ? { envelope: at(ENVELOPE, 11), kemVersion: BigInt(`0x${"0c".repeat(8)}`) } : null,
    ];
    assert.deepEqual(b.envelopes, want);
    assert.deepEqual([b.payId, b.sealedRef, b.ownTag], [at(32, 7), null, at(32, 0)]);
    assert.deepEqual(b.keyVersions, [BigInt(`0x${"14".repeat(8)}`), BigInt(`0x${"15".repeat(8)}`)]);
  }

  const openings = [at(OPENING, 13), at(OPENING, 14)];
  const blob = concatBytes(...head, at(SEALED_REF, 15), ...openings, at(32, 0), ...last);
  const r = { ...base, opening: true, envelope0: false, envelope1: false, sealedRef: true };
  const b = poolTaxBlob(blob, r, SET);
  assert.deepEqual(b.sealedRef, at(SEALED_REF, 15));
  assert.deepEqual([b.openings, b.envelopes, b.ownTag], [openings, [null, null], at(32, 0)]);
  assert.throws(() => poolTaxBlob(blob, { ...r, sealedRef: false }, SET), /taxed pool blob/);
});
