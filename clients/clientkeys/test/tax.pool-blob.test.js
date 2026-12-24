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
    const want = r.opening ? ["openingPayee", "openingTax", ...(r.auditorOn ? ["openingAuditor"] : [])] : [];
    assert.deepEqual(b.openings.map(hex), want.map(opening));
    assert.equal(b.fee !== null, r.feeShared);
    if (b.fee) legOf(b.fee, "vFee", "vFeeAuditor", a.feePayee);
    const fr = { ...r, part: 2, envelope0: false, envelope1: false, sealedRef: false };
    if (fromHex(feeBlob).length) {
      const f = poolTaxBlob(fromHex(feeBlob), fr, SET);
      same(f.uFee, out.uFee, "uFee");
      legOf(f.fee, "vFee", "vFeeAuditor", a.feePayee);
      const want = r.opening ? ["openingFee", ...(r.auditorOn ? ["openingFeeAuditor"] : [])] : [];
      assert.deepEqual(f.openings.map(hex), want.map(opening));
      assert.equal(f.keyVersions.length, 1 + Number(r.auditorOn));
    }
    // the record alone says what it is: another one, or a byte more or less, is refused
    for (const k of ["pool", "feeShared", "auditorOn", "opening", "envelope0"])
      assert.throws(() => poolTaxBlob(fromHex(mainBlob), { ...r, [k]: !r[k] }, SET), /taxed pool blob/, k);
    assert.throws(() => poolTaxBlob(fromHex(mainBlob), fr, SET), /taxed pool blob/);
    assert.throws(() => poolTaxBlob(fromHex(mainBlob).slice(0, -1), r, SET), /taxed pool blob/);
    assert.throws(() => poolTaxBlob(concatBytes(fromHex(mainBlob), Uint8Array.of(0)), r, SET), /taxed pool blob/);
  }
});
