// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A taxed pool payout's payment seed and group seeds (spec 2026-12-22-pqz-pool-taxed-payment PPX-0013) against
// smartcontracts/vectors/pqz-pool/<set>/derive.json at every pool set. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fromHex, hex, keccak_256 } from "../src/bytes.js";
import { expand, keyBytes } from "../src/pqz-pool.js";
import { taxGroupSeed } from "../src/pqzopen.js";
import { poolTaxPaySeed } from "../src/tax.js";

const read = (set) =>
  JSON.parse(readFileSync(new URL(`../../../smartcontracts/vectors/pqz-pool/${set}/derive.json`, import.meta.url)));

for (const set of ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"]) {
  test(`${set}: every payment and group seed`, () => {
    const j = read(set);
    const n = Number(/^n(\d+)-/.exec(set)[1]);
    assert.deepEqual(
      j.seedPay.map((r) => [r.fee, r.auditor !== null]),
      [
        [false, false],
        [false, true],
        [true, false],
        [true, true],
      ],
    );
    for (const r of j.seedPay) {
      for (const k of [...r.legs, r.auditor].filter(Boolean))
        assert.equal(hex(keccak_256(keyBytes(expand(fromHex(k.pkSeed), n, BigInt(j.q))))), k.pkKeccak);
      assert.equal(hex(poolTaxPaySeed(r)), r.seedPay);
      // every input moves it
      const flip = (h) => h.slice(0, -1) + (h.endsWith("0") ? "1" : "0");
      for (const k of ["fvkSeed", "chainUid", "token", "nullifier", "salt"])
        assert.notEqual(hex(poolTaxPaySeed({ ...r, [k]: flip(r[k]) })), r.seedPay, k);
      r.legs.forEach((l, i) => {
        for (const o of [{ ua: flip(l.ua) }, { pkKeccak: flip(l.pkKeccak) }, { keyVersion: l.keyVersion + 1 }])
          assert.notEqual(hex(poolTaxPaySeed({ ...r, legs: r.legs.with(i, { ...l, ...o }) })), r.seedPay);
      });
    }
    assert.deepEqual(
      j.seedGrp.map((r) => `${r.g}:${r.legs.map((l) => l.leg)}`),
      ["1:payee,tax", "1:payee,tax", ...Array(2).fill(["1:payee,tax,fee", "1:payee,tax", "2:fee"]).flat()],
    );
    for (const r of j.seedGrp) {
      const legs = r.legs.map((l) => ({ ua: l.ua, pkHash: l.pkKeccak }));
      assert.equal(hex(taxGroupSeed(r.seedPay, r.g, legs)), r.seedGrp);
      assert.throws(() => taxGroupSeed(r.seedPay, 3 - r.g, legs), /group 1/);
    }
    assert.equal(new Set(j.seedGrp.map((r) => r.seedGrp)).size, j.seedGrp.length, "no two groups share a seed");
  });
}
