// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// governance T14: smartcontracts/vectors/governance/governance_bits.json (written by forge, GovBitsVector.t.sol) against
// evm.GOVERNANCE_BITS, every row both ways; each row carries its sentences.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as evm from "../src/evm.js";

const FILE = new URL("../../../smartcontracts/vectors/governance/governance_bits.json", import.meta.url);

test("governance_bits.json: every row equals GOVERNANCE_BITS, none missing, each with its sentences", () => {
  const v = JSON.parse(readFileSync(FILE, "utf8"));
  assert.equal(v.bits.length, evm.GOVERNANCE_BITS.length);
  for (const [i, row] of v.bits.entries()) {
    assert.deepEqual({ bit: row.bit, name: row.name, type: row.type }, { ...evm.GOVERNANCE_BITS[i] }, `bit ${i}`);
    assert.ok(
      Object.values(row.sentences).length > 0 && Object.values(row.sentences).every((s) => s.length > 0),
      `bit ${i}`,
    );
  }
  assert.deepEqual(Object.keys(v.bits[1].sentences), ["plain", "hybrid", "hybridBrackets"], "bit 1: plain and hybrid");
  assert.deepEqual(Object.keys(v.bits[5].sentences), ["public", "confidential"], "bit 5: one per class of kind");
  for (const k of ["delegable", "leg", "grantDelay"]) assert.ok(v.sentences[k], k);
});

// ua-mtx-merge T34 (regulated-kinds spec §7; CTR-GOV-0017, CTR-GOV-0020): the regulated rows name their kinds (bit 8 not on the
// confidential 10-13) and their holder rule (contract-only with an `msig` UA counting, RK-1; bit 22 any holder); the
// confidential decoy-fee sentence; bit 22 `OPERATOR_TRANSFER`; bit 23 `TAX` (any holder, T39); bit 24 `PQZ_PROOF` (3h T61) last.
test("governance_bits.json: the regulated rows carry their kinds and holder rule; bit 22; the decoy-fee sentence", () => {
  const v = JSON.parse(readFileSync(FILE, "utf8"));
  const all = [8, 9, 10, 11, 12, 13];
  // round 3s (CTR-GOV-0024): 8 and 9 the token's lists, any holder; 28 `KYC` a capability on 8-13
  const want = {
    5: [all, "any"], // CTR-GOV-0038
    6: [all, "contractOrMsig"],
    7: [all, "contractOrMsig"],
    8: [[8, 9], "any"],
    9: [all, "any"],
    10: [all, "contractOrMsig"],
    28: [all, undefined],
    21: [all, "contractOrMsig"],
    22: [all, "any"],
    23: [all, "any"],
    24: [[4, 5, 12, 13], "any"],
    25: [[1, 3, 5, 9, 11, 13], undefined],
    26: [[1, 3, 5, 9, 11, 13], "any"],
    27: [[1, 3, 5, 9, 11, 13], "any"],
    30: [[0, 2, 4, 8, 10, 12], "any"],
    31: [[1, 3, 5, 9, 11, 13], undefined],
    32: [[2, 3, 4, 5, 10, 11, 12, 13], "any"],
    33: [[10, 11, 12, 13], "any"],
    34: [[10, 11, 12, 13], "contractOrMsig"],
  };
  for (const row of v.bits) {
    const w = want[row.bit];
    assert.deepEqual([row.kinds, row.holder], w ?? [undefined, undefined], `bit ${row.bit}`);
  }
  // group 3h T61: bit 24 `PQZ_PROOF` (PQZ proof path spec §5: the PQZ kinds 4, 5, 12, 13, any holder); group 3l: bits 25-27
  // (the hybrids of the wrapped kinds; 25 a capability, 26 and 27 any holder), 27 the last row
  // CTR-DEX-0032: bit 29 `CLOSED_MARKETS` (the DEX's capability, no kinds row) the last row
  // round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): bit 30 `BURNER` (a power), bit 31 `SUPPLY_CAP_ADJUSTABLE` (a capability) the last row;
  // `sentences.wrapCap`, selected by `maxWrapSupply() != 0`
  // the setAuditor round (CTR-GOV-0031): bit 32 `AUDITOR` (a power of the confidential kinds, any holder), its four
  // sentences and the rule that selects them (`sentencesWhen`)
  // CTR-GOV-0035, CTR-GOV-0036: bits 33 `RELAY_FEE_MIN` (any holder) and 34 `TAX_ACCOUNT` (contract-only, an `msig` UA counts), kinds
  // 10 to 13, the last rows; bit 23's sentence of those kinds names its confidential powers
  assert.equal(v.bits.at(-1).bit, 34, "bit 34 TAX_ACCOUNT is the last row (CTR-GOV-0036)");
  assert.deepEqual(Object.keys(v.bits[23].sentences), ["all", "confidential"]);
  for (const k of ["kinds 10 to 13", "tax classes", "default tax account", "minAmt"])
    assert.ok(v.bits[23].sentences.confidential.includes(k), k);
  assert.ok(v.sentences.msig.includes("34"), "bit 34's holder rule");
  assert.deepEqual(
    v.bits.slice(25).map((r) => r.name),
    [
      "WRAP_LIMIT",
      "WRAP_LIST",
      "REDEEMER",
      "KYC",
      "CLOSED_MARKETS",
      "BURNER",
      "SUPPLY_CAP_ADJUSTABLE",
      "AUDITOR",
      "RELAY_FEE_MIN",
      "TAX_ACCOUNT",
    ],
  );
  assert.deepEqual(
    v.bits.slice(29).map((r) => r.type),
    ["capability", "power", "capability", "power", "power", "power"],
  );
  assert.deepEqual(Object.keys(v.bits[32].sentences), ["all", "atOnce", "singleKey", "locked"]);
  assert.ok(v.bits[32].sentences.all.includes("{auditorDelay}"), "the delay is a value read on chain");
  for (const k of ["atOnce", "singleKey", "locked"]) assert.ok(v.bits[32].sentencesWhen.includes(k), k);
  assert.ok(v.note.includes("Bits 35-127 are free"));
  for (const k of ["wrapCap", "wrapCapWhen"]) assert.ok(v.sentences[k], k);
  for (const b of [8, 9])
    assert.deepEqual([v.bits[b].type, Object.keys(v.bits[b].sentences).includes("enableable")], ["power", true]);
  assert.ok(v.sentences.enableableWhen, "enableableWhen");
  assert.equal(v.bits[24].name, "PQZ_PROOF");
  assert.equal(v.bits[22].name, "OPERATOR_TRANSFER");
  assert.equal(v.bits[23].name, "TAX");
  for (const k of ["msig", "decoyFee", "decoyFeeWhen"]) assert.ok(v.sentences[k], k);
});
