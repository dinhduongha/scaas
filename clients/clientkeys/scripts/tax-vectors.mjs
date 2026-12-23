// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/tax/ (spec 2026-12-22-pqz-taxed-payment, controller call 1 of its plan): rule.json, the
// taxed payment's rule block and its known answers (PTX-0013). Every route's prover, clientkeys, every ua-* and forge read the
// same rows. envelope.json: the payment envelope of both routes and an opening token's sealed reference (PTX-0011, PTX-0016).
// Never edit the files by hand. UNAUDITED.
//   node scripts/tax-vectors.mjs [--check]
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { keccak_256, utf8ToBytes, concatBytes, fromHex, hex } from "../src/bytes.js";
import { metaPayId } from "../src/evm.js";
import { ephemeralVector } from "../src/kem.js";
import { taxGroupSeed } from "../src/pqzopen.js";
import { deliveryKey } from "../src/zether-pool.js";
import {
  TAX_BLOCK_WORDS,
  taxBlock,
  taxRefusal,
  publicFeeFloor,
  taxClassRefusal,
  poolTaxRefusal,
  poolTaxSplit,
  payEnvelopeAad,
  payEnvelopeCoins,
  payEnvelopeSeal,
  payEnvelopeSealVector,
  payEnvelopeOpen,
  payEnvelopesHash,
  payRefContext,
  payRefKey,
  payRefSeal,
  payRefSealVector,
  payRefOpen,
  payRefHash,
} from "../src/tax.js";

const DIR = fileURLToPath(new URL("../../../smartcontracts/vectors/tax/", import.meta.url));
const MAX = 2n ** 64n - 1n;
const PPM = 1_000_000n;
const id32 = (s) => hex(keccak_256(utf8ToBytes(`scaas.vectors.tax.${s}`)));
const ZERO32 = "0x" + "00".repeat(32);

/** The rules a row fails, by the right-hand (floor) forms of PTX-0002, apart from src/tax.js's inequalities. */
export function failedRules({ N, T, F, fee, words: w }) {
  const [n, t, f, p] = [N, T, F, fee].map(BigInt);
  const x = (k) => BigInt(w[k]);
  const out = [];
  if (t < (x("taxRateLo") * n) / PPM + x("taxFloor")) out.push("L");
  if (t > (x("taxRateHi") * n + PPM * x("taxCap")) / PPM) out.push("U");
  if (n < x("minAmt")) out.push("M");
  if (BigInt(w.feePayee) !== 0n && f < (x("feeRateLo") * n) / PPM + x("feeFloor")) out.push("F");
  if (n + t + f + p > MAX) out.push("R");
  return out;
}
const NAME = {
  L: "TAX_BELOW_FLOOR",
  U: "TAX_ABOVE_CAP",
  M: "NET_BELOW_MIN",
  F: "FEE_BELOW_FLOOR",
  R: "AMOUNT_RANGE",
};
const must = (ok, what) => {
  if (!ok) throw new Error(`tax-vectors: ${what}`);
};

/** A row of the known answers. A negative has every amount below 2^64 and fails exactly one rule, the one its name says. */
function row(id, words, N, T, answer, { F = 0n, fee = 0n } = {}) {
  const r = { id, N, T, F, fee, words, answer };
  const failed = failedRules(r);
  if (answer === "accept") must(failed.length === 0, `${id}: an accepted row fails ${failed}`);
  else {
    must(
      [N, T, F, fee].every((v) => v <= MAX),
      `${id}: a width row among the negatives`,
    );
    must(failed.length === 1, `${id}: a negative row fails ${failed.length} rules (${failed}), not one`);
    must(NAME[failed[0]] === answer, `${id}: fails ${failed[0]}, not ${answer}`);
  }
  must((taxRefusal(r) ?? "accept") === answer, `${id}: src/tax.js answers ${taxRefusal(r)}`);
  return text({ ...r, publicFeeFloor: publicFeeFloor(words) });
}
/** A row of the section `pool` (spec 2026-12-22-pqz-pool-taxed-payment §9.9), `kind` by what it holds: a `candidate` names every
 *  amount and its `w` and breaks at most one line, the one its answer says; a `sum-range` row has no `w`, since none is
 *  representable, and meets every bound; a `split-search` row has `w` alone, and `found` where a split exists. */
export function poolRow(id, kind, words, v, answer) {
  const has = Object.keys(v).sort().join();
  const want = { candidate: "F,N,T,w", "sum-range": "F,N,T", "split-search": v.found ? "found,w" : "w" }[kind];
  must(has === want, `${id}: a ${kind} row holds ${want}, not ${has}`);
  if (kind === "split-search") {
    const s = poolTaxSplit(v.w, words);
    must(
      JSON.stringify(text(s)) === JSON.stringify(text(v.found ?? null)),
      `${id}: src/tax.js finds ${JSON.stringify(text(s))}`,
    );
    must((s ? "accept" : "POOL_TAX_SUM") === answer, `${id}: not ${answer}`);
    return text({ id, kind, w: v.w, words, ...(s && { found: { ...s, F: 0n } }), answer });
  }
  const failed = failedRules({ ...v, fee: 0n, words });
  if (kind === "candidate" && v.N + v.T + v.F !== v.w) failed.push("S");
  must(failed.length === (answer === "accept" ? 0 : 1), `${id}: fails ${failed.length} lines (${failed})`);
  must((failed.length ? { ...NAME, S: "POOL_TAX_SUM" }[failed[0]] : "accept") === answer, `${id}: fails ${failed[0]}`);
  must(kind !== "sum-range" || failed[0] === "R", `${id}: its sum has a w`);
  must((poolTaxRefusal({ ...v, words }) ?? "accept") === answer, `${id}: src/tax.js answers otherwise`);
  return text({ id, kind, ...v, words, answer });
}
/** bigint amounts as decimal strings */
const text = (o) => JSON.parse(JSON.stringify(o, (_, v) => (typeof v === "bigint" ? String(v) : v)));

const block = (lo, floor, hi, cap, o = {}) => ({
  payee: id32("payee"),
  taxAccount: id32("taxAccount"),
  feePayee: ZERO32,
  taxRateLo: String(lo),
  taxFloor: String(floor),
  taxRateHi: String(hi),
  taxCap: String(cap),
  minAmt: "0",
  feeRateLo: "0",
  feeFloor: "0",
  payId: ZERO32,
  envHash: ZERO32,
  ...o,
});
const T1_10 = block(100_000, 0, 100_000, 0);
const T1_8 = block(80_000, 0, 80_000, 0);
const T2 = block(80_000, 0, 100_000, 0);
const T2_NOCAP = block(80_000, 0, 1_000_000, MAX);
const T3 = block(0, 5, 1_000_000, MAX);
const MIN = { ...T1_10, minAmt: "500" };
const FEE_C = { ...T1_10, feePayee: id32("feePayee"), feeFloor: "7" };
const FEE_D = { ...T1_10, feePayee: id32("feePayee"), feeRateLo: "10000", minAmt: "500" };

const T_SUM = block(100_000, 5, 1_000_000, MAX); // a rate and a floor at once: no mode sets both, a reader adds them
const FEE_D_ODD = { ...FEE_D, minAmt: "550" };
const FEE_SUM = { ...FEE_D, feeFloor: "7" };

/** The generator's own controls (PTX-0013): a row that fails two rules, and a width row, are refused among the negatives. */
export function selfTest() {
  const refused = [];
  for (const [what, f, why] of [
    ["two rules fail", () => row("x", MIN, 499n, 48n, "TAX_BELOW_FLOOR"), /fails 2 rules/],
    ["a width row among the negatives", () => row("x", T3, 0n, MAX + 1n, "AMOUNT_RANGE"), /a width row/],
    [
      "a pool candidate that breaks two lines",
      () => poolRow("x", "candidate", MIN, { N: 499n, T: 49n, F: 0n, w: 549n }, "NET_BELOW_MIN"),
      /fails 2 lines/,
    ],
    [
      "a sum-range row with a w",
      () => poolRow("x", "sum-range", T3, { N: 1000n, T: MAX, F: 0n, w: 0n }, "AMOUNT_RANGE"),
      /a sum-range row holds F,N,T, not F,N,T,w/,
    ],
    [
      "a split-search row with a candidate",
      () => poolRow("x", "split-search", T1_10, { N: 1000n, T: 100n, F: 0n, w: 1100n }, "accept"),
      /a split-search row holds w, not/,
    ],
  ]) {
    try {
      f();
    } catch (e) {
      if (why.test(e.message)) refused.push(what);
    }
  }
  return refused;
}

function ruleJson() {
  must(selfTest().length === 5, "a self-test control was not refused");
  const topN = 16_769_767_339_735_956_014n;
  const topT = 1_676_976_733_973_595_601n;
  const [below, above] = ["TAX_BELOW_FLOOR", "TAX_ABOVE_CAP"];
  const rows = [
    row("T1 10 %: exact", T1_10, 1000n, 100n, "accept"),
    row("T1 10 %: one below", T1_10, 1000n, 99n, below),
    row("T1 10 %: one above", T1_10, 1000n, 101n, above),
    row("T1 10 %, small: a tax of 0", T1_10, 9n, 0n, "accept"),
    row("T1 10 %, small: one above", T1_10, 9n, 1n, above),
    row("T1 8 %: exact", T1_8, 1_234_567n, 98_765n, "accept"),
    row("T1 8 %: one below", T1_8, 1_234_567n, 98_764n, below),
    row("T1 8 %: one above", T1_8, 1_234_567n, 98_766n, above),
    row("T1 10 %, top: N + T = 2^64 - 1", T1_10, topN, topT, "accept"),
    row("T1 10 %, top: one below", T1_10, topN, topT - 1n, below),
    row("T1 10 %, top: N + 1", T1_10, topN + 1n, topT, "AMOUNT_RANGE"),
    row("T1 10 %, top, with a fee of 1", T1_10, topN, topT, "AMOUNT_RANGE", { fee: 1n }),
    row("T2 8-10 %, N = 1: 0", T2, 1n, 0n, "accept"),
    row("T2 8-10 %, N = 1: one above", T2, 1n, 1n, above),
    row("T2 8-10 %, N = 49: least", T2, 49n, 3n, "accept"),
    row("T2 8-10 %, N = 49: most", T2, 49n, 4n, "accept"),
    row("T2 8-10 %, N = 49: one below", T2, 49n, 2n, below),
    row("T2 8-10 %, N = 49: one above", T2, 49n, 5n, above),
    row("T2 8-10 %, N = 1000: least", T2, 1000n, 80n, "accept"),
    row("T2 8-10 %, N = 1000: most", T2, 1000n, 100n, "accept"),
    row("T2 8-10 %, N = 1000: one below", T2, 1000n, 79n, below),
    row("T2 8-10 %, N = 1000: one above", T2, 1000n, 101n, above),
    row("T2 8 %, no cap: least", T2_NOCAP, 1000n, 80n, "accept"),
    row("T2 8 %, no cap: most, by (R)", T2_NOCAP, 1000n, MAX - 1000n, "accept"),
    row("T2 8 %, no cap: one below", T2_NOCAP, 1000n, 79n, below),
    row("T2 8 %, no cap: N + T = 2^64", T2_NOCAP, 1000n, MAX - 999n, "AMOUNT_RANGE"),
    row("T3 floor 5: least", T3, 1000n, 5n, "accept"),
    row("T3 floor 5: most, by (R)", T3, 1000n, MAX - 1000n, "accept"),
    row("T3 floor 5: one below", T3, 1000n, 4n, below),
    row("T3 floor 5: N + T = 2^64", T3, 1000n, MAX - 999n, "AMOUNT_RANGE"),
    row("T3 floor 5, N = 0: least", T3, 0n, 5n, "accept"),
    row("T3 floor 5, N = 0: most", T3, 0n, MAX, "accept"),
    row("T3 floor 5, N = 0: one below", T3, 0n, 4n, below),
    row("10 % and a floor of 5: their sum", T_SUM, 1000n, 105n, "accept"),
    row("10 % and a floor of 5: one below", T_SUM, 1000n, 104n, below),
    row("minAmt 500: N = 500", MIN, 500n, 50n, "accept"),
    row("minAmt 500: N = 499 at its exact tax", MIN, 499n, 49n, "NET_BELOW_MIN"),
    row("fee (c) 10 %, floor 7: F = 7", FEE_C, 1000n, 100n, "accept", { F: 7n }),
    row("fee (c) 10 %, floor 7: F at the top, by (R)", FEE_C, 1000n, 100n, "accept", { F: MAX - 1100n }),
    row("fee (c) 10 %, floor 7: F = 6", FEE_C, 1000n, 100n, "FEE_BELOW_FLOOR", { F: 6n }),
    row("fee (c) 10 %, floor 7: the sum is 2^64", FEE_C, 1000n, 100n, "AMOUNT_RANGE", { F: MAX - 1099n }),
    row("fee (d) 1 %, minAmt 500: F = 10", FEE_D, 1000n, 100n, "accept", { F: 10n }),
    row("fee (d) 1 %, minAmt 500: F at the top, by (R)", FEE_D, 1000n, 100n, "accept", { F: MAX - 1100n }),
    row("fee (d) 1 %, minAmt 500: F = 9", FEE_D, 1000n, 100n, "FEE_BELOW_FLOOR", { F: 9n }),
    row("fee (d) 1 %, minAmt 500: the sum is 2^64", FEE_D, 1000n, 100n, "AMOUNT_RANGE", { F: MAX - 1099n }),
    row("fee (d) 1 %, minAmt 550, N = 1050: F = 10, floor(10.5)", FEE_D_ODD, 1050n, 105n, "accept", { F: 10n }),
    row("fee (d) 1 %, minAmt 550, N = 1050: F = 9", FEE_D_ODD, 1050n, 105n, "FEE_BELOW_FLOOR", { F: 9n }),
    row("fee (d) 1 %, N = 10^19: F = 10^17", FEE_D, 10n ** 19n, 10n ** 18n, "accept", { F: 10n ** 17n }),
    row("fee (d) 1 %, N = 10^19: one below", FEE_D, 10n ** 19n, 10n ** 18n, "FEE_BELOW_FLOOR", { F: 10n ** 17n - 1n }),
    row("fee 1 % and a floor of 7: their sum", FEE_SUM, 1000n, 100n, "accept", { F: 17n }),
    row("fee 1 % and a floor of 7: one below", FEE_SUM, 1000n, 100n, "FEE_BELOW_FLOOR", { F: 16n }),
  ];

  const FEE_LEG = { ...T1_10, feePayee: id32("feePayee") };
  const pool = [
    ["T1 10 %", "candidate", T1_10, { N: 1000n, T: 100n, F: 0n, w: 1100n }, "accept"],
    ["T1 10 %, sum", "candidate", T1_10, { N: 1000n, T: 100n, F: 0n, w: 1101n }, "POOL_TAX_SUM"],
    ["T1 10 %, tax low", "candidate", T1_10, { N: 1001n, T: 99n, F: 0n, w: 1100n }, below],
    ["T1 10 %, no split", "split-search", T1_10, { w: 1110n }, "POOL_TAX_SUM"],
    ["T1 10 %, beside the skipped total", "split-search", T1_10, { w: 1109n, found: { N: 1009n, T: 100n } }, "accept"],
    ["T1 10 %, beside it, above", "split-search", T1_10, { w: 1111n, found: { N: 1010n, T: 101n } }, "accept"],
    ["fee (c)", "candidate", FEE_C, { N: 1000n, T: 100n, F: 7n, w: 1107n }, "accept"],
    ["fee (c), low", "candidate", FEE_C, { N: 1000n, T: 100n, F: 6n, w: 1106n }, "FEE_BELOW_FLOOR"],
    // the token's feeFloor is 7: without a fee leg the block's words 8 and 9 are 0 whatever is in force (PPX-0014)
    ["no fee leg, floors in force", "candidate", T1_10, { N: 1000n, T: 100n, F: 0n, w: 1100n }, "accept"],
    ["fee (d)", "candidate", FEE_D, { N: 1000n, T: 100n, F: 10n, w: 1110n }, "accept"],
    ["T1 10 %, top", "candidate", T1_10, { N: topN, T: topT, F: 0n, w: MAX }, "accept"],
    ["T1 10 %, top, with a fee leg", "sum-range", FEE_LEG, { N: topN, T: topT, F: 1n }, "AMOUNT_RANGE"],
    ["T3 floor 5, largest T", "candidate", T3, { N: 1000n, T: MAX - 1000n, F: 0n, w: MAX }, "accept"],
    ["T3 floor 5, one more", "sum-range", T3, { N: 1000n, T: MAX - 999n, F: 0n }, "AMOUNT_RANGE"],
    ["minAmt, candidate", "candidate", MIN, { N: 499n, T: 49n, F: 0n, w: 548n }, "NET_BELOW_MIN"],
    ["minAmt, the same w searched", "split-search", MIN, { w: 548n }, "POOL_TAX_SUM"],
  ].map((r) => poolRow(...r));

  const W = MAX + 1n;
  const width = [
    ["N = 2^64", T1_10, { N: W, T: 0n, F: 0n, fee: 0n }],
    ["T = 2^64", T1_10, { N: 0n, T: W, F: 0n, fee: 0n }],
    ["F = 2^64", FEE_C, { N: 0n, T: 0n, F: W, fee: 0n }],
    ["F = 2^64 without a fee payee: the width first", T1_10, { N: 0n, T: 0n, F: W, fee: 0n }],
    // fourth review fable X1-3: another amount wide beside a small F and no fee payee, the width still first
    ["N = 2^64, F = 1 without a fee payee: the width first", T1_10, { N: W, T: 0n, F: 1n, fee: 0n }],
    ["fee = 2^64", T1_10, { N: 0n, T: 0n, F: 0n, fee: W }],
    ["T3 floor 5, N = 0, T = 2^64: (U) and (R) fail too", T3, { N: 0n, T: W, F: 0n, fee: 0n }],
  ].map(([id, words, a]) => {
    must(Object.values(a).filter((v) => v === W).length === 1, `${id}: one amount at 2^64`);
    must(taxRefusal({ ...a, words }) === "AMOUNT_RANGE", `${id}: a width row is AMOUNT_RANGE`);
    return text({ id, ...a, words, answer: "AMOUNT_RANGE" });
  });

  const classOf = (taxClass, w) => ({
    taxClass,
    mode: 1,
    taxRateLo: w.taxRateLo,
    taxFloor: w.taxFloor,
    taxRateHi: w.taxRateHi,
    taxCap: w.taxCap,
  });
  const classes = [classOf(1, T1_8), classOf(2, T1_10)];
  const classRow = (id, retired, taxClass, words, T, token, builder) => {
    const call = { taxClass, words, N: "1000", T: String(T) };
    const got = taxClassRefusal(
      classes.map((c) => ({ ...c, retired: retired.includes(c.taxClass) })),
      call,
    );
    must(JSON.stringify(got) === JSON.stringify(token), `${id}: ${JSON.stringify(got)}`);
    if (token === null)
      must((taxRefusal({ ...call, F: 0n, fee: 0n }) ?? "accept") === builder, `${id}: the builder's answer`);
    return { id, retired, call, token, builder };
  };
  const classRows = [
    classRow("both live: class 2, its words", [], 2, T1_10, 100, null, "accept"),
    classRow("both live: class 1, its words", [], 1, T1_8, 80, null, "accept"),
    classRow("both live: class 2, the words of class 1", [], 2, T1_8, 80, { name: "TaxTermsMismatch", args: [] }, null),
    classRow("both live: class 2, its words, the tax of class 1", [], 2, T1_10, 80, null, below),
    classRow("2 retired: class 2", [2], 2, T1_10, 100, { name: "ConfTaxClassRetired", args: [2] }, null),
    classRow("both live: class 3", [], 3, T1_10, 100, { name: "ConfTaxClassUnknown", args: [3] }, null),
  ];

  const layout = block(80_000, 5, 100_000, MAX, {
    feePayee: id32("feePayee"),
    minAmt: "500",
    feeRateLo: "10000",
    feeFloor: "7",
    payId: id32("payId"),
    envHash: id32("envHash"),
  });
  const bytes = taxBlock(layout);
  must(
    new Set(TAX_BLOCK_WORDS.map((_, i) => hex(bytes.subarray(32 * i, 32 * i + 32)))).size === 12,
    "the layout row's words are not pairwise different",
  );

  const metaRow = (id, meta) => {
    must(metaPayId(meta) !== metaPayId({ ...meta, save: true }), `${id}: save is committed`);
    return { id, meta, payId: metaPayId(meta) };
  };
  const base = {
    payNo: "0x" + "00".repeat(16) + "019a6e3c5f007a3b8c4d5e6f708192a3",
    save: false,
    schema: 0,
    body: "0x",
  };
  return {
    note:
      "Generated by clients/clientkeys/scripts/tax-vectors.mjs (PTX-0013); never edit by hand. layout: the rule block of " +
      "PTX-0001, twelve 32-byte big-endian words. rows: {N, T, F, fee, words} -> accept or the builder's refusal name " +
      "(PTX-0012), and the public fee floor feeFloor + floor(feeRateLo * minAmt / 10^6); a negative fails exactly one of " +
      "(L), (U), (M), (F), (R). width: an amount of 2^64 is AMOUNT_RANGE before any rule. classes: the token's answer to the " +
      "class a call names (PTX-0009; null: its words hold) and the builder's. metaPayId: PTX-0010, save = false. pool: the pool " +
      "route's rows (2026-12-22-pqz-pool-taxed-payment §9.9): a candidate breaks one line at most, a sum-range row has no w, a " +
      "split-search row asks for the split of w with the largest net (found) or POOL_TAX_SUM. Amounts are " +
      "decimal shielded units. UNAUDITED.",
    layout: { words: layout, block: hex(bytes) },
    rows,
    width,
    classes: { classes, rows: classRows },
    metaPayId: [
      metaRow("a UUIDv7 payNo", { salt: id32("salt"), ...base }),
      metaRow("a 32-byte payNo", { salt: id32("salt.2"), ...base, payNo: id32("payNo") }),
    ],
    pool,
  };
}

const token = (s) => id32(s).slice(0, 42);
const flip = (h) => h.slice(0, -1) + ((parseInt(h.slice(-1), 16) ^ 1) & 15).toString(16);
const commit = (salt, payNo) => metaPayId({ salt, payNo, save: false, schema: 0, body: "0x" });

/** envelope.json. Each negative is one change of a named row, tried here beside that row's own opening. */
export function envelopeJson() {
  const rows = [];
  for (const family of [1, 2])
    for (const role of [0, 1]) {
      const who = `${family}.${role}`;
      const kemSeed = "0x" + [0, 1, 2].map((i) => id32(`kemSeed.${who}.${i}`).slice(2)).join("");
      const [salt, payNo] = [id32(`envSalt.${family}`), id32(`envPayNo.${family}`)];
      const r = {
        id: `${family === 1 ? "zether-pool" : "pqz-pool"}, ${role === 0 ? "the payee" : "the tax account"}`,
        family,
        role,
        seedPay: id32(`seedPay.${family}`),
        kemSeed,
        kemPk: hex(ephemeralVector(fromHex(kemSeed)).kemPk),
        chainUid: id32("chainUid"),
        token: token(`token.${family}`),
        recipientUA: id32(role === 0 ? "payee" : "taxAccount"),
        kemVersion: String(family === 1 ? 3 + role : 2n ** 56n + 258n + BigInt(role)), // one row per width of the word
        salt,
        payNo,
        payId: commit(salt, payNo),
      };
      rows.push({
        ...r,
        coins: hex(payEnvelopeCoins(r)),
        aad: hex(payEnvelopeAad(r)),
        envelope: hex(payEnvelopeSeal(r)),
      });
    }
  const opened = (r) => payEnvelopeOpen({ ...r, key: ephemeralVector(fromHex(r.kemSeed)) });
  // a zero salt: `payId` is guessed from it, so no reader takes it (CTR-MTX-0026); committed here by hand, as metaPayId refuses it
  const zeroSalt = (payNo) => {
    const meta = concatBytes(fromHex(payNo), new Uint8Array(95), Uint8Array.of(128), new Uint8Array(32));
    const id = (salt) =>
      hex(keccak_256(concatBytes(utf8ToBytes("scaas.pay.meta.v3"), fromHex(salt), keccak_256(meta))));
    must(id(id32("salt")) === commit(id32("salt"), payNo), "the commitment written by hand is another one");
    return { salt: ZERO32, payId: id(ZERO32) };
  };
  const zeroPlain = (payNo) => concatBytes(new Uint8Array(32), fromHex(payNo));
  const other = concatBytes(fromHex(rows[0].salt), fromHex(id32("another payNo")));
  const negatives = rows.flatMap((r) => {
    const cases = [
      ...["payId", "token", "chainUid", "recipientUA", "kemSeed", "envelope"].map((k) => [k, { [k]: flip(r[k]) }]),
      ["kemVersion", { kemVersion: String(BigInt(r.kemVersion) + 1n) }],
      ["role", { role: 1 - r.role }],
      ["family", { family: 3 - r.family }],
      ["another commitment", { envelope: hex(payEnvelopeSealVector(r, other)) }],
      [
        "a zero salt",
        ((z) => ({ ...z, envelope: hex(payEnvelopeSealVector({ ...r, ...z }, zeroPlain(r.payNo))) }))(
          zeroSalt(r.payNo),
        ),
      ],
      [
        "a pool delivery's key",
        {
          envelope: hex(
            payEnvelopeSealVector(r, concatBytes(fromHex(r.salt), fromHex(r.payNo)), (ss) =>
              deliveryKey(
                r.family,
                ss,
                fromHex(r.chainUid),
                fromHex(r.token),
                new Uint8Array(r.family === 1 ? 32 : 64),
              ),
            ),
          ),
        },
      ],
    ];
    must(opened(r) !== null, `${r.id}: the row does not open`);
    return cases.map(([what, change]) => {
      must(opened({ ...r, ...change }) === null, `${r.id}: ${what} still opens`);
      return { id: `${r.id}: ${what}`, of: r.id, change };
    });
  });
  const list = (id, ...of) => {
    const envelopes = of.map((i) => ({ of: rows[i].id, kemVersion: rows[i].kemVersion }));
    const given = of.map((i) => ({ ...rows[i] }));
    return { id, envelopes, envHash: hex(payEnvelopesHash(given)) };
  };
  const envHash = [
    list("none"),
    list("zether-pool: the payee's", 0),
    list("zether-pool: both", 0, 1),
    list("pqz-pool: the payee's", 2),
    list("pqz-pool: the tax account's", 3),
    list("pqz-pool: both", 2, 3),
  ];

  const refRow = (id, o = {}) => {
    const r = {
      id,
      seedGrp: id32("seedGrp"),
      chainUid: id32("chainUid"),
      token: token("token.2"),
      payee: id32("payee"),
      taxAccount: id32("taxAccount"),
      auditorUA: id32("auditorUA"),
      salt: id32("refSalt"),
      payNo: id32("refPayNo"),
      ...o,
    };
    r.payId = commit(r.salt, r.payNo);
    const sealedRef = hex(payRefSeal(r));
    return { ...r, ctx: hex(payRefContext(r)), key: hex(payRefKey(r)), sealedRef, envHash: hex(payRefHash(sealedRef)) };
  };
  const refs = [
    refRow("the auditor on"),
    refRow("the same seed, another reference", { salt: id32("refSalt.2"), payNo: id32("refPayNo.2") }),
    refRow("the auditor off", { auditorUA: ZERO32 }),
    // a pool's taxed payout (spec 2026-12-22-pqz-pool-taxed-payment PPX-0012): seedGrp is seed_grp(1) of its payment seed
    ((p) =>
      refRow("a pool payout's payment group", {
        ...p,
        seedGrp: hex(
          taxGroupSeed(p.seedPay, 1, [
            { ua: id32("payee"), pkHash: p.payeePkKeccak },
            { ua: id32("taxAccount"), pkHash: p.taxPkKeccak },
          ]),
        ),
      }))({ seedPay: id32("seedPay"), payeePkKeccak: id32("payee.pk"), taxPkKeccak: id32("taxAccount.pk") }),
  ];
  const refNegatives = refs.slice(0, 1).flatMap((r) => {
    must(payRefOpen(r) !== null, `${r.id}: the reference does not open`);
    return [
      ...["payId", "token", "chainUid", "payee", "taxAccount", "auditorUA", "seedGrp", "sealedRef"].map((k) => [
        k,
        { [k]: flip(r[k]) },
      ]),
      ["another commitment", { sealedRef: hex(payRefSealVector(r, other)) }],
      [
        "a zero salt",
        ((z) => ({ ...z, sealedRef: hex(payRefSealVector({ ...r, ...z }, zeroPlain(r.payNo))) }))(zeroSalt(r.payNo)),
      ],
    ].map(([what, change]) => {
      must(payRefOpen({ ...r, ...change }) === null, `${r.id}: ${what} still opens`);
      return { id: `${r.id}: ${what}`, of: r.id, change };
    });
  });
  return {
    note:
      "Generated by clients/clientkeys/scripts/tax-vectors.mjs; never edit by hand. rows: the payment envelope of PTX-0011 " +
      "(family 1 zether-pool, 2 pqz-pool; role 0 the payee, 1 the tax account): seedPay the route's per-payment sender " +
      "seed, kemSeed d || z || sk_X of the recipient's KEM key, coins the encapsulation's randomness (m || e), aad and the " +
      "1,680-byte envelope. negatives: the named row with one change, which opens to nothing (a zero salt with " +
      "its own payId and seal). envHash: the block word of the " +
      "envelopes named. groupRef: the sealed reference of an opening token (PTX-0016), seedGrp its payment group's seed (a " +
      "pool payout's from the payment seed seedPay and the two keys' hashes given). " +
      "Test secrets only. UNAUDITED.",
    rows,
    negatives,
    envHash,
    groupRef: { rows: refs, negatives: refNegatives },
  };
}

function main(check) {
  for (const [name, make] of [
    ["rule.json", ruleJson],
    ["envelope.json", envelopeJson],
  ]) {
    const s = JSON.stringify(make(), null, 1) + "\n";
    if (check) must(readFileSync(DIR + name, "utf8") === s, `--check: smartcontracts/vectors/tax/${name} differs`);
    else {
      mkdirSync(DIR, { recursive: true });
      writeFileSync(DIR + name, s);
    }
    console.log(`tax-vectors.mjs${check ? " --check" : ""}: ${name} ok`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv.includes("--check"));
