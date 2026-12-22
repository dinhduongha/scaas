// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The taxed confidential payment's rule block and rule (spec 2026-12-22-pqz-taxed-payment §3), shared by every route: twelve
// named public words in one order (PTX-0001) and the rule over the integers (PTX-0002) with the builder's names (PTX-0012).
// Known answers: smartcontracts/vectors/tax/rule.json (scripts/tax-vectors.mjs). UNAUDITED.
import { concatBytes, fromHex, word, intOf } from "./bytes.js";

const PPM = 1_000_000n; // 100 %
const W64 = 1n << 64n;

/** The block's words in order (PTX-0001); each is one 32-byte big-endian word. */
export const TAX_BLOCK_WORDS = [
  "payee",
  "taxAccount",
  "feePayee",
  "taxRateLo",
  "taxFloor",
  "taxRateHi",
  "taxCap",
  "minAmt",
  "feeRateLo",
  "feeFloor",
  "payId",
  "envHash",
];
const BYTES32 = new Set(["payee", "taxAccount", "feePayee", "payId", "envHash"]);
const RATES = new Set(["taxRateLo", "taxRateHi", "feeRateLo"]);

/** The block's words checked for their ranges: `{name: bigint | 32 bytes}`. */
function checked(words) {
  const w = {};
  for (const k of TAX_BLOCK_WORDS) {
    if (words[k] === undefined) throw new Error(`tax block: ${k} is missing`);
    if (BYTES32.has(k)) {
      w[k] = fromHex(words[k]);
      if (w[k].length !== 32) throw new Error(`tax block: ${k} is not 32 bytes`);
    } else {
      w[k] = intOf(words[k], k);
      if (w[k] < 0n || (RATES.has(k) ? w[k] > PPM : w[k] >= W64)) throw new Error(`tax block: ${k} is out of range`);
    }
  }
  w.feeLeg = w.feePayee.some((b) => b !== 0);
  if (!w.feeLeg && (w.feeRateLo !== 0n || w.feeFloor !== 0n))
    throw new Error("tax block: the fee words are 0 without a fee payee");
  return w;
}

/** The 384 bytes of the block (PTX-0001). */
export function taxBlock(words) {
  const w = checked(words);
  return concatBytes(...TAX_BLOCK_WORDS.map((k) => (BYTES32.has(k) ? w[k] : word(w[k]))));
}

/** What a relayer may rely on before it relays: `feeFloor + floor(feeRateLo * minAmt / 10^6)` (PTX-0004). */
export function publicFeeFloor(words) {
  const w = checked(words);
  return w.feeFloor + (w.feeRateLo * w.minAmt) / PPM;
}

/** `null` when `{N, T, F, fee}` meets the block's rule, else the builder's name (PTX-0012): each width first, then (R), then
 *  the sender's `balance` when one is given, then (L), (U), (M), (F). A malformed row throws. */
export function taxRefusal({ N, T, F, fee, words }, balance) {
  const w = checked(words);
  const [n, t, f, p] = Object.entries({ N, T, F, fee }).map(([k, v]) => intOf(v, k));
  if ([n, t, f, p].some((x) => x < 0n)) throw new Error("a negative amount");
  if ([n, t, f, p].some((x) => x >= W64)) return "AMOUNT_RANGE";
  if (!w.feeLeg && f !== 0n) throw new Error("F without a fee leg");
  const total = n + t + f + p;
  if (total >= W64) return "AMOUNT_RANGE";
  if (balance !== undefined && total > balance) return "BALANCE_BELOW_TOTAL";
  if (PPM * t + (PPM - 1n) < w.taxRateLo * n + PPM * w.taxFloor) return "TAX_BELOW_FLOOR";
  if (w.taxRateHi * n + PPM * w.taxCap < PPM * t) return "TAX_ABOVE_CAP";
  if (n < w.minAmt) return "NET_BELOW_MIN";
  if (w.feeLeg && PPM * f + (PPM - 1n) < w.feeRateLo * n + PPM * w.feeFloor) return "FEE_BELOW_FLOOR";
  return null;
}

/** The token's answer to the class a call names (PTX-0009): `null`, or `{name, args}`. `classes`: `{taxClass, retired,
 *  taxRateLo, taxFloor, taxRateHi, taxCap}`, the words in force. */
export function taxClassRefusal(classes, { taxClass, words }) {
  const c = classes.find((x) => x.taxClass === taxClass);
  if (!c) return { name: "ConfTaxClassUnknown", args: [taxClass] };
  if (c.retired) return { name: "ConfTaxClassRetired", args: [taxClass] };
  const same = ["taxRateLo", "taxFloor", "taxRateHi", "taxCap"].every((k) => BigInt(c[k]) === BigInt(words[k]));
  return same ? null : { name: "TaxTermsMismatch", args: [] };
}
