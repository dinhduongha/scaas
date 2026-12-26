// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The taxed payment from the confidential balance on Zether (spec 2026-12-22-zether-taxed-payment): its ids (ZTX-0010), the
// statement's bytes (ZTX-0011) and which range proofs a block carries (ZTX-0013). The shared rule block and rule are tax.js.
// No prover: the wasm build of zether-prover proves. Known answers: smartcontracts/vectors/zether/tax_{ids,ranges}.json.
// UNAUDITED.
import { keccak_256, utf8ToBytes, concatBytes, fromHex, word, addressWord, bytes32, intOf } from "./bytes.js";
import { taxBlock } from "./tax.js";

const LABEL = "scaas/zether/sigma-bullets/bls12-381/n64-n64/v3";
const PPM = 1_000_000n;
const W64 = 1n << 64n;
const POINT = 128;
const kec = (s) => keccak_256(utf8ToBytes(s));

export const zetherTaxProofSystemId = () => kec(`${LABEL}/tax`);
export const zetherTaxOpTag = () => kec("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH");

const u64 = (v, what) => {
  const n = intOf(v, what);
  if (n < 0n || n >= W64) throw new Error(`${what}: not a uint64`);
  return word(n);
};
const point = (v, what) => {
  const b = fromHex(v);
  if (b.length !== POINT) throw new Error(`${what}: not a ${POINT}-byte point`);
  return b;
};

/** The bytes of the statement (ZTX-0011), `928 + 6P + 4P·M`. `header`: the named header words (`relayed`: the envelope's
 *  `envelopeBinding`, else the named auditor's word, 0 exactly without its copies: ABS-0011); `words`: the rule block; the points as 128-byte hex, `legs` the payee's, the tax
 *  account's and, exactly with a fee payee, the fee payee's. It encodes only: whether a proof can exist over the bytes is
 *  zether-prover's answer. */
export function zetherTaxStatement({ header: h, words, taxClass, yFrom, yAuditor, accC, accD, dOut, cDeb, legs }) {
  const block = taxBlock(words);
  const feeLeg = block.subarray(64, 96).some((b) => b !== 0);
  const legList = Array.from(legs); // a hole becomes undefined: `flatMap` would skip it
  if (legList.length !== (feeLeg ? 3 : 2) || legList.some((l) => l === null || typeof l !== "object"))
    throw new Error("zether tax: the legs are not the block's");
  const cls = intOf(taxClass, "taxClass");
  if (cls < 1n || cls > 16n) throw new Error("taxClass: 1 to 16");
  if (typeof h.relayed !== "boolean") throw new Error("relayed: not a bool");
  const binding = bytes32(h.envelopeBinding);
  const some = (b) => b.some((x) => x !== 0);
  if (!h.relayed && some(binding) !== some(point(yAuditor, "yAuditor")))
    throw new Error("envelopeBinding: 0 exactly on a direct call without an auditor");
  const salt = fromHex(h.salt);
  if (salt.length !== 16) throw new Error("salt: not 16 bytes");
  return concatBytes(
    zetherTaxOpTag(),
    zetherTaxProofSystemId(),
    u64(h.chainId, "chainId"),
    bytes32(h.chainUid),
    addressWord(h.token),
    kec(h.relayed ? "ZTX_V1_RELAYED" : "ZTX_V1_DIRECT"),
    binding,
    u64(h.sendCounter, "sendCounter"),
    u64(h.accSeq, "accSeq"),
    u64(h.fee, "fee"),
    bytes32(h.beneficiary),
    word(0), // amount
    word(0), // recipient
    concatBytes(new Uint8Array(16), salt),
    bytes32(h.memoHash),
    u64(h.validUntilBlock, "validUntilBlock"),
    block,
    word(cls),
    ...Object.entries({ yFrom, yAuditor, accC, accD, dOut, cDeb }).map(([k, v]) => point(v, k)),
    ...legList.flatMap((l) => ["yTo", "cOut", "cAud", "dAud"].map((k) => point(l[k], k))),
  );
}

/** The range proofs of a block in wire order (ZTX-0013): `{row, width, on: [V_0, V_1, V_2, V_b, G]}`, integer coefficients.
 *  `wide`: the verifier folds over 128 generators. */
export function zetherTaxRanges(words) {
  const block = taxBlock(words); // refuses a word outside its range
  const feeLeg = block.subarray(64, 96).some((b) => b !== 0);
  const [rl, tl, rh, th, min, pl, fl] = [
    "taxRateLo",
    "taxFloor",
    "taxRateHi",
    "taxCap",
    "minAmt",
    "feeRateLo",
    "feeFloor",
  ].map((k) => BigInt(words[k]));
  const width = rl === rh && tl === th ? 64 : 128;
  const ranges = [
    { row: 1, width: 64, on: [1n, 0n, 0n, 0n, -min] },
    { row: 2, width: 64, on: [0n, 1n, 0n, 0n, rl === 0n ? -tl : 0n] },
  ];
  if (feeLeg) ranges.push({ row: 3, width: 64, on: [0n, 0n, 1n, 0n, pl === 0n ? -fl : 0n] });
  ranges.push({ row: 4, width: 64, on: [0n, 0n, 0n, 1n, 0n] });
  if (rl !== 0n) ranges.push({ row: 5, width, on: [-rl, PPM, 0n, 0n, PPM - 1n - PPM * tl] });
  if (rh !== PPM || th !== W64 - 1n) ranges.push({ row: 6, width, on: [rh, -PPM, 0n, 0n, PPM * th] });
  if (feeLeg && pl !== 0n) ranges.push({ row: 7, width: 128, on: [-pl, 0n, PPM, 0n, PPM - 1n - PPM * fl] });
  return { ranges, wide: ranges.some((r) => r.width === 128) };
}
