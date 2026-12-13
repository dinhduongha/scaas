// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The vectors' fixed-nonce Zether Schnorr (CTR-ZTH-0025, Fable F-6): `sig = R ‖ be32(k + e·x mod r)` with a caller's `k`, for
// known-answer rows only (test/zether.test.js, scripts/ua-signers.mjs). Never for a signature anyone else sees: a chosen or
// repeated `k` gives the key away. The shipped src/zether.js exports only the hedged `schnorrSign`. UNAUDITED.
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { keccak_256, concatBytes, utf8ToBytes, bytesToHex, word } from "../src/bytes.js";
import { encodePoint } from "../src/zether.js";

const CURVES = { bls12381: bls12_381.G1.Point };
const toInt = (b) => BigInt("0x" + (bytesToHex(b) || "0"));

export function schnorrSignVectorNonce(curve, x, msg, k) {
  const Point = CURVES[curve];
  if (!Point) throw new Error('curve must be "bls12381"');
  if (typeof k !== "bigint" || k <= 0n) throw new Error("a vector nonce k > 0");
  const r = Point.Fn.ORDER;
  const xs = toInt(x);
  const R = Point.BASE.multiply(k);
  const seed = keccak_256(
    concatBytes(
      utf8ToBytes("SCAAS-ZETHER-SCHNORR-V1"),
      encodePoint(curve, R),
      encodePoint(curve, Point.BASE.multiply(xs)),
      msg,
    ),
  );
  const e =
    toInt(
      concatBytes(keccak_256(concatBytes(seed, Uint8Array.of(2))), keccak_256(concatBytes(seed, Uint8Array.of(3)))),
    ) % r;
  return concatBytes(encodePoint(curve, R), word((k + e * xs) % r));
}
