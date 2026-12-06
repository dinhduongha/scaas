// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// ZAP-54 / PQP-80 (plan 2026-12-05-pqz-anonymity-l2 Task 25b): a published payment request's typed record,
// `UAPaymentRequestRecord`, under the registry's portable domain, and what the UA signs for it:
// `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)` (`IUARegistry.setPaymentRequest`). UNAUDITED.
import { keccak_256, concatBytes, utf8ToBytes, fromHex, hex, word, addressWord } from "./bytes.js";
import { encodeType } from "./evm.js";
import { portableDomainSeparator, uaMessage, PAYMENT_KEM_TAG } from "./ua.js";

export const PURPOSE_PAYMENT_KEM = PAYMENT_KEM_TAG;
export const PAYMENT_REQUEST_TYPES = Object.freeze({
  UAPaymentRequestRecord: Object.freeze(
    [
      ["ua", "bytes32"],
      ["family", "uint8"],
      ["chainUid", "bytes32"],
      ["token", "address"],
      ["seq", "uint32"],
      ["kemVersion", "uint64"],
      ["k", "uint32"],
      ["aK", "bytes"],
    ].map(([name, type]) => Object.freeze({ name, type })),
  ),
});
export const PAYMENT_REQUEST_TYPE = encodeType(PAYMENT_REQUEST_TYPES, "UAPaymentRequestRecord");
export const PAYMENT_REQUEST_TYPEHASH = keccak_256(utf8ToBytes(PAYMENT_REQUEST_TYPE));
/** `aK`'s length per family: 32 B (`Fr32be`) for 1 (zether-pool), 64 B (8 `u64be` words) for 2 (pqz-pool). */
export const AK_LENGTH = Object.freeze({ 1: 32, 2: 64 });

const b32 = (v, what) => {
  const b = fromHex(v);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return b;
};
const uint = (v, bits, what) => {
  const n = BigInt(v);
  if (n < 0n || n >= 1n << BigInt(bits)) throw new Error(`${what} must be a uint${bits}`);
  return n;
};

/** `hashStruct(UAPaymentRequestRecord)` of the named fields; the registry's checks a signer can make first (family listed,
 *  `token` non-zero, `aK` of the family's length) refused here. */
export function paymentRequestHash({ ua, family, chainUid, token, seq, kemVersion, k, aK }) {
  const f = Number(uint(family, 8, "family"));
  if (!AK_LENGTH[f]) throw new Error(`PaymentKemFamily: ${f}`);
  const t = fromHex(token);
  if (t.length !== 20 || t.every((x) => x === 0)) throw new Error("UAPaymentRequestToken");
  const a = fromHex(aK);
  if (a.length !== AK_LENGTH[f]) throw new Error(`UAPaymentRequestLength: ${a.length}`);
  return keccak_256(
    concatBytes(
      PAYMENT_REQUEST_TYPEHASH,
      b32(ua, "ua"),
      word(f),
      b32(chainUid, "chainUid"),
      addressWord(hex(t)),
      word(uint(seq, 32, "seq")),
      word(uint(kemVersion, 64, "kemVersion")),
      word(uint(k, 32, "k")),
      keccak_256(a),
    ),
  );
}

/** The record's EIP-712 digest under the portable domain (what `eth_signTypedData_v4` returns). */
export const paymentRequestDigest = (record) =>
  keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), portableDomainSeparator(), paymentRequestHash(record)));

/** What a UA of `kind` signs: `uaMessage(kind, PURPOSE_PAYMENT_KEM, paymentRequestDigest(record))`. */
export const paymentRequestMessage = (kind, record) =>
  uaMessage(kind, PURPOSE_PAYMENT_KEM, paymentRequestDigest(record));
