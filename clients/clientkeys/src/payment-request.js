// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25b): a published payment request's typed record,
// `UAPaymentRequestRecord`, under the registry's portable domain, and what the UA signs for it:
// `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)` (`IUARegistry.setPaymentRequest`); the payment KEM record,
// `UAPaymentKemRecord` (`setPaymentKemKey`, a registration's entry), under the same domain and purpose (review C-1). UNAUDITED.
import { keccak_256, concatBytes, utf8ToBytes, fromHex, hex, word, addressWord, intOf } from "./bytes.js";
import { encodeType } from "./evm.js";
import { portableDomainSeparator, uaMessage, PAYMENT_KEM_TAG, KEM_PK_LENGTH, KEM_SCHEME, kemAdmission } from "./ua.js";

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
      ["kemPkHash", "bytes32"],
      ["k", "uint32"],
      ["aK", "bytes"],
    ].map(([name, type]) => Object.freeze({ name, type })),
  ),
});
export const PAYMENT_REQUEST_TYPE = encodeType(PAYMENT_REQUEST_TYPES, "UAPaymentRequestRecord");
/** ZAP-0054 (review C-1): the payment KEM record `setPaymentKemKey` and a registration's entry sign. */
export const PAYMENT_KEM_RECORD_TYPES = Object.freeze({
  UAPaymentKemRecord: Object.freeze(
    [
      ["ua", "bytes32"],
      ["family", "uint8"],
      ["version", "uint64"],
      ["scheme", "uint8"],
      ["kemPkHash", "bytes32"],
    ].map(([name, type]) => Object.freeze({ name, type })),
  ),
});
export const PAYMENT_KEM_RECORD_TYPE = encodeType(PAYMENT_KEM_RECORD_TYPES, "UAPaymentKemRecord");
export const PAYMENT_KEM_RECORD_TYPEHASH = keccak_256(utf8ToBytes(PAYMENT_KEM_RECORD_TYPE));
export const PAYMENT_REQUEST_TYPEHASH = keccak_256(utf8ToBytes(PAYMENT_REQUEST_TYPE));
/** `aK`'s length per family: 32 B (`Fr32be`) for 1 (zether-pool), 64 B (8 `u64be` words) for 2 (pqz-pool). */
export const AK_LENGTH = Object.freeze({ 1: 32, 2: 64 });

const b32 = (v, what) => {
  if (typeof v !== "string") throw new Error(`${what} must be 32 bytes`); // absent or not hex text: the named error
  const b = fromHex(v);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return b;
};
// review Codex F-3: `intOf` (T21 L65), never `BigInt(v)`, which turns "" into 0, true into 1 and rounds an unsafe number
const uint = (v, bits, what) => {
  const n = intOf(v, what);
  if (n < 0n || n >= 1n << BigInt(bits)) throw new Error(`${what} must be a uint${bits}`);
  return n;
};

/** `hashStruct(UAPaymentRequestRecord)` of the named fields; the registry's checks a signer can make first (family listed,
 *  `token` non-zero, `aK` of the family's length) refused here. `kemPkHash` (Task 25d) is required: 32 bytes, zero when
 *  the request names no key (signed as given, zero included). */
export function paymentRequestHash({ ua, family, chainUid, token, seq, kemVersion, kemPkHash, k, aK }) {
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
      b32(kemPkHash, "kemPkHash"),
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

/** `hashStruct(UAPaymentKemRecord{ua, family, version, scheme: kemPk[0], kemPkHash: keccak256(kemPk)})` (`UAKinds
 *  .paymentKemRecordDigest`'s struct); the registry's checks a signer can make first (family listed, scheme 1, 1,601 B,
 *  `kemAdmission`) refused here. Version 0 is a valid payment KEM version. */
export function paymentKemRecordHash({ ua, family, version, kemPk }) {
  const f = Number(uint(family, 8, "family"));
  if (!AK_LENGTH[f]) throw new Error(`PaymentKemFamily: ${f}`);
  const pk = fromHex(kemPk);
  if (pk.length === 0) throw new Error("UAKemKeyLength: 0");
  if (pk[0] !== KEM_SCHEME.mlkem1024X25519) throw new Error(`UAKemScheme: ${pk[0]}`);
  if (pk.length !== KEM_PK_LENGTH) throw new Error(`UAKemKeyLength: ${pk.length}`);
  const why = kemAdmission(pk);
  if (why) throw new Error(`UAKemCheck: ${why}`);
  return keccak_256(
    concatBytes(
      PAYMENT_KEM_RECORD_TYPEHASH,
      b32(ua, "ua"),
      word(f),
      word(uint(version, 64, "version")),
      word(pk[0]),
      keccak_256(pk),
    ),
  );
}

/** The payment KEM record's EIP-712 digest under the portable domain. */
export const paymentKemRecordDigest = (record) =>
  keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), portableDomainSeparator(), paymentKemRecordHash(record)));

/** What a UA of `kind` signs for its payment KEM record: `uaMessage(kind, PURPOSE_PAYMENT_KEM, paymentKemRecordDigest)`. */
export const paymentKemRecordMessage = (kind, record) =>
  uaMessage(kind, PURPOSE_PAYMENT_KEM, paymentKemRecordDigest(record));
