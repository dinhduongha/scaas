// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The taxed confidential payment's rule block and rule (spec 2026-12-22-pqz-taxed-payment §3), shared by every route: twelve
// named public words in one order (PTX-0001) and the rule over the integers (PTX-0002) with the builder's names (PTX-0012);
// the payment envelope (PTX-0011) and an opening token's sealed reference (PTX-0016). Known answers:
// smartcontracts/vectors/tax/{rule,envelope}.json (scripts/tax-vectors.mjs). UNAUDITED.
import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { concatBytes, fromHex, hex, word, intOf, keccak_256, sha256, utf8ToBytes, wipe } from "./bytes.js";
import { metaPayId, pqzOriginOf } from "./evm.js";
import { kemEncapsVector } from "./kem.js";
import { OPENING } from "./pqzopen.js";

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
      w[k] = sized(words[k], 32, `tax block: ${k}`); // hex, or the bytes the envHash helpers return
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

/** The pool route's answer for a candidate `{N, T, F}` of a step-A record's `w` (spec 2026-12-22-pqz-pool-taxed-payment PPX-0046):
 *  `null` or the builder's name. The sum has no public fee and is computed before `w` is looked at; without a `w` (a sum-range
 *  row: none is representable) the sum must be out of range, else it throws. */
export function poolTaxRefusal({ N, T, F, w, words }) {
  const r = taxRefusal({ N, T, F, fee: 0n, words });
  if (r === "AMOUNT_RANGE") return r;
  if (w === undefined) throw new Error("a payment in range needs its w");
  return r ?? (intOf(N, "N") + intOf(T, "T") + intOf(F, "F") === intOf(w, "w") ? null : "POOL_TAX_SUM");
}

/** The split `{N, T}` of a record's `w` without a fee leg, the one of the largest net, or `null` (`POOL_TAX_SUM`). With the least
 *  tax `N + T` grows with `N`; a smaller `N` leaves a larger `T` under a lower cap, so where the largest `N` fails none is left. */
export function poolTaxSplit(w, words) {
  const b = checked(words);
  if (b.feeLeg) throw new Error("a split with a fee leg takes its F from the caller");
  const total = intOf(w, "w");
  if (total < 0n || total >= W64) throw new Error("w is out of range");
  let [lo, hi] = [0n, total];
  while (lo < hi) {
    const n = (lo + hi + 1n) / 2n;
    if (n + (b.taxRateLo * n) / PPM + b.taxFloor <= total) lo = n;
    else hi = n - 1n;
  }
  const split = { N: lo, T: total - lo };
  return poolTaxRefusal({ ...split, F: 0n, w: total, words }) === null ? split : null;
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

// ------------------------------------------------------------------ the payment envelope (PTX-0011)

const NONCE = new Uint8Array(12);
const EMPTY = new Uint8Array(0);
const ENVELOPE = 1680; // mlkemCt (1,568) ‖ x25519Eph (32) ‖ sealed (64 + 16)
const SEALED_REF = 80;

function sized(v, n, what) {
  const b = v instanceof Uint8Array ? v : fromHex(v);
  if (b.length !== n) throw new Error(`${what}: ${n} bytes, not ${b.length}`);
  return b;
}
function u8(v, allowed, what) {
  if (!allowed.includes(v)) throw new Error(`${what}: one of ${allowed}`);
  return Uint8Array.of(v);
}
function be8(v, what) {
  const x = intOf(v, what);
  if (x < 0n || x >= W64) throw new Error(`${what} is out of range`);
  return word(x).subarray(24);
}

/** The one commitment an envelope or a reference carries: `metaPayId` with `save = false`, `schema = 0`, an empty body. */
const committed = (salt, payNo) =>
  metaPayId({ salt: hex(salt), payNo: hex(payNo), save: false, schema: 0, body: "0x" });

/** `{salt, payNo}` of an opened plaintext when it commits to `payId`, else `null`. */
function reference(pt, payId) {
  const [salt, payNo] = [pt.slice(0, 32), pt.slice(32)];
  return pt.length === 64 && committed(salt, payNo) === hex(payId) ? { salt: hex(salt), payNo: hex(payNo) } : null;
}
function plaintext({ salt, payNo, payId }) {
  const [s, n] = [sized(salt, 32, "salt"), sized(payNo, 32, "payNo")];
  if (committed(s, n) !== hex(sized(payId, 32, "payId")))
    throw new Error("payId does not commit to this salt and payNo");
  return concatBytes(s, n);
}

/** The payment family (1 `zether-pool`, 2 `pqz-pool`) and the role (0 the payee, 1 the tax account) of an envelope. */
const family = (v) => u8(v, [1, 2], "family");
const role = (v) => u8(v, [0, 1], "role");

/** `HKDF-SHA256(ss, ∅, "scaas/pay-envelope/v1" ‖ u8(family) ‖ u8(role))`, 32 B. */
const envelopeKey = (ss, r) =>
  hkdf(sha256, ss, EMPTY, concatBytes(utf8ToBytes("scaas/pay-envelope/v1"), family(r.family), role(r.role)), 32);

/** `chainUid ‖ token(20) ‖ recipientUA ‖ be8(kemVersion) ‖ payId ‖ u8(role)`. */
export const payEnvelopeAad = (r) =>
  concatBytes(
    sized(r.chainUid, 32, "chainUid"),
    sized(r.token, 20, "token"),
    sized(r.recipientUA, 32, "recipientUA"),
    be8(r.kemVersion, "kemVersion"),
    sized(r.payId, 32, "payId"),
    role(r.role),
  );

/** `SHAKE256("SCAAS-PAY-ENV-COINS-V1" ‖ seedPay ‖ u8(role) ‖ payId ‖ keccak256(kemPk))[0..64)`: the ML-KEM randomness, then
 *  the X25519 ephemeral secret. */
export const payEnvelopeCoins = (r) =>
  shake256(
    concatBytes(
      utf8ToBytes("SCAAS-PAY-ENV-COINS-V1"),
      sized(r.seedPay, 32, "seedPay"),
      role(r.role),
      sized(r.payId, 32, "payId"),
      keccak_256(sized(r.kemPk, 1601, "kemPk")),
    ),
    { dkLen: 64 },
  );

/** The envelope's bytes of a plaintext under a key made from `ss`: `payEnvelopeSeal`, and the vectors' forged rows. */
export function payEnvelopeSealVector(r, pt, keyOf = (ss) => envelopeKey(ss, r)) {
  const c = payEnvelopeCoins(r);
  const enc = kemEncapsVector(sized(r.kemPk, 1601, "kemPk"), c.slice(0, 32), c.slice(32));
  const key = keyOf(enc.ss);
  const sealed = gcm(key, NONCE, payEnvelopeAad(r)).encrypt(pt);
  wipe(c, enc.ss, key);
  return concatBytes(enc.mlkemCt, enc.x25519Eph, sealed);
}

/** The envelope of `salt ‖ payNo` to `kemPk`, 1,680 B, a function of `seedPay` (the route's per-payment sender seed). Refuses a
 *  plaintext `payId` does not commit to. */
export const payEnvelopeSeal = (r) => payEnvelopeSealVector(r, plaintext(r));

/** `{salt, payNo}`, or `null` for every failure. `r.key`: the recipient's KEM key (kem.js) of version `kemVersion`. */
export function payEnvelopeOpen(r) {
  try {
    const e = sized(r.envelope, ENVELOPE, "envelope");
    const ss = r.key.decaps(e.slice(0, 1568), e.slice(1568, 1600));
    const key = envelopeKey(ss, r);
    const pt = gcm(key, NONCE, payEnvelopeAad(r)).decrypt(e.subarray(1600));
    wipe(ss, key);
    return reference(pt, sized(r.payId, 32, "payId"));
  } catch {
    return null;
  }
}

/** `envHash` of the envelopes present, `[{role, envelope, kemVersion}]`: `keccak256(u8(n) ‖ (u8(role) ‖ envelope ‖
 *  be8(kemVersion)) in role order)`; 32 zero bytes when none is given. */
export function payEnvelopesHash(envelopes) {
  if (envelopes.length === 0) return new Uint8Array(32);
  const list = [...envelopes].sort((a, b) => a.role - b.role);
  if (new Set(list.map((e) => e.role)).size !== list.length) throw new Error("two envelopes of one role");
  return keccak_256(
    concatBytes(
      Uint8Array.of(list.length),
      ...list.flatMap((e) => [role(e.role), sized(e.envelope, ENVELOPE, "envelope"), be8(e.kemVersion, "kemVersion")]),
    ),
  );
}

// ------------------------------------------------------------------ a pool payout's seed (PPX-0013)

/** `HKDF-SHA256(fvkSeed, ∅, "SCAAS-PQZ-POOL-TAX-OUT-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ (UA_j ‖ keccak256(pk_j) ‖ be64(kv_j)) per
 *  leg ‖ keccak256(pk_a) ‖ be64(kv_a))`, 32 B: a taxed pool payout's payment seed. `nullifier`: its eight words, 64 bytes; `legs`:
 *  `{ua, pkKeccak, keyVersion}` in leg order; `auditor`: `{pkKeccak, keyVersion}`, or null (the hash of no bytes, version 0). */
export function poolTaxPaySeed({ fvkSeed, chainUid, token, nullifier, salt, legs, auditor }) {
  const a = auditor ?? { pkKeccak: keccak_256(EMPTY), keyVersion: 0 };
  const key = (k) => [sized(k.pkKeccak, 32, "pkKeccak"), be8(k.keyVersion, "keyVersion")];
  const info = concatBytes(
    utf8ToBytes("SCAAS-PQZ-POOL-TAX-OUT-V1"),
    sized(chainUid, 32, "chainUid"),
    sized(token, 20, "token"),
    sized(nullifier, 64, "nullifier"),
    sized(salt, 16, "salt"),
    ...legs.flatMap((l) => [sized(l.ua, 32, "ua"), ...key(l)]),
    ...key(a),
  );
  return hkdf(sha256, sized(fvkSeed, 32, "fvkSeed"), EMPTY, info, 32);
}

// ------------------------------------------------------------------ a pool payout's blobs, by their record (PPX-0043, PPX-0044)

/** The objects of a taxed pool payout's blob `data` (no STOP byte) by its record `taxedBlob(blob)`, never by its length. `record`:
 *  the view's fields by name; `n`, `qBits`: the token's PQZ set, which gives the packed lengths. The main blob (`part` 1):
 *  `{salt, uPay, net, tax, fee, payId, terms, envelopes, sealedRef, openings, ownTag, keyVersions, nullifier}`, each leg `{v, vAuditor, ua}`
 *  and `fee` null unless it is `feeShared`; the fee blob (`part` 2): `{uFee, fee, openings, keyVersions, nullifier}`. `openings` and
 *  `keyVersions` are in leg order, the auditor's last. Throws for bytes that are not what the record says. */
export function poolTaxBlob(data, record, { n, qBits }) {
  const r = record;
  const d = sized(data, data.length, "blob");
  const no = (why) => {
    throw new Error(`taxed pool blob: ${why}`);
  };
  if (!r.pool || (r.part !== 1 && r.part !== 2)) no("the record is of another blob");
  if (r.feeShared && (r.part === 2 || !r.feeLeg || r.opening)) no("a shared fee leg this form cannot have");
  if (r.opening ? r.envelope0 || r.envelope1 : r.sealedRef) no("the reference of another form");
  let at = 0;
  const take = (len) => {
    if (at + len > d.length) no("short");
    return d.slice(at, (at += len));
  };
  const uint = (len) => BigInt(hex(take(len)));
  const [pu, pv] = [(n * qBits) / 8, (16 * qBits) / 8];
  const leg = () => ({ v: take(pv), vAuditor: r.auditorOn ? take(pv) : null, ua: take(32) });
  const tail = (legs) => {
    const count = legs + (r.auditorOn ? 1 : 0);
    const openings = Array.from({ length: r.opening ? count : 0 }, () => take(OPENING));
    const ownTag = r.part === 1 ? take(32) : undefined;
    const keyVersions = Array.from({ length: count + (r.part === 1 && r.feeShared ? 1 : 0) }, () => uint(8));
    const { nullifier, length } = pqzOriginOf(d);
    if (nullifier === undefined) no("BLOB_ORIGIN: not a pool payout's (PFS-0003)");
    if (d.length !== at + length + 1 || d[d.length - 1] !== keyVersions.length) no("its tail");
    return { openings, ...(ownTag && { ownTag }), keyVersions, nullifier };
  };
  if (r.part === 2) return { uFee: take(pu), fee: leg(), ...tail(1) };
  const o = {
    salt: take(16),
    uPay: take(pu),
    net: leg(),
    tax: leg(),
    fee: r.feeShared ? leg() : null,
    payId: take(32),
  };
  o.terms = {
    taxRateLo: uint(4),
    taxFloor: uint(8),
    taxRateHi: uint(4),
    taxCap: uint(8),
    minAmt: uint(8),
    feeRateLo: uint(4),
    feeFloor: uint(8),
  };
  o.envelopes = [r.envelope0, r.envelope1].map((on) => (on ? { envelope: take(ENVELOPE), kemVersion: uint(8) } : null));
  o.sealedRef = r.sealedRef ? take(SEALED_REF) : null;
  return { ...o, ...tail(2) };
}

// ------------------------------------------------------------------ an opening token's sealed reference (PTX-0016)

/** `chainUid ‖ token(20) ‖ payee ‖ taxAccount ‖ auditorUA ‖ payId` (`auditorUA` 0 with the auditor off). */
export const payRefContext = (r) =>
  concatBytes(
    sized(r.chainUid, 32, "chainUid"),
    sized(r.token, 20, "token"),
    sized(r.payee, 32, "payee"),
    sized(r.taxAccount, 32, "taxAccount"),
    sized(r.auditorUA, 32, "auditorUA"),
    sized(r.payId, 32, "payId"),
  );

/** `HKDF-SHA256(seed_grp(1), ∅, "SCAAS-PQZ-TAX-PAYREF-V1" ‖ ctx)`, 32 B. */
export const payRefKey = (r) =>
  hkdf(
    sha256,
    sized(r.seedGrp, 32, "seedGrp"),
    EMPTY,
    concatBytes(utf8ToBytes("SCAAS-PQZ-TAX-PAYREF-V1"), payRefContext(r)),
    32,
  );

/** The reference's bytes of any plaintext: `payRefSeal`, and the vectors' forged rows. */
export const payRefSealVector = (r, pt) => gcm(payRefKey(r), NONCE, payRefContext(r)).encrypt(pt);

/** `sealedRef`, 80 B. Refuses a plaintext `payId` does not commit to. */
export const payRefSeal = (r) => payRefSealVector(r, plaintext(r));

/** `{salt, payNo}`, or `null` for every failure. */
export function payRefOpen(r) {
  try {
    const pt = gcm(payRefKey(r), NONCE, payRefContext(r)).decrypt(sized(r.sealedRef, SEALED_REF, "sealedRef"));
    return reference(pt, sized(r.payId, 32, "payId"));
  } catch {
    return null;
  }
}

/** `envHash` of a payment with a sealed reference: `keccak256(u8(1) ‖ u8(2) ‖ sealedRef)`. */
export const payRefHash = (sealedRef) =>
  keccak_256(concatBytes(Uint8Array.of(1, 2), sized(sealedRef, SEALED_REF, "sealedRef")));
