// R33: the Zether confidentiality key `x` from the SAME seed on its own tree (design §C.4), apart
// from every BIP-32/SLIP-10 signing key:
//   - BLS12-381 only (UA-6: the contracts dropped bn254 / kind 0x0140): EIP-2333 exactly, path
//     `m/12381/<coin>/<account>/<use>`. The bn254 variant is kept in legacy/ua6/zether.js (not built).
// `<use>` 7 = conf key, 8 = disclosure (reserved). Byte-for-byte the same as S3's
// `zether-prover/src/keys.rs` + `schnorr.rs` (pinned by test/vectors/r33_keys.json and schnorr_*.json),
// so the browser does not need the 1 MB prover wasm just to register. `x` is sealed like the seed
// (vault.js) and never sent anywhere; only `Y`, `UA` and the PoP leave the device. The UA, the PoP and the
// owner-op signature are the UA registry's (accounts.md CTR-UA-0007, CTR-UA-0016; ids and digests from ua.js).
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { keccak_256, concatBytes, utf8ToBytes, bytesToHex, fromHex, hex, word, wipe } from "./bytes.js";
import { createVault, openVault, seal, open } from "./vault.js";
import { uaOf, uaMessage, purposeTag, holderPopMessage, uaSig } from "./ua.js";
import { OP_BUILDERS, hashTypedData } from "./evm.js";

export const USE_CONF = 7;
export const USE_DISCLOSURE = 8;
const L = 48; // ceil(3 * ceil(log2 r) / 16) for both curves

export const CURVES = {
  bls12381: { Point: bls12_381.G1.Point, root: 12381, salt: "BLS-SIG-KEYGEN-SALT-", coordLen: 64 },
};

function curveOf(name) {
  const c = CURVES[name];
  if (!c) throw new Error('curve must be "bls12381" (bn254 is gone since UA-6)');
  return c;
}

const toInt = (b) => BigInt("0x" + (bytesToHex(b) || "0"));
const u32 = (i) => new Uint8Array([i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]);

/** EIP-2333 `HKDF_mod_r` with the curve's salt and `r`. */
export function hkdfModR(curve, ikm, keyInfo = new Uint8Array(0)) {
  const { Point, salt } = curveOf(curve);
  return modR(Point.Fn.ORDER, salt, ikm, keyInfo);
}

/** EIP-2333 over a group of order `r` with the initial salt string `salt` (the UA paths of ua-rs-sign spec §4: BLS12-381 with
 *  EIP-2333's own salt, bn254 with `SCAAS-UA-BN254-v1`): master from `seed`, then one child per entry of `path`. */
export function eip2333(seed, path, { r, salt }) {
  if (seed.length < 32) throw new Error("EIP-2333 seed must be at least 32 bytes");
  let sk = modR(r, salt, seed);
  for (const i of path) sk = modR(r, salt, lamportPk(sk, pathIndex(i)));
  return sk;
}

function modR(r, s0, ikm, keyInfo = new Uint8Array(0)) {
  let salt = utf8ToBytes(s0);
  const ikm0 = concatBytes(ikm, new Uint8Array([0]));
  const info = concatBytes(keyInfo, new Uint8Array([0, L]));
  try {
    for (;;) {
      salt = sha256(salt);
      const okm = hkdf(sha256, ikm0, salt, info, L);
      const sk = toInt(okm) % r;
      wipe(okm);
      if (sk !== 0n) return sk;
    }
  } finally {
    wipe(ikm0);
  }
}

function lamportPk(parent, index) {
  const salt = u32(index);
  const ikm = word(parent);
  const notIkm = ikm.map((b) => ~b & 255);
  const l0 = hkdf(sha256, ikm, salt, new Uint8Array(0), 255 * 32);
  const l1 = hkdf(sha256, notIkm, salt, new Uint8Array(0), 255 * 32);
  const parts = [];
  for (const l of [l0, l1]) for (let i = 0; i < l.length; i += 32) parts.push(sha256(l.subarray(i, i + 32)));
  wipe(ikm, notIkm, l0, l1);
  return sha256(concatBytes(...parts));
}

export function deriveMasterSk(curve, seed) {
  if (seed.length < 32) throw new Error("EIP-2333 seed must be at least 32 bytes");
  return hkdfModR(curve, seed);
}

export function deriveChildSk(curve, parent, index) {
  // core-l0 CZT-10: the index by the same rule as every path (an index past 2^32 - 1 throws, never wraps)
  return hkdfModR(curve, lamportPk(parent, pathIndex(index)));
}

export function encodePoint(curve, P) {
  const { coordLen } = curveOf(curve);
  if (P.is0()) return new Uint8Array(2 * coordLen);
  const { x, y } = P.toAffine();
  const pad = (v) => fromHex(v.toString(16).padStart(2 * coordLen, "0"));
  return concatBytes(pad(x), pad(y));
}

export function decodePoint(curve, bytes) {
  const { Point, coordLen } = curveOf(curve);
  if (bytes.length !== 2 * coordLen) throw new Error("wrong point length");
  if (bytes.every((b) => b === 0)) return Point.ZERO;
  const P = Point.fromAffine({ x: toInt(bytes.subarray(0, coordLen)), y: toInt(bytes.subarray(coordLen)) });
  P.assertValidity(); // on curve + prime-order subgroup
  return P;
}

/** The UA kind of the Zether key: `zether-bls12381` 0x0141 (accounts.md §1.6). */
export const zetherKind = (curve) => (curveOf(curve), 0x0141);

/** `Y = g^x`, `UA = keccak256(TAG(zether-<curve>) ‖ Y)` (ZetherTypes.toUA, CTR-UA-0016). */
export function confPublic(curve, x) {
  const { Point } = curveOf(curve);
  const s = typeof x === "bigint" ? x : toInt(x);
  if (s === 0n || s >= Point.Fn.ORDER) throw new Error("bad Zether scalar");
  const Y = encodePoint(curve, Point.BASE.multiply(s));
  return { Y: hex(Y), UA: hex(uaOf(zetherKind(curve), Y)) };
}

/** Same rule as the S3 prover's JSON API (`api.rs num32`): an integer in [0, 2^32 - 1], as a number
 *  or a decimal string; anything else throws instead of wrapping to another key. */
function pathIndex(i) {
  const ok = typeof i === "number" ? Number.isInteger(i) : typeof i === "string" && /^\+?[0-9]+$/.test(i);
  const v = ok ? Number(i) : NaN;
  if (!(v >= 0 && v <= 0xffffffff))
    throw new Error(`bad path index ${JSON.stringify(i)}: need an integer in [0, 2^32 - 1]`);
  return v;
}

/**
 * The R33 key `m/<root>/<coin>/<account>/<use>`. Returns `x` as 32 bytes (caller wipes) plus the
 * public `Y`/`UA`.
 */
export function deriveConfKey(seed, { curve, coin, account, use = USE_CONF }) {
  const { root } = curveOf(curve);
  const path = [root, coin, account, use].map(pathIndex);
  let sk = deriveMasterSk(curve, seed);
  for (const i of path) sk = deriveChildSk(curve, sk, i);
  return { curve, path: `m/${root}/${coin}/${account}/${use}`, x: word(sk), ...confPublic(curve, sk) };
}

// ------------------------------------------------------------------ Schnorr + PoP (S3 schnorr.rs)

function hashToScalar(curve, seed32) {
  const r = curveOf(curve).Point.Fn.ORDER;
  return (
    toInt(
      concatBytes(
        keccak_256(concatBytes(seed32, new Uint8Array([2]))),
        keccak_256(concatBytes(seed32, new Uint8Array([3]))),
      ),
    ) % r
  );
}

function challenge(curve, R, Y, msg) {
  return hashToScalar(
    curve,
    keccak_256(concatBytes(utf8ToBytes("SCAAS-ZETHER-SCHNORR-V1"), encodePoint(curve, R), encodePoint(curve, Y), msg)),
  );
}

/** `sig = R ‖ be32(z)`, the nonce hedged inside: `k = H(x ‖ msg ‖ CSPRNG) mod r`. CTR-ZTH-0025 (core-l0 ZP-CZT-5): the
 *  export takes no caller nonce (a fourth argument throws); the vectors' fixed-nonce form lives outside the shipped module,
 *  in `scripts/zether-vector-nonce.mjs` (Fable F-6). */
export function schnorrSign(curve, x, msg, ...rest) {
  if (rest.length) throw new Error("schnorrSign takes no nonce (CTR-ZTH-25): schnorrSign(curve, x, msg)");
  const { Point } = curveOf(curve);
  const r = Point.Fn.ORDER;
  const xs = toInt(x);
  let nonce = 0n;
  while (!nonce) {
    const wide = sha512(concatBytes(word(xs), msg, crypto.getRandomValues(new Uint8Array(32))));
    nonce = toInt(wide) % r;
    wipe(wide);
  }
  const R = Point.BASE.multiply(nonce);
  const e = challenge(curve, R, Point.BASE.multiply(xs), msg);
  return concatBytes(encodePoint(curve, R), word((nonce + e * xs) % r));
}

export function schnorrVerify(curve, Ybytes, msg, sig) {
  const { Point, coordLen } = curveOf(curve);
  if (sig.length !== 2 * coordLen + 32) return false;
  try {
    const R = decodePoint(curve, sig.subarray(0, 2 * coordLen));
    const Y = decodePoint(curve, Ybytes);
    const z = toInt(sig.subarray(2 * coordLen));
    if (z >= Point.Fn.ORDER || R.is0() || Y.is0()) return false;
    const e = challenge(curve, R, Y, msg);
    return e !== 0n && Point.BASE.multiplyUnsafe(z).equals(R.add(Y.multiplyUnsafe(e)));
  } catch {
    return false;
  }
}

/**
 * The `pop` of `UARegistry.register(0x0141, Y, attrs = none, pop, "")` (UA-8 P1, the portable PoP): Schnorr by `x` under the
 * Zether tag over `uaMessage(0x0141, POP_V2, registrationDigest)`, the typed `UARegistration{UAPortableRecord{UA, 0x0141, 0,
 * UAKemRecord{UA, 0, 0, 0}}, 0}` digest (typed-signing TS-D3; a Zether UA holds no PQZ key and no KEM key); `popDigest` is
 * the typed `UAPortableRecord` digest. No chain id, chain uid or registry: one PoP registers the UA on every chain, relayed by anyone.
 * The chain-bound form before UA-8 is `zetherPopV1` in legacy/ua8/ua-pop-v1.js. Curve first, as every function of this
 * module (`zetherSign(curve, x, …)`); an old caller still passing the chain context gets an error, not a silent drop.
 */
export function zetherPop(curve, x, ...rest) {
  if (rest.length)
    throw new Error("zetherPop takes no chain context since UA-8 (the PoP is portable): zetherPop(curve, x)");
  const kind = zetherKind(curve);
  const { Y, UA } = confPublic(curve, x);
  const p = holderPopMessage(kind, { ua: UA });
  return {
    kind,
    Y,
    UA,
    popDigest: hex(p.portableRecordDigest),
    registrationDigest: hex(p.registrationDigest),
    uaMsg: hex(p.message),
    pop: hex(schnorrSign(curve, x, p.message)),
  };
}

// The purposes a Zether UA signs: no contract accepts `member` (the kind is SIGNING, not MEMBER) or `zether-auth` (no PQZ key).
// `zether-pool`: a hidden deposit's depositor and a pool's `aspUA` (ZAP-0015, ZAP-0026; review S-7).
const ZETHER_PURPOSES = [
  "metatx",
  "metatx-cancel",
  "keyop",
  "payee-fee",
  "vp",
  "vc-anchor",
  "trade",
  "zether-owner",
  "zether-pool",
];

/**
 * The `sig` a Zether UA gives every UA-ledger write (metatx, metatx-cancel, keyop, payee-fee, vp, vc-anchor, trade,
 * zether-owner, zether-pool): Schnorr by `x` over `uaMessage(0x0141, purpose, digest)`, returned RAW as `R‖z` (160 bytes); the
 * registry reads `Y` from its record. A token's `bytes auth` wants `abi.encode(bytes(""), sig)`, `requireAuthorized` and
 * the owner ops (`zetherOwnerSig`) take `UASig{signature: sig}` (`uaSig` in ua.js). Spends carry no signature: the
 * proof alone authorizes them (UA-6).
 */
export function zetherSign(curve, x, purpose, digest) {
  if (purpose === "pop") throw new Error("the PoP has its own signer: zetherPop");
  if (!ZETHER_PURPOSES.includes(purpose)) throw new Error(`a Zether UA does not sign purpose ${purpose}`);
  return schnorrSign(curve, x, uaMessage(zetherKind(curve), purposeTag(purpose), digest));
}

/** `ownerSig` of a typed owner op (typed-signing TS-D19): `UASig{signature: Schnorr by x over uaMessage(kind, zether-owner, digest)}`. */
export const zetherOwnerSig = (curve, x, digest) => uaSig({ signature: zetherSign(curve, x, "zether-owner", digest) });

// ------------------------------------------------------------------ the confidential entries (typed-signing C3 / C4)
// From the one table of src/evm.js, on the explicit structs of Appendix X: `<op>TypedData({name, contract, chainId,
// chainUid, message})`, `<op>Calldata(td, sig, extra)`. `extra` holds what the entry takes unsigned: `pqzAuth`, `ownerSig`.

/** The explicit Zether point (Appendix X.1, `struct G1`): the 128 encoded bytes, word by word. */
export function g1(point) {
  const b = point instanceof Uint8Array ? point : fromHex(point);
  if (b.length !== 128) throw new Error("wrong point length");
  const w = (i) => hex(b.subarray(32 * i, 32 * i + 32));
  return { x0: w(0), x1: w(1), y0: w(2), y1: w(3) };
}

// ua-mtx-merge (R35, R36): one signed entry per operation, `mtx<Op>(UAEnvelope, …, UASig)` over `UA<Op>`; the address
// builders are in legacy/ua-mtx-merge/src/zether.js.
export const {
  uaZetherTransferSingleTypedData,
  uaZetherTransferSingleCalldata,
  uaZetherTransferTypedData,
  uaZetherTransferCalldata,
  uaZetherTransferCompactTypedData,
  uaZetherTransferCompactCalldata,
  uaZetherUnshieldTypedData,
  uaZetherUnshieldCalldata,
  uaZetherUnshieldUnwrapTypedData,
  uaZetherUnshieldUnwrapCalldata,
  uaRollOverSignedTypedData,
  uaRollOverSignedCalldata,
  uaSetRollOverModeTypedData,
  uaSetRollOverModeCalldata,
  uaRollOverBatchTypedData,
  uaRollOverBatchCalldata,
  zetherRollOverTypedData,
  zetherRollOverCalldata,
  zetherSetRollOverModeTypedData,
  zetherSetRollOverModeCalldata,
} = OP_BUILDERS;

export const {
  uaPqzTransferSingleTypedData,
  uaPqzTransferSingleCalldata,
  uaPqzTransferSingleCompactTypedData,
  uaPqzTransferSingleCompactCalldata,
  uaPqzTransferTypedData,
  uaPqzTransferCalldata,
  uaPqzTransferCompactTypedData,
  uaPqzTransferCompactCalldata,
  uaPqzUnshieldTypedData,
  uaPqzUnshieldCalldata,
  uaPqzUnshieldUnwrapTypedData,
  uaPqzUnshieldUnwrapCalldata,
  pqzAuthTypedData,
} = OP_BUILDERS;
// group 3f (PQZ verifier mode spec §5): the verdict a verifier UA signs, and the pair the PQZ entries take last
export {
  pqzVerdictTypedData,
  pqzVerdictDigest,
  PQZ_VERDICT_TYPEHASH,
  EMPTY_PQZ_VERDICT,
  statementHash,
  proofHash,
} from "./evm.js";

/** The digest of `mtxRollOverSigned`: `ZetherRollOver` in the token's domain, signed under `zether-owner`. */
export const zetherRollOverDigest = (opts) => hashTypedData(zetherRollOverTypedData(opts));
/** The digest of `mtxSetRollOverMode`: `ZetherSetRollOverMode` in the token's domain, signed under `zether-owner`. */
export const zetherSetRollOverModeDigest = (opts) => hashTypedData(zetherSetRollOverModeTypedData(opts));

// ------------------------------------------------------------------ at rest

export function confLabel(curve, coin, account) {
  return `zether-conf:${curve}:${coin}:${account}`;
}

/** Derive `x` from the seed and seal it under the same PIN (and PRF) as the seed vault. */
export async function sealConfKey({ seed, curve, coin, account, pin, prf }) {
  const k = deriveConfKey(seed, { curve, coin, account });
  try {
    const vault = await createVault(k.x, { label: confLabel(curve, coin, account), pin, prf });
    return { vault, Y: k.Y, UA: k.UA };
  } finally {
    wipe(k.x);
  }
}

export const openConfKey = openVault;

// ------------------------------------------------------------------ balance cache (zether-limits §5, D5)
//
// The prover needs the plaintext balance; BSGS on a phone reads only up to 2^44 (DEVICE_BOUND_BITS),
// while a balance may reach 2^54. So the wallet keeps `{ua, token, accSeq, balance}` per account on
// the device: never on-chain, never sent to a server. The box is AES-GCM under a key derived from the
// conf key `x`, so it opens only after the conf vault is unlocked (same protection as the seed);
// store it as `confVault.cache`. Every use re-checks it against the on-chain `acc`
// (`[b]G == C − [x]D`, one comparison): a stale or wrong value is dropped, never spent — the prover
// and the contract would refuse a proof built on it anyway. Balances are BigInt (they pass 2^53).
//
// ARCH-POS-0013 ("never a decryption oracle", owner 2026-11-06; ua-rs-sign T14b, spec no-decryption-oracle §4.2, §4.7): every
// `acc` / `pending` these functions take (`state.acc`, the ciphertexts `readBalance` hands to `decrypt`) must be the
// holder's own account as a reading layer meeting R1–R7 read it: one source the holder trusts (their own node, a node they
// configured, a verifying light client), the configured chain, one final block, storage words (not views), a token the
// factory catalogues, the account of this key, nothing about the result sent back. A ciphertext from an untrusted RPC or
// indexer turns `checkBalance` and `decrypt` into an oracle for that source. The prover wasm's raw `decrypt`,
// `decryptPending` and `checkBalance` exist only in its test build (`hazmat`, T15c); ua-rs's Zether facade takes the raw
// storage words instead (`balance`, `pendingBalance`, `checkBalance`) and rebuilds the ciphertexts itself; the desktop
// `zether-read-balance` reads them as such a reading layer (`--rpc` with the holder's chain configuration) or opens this
// cache box (`--cache-box`). Comments only here: this module's code is unchanged.

export const DEVICE_BOUND_BITS = 44;
const CACHE_INFO = utf8ToBytes("scaas-zether-balance-cache-v1");

const pointOf = (curve, h) => decodePoint(curve, fromHex(h));
const keyOf = ({ ua, token }) => `${String(ua).toLowerCase()}:${String(token).toLowerCase()}`;

/** `[balance]G == C − [x]D` for `acc = {C, D}` (hex points). */
export function checkBalance(curve, x, acc, balance) {
  const { Point } = curveOf(curve);
  const b = BigInt(balance);
  if (b < 0n || b >= Point.Fn.ORDER) return false;
  const xs = typeof x === "bigint" ? x : toInt(x);
  const D = pointOf(curve, acc.D);
  const m = pointOf(curve, acc.C).subtract(D.is0() ? D : D.multiply(xs));
  return m.equals(b === 0n ? Point.ZERO : Point.BASE.multiply(b));
}

// the marker of an exact `accSeq` in `sealBalanceCache`'s JSON, rewritten as the value of an `accSeq` key only (cx D-11)
const U64 = "\u0000u64:";
const U64_QUOTED = /"accSeq":"\\u0000u64:(\d+)"/g;

/** cx F-7 / D-11: `accSeq` as a uint64 `bigint`: a `bigint` or a decimal string over the whole range, a Number only while
 *  it is a safe integer (past 2^53 `JSON.parse` has already rounded it); anything else `null`, refused by the callers. */
function seqOf(v) {
  const n =
    typeof v === "bigint"
      ? v
      : typeof v === "string" && /^\d{1,20}$/.test(v)
        ? BigInt(v)
        : typeof v === "number" && Number.isSafeInteger(v)
          ? BigInt(v)
          : -1n;
  return n >= 0n && n < 1n << 64n ? n : null;
}

function cacheKey(x) {
  return hkdf(sha256, typeof x === "bigint" ? word(x) : x, undefined, CACHE_INFO, 32);
}

/** Seal the cache entries (`{key: {ua, token, accSeq, balance}}`) under `x`: `balance` a decimal string, `accSeq` a JSON
 *  integer written digit for digit (core-l0 CZT-11: exact past 2^53, the box's bytes as before). */
export async function sealBalanceCache(curve, x, entries) {
  const k = cacheKey(x);
  const json = JSON.stringify(entries, (key, v) =>
    typeof v === "bigint" ? (key === "accSeq" ? `${U64}${v}` : v.toString()) : v,
  ).replace(U64_QUOTED, '"accSeq":$1');
  try {
    return await seal(k, utf8ToBytes(json), `zether-cache:${curve}`);
  } finally {
    wipe(k);
  }
}

/** Open a box from `sealBalanceCache`; a missing or unreadable box is an empty cache. */
export async function openBalanceCache(curve, x, box) {
  if (!box) return {};
  const k = cacheKey(x);
  try {
    // `accSeq` read digit for digit (a JSON number past 2^53 would round)
    const text = new TextDecoder().decode(await open(k, box, `zether-cache:${curve}`));
    const entries = JSON.parse(text.replace(/"accSeq":(\d+)/g, '"accSeq":"$1"'));
    for (const e of Object.values(entries)) {
      e.balance = BigInt(e.balance);
      e.accSeq = BigInt(e.accSeq);
    }
    return entries;
  } catch {
    return {};
  } finally {
    wipe(k);
  }
}

/** `accSeq` only grows on-chain: an `acc` older than the anchor's is stale or forged (review N2) and may
 *  never replace it — a backend knowing `Y` can build an `acc` for any balance within the device bound. */
function staleSeq(entries, state) {
  const e = entries[keyOf(state)];
  const seq = seqOf(state.accSeq);
  // core-l0 CZT-11: compared as integers, past 2^53 too; an unreadable or rounded `accSeq` counts as stale (cx F-7)
  return seq === null || (!!e && seq < BigInt(e.accSeq));
}

/**
 * Record `balance` for `state = {ua, token, acc, accSeq}` (the account's CURRENT on-chain `acc`) only
 * if it checks. A value that does not check is refused and the previous entry is KEPT: it is the last
 * balance that checked, the anchor `readBalance` reads differences from. Returns whether it was recorded.
 */
export function setCachedBalance(curve, x, entries, state, balance) {
  const b = BigInt(balance);
  if (staleSeq(entries, state) || b < 0n || !checkBalance(curve, x, state.acc, b)) return false;
  entries[keyOf(state)] = { ua: state.ua, token: state.token, accSeq: seqOf(state.accSeq), balance: b };
  return true;
}

/** After our own transfer/burn landed: `b −= v + fee` (v = amount for a burn), checked on the new `acc`. */
export function cacheAfterDebit(curve, x, entries, state, v, fee = 0n) {
  const e = entries[keyOf(state)];
  return !!e && setCachedBalance(curve, x, entries, state, e.balance - BigInt(v) - BigInt(fee));
}

/** After a rollOver: `b += pending` (`pending` from the prover's `decryptPending`, BSGS ≤ 2^44 on pending only). */
export function cacheAfterRollOver(curve, x, entries, state, pending) {
  const e = entries[keyOf(state)];
  return !!e && setCachedBalance(curve, x, entries, state, e.balance + BigInt(pending));
}

/**
 * The spendable balance of `state = {ua, token, acc, accSeq}`:
 *   1. the cache, when it checks against `acc`;
 *   2. else, from the last balance that checked, the DIFFERENCE `acc − b_cached` by the device BSGS
 *      (`decrypt(ct)` → amount, e.g. the prover wasm `decryptPending`, bound 2^44), first as a gain then as
 *      a loss. This covers rollOvers the wallet did not do (`mtxRollOver`/`mtxRollOverBatch` by anyone —
 *      `mtxShield(victim, 1)` + `mtxRollOver` is free griefing — and late credits swept by `mtxRollOverSigned`)
 *      and own debits it did not record (review M1). Each try costs one device BSGS when it misses;
 *   3. else the device BSGS on `acc` itself (no cache, or a big anchor spent down below the bound elsewhere,
 *      e.g. the same seed on another device — kept even for a big anchor, review N1).
 * An `acc` whose `accSeq` is below the anchor's is refused (review N2).
 * Every answer is re-checked with `checkBalance` before it is cached or returned. Above the device bound
 * it throws and sends the user to the desktop reader, whose output is entered with `setCachedBalance`.
 */
export async function readBalance(curve, x, entries, state, decrypt) {
  const e = entries[keyOf(state)];
  if (seqOf(state.accSeq) === null) throw new Error(`accSeq ${state.accSeq} is not an exact uint64 (cx F-7)`);
  if (staleSeq(entries, state)) throw new Error(`acc with accSeq ${state.accSeq} is older than the cached ${e.accSeq}`);
  if (e && checkBalance(curve, x, state.acc, e.balance)) return { balance: e.balance, source: "cache" };
  const tries = [];
  if (e) {
    const { Point } = curveOf(curve);
    const bG = e.balance === 0n ? Point.ZERO : Point.BASE.multiply(e.balance);
    const C = pointOf(curve, state.acc.C);
    const D = pointOf(curve, state.acc.D);
    const ct = (c, d) => ({ C: hex(encodePoint(curve, c)), D: hex(encodePoint(curve, d)) });
    tries.push(["delta", ct(C.subtract(bG), D), (d) => e.balance + d]); // decrypts to a − b_cached
    tries.push(["delta", ct(bG.subtract(C), D.negate()), (d) => e.balance - d]); // b_cached − a
  }
  tries.push(["bsgs", state.acc, (d) => d]);
  let decrypted = false;
  for (const [source, ct, balanceOf] of tries) {
    let d;
    try {
      d = BigInt(await decrypt(ct));
    } catch {
      continue;
    }
    decrypted = true;
    const b = balanceOf(d);
    if (setCachedBalance(curve, x, entries, state, b)) return { balance: b, source };
  }
  if (decrypted) throw new Error("decrypted balance does not match acc");
  throw new Error(
    `This balance is above what this device can read (2^${DEVICE_BOUND_BITS} units). ` +
      "Run `zether-read-balance` on a desktop, then enter the balance it prints here.",
  );
}
