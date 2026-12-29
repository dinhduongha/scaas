// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// UNAUDITED. The Zether pool's derivations, the JS reference of smartcontracts/vectors/zether-pool/derivations.json
// (zether-pool L3 Task 5; anonymity ua-rs spec ZAP-0053, ZAP-0087, ZAP-0074's box; contract spec ZAP-0054's seed path
// and delivery KDF; ZAP-0079): Poseidon `hash2` (ZAP-0027, the constants regenerated from the Grain LFSR and held to
// poseidon.json's digest), `F_s`, the seed branches, the key chain, `ρ`, `ρ′`, the creator memo key, the payment KEM
// root and per-version seed, `deliveryKey`, the view-key wire form (export and import), the pool box's key and AAD and
// the SDK records' key and AAD (Task 10).
// Not a wallet: no handle, no store.
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { concatBytes, keccak_256, utf8ToBytes } from "./bytes.js";
import { UAError } from "./ua.js";
import { kemEncapsVector, kemKeyFromSeed } from "./kem.js";

const fail = (code, reason) => {
  throw new UAError(code, reason);
};
const u = utf8ToBytes;

/** The BLS12-381 group order `r`. */
export const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

// ------------------------------------------------------------------ Poseidon (ZAP-0027)

const T = 3;
const R_F = 8;
const R_P = 57;

/** `gen_poseidon.py`'s Grain LFSR (generate_parameters_grain.sage 1 0 255 3 8 57 r): round constants, then the Cauchy MDS. */
function grain() {
  const bits = (v, w) => [...v.toString(2).padStart(w, "0")].map(Number);
  const s = [...bits(1, 2), ...bits(0, 4), ...bits(255, 12), ...bits(T, 12), ...bits(R_F, 10), ...bits(R_P, 10)];
  for (let i = 0; i < 30; i++) s.push(1);
  const clock = () => {
    const b = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0];
    s.shift();
    s.push(b);
    return b;
  };
  for (let i = 0; i < 160; i++) clock();
  const bit = () => {
    let b = clock();
    while (b === 0) {
      clock();
      b = clock();
    }
    return clock();
  };
  const rnd = () => {
    let v = 0n;
    for (let i = 0; i < 255; i++) v = (v << 1n) | BigInt(bit());
    return v;
  };
  const rc = [];
  while (rc.length < (R_F + R_P) * T) {
    let v = rnd();
    while (v >= R) v = rnd();
    rc.push(v);
  }
  for (;;) {
    let xs = Array.from({ length: 2 * T }, () => rnd() % R);
    while (new Set(xs).size !== xs.length) xs = Array.from({ length: 2 * T }, () => rnd() % R);
    const [x, y] = [xs.slice(0, T), xs.slice(T)];
    if (x.some((a) => y.some((b) => (a + b) % R === 0n))) continue;
    return { rc, mds: x.map((a) => y.map((b) => inv(a + b))) };
  }
}

const mod = (a) => ((a % R) + R) % R;
function pow(b, e) {
  let [x, out] = [mod(b), 1n];
  for (; e > 0n; e >>= 1n, x = (x * x) % R) if (e & 1n) out = (out * x) % R;
  return out;
}
const inv = (a) => pow(a, R - 2n);

let P;
const params = () => (P ??= grain());

/** `sha256(RC ‖ MDS row-major)`, each 32-byte big-endian: poseidon.json's `constantsDigest`. */
export const constantsDigest = () => sha256(concatBytes(...[...params().rc, ...params().mds.flat()].map(fr32)));

/** The permutation over three words `< r`. */
export function perm(state) {
  const { rc, mds } = params();
  let s = state.map(mod);
  for (let r = 0; r < R_F + R_P; r++) {
    s = s.map((w, i) => (w + rc[r * T + i]) % R);
    const full = r < R_F / 2 || r >= R_F / 2 + R_P;
    s = s.map((w, i) => (full || i === 0 ? pow(w, 5n) : w));
    s = mds.map((row) => row.reduce((acc, m, j) => (acc + m * s[j]) % R, 0n));
  }
  return s;
}

/** `hash2`'s domain tags (ZAP-0027). */
export const TAG = Object.freeze({
  OWNER: 1n,
  PAIR: 2n,
  LEAF: 3n,
  NF: 4n,
  NODE: 5n,
  PASSED: 6n,
  RHO: 7n,
  ASSOC: 8n,
  WMEMO: 9n,
  AK: 10n,
  IVK: 11n,
});

/** `perm([tag, x, y])[1]`; `Argument` for a word `x` or `y` outside `[0, r)` (as `ua-rs`: no reduction mod r). */
export const hash2 = (tag, x, y) => {
  if (x < 0n || x >= R || y < 0n || y >= R) fail("Argument", "a word >= r");
  return perm([tag, x, y])[1];
};

// ------------------------------------------------------------------ words

/** A field word as 32 bytes big-endian (`Fr32be`). */
export function fr32(x) {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0; i--, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

/** 32 bytes big-endian as an integer. */
export const int = (b) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);

const be = (v, n) => {
  const out = new Uint8Array(n);
  let x = BigInt(v);
  if (x < 0n || x >= 1n << BigInt(8 * n)) fail("Argument", `not a u${8 * n}`);
  for (let i = n - 1; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
  return out;
};
/** `u8`, `u32be`, `u64be`. */
export const u8 = (v) => be(v, 1);
export const u32be = (v) => be(v, 4);
export const u64be = (v) => be(v, 8);

const sized = (b, n, what) => (b instanceof Uint8Array && b.length === n ? b : fail("Argument", `${what}: ${n} bytes`));
const EMPTY = new Uint8Array(0);
const H = (ikm, salt, info, n) => hkdf(sha256, ikm, salt, info, n);

// ------------------------------------------------------------------ ZAP-0053

/** `HKDF-SHA256(s, ∅, info, 64)`: `F_s`'s expansion. */
export const hkdf64 = (s, info) => H(s, EMPTY, info, 64);

/** `F_s(info) = OS2IP(HKDF-SHA256(s, ∅, info, 64)) mod r`; on 0, `info ‖ u32be(c)`, `c` from 1, until non-zero. `draw`
 *  is the 64-byte expansion (a test injects a first output; the rows mark it). */
export function F(s, info, draw = (i) => hkdf64(s, i)) {
  for (let c = 0; ; c++) {
    const v = int(draw(c === 0 ? info : concatBytes(info, u32be(c)))) % R;
    if (v !== 0n) return v;
  }
}

/** `poolSeed` of a UA from the BIP-39 seed. */
export const poolSeed = (bip39, ua) =>
  H(bip39, u("scaas.zether-pool.v1"), concatBytes(u("scaas.zether-pool.1"), sized(ua, 32, "ua")), 32);

/** The full view branch, per `(chainUid, token)`. */
export const fvkSeed = (pool, chainUid, token) =>
  H(pool, EMPTY, concatBytes(u("SCAAS-ZAP-FVK-V1"), sized(chainUid, 32, "chainUid"), sized(token, 20, "token")), 32);
/** The incoming branch. */
export const ivkSeed = (fvk) => H(fvk, EMPTY, u("SCAAS-ZAP-IVK-V1"), 32);
/** The incoming branch of payment KEM version `v`. */
export const ivkSeedV = (ivk, v) => H(ivk, EMPTY, concatBytes(u("SCAAS-ZAP-IVK-VER-V1"), u64be(v)), 32);

/** The spend secret. */
export const ask = (pool, chainUid, token) => F(pool, concatBytes(u("SCAAS-ZAP-ASK-V1"), chainUid, token));
/** The nullifier key. */
export const nk = (fvk) => F(fvk, u("SCAAS-ZAP-NK-V1"));
/** The diversifier `k` over a branch: `d_0` over `ivkSeed`, `d_k` (k ≥ 1) over `ivkSeed_v`. */
export const diversifier = (branch, k) => F(branch, concatBytes(u("SCAAS-ZAP-ADDR-V1"), u32be(k)));

/** The diversifier of address `k` of version `v`: `d_0` over `ivkSeed`, `d_k` over `ivkSeed_v`. */
export const address = (ivk, v, k) => diversifier(k === 0 ? ivk : ivkSeedV(ivk, v), k);

/** ZAP-0028's key chain. */
export const ak = (a) => hash2(TAG.AK, a, 0n);
export const ivk = (akv, nkv) => hash2(TAG.IVK, akv, nkv);
export const owner = (o, d) => hash2(TAG.OWNER, o, d);

/** A deposit's `ρ`. */
export const rho = (fvk, { chainUid, token, source, nonce, salt, owner: a }) =>
  F(
    fvk,
    concatBytes(u("SCAAS-ZAP-RHO-V1"), chainUid, token, u8(source), u64be(nonce), sized(salt, 16, "salt"), fr32(a)),
  );
/** `ρ′` under `LINEAGE`; with `owner2`, `ρ′_free` under `CREATOR`. */
export const rhoChange = (fvk, { chainUid, token, nf, owner2 }) =>
  F(
    fvk,
    concatBytes(u("SCAAS-ZAP-CHANGE-V1"), chainUid, token, fr32(nf), ...(owner2 === undefined ? [] : [fr32(owner2)])),
  );
/** The creator memo key of a leaf. */
export const creatorMemoKey = (fvk, chainUid, token, leaf) =>
  H(fvk, EMPTY, concatBytes(u("SCAAS-ZAP-CREATOR-MEMO-V1"), chainUid, token, fr32(leaf)), 32);

// ------------------------------------------------------------------ ZAP-0054

/** The payment KEM root of `(ua, family)`. */
export const paymentKemRoot = (bip39, family, ua) =>
  H(bip39, u("scaas.ua.payment-kem.v1"), concatBytes(u("scaas.payment-kem.1"), u8(family), sized(ua, 32, "ua")), 32);
/** A version's 96-byte seed. */
export const paymentKemSeed = (root, version) =>
  H(root, EMPTY, concatBytes(u("SCAAS-PAYMENT-KEM-VER-V1"), u64be(version)), 96);
/** The version's key, `kemPk` and `kemPkHash` (CLI-SGN-0043's layout). */
export function paymentKem(seed96) {
  const k = kemKeyFromSeed(seed96);
  return { kemPk: k.kemPk, kemPkHash: keccak_256(k.kemPk), key: k };
}
/** The family-labelled delivery key; `anchor` 32 B (`zether-pool`) or 64 B (`pqz-pool`). */
export function deliveryKey(family, kemSecret, chainUid, token, anchor) {
  sized(anchor, family === 1 ? 32 : 64, "anchor");
  return H(kemSecret, EMPTY, concatBytes(u("SCAAS-POOL-DELIVERY-V1"), u8(family), chainUid, token, anchor), 32);
}

/** ZAP-0054's delivery AAD: `u8(family) ‖ chainUid ‖ token ‖ anchor`. */
export const deliveryAad = (family, chainUid, token, anchor) => concatBytes(u8(family), chainUid, token, anchor);

// ------------------------------------------------------------------ ZAP-0055's records

const NONCE = new Uint8Array(12);
const aead = (key, aad) => gcmsiv(key, NONCE, aad);
/** AES-256-GCM-SIV, zero nonce, opened; `Aead` on a tag that does not verify. */
export function aeadOpen(key, aad, ct) {
  try {
    return aead(key, aad).decrypt(ct);
  } catch {
    return fail("Aead", "the tag does not verify");
  }
}

export const KEM_CT = 1600;
export const SEALED_NOTE = 93;
export const CREATOR_MEMO = 49;

/** The sealed note's 77 B: `u64be(v) ‖ Fr32be(label) ‖ Fr32be(ρ) ‖ u8(passed) ‖ u32be(k)`. */
export const notePlain = ({ v, label, rho: r, passed, k }) =>
  concatBytes(u64be(v), fr32(label), fr32(r), u8(passed ? 1 : 0), u32be(k));
/** The 77 opened bytes; a `passed` byte other than 0 or 1 is no note (`LeafMismatch`, as `ua-rs`). */
const noteOf = (p) => {
  if (p[72] > 1) fail("LeafMismatch", "a passed byte other than 0 or 1");
  return {
    v: int(p.subarray(0, 8)),
    label: int(p.subarray(8, 40)),
    rho: int(p.subarray(40, 72)),
    passed: p[72],
    k: Number(int(p.subarray(73, 77))),
  };
};

/** The leaf of a note owned by `a`: `hash2(LEAF, hash2(PAIR, v, label), hash2(PAIR | PASSED, a, ρ))`. */
export const leafOf = ({ v, label, rho: r, passed }, a) =>
  hash2(TAG.LEAF, hash2(TAG.PAIR, BigInt(v), label), hash2(passed ? TAG.PASSED : TAG.PAIR, a, r));

/** A delivery to `kemPk` for the leaf `leaf` (the anchor), with fixed encapsulation randomness `m`, `e` (vectors):
 *  `kemCt = mlkemCt ‖ E` and `sealedNote` under `deliveryKey(1, kemSecret, chainUid, token, leaf)`. */
export function sealDelivery({ kemPk, m, e, chainUid, token, leaf, note, plain = notePlain(note) }) {
  const { mlkemCt, x25519Eph, ss } = kemEncapsVector(kemPk, m, e);
  const anchor = fr32(leaf);
  const key = deliveryKey(1, ss, chainUid, token, anchor);
  const sealedNote = aead(key, deliveryAad(1, chainUid, token, anchor)).encrypt(plain);
  return { kemCt: concatBytes(mlkemCt, x25519Eph), kemSecret: ss, key, sealedNote };
}

/** The recipient's opening with its KEM key (kem.js `decaps`): the lengths and the leaf `< r` first (`Argument`), the
 *  note, then its leaf rebuilt from `addressOf(k)` (the opener's own `a_k`) and required equal to the anchor
 *  (`LeafMismatch`: the note dropped; a `label` or `ρ` word `>= r` rebuilds no leaf; a sealed `k = 0`, as `ua-rs`:
 *  `d_0` is the own-note address, a receiving address has `k >= 1`, ZAP-0053). */
export function openDelivery({ kemKey, kemCt, sealedNote, chainUid, token, leaf, addressOf }) {
  sized(kemCt, KEM_CT, "kemCt");
  sized(sealedNote, SEALED_NOTE, "sealedNote");
  if (typeof leaf !== "bigint" || leaf < 0n || leaf >= R) fail("Argument", "leaf >= r");
  const ss = kemKey.decaps(kemCt.subarray(0, 1568), kemCt.subarray(1568));
  const anchor = fr32(leaf);
  const note = noteOf(
    aeadOpen(deliveryKey(1, ss, chainUid, token, anchor), deliveryAad(1, chainUid, token, anchor), sealedNote),
  );
  if (note.k === 0) fail("LeafMismatch", "a sealed k = 0");
  const a = addressOf(note.k);
  let rebuilt = null;
  try {
    rebuilt = leafOf(note, a);
  } catch (e) {
    if (e.code !== "Argument") throw e;
  }
  if (rebuilt !== leaf) fail("LeafMismatch", "the opened note does not rebuild the anchor leaf");
  return note;
}

/** The creator memo `Fr32be(a) ‖ u8(passed)` under the creator memo key, AAD `chainUid ‖ token ‖ Fr32be(leaf)`. */
export const creatorMemoAad = (chainUid, token, leaf) => concatBytes(chainUid, token, fr32(leaf));
export const sealCreatorMemo = (fvk, chainUid, token, leaf, a, passed) =>
  aead(creatorMemoKey(fvk, chainUid, token, leaf), creatorMemoAad(chainUid, token, leaf)).encrypt(
    concatBytes(fr32(a), u8(passed ? 1 : 0)),
  );
export function openCreatorMemo(fvk, chainUid, token, leaf, memo) {
  const p = aeadOpen(
    creatorMemoKey(fvk, chainUid, token, leaf),
    creatorMemoAad(chainUid, token, leaf),
    sized(memo, CREATOR_MEMO, "creatorMemo"),
  );
  if (p[32] > 1) fail("Aead", "a passed byte other than 0 or 1"); // ua-rs: one refusal for every memo not this leaf's
  return { a: int(p.subarray(0, 32)), passed: p[32] };
}

// ------------------------------------------------------------------ ZAP-0076's wire forms

/** A payment request's fields and lengths, in order. */
export const REQUEST = Object.freeze([
  ["chainUid", 32],
  ["token", 20],
  ["recipient", 32],
  ["family", 1],
  ["kemVersion", 8],
  ["kemPkHash", 32],
  ["kemPk", 1601],
  ["k", 4],
  ["aK", 32],
]);
/** A resend's fields and lengths, in order. */
export const RESEND = Object.freeze([
  ["chainUid", 32],
  ["token", 20],
  ["leafIndex", 8],
  ["kemVersion", 8],
  ["kemCt", KEM_CT],
  ["sealedNote", SEALED_NOTE],
]);

/** Every named field present, no other, each its fixed length (`Argument`), before any parse. */
function lengths(form, fields) {
  const names = form.map(([n]) => n);
  if (Object.keys(fields).length !== names.length || !names.every((n) => n in fields)) fail("Argument", "the fields");
  for (const [n, len] of form)
    if (!(fields[n] instanceof Uint8Array) || fields[n].length !== len) fail("Argument", `${n}: ${len} bytes`);
}

/** The payer's request check for paying `(chainUid, token)`: the lengths first, then family 1, `a_k < r`, `k >= 1`
 *  (`Argument`; ZAP-0053, as `ua-rs`), the key against its hash (`KemHashMismatch`) and the request's chain word and token
 *  (`AnonRequestForeign`). */
export function requestCheck(fields, paying) {
  lengths(REQUEST, fields);
  if (fields.family[0] !== 1) fail("Argument", "family");
  if (int(fields.aK) >= R) fail("Argument", "a_k >= r");
  if (int(fields.k) === 0n) fail("Argument", "k = 0");
  if (!eqb(keccak_256(fields.kemPk), fields.kemPkHash)) fail("KemHashMismatch", "kemPk against kemPkHash");
  if (!eqb(fields.chainUid, paying.chainUid) || !eqb(fields.token, paying.token))
    fail("AnonRequestForeign", "chain word or token");
  return { kemVersion: int(fields.kemVersion), k: Number(int(fields.k)), aK: int(fields.aK) };
}

/** A resend's lengths, then its integers. */
export function resendCheck(fields) {
  lengths(RESEND, fields);
  return { leafIndex: int(fields.leafIndex), kemVersion: int(fields.kemVersion) };
}

const eqb = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ------------------------------------------------------------------ ZAP-0074's box

/** The pool box's key: `branchSeed` the handle's top secret (`poolSeed` tier 0, `fvkSeed`, `ivkSeed`, `ivkSeed_v`). */
export const boxKey = (branchSeed, { tier, scope, chainUid, token, version }) =>
  H(branchSeed, EMPTY, concatBytes(u("SCAAS-ZAP-BOX-V1"), u8(tier), u8(scope), chainUid, token, u64be(version)), 32);
/** The pool box's AAD. */
export const boxAad = ({ ua, chainUid, token, tier, scope, version }) =>
  concatBytes(u("SCAAS-ZAP-BOX-V1"), ua, chainUid, token, u8(tier), u8(scope), u64be(version));

// ------------------------------------------------------------------ ZAP-0074's SDK records

/** The SDK's record types (zether-pool L3 Task 10's encoding, one byte in the record's AAD). */
export const RECORD_TYPE = Object.freeze({
  deposit: 1,
  paidRequest: 2,
  issuedRequest: 3,
  dedications: 4,
  pendingSetPaymentRequest: 5,
  role2Attestation: 6,
  checkConfirmation: 7,
  line: 8,
  owedStep: 9,
  storeIndex: 10, // the index of the SDK's store: ua-rs's own two calls, never a record call's
});
/** A record's scope byte: 0 one pool, 1 the UA as a whole (`chainUid` and `token` all zero in the key and the AAD). */
export const RECORD_SCOPE = Object.freeze({ pool: 0, ua: 1 });
/** The record form's key: the box's with the label `"SCAAS-ZAP-RECORD-V1"`. */
export const recordKey = (branchSeed, { tier, scope, chainUid, token, version }) =>
  H(branchSeed, EMPTY, concatBytes(u("SCAAS-ZAP-RECORD-V1"), u8(tier), u8(scope), chainUid, token, u64be(version)), 32);
/** The record form's AAD: the box's with the label `"SCAAS-ZAP-RECORD-V1"`, then `u8(type) ‖ u8(recordScope)`. */
export const recordAad = ({ ua, chainUid, token, tier, scope, version, type, recordScope }) =>
  concatBytes(
    u("SCAAS-ZAP-RECORD-V1"),
    ua,
    chainUid,
    token,
    u8(tier),
    u8(scope),
    u64be(version),
    u8(type),
    u8(recordScope),
  );

// ------------------------------------------------------------------ ZAP-0087's wire form

export const DEDICATIONS_MAX = 1024;
export const KNOWN_VERSIONS_MAX = 2048;
const ENTRY = 60;
const HEAD = 150; // tier, scope, ua, chainUid, token, seed, key
const tail = (scope) => (scope === 0 ? 32 : 104);
const CHECK_TAG = u("SCAAS-ZAP-VIEWKEY-V2");

/** `SHA-256("SCAAS-ZAP-VIEWKEY-V2" ‖ every byte before it)` (`-V1`, the form without `knownVersions`, was never built). */
export const viewKeyCheck = (body) => sha256(concatBytes(CHECK_TAG, body));

/** ZAP-0087's list rule: per chain at most one version per token and one token per version; `Argument` otherwise. */
function wellFormed(entries) {
  const byToken = new Map();
  const byVersion = new Map();
  for (const e of entries) {
    const c = Buffer.from(e.chainUid).toString("hex");
    const t = `${c}/${Buffer.from(e.token).toString("hex")}`;
    const v = `${c}/${BigInt(e.version)}`;
    if (byToken.has(t) && byToken.get(t) !== v) fail("Argument", "two versions for one token on one chain");
    if (byVersion.has(v) && byVersion.get(v) !== t) fail("Argument", "one version for two tokens on one chain");
    byToken.set(t, v);
    byVersion.set(v, t);
  }
}

/** The body before `check`: `{tier, scope, ua, chainUid, token, seed, key (Fr), kemRoot | version + paymentKemSeed,
 *  dedications [{chainUid, token, version}], knownVersions [u64] (scope 0 only; written when given)}`. No checks (the
 *  malformed rows are built through it). */
export function viewKeyBody(k) {
  const head = concatBytes(u8(k.tier), u8(k.scope), k.ua, k.chainUid, k.token, k.seed, fr32(k.key));
  const mid = k.scope === 0 ? k.kemRoot : concatBytes(u64be(k.version), k.paymentKemSeed);
  const list = k.dedications.map((e) => concatBytes(e.chainUid, e.token, u64be(e.version)));
  const known = k.knownVersions ? [be(k.knownVersions.length, 2), ...k.knownVersions.map(u64be)] : [];
  return concatBytes(head, mid, be(k.dedications.length, 2), ...list, ...known);
}

/** The export: the checks of ZAP-0087 (tier and scope, the key word, the count, the list's form, a scope-1 entry of its
 *  own version), then `body ‖ check`. */
export function viewKeyExport(k) {
  if (!((k.tier === 1 && (k.scope === 0 || k.scope === 1)) || (k.tier === 2 && k.scope === 0)))
    fail("Argument", "tier and scope");
  sized(k.ua, 32, "ua");
  sized(k.chainUid, 32, "chainUid");
  sized(k.token, 20, "token");
  sized(k.seed, 32, "seed");
  if (k.scope === 0) sized(k.kemRoot, 32, "kemRoot");
  else sized(k.paymentKemSeed, 96, "paymentKemSeed");
  if (typeof k.key !== "bigint" || k.key < 0n || k.key >= R) fail("Argument", "key word >= r");
  if (k.dedications.length > DEDICATIONS_MAX) fail("Argument", "more than 1,024 dedications");
  for (const e of k.dedications) {
    sized(e.chainUid, 32, "entry chainUid");
    sized(e.token, 20, "entry token");
    if (k.scope === 1 && BigInt(e.version) !== BigInt(k.version))
      fail("Argument", "a scope-1 entry names another version");
  }
  wellFormed(k.dedications);
  if (k.scope === 1) {
    if (k.knownVersions !== undefined) fail("Argument", "knownVersions on a scope-1 key");
  } else {
    if (!Array.isArray(k.knownVersions)) fail("Argument", "knownVersions");
    if (k.knownVersions.length > KNOWN_VERSIONS_MAX) fail("Argument", "more than 2,048 knownVersions");
    k.knownVersions.forEach((v, i) => {
      if (typeof v !== "bigint" || v < 0n || v >= 1n << 64n) fail("Argument", "a knownVersions entry");
      if (i > 0 && k.knownVersions[i - 1] >= v) fail("Argument", "knownVersions not strictly ascending");
    });
  }
  const body = viewKeyBody(k);
  return concatBytes(body, viewKeyCheck(body));
}

/** The bytes' fields, after the length (before any parse), the count bound, `check`, the key word and the list. */
export function viewKeyParse(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < HEAD + 32 + 2 + 32) fail("Argument", "length");
  const scope = bytes[1];
  if (scope !== 0 && scope !== 1) fail("Argument", "scope");
  const at = HEAD + tail(scope);
  if (bytes.length < at + 2 + 32) fail("Argument", "length");
  const count = (bytes[at] << 8) | bytes[at + 1];
  if (count > DEDICATIONS_MAX) fail("Argument", "more than 1,024 dedications");
  const end = at + 2 + ENTRY * count;
  let known = 0;
  if (scope === 0) {
    if (bytes.length < end + 2 + 32) fail("Argument", "length");
    known = (bytes[end] << 8) | bytes[end + 1];
    if (known > KNOWN_VERSIONS_MAX) fail("Argument", "more than 2,048 knownVersions");
  }
  if (bytes.length !== end + (scope === 0 ? 2 + 8 * known : 0) + 32) fail("Argument", "length");
  const body = bytes.subarray(0, bytes.length - 32);
  if (!viewKeyCheck(body).every((b, i) => b === bytes[body.length + i])) fail("Argument", "check");
  const tier = bytes[0];
  const k = {
    tier,
    scope,
    ua: bytes.slice(2, 34),
    chainUid: bytes.slice(34, 66),
    token: bytes.slice(66, 86),
    seed: bytes.slice(86, 118),
    key: int(bytes.subarray(118, 150)),
    check: bytes.slice(body.length),
  };
  if (scope === 0) k.kemRoot = bytes.slice(150, 182);
  else {
    k.version = int(bytes.subarray(150, 158));
    k.paymentKemSeed = bytes.slice(158, 254);
  }
  k.dedications = Array.from({ length: count }, (_, i) => {
    const e = bytes.subarray(at + 2 + ENTRY * i, at + 2 + ENTRY * (i + 1));
    return { chainUid: e.slice(0, 32), token: e.slice(32, 52), version: int(e.subarray(52, 60)) };
  });
  if (scope === 0)
    k.knownVersions = Array.from({ length: known }, (_, i) => int(bytes.subarray(end + 2 + 8 * i, end + 10 + 8 * i)));
  const { check: _, ...fields } = k;
  viewKeyExport(fields); // the same rules as the export: tier and scope, the key word, the list
  return k;
}

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** `poolViewKeyImport`: the parse, the named fields equal to the bytes', the KEM branch rebuilt against `kemRecords`
 *  (`[{version, kemPkHash}]`, the registry's pairs for `(ua, 1)`): a per-version key its version's, a shared or full key
 *  every pair its root rebuilds, at least one. Returns the fields, the rebuilt and outside versions, and `check`. */
export function viewKeyImport(bytes, named, kemRecords) {
  const k = viewKeyParse(bytes);
  for (const f of ["ua", "chainUid", "token"]) if (!eq(k[f], named[f])) fail("Argument", `named ${f}`);
  if (k.tier !== named.tier || k.scope !== named.scope) fail("Argument", "named tier or scope");
  if ((named.version ?? null) !== (k.scope === 1 ? k.version : null)) fail("Argument", "named version");
  const rebuilt = [];
  const outside = [];
  for (const r of kemRecords) {
    const seed =
      k.scope === 0 ? paymentKemSeed(k.kemRoot, r.version) : k.version === BigInt(r.version) ? k.paymentKemSeed : null;
    if (seed && eq(paymentKem(seed).kemPkHash, r.kemPkHash)) rebuilt.push(BigInt(r.version));
    else outside.push(BigInt(r.version));
  }
  if (k.scope === 1 ? !rebuilt.includes(k.version) : rebuilt.length === 0)
    fail("Argument", "no registered KEM record rebuilds");
  return { ...k, rebuilt, outside };
}
