// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ anonymity pool's hash and derivations in JS (pqz-pool L0 Task 17; core spec PQP-0010, PQP-0011; contract spec
// PQP-0005, PQP-0006), over BigInt. The hash's constants are the generator's (pqz-core/params/sets/gen_pool_hash.py), read from
// a hash row file smartcontracts/vectors/pqz-pool/<set>/hash-<matrix>.json (its `constants`, controller call on Task 17:
// one generator, every language reads the same rows); nothing is derived here but PQP-0090's seed derivations and key chain
// (the ua-rs spec; pqz-pool L3 Task 1), the reference of seeds.json, PQP-0081's delivery, the reference of
// delivery.json (Task 8), and the public trees', the reference of trees.json (Task 10); not a wallet: no handle, no store. UNAUDITED.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { utf8ToBytes, hex, fromHex, abiEncode, intOf } from "./bytes.js";
import {
  EMPTY_PQZ_VERDICT,
  encodeType,
  hashStruct,
  hashTypedData,
  salted,
  SALTED_DOMAIN_TYPE,
  STRUCTS,
} from "./evm.js";
import { portableDomainSeparator } from "./ua.js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { kemEncapsVector } from "./kem.js";
// ZAP-0054's delivery KDF and AAD, one rule for both pool designs with the family a named input (pqz-pool L3 controller
// call 6): the Zether pool's module holds the JS reference; family 2 is pqz-pool's
import { deliveryKey, deliveryAad } from "./zether-pool.js";

const T = 16;
const big = (x) => BigInt(x);
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) {
    out.set(x, o);
    o += x.length;
  }
  return out;
};
const be64 = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};
const word = (b, i) => new DataView(b.buffer, b.byteOffset + i, 8).getBigUint64(0);
/// a field modulus: 2 <= q < 2^64 (every set's q is a 64-bit word; review E-11: a bad row file must not stall `expand`)
const modulus = (q) => {
  q = big(q);
  if (q < 2n || q >= 1n << 64n) throw new RangeError("pqz-pool: q outside [2, 2^64)");
  return q;
};
/// the tree depth of every pool (PQP-0007)
const DEPTH = 32;

/// the pool hash of one hash row file (`hashJson`: the parsed hash-<matrix>.json): `{ q, permute, compress, capacity,
/// sponge, tcompress }`, every input and output an array of BigInt field words
export function poolHash(hashJson) {
  const c = hashJson.constants;
  if (!c) throw new Error("pqz-pool: the hash row file has no constants");
  const q = modulus(hashJson.q);
  const rf = hashJson.rf;
  const rcFull = c.RC_FULL.map((r) => r.map(big));
  const rcPart = c.RC_PART.map(big);
  const me = c.ME.map((r) => r.map(big));
  const mu = c.MU.map(big);
  const iv = c.IV.map(big);
  if (rcFull.length !== rf || rcPart.length !== hashJson.rp) throw new Error("pqz-pool: round counts");
  // review group 11 (Codex C-9 / X-3, Fable C-2): the shapes and values Rust and Solidity take; a word outside [0, q)
  // is refused, never reduced (PQP-0040, PQP-0008: one canonical value)
  const words = (v, n, what) => {
    if (!Array.isArray(v) || (n !== undefined && v.length !== n)) throw new RangeError(`pqz-pool: ${what}: ${n} words`);
    // Array.from visits a hole (undefined: refused), where map / forEach skip it (L0+L1 review cx C-3)
    return Array.from(v, (x) => {
      if (x === undefined) throw new RangeError(`pqz-pool: ${what}: a missing word`);
      const w = big(x);
      if (w < 0n || w >= q) throw new RangeError(`pqz-pool: ${what}: a word outside [0, q)`);
      return w;
    });
  };
  const cube = (x) => (((x * x) % q) * x) % q;
  const ext = (v) => me.map((row) => row.reduce((a, m, j) => a + m * v[j], 0n) % q);
  const permute = (s0) => {
    let s = ext(words(s0, T, "permute"));
    for (let r = 0; r < rf / 2; r++) s = ext(s.map((x, i) => cube((x + rcFull[r][i]) % q)));
    for (const k of rcPart) {
      s[0] = cube((s[0] + k) % q);
      const sm = s.reduce((a, x) => a + x, 0n) % q;
      s = s.map((x, i) => (mu[i] * x + sm) % q);
    }
    for (let r = rf / 2; r < rf; r++) s = ext(s.map((x, i) => cube((x + rcFull[r][i]) % q)));
    return s;
  };
  const compress = (l, r) => {
    l = words(l, 8, "compress left");
    const o = permute([...l, ...words(r, 8, "compress right")]);
    return l.map((x, i) => (o[i] + x) % q);
  };
  const capacity = (tag, n, dom) => {
    dom = words(dom, iv.length, "domain");
    // the tag is a word too: outside [0, q) refused, never reduced (L0+L1 review cx C-4)
    const [t] = words([tag], 1, "tag");
    return [t, big(n), ...iv.map((x, i) => (x + dom[i]) % q)];
  };
  const sponge = (tag, dom, m) => {
    m = words(m, undefined, "sponge message");
    if (m.length < 1 || m.length > 19) throw new RangeError("pqz-pool: sponge message: 1 to 19 words");
    let s = [...Array(8).fill(0n), ...capacity(tag, m.length, dom)];
    for (let c0 = 0; c0 < m.length; c0 += 8) {
      m.slice(c0, c0 + 8).forEach((x, i) => {
        s[i] = (s[i] + x) % q;
      });
      s = permute(s);
    }
    return s.slice(0, 8);
  };
  const tcompress = (tag, dom, x, y) => {
    const k = capacity(tag, 16, dom);
    return compress(
      words(x, 8, "tagged compress left"),
      words(y, 8, "tagged compress right").map((v, i) => (v + k[i]) % q),
    );
  };
  return { q, permute, compress, capacity, sponge, tcompress };
}

/// field words from keccak256(seed ‖ be64(ctr)), ctr from 0: 8-byte big-endian words masked to the bit length of
/// q - 1, accepted below q (the spike's `expand`, PQP-0005 and PQP-0006's method)
export function expand(seed, n, q) {
  q = modulus(q);
  // the largest use is a sink key of N <= 2816 coefficients; the bound keeps a bad count from running away (E-11)
  if (!Number.isInteger(n) || n < 0 || n > 1 << 16) throw new RangeError("pqz-pool: expand: 0 to 2^16 words");
  const mask = (1n << BigInt((q - 1n).toString(2).length)) - 1n;
  const out = [];
  for (let ctr = 0n; out.length < n; ctr++) {
    const h = keccak_256(concat(seed, be64(ctr)));
    for (let i = 0; i < 32 && out.length < n; i += 8) {
      const v = word(h, i) & mask;
      if (v < q) out.push(v);
    }
  }
  return out;
}

/// π (PQP-0006): six words of keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid(32) ‖ token(20) ‖ be64(ctr))
export function poolDom(chainUid, token, q) {
  if (chainUid.length !== 32 || token.length !== 20) throw new Error("pqz-pool: chainUid 32 bytes, token 20 bytes");
  return expand(concat(utf8ToBytes("SCAAS-POOL-DOM-V0"), chainUid, token), 6, q);
}

/// the sink key's public seed (PQP-0005): keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(bytes(setName))))
export function sinkSeed(chainUid, setName) {
  if (chainUid.length !== 32) throw new Error("pqz-pool: chainUid 32 bytes");
  const s = utf8ToBytes("SCAAS-PQZ-POOL-SINK-V1");
  const head = new Uint8Array(32);
  head[31] = 0x60; // the string's offset: three head words
  const len = new Uint8Array(32);
  new DataView(len.buffer).setUint32(28, s.length);
  const data = new Uint8Array(Math.ceil(s.length / 32) * 32);
  data.set(s);
  return keccak_256(concat(head, chainUid, keccak_256(utf8ToBytes(setName)), len, data));
}

/// `pk_pool` (PQP-0005): `n` coefficients expanded from the seed
export function sinkKey(seed, n, q) {
  return expand(seed, n, q);
}

/// a key's `PqzCt.PK` bytes: each coefficient 8 bytes big-endian
export function keyBytes(k) {
  return concat(...k.map(be64));
}

/// a deposit's label `H_6(depositNo; π)` (`depositNo` below 2^32)
export function poolLabel(hash, pi, depositNo) {
  if (!Number.isInteger(depositNo) || depositNo < 0 || depositNo >= 2 ** 32)
    throw new RangeError("pqz-pool: depositNo below 2^32");
  return hash.sponge(6, pi, [BigInt(depositNo)]);
}

const eq = (a, b) => a.length === b.length && a.every((x, i) => big(x) === big(b[i]));

// the cases a hash row file holds (the generator's rows(): 4 fixed and 8 derived permutation inputs, 4 compressions,
// SPONGE_CASES and TCOMPRESS_TAGS of gen_pool_hash.py): a file missing a class is refused (L0+L1 review cx V-12)
const PERMUTE_ROWS = 12;
const COMPRESS_ROWS = 4;
const SPONGE_CASES = ["1,19", "2,8", "4,10", "5,8", "6,1", "8,8", "13,8"];
const TCOMPRESS_TAGS = [3, 7, 9, 10, 11, 12, 14];

/// every row of a hash row file recomputed with its own constants: the problems, [] if none (the generator's
/// `check_rows`)
export function checkHashRows(kat) {
  if (kat.tree?.depth !== DEPTH) throw new RangeError(`pqz-pool: the tree depth is ${DEPTH}`);
  const h = poolHash(kat);
  const bad = [];
  if (kat.permute.length !== PERMUTE_ROWS) bad.push(`permute rows, want ${PERMUTE_ROWS}`);
  if (kat.compress.length !== COMPRESS_ROWS) bad.push(`compress rows, want ${COMPRESS_ROWS}`);
  const cases = kat.sponge.map((r) => `${r.tag},${r.len}`).sort();
  if (cases.join(" ") !== [...SPONGE_CASES].sort().join(" "))
    bad.push(`sponge (tag, length) cases, want ${SPONGE_CASES}`);
  if (kat.tcompress.map((r) => r.tag).join(",") !== TCOMPRESS_TAGS.join(","))
    bad.push(`tagged compression tags, want ${TCOMPRESS_TAGS}`);
  kat.permute.forEach((r, k) => eq(h.permute(r.input), r.output) || bad.push(`permute row ${k}`));
  kat.compress.forEach((r, k) => eq(h.compress(r.left, r.right), r.output) || bad.push(`compress row ${k}`));
  const p = kat.pool;
  const hx = (s) => Uint8Array.from(Buffer.from(s.slice(2), "hex"));
  if (!eq(poolDom(hx(p.chainUid), hx(p.token), h.q), p.dom)) bad.push("pool constant");
  kat.sponge.forEach((r, k) => {
    const ok =
      r.len === r.input.length &&
      eq(h.capacity(r.tag, r.input.length, r.dom), r.capacity) &&
      eq(h.sponge(r.tag, r.dom, r.input), r.output);
    ok || bad.push(`sponge row ${k}`);
  });
  kat.tcompress.forEach((r, k) => {
    const ok = eq(h.capacity(r.tag, 16, r.dom), r.capacity) && eq(h.tcompress(r.tag, r.dom, r.x, r.y), r.output);
    ok || bad.push(`tcompress row ${k}`);
  });
  const ln = kat.lineage;
  const lineageOk =
    eq(h.tcompress(10, ln.dom, ln.rho, ln.nk), ln.nf) &&
    eq(h.tcompress(10, ln.dom, ln.nk, ln.rho), ln.nfOldOrder) &&
    eq(h.tcompress(10, ln.dom2, ln.rho2, ln.nk), ln.nf2);
  lineageOk || bad.push("lineage row");
  const z = [Array(8).fill(0n)];
  for (let d = 0; d < kat.tree.depth; d++) z.push(h.compress(z[d], z[d]));
  const root = (leaves) => {
    let level = leaves;
    for (let d = 0; d < kat.tree.depth; d++) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) next.push(h.compress(level[i], level[i + 1] ?? z[d]));
      level = next;
    }
    return level[0] ?? z[kat.tree.depth];
  };
  kat.tree.roots.forEach((want, k) => eq(root(kat.tree.leaves.slice(0, k)), want) || bad.push(`tree root ${k}`));
  eq(z[kat.tree.depth], kat.tree.emptyRoot) || bad.push("empty root");
  // PQP-0007 (L0 review V-13): the last index 2^32 - 1 with a full frontier; the first invalid 2^32, TreeFull
  const { last, firstInvalid: inv } = kat.index;
  const lastOk =
    last.idx === 2 ** DEPTH - 1 &&
    last.frontier.length === DEPTH &&
    eq(
      last.frontier.reduce((cur, f) => h.compress(f, cur), last.leaf),
      last.root,
    );
  lastOk || bad.push("last index row");
  (inv?.idx === 2 ** DEPTH && inv.error === "TreeFull" && Object.keys(inv).length === 2) ||
    bad.push("first invalid index row");
  return bad;
}

/// PQP-0109's type strings and PPX-0041's, verbatim (`D` and `G` written out where the table names them): every client takes them from
/// here and the vectors, never its own
export const POOL_TYPES = Object.freeze({
  UAPqzPoolDepositHidden:
    "UAPqzPoolDepositHidden(bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)",
  PqzPoolPublicDeposit:
    "PqzPoolPublicDeposit(bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolRagequit:
    "PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolRagequitAuth:
    "PqzPoolRagequitAuth(PqzPoolRagequit op,bytes32 proofHash)PqzPoolDigest(uint256 w0,uint256 w1)PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)",
  PqzPoolAspRoot:
    "PqzPoolAspRoot(bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolNoteIn:
    "PqzPoolNoteIn(bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolWithdraw:
    "PqzPoolWithdraw(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolWithdrawHidden:
    "PqzPoolWithdrawHidden(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolWithdrawStepA:
    "PqzPoolWithdrawStepA(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolWithdrawStepB:
    "PqzPoolWithdrawStepB(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
  PqzPoolLinkOpen:
    "PqzPoolLinkOpen(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
  // the taxed step B (spec 2026-12-22-pqz-pool-taxed-payment PPX-0041)
  PqzPoolPayWithTax:
    "PqzPoolPayWithTax(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)",
});

/// A payout with a second auditor (SAU-0033): its twin's struct with C's words after the twin's own fields. The taxed one has C's key
/// version after the other three and no `payId`, which its step A bound. In a table of their own: `typed.json` is the twins'.
const withSecond = (name, words) =>
  POOL_TYPES[name].replace(`${name}(`, `${name}SecondAuditor(`).replace(")", `,${words})`);
export const POOL_SECOND_AUDITOR_TYPES = Object.freeze({
  PqzPoolWithdrawHiddenSecondAuditor: withSecond(
    "PqzPoolWithdrawHidden",
    "bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId",
  ),
  PqzPoolWithdrawStepASecondAuditor: withSecond("PqzPoolWithdrawStepA", "bytes32 secondAuditorUA,bytes32 payId"),
  PqzPoolWithdrawStepBSecondAuditor: withSecond("PqzPoolWithdrawStepB", "uint64 secondAuditorKeyVersion"),
  PqzPoolPayWithTaxSecondAuditor: POOL_TYPES.PqzPoolPayWithTax.replace("PayWithTax(", "PayWithTaxSecondAuditor(")
    .replace("uint64 feeKeyVersion,", "uint64 feeKeyVersion,uint64 secondAuditorKeyVersion,")
    .replace("bytes32 payId,", ""),
});

/// the custody attestation (PQP-0112, controller calls 53 and 298): what a group's building member signs, and role 1's record
/// (the deposit's signed digest and its five payee terms, `aK` empty and the rest zero for a self-deposit), both under the
/// registry's portable domain
export const POOL_CUSTODY_TYPES = Object.freeze({
  PqzPoolCustody: "PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)",
  PqzPoolCustodyDeposit:
    "PqzPoolCustodyDeposit(bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)",
});
/// what the party VS-0003 names signs of a verifier request, in the token's domain (PQP-0113)
export const PQZ_VERIFY_TYPES = Object.freeze({
  PqzVerifyRequest:
    "PqzVerifyRequest(bytes32 requestId,bytes32 statementHash,bytes32 proofHash,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)",
});
/// role 1's payee terms of a self-deposit
export const POOL_SELF_TERMS = Object.freeze({
  recipient: "0x" + "00".repeat(32),
  kemVersion: 0,
  kemPkHash: "0x" + "00".repeat(32),
  k: 0,
  aK: "0x",
});

/// the EIP-712 `types` of every struct the strings define (each `Name(type name,…)` of each string)
const TYPES = (() => {
  const t = {};
  for (const str of [POOL_TYPES, POOL_SECOND_AUDITOR_TYPES, POOL_CUSTODY_TYPES, PQZ_VERIFY_TYPES].flatMap(
    Object.values,
  ))
    for (const [, name, body] of str.matchAll(/(\w+)\(([^)]*)\)/g))
      t[name] = body.split(",").map((f) => {
        const [type, n] = f.split(" ");
        return { type, name: n };
      });
  return t;
})();

/// the structs' fields by name, `{type, name}` in order
export const POOL_STRUCTS = Object.freeze(TYPES);

/// `encodeType` of a pool struct (clientkeys' one EIP-712 encoder, src/evm.js)
export const typeString = (name) => encodeType(TYPES, name);
export const typehash = (name) => hex(keccak_256(utf8ToBytes(typeString(name))));
/// EIP-712 `hashStruct` of a pool struct: a digest is `{ w0, w1 }`, `bytes` hex or bytes
export const poolHashStruct = (name, value) => hex(hashStruct(TYPES, name, value));
/// the context word `ctx` of a relation: the `hashStruct` of its entry's struct, as given (contract spec §6: every
/// field bound, the relayer and the fee recipient included; no canonical zeroing)
export const ctxOf = (name, value) => poolHashStruct(name, value);

export const POOL_DEPOSIT_TAG = hex(keccak_256(utf8ToBytes("SCAAS-PQZ-POOL-DEPOSIT-V1")));
export const EMPTY_DELIVERY = Object.freeze({ kemScheme: 0, kemCt: "0x", sealedNote: "0x", creatorMemo: "0x" });

/// The stored form of a ciphertext field (PQP-0027 "The output ciphertext's wire form", P46; pqz-ffi `opening::pack`):
/// each `be8` lane (a coefficient `< q`) as `packBits = ceil(log2 q)` bits, big-endian, coefficient 0 first. `lanes`: hex
/// or bytes, a whole number of lanes whose bit count is a whole number of bytes.
export function poolPack(lanes, packBits) {
  const b = typeof lanes === "string" ? fromHex(lanes) : Uint8Array.from(lanes);
  const n = b.length / 8;
  if (!Number.isInteger(n) || (n * packBits) % 8 !== 0) throw new Error("poolPack: whole lanes and bytes");
  const out = new Uint8Array((n * packBits) / 8);
  const mask = (1n << BigInt(packBits)) - 1n;
  let acc = 0n;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < n; i++) {
    let x = 0n;
    for (let k = 0; k < 8; k++) x = (x << 8n) | BigInt(b[8 * i + k]);
    acc = (acc << BigInt(packBits)) | (x & mask);
    bits += packBits;
    while (bits >= 8) {
      bits -= 8;
      out[o++] = Number((acc >> BigInt(bits)) & 0xffn);
    }
    acc &= (1n << BigInt(bits)) - 1n;
  }
  return out;
}

/// PQP-0029's `linkHash = keccak256(abi.encode(link))`, `link = PqzPoolLink { bytes u; bytes v; }`, each field in its
/// stored form ([`poolPack`], PQP-0027; the Merkle hash plan's Task 6): `u` of `N` lanes, `v` of 16, given expanded (`be8`)
export function poolLinkHash(uLanes, vLanes, packBits) {
  const [u, v] = [uLanes, vLanes].map((x) => hex(poolPack(x, packBits)));
  return hex(keccak_256(abiEncode(["(bytes,bytes)"], [[u, v]])));
}

/// step 1's `memoHash` word (PQP-0020): `keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`
export function foldMemoHash(m1, commitment, delivery) {
  const d = keccak_256(
    abiEncode(
      ["(uint8,bytes,bytes,bytes)"],
      [[delivery.kemScheme, delivery.kemCt, delivery.sealedNote, delivery.creatorMemo]],
    ),
  );
  return hex(
    keccak_256(
      abiEncode(
        ["bytes32", "bytes32", "(uint256,uint256)", "bytes32"],
        [m1, POOL_DEPOSIT_TAG, [commitment.w0, commitment.w1], d],
      ),
    ),
  );
}

/// `POOL_SINK` (PQP-0005): the reserved id step 1's transfer names as `toUA`
export { POOL_SINK } from "./evm.js"; // defined there: `checkPqzDebit` needs it, and this module imports that one
/// the pool entries' EIP-712 domain: the PQZ token's salted one
export const POOL_DOMAIN_NAME = "SCaaS PqzToken";
const ZERO_ADDRESS = "0x" + "00".repeat(20);

/// the struct as the contract hashes it: a struct carrying `mode`, `relayer` and `feeRecipient` (the twin's envelope,
/// `UAPqzPoolDepositHidden`) has `relayer` zeroed unless mode bit 1 and `feeRecipient` unless mode bit 2
/// (`MetaTxLib.canon`); every other pool struct is hashed as given
export function poolCanonical(name, value) {
  const f = TYPES[name].map((x) => x.name);
  if (!["mode", "relayer", "feeRecipient"].every((n) => f.includes(n))) return value;
  const mode = BigInt(value.mode ?? 0);
  return {
    ...value,
    relayer: mode & 1n ? value.relayer : ZERO_ADDRESS,
    feeRecipient: mode & 2n ? value.feeRecipient : ZERO_ADDRESS,
  };
}

/// PQP-0008: every 64-bit lane of each `PqzPoolDigest` of the struct `name` valued `value`, nested ones too, below `q`
/// (the token's `canonical` refuses any other at every entry, `PoolNotCanonical`; Codex P2-4), else `Argument`
export function poolDigestsCanonical(name, value, q) {
  for (const { name: n, type } of TYPES[name] ?? []) {
    const v = value[n];
    if (type === "PqzPoolDigest") {
      for (const w of [v.w0, v.w1]) {
        const x = BigInt(w);
        for (let s = 0n; s < 256n; s += 64n)
          if (((x >> s) & 0xffffffffffffffffn) >= BigInt(q)) refuse(`${n}: a lane >= q`);
      }
    } else if (TYPES[type]) poolDigestsCanonical(type, v, q);
  }
}

/// a signed pool struct's EIP-712 digest in the token's domain, over its canonical form: `{ message, digest }`; with the
/// set's `q` given, a digest lane at or above it is refused first (`poolDigestsCanonical`)
export function poolTypedDigest(name, { contract, chainId, chainUid, q }, value) {
  if (q !== undefined) poolDigestsCanonical(name, value, q);
  const message = poolCanonical(name, value);
  const digest = hashTypedData({
    types: { EIP712Domain: SALTED_DOMAIN_TYPE, ...TYPES },
    primaryType: name,
    domain: salted({ name: POOL_DOMAIN_NAME, contract, chainId, chainUid }),
    message,
  });
  return { message, digest: hex(digest) };
}

/// a custody struct's EIP-712 digest in the registry's portable domain
export const poolCustodyDigest = (name, value) =>
  hex(keccak_256(concat(Uint8Array.of(0x19, 0x01), portableDomainSeparator(), fromHex(poolHashStruct(name, value)))));

// ------------------------------------------------------------------ PQP-0090 (pqz-pool L3 Task 1)

const u32be = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};
const sized = (b, n, what) => {
  if (!(b instanceof Uint8Array) || b.length !== n) throw new RangeError(`pqz-pool: ${what}: ${n} bytes`);
  return b;
};
const H = (ikm, salt, info, n) => hkdf(sha256, ikm, salt, info, n);
const NO_SALT = new Uint8Array(0);

/// `poolSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1", info = "scaas.pqz-pool.v1" ‖ ua, 32)`
export const poolSeed = (bip39, ua) =>
  H(
    sized(bip39, 64, "BIP-39 seed"),
    utf8ToBytes("scaas.ua.pq.v1"),
    concat(utf8ToBytes("scaas.pqz-pool.v1"), sized(ua, 32, "ua")),
    32,
  );

/// `W_s(info)` at modulus `q`: for `c = 0, 1, …` the 64-byte block `draw(c)` (by default `HKDF(s, ∅, info ‖ u32be(c), 64)`)
/// as 8 `u64be` words, each masked to `LOG2Q` (q's bit length) low bits and kept only when `< q`; the first 8 kept words
export function poolW(q, s, info, draw = (c) => H(s, NO_SALT, concat(info, u32be(c)), 64)) {
  q = modulus(q);
  const mask = (1n << BigInt(q.toString(2).length)) - 1n;
  const out = [];
  for (let c = 0; out.length < 8; c++) {
    const b = sized(draw(c), 64, "W block");
    for (let i = 0; i < 64 && out.length < 8; i += 8) {
      const w = word(b, i) & mask;
      if (w < q) out.push(w);
    }
  }
  return out;
}

const nfBytes = (nf) => {
  if (!Array.isArray(nf) || nf.length !== 8) throw new RangeError("pqz-pool: nf: 8 words");
  return concat(...nf.map(be64));
};
const spentInfo = (tag, { chainUid, token, nf, salt }) =>
  concat(
    utf8ToBytes(tag),
    sized(chainUid, 32, "chainUid"),
    sized(token, 20, "token"),
    nfBytes(nf),
    sized(salt, 16, "salt"),
  );

/// PQP-0090's table: per line its branch, its `info` from named inputs at their stated widths, its output (`"W"` a field
/// element, else the byte length)
export const POOL_LINES = Object.freeze({
  ask: { branch: () => "poolSeed", info: () => utf8ToBytes("SCAAS-PQZ-POOL-ASK-V1"), out: "W" },
  fvkSeed: { branch: () => "poolSeed", info: () => utf8ToBytes("SCAAS-PQZ-POOL-FVK-V1"), out: 32 },
  ivkSeed: { branch: () => "fvkSeed", info: () => utf8ToBytes("SCAAS-PQZ-POOL-IVK-V1"), out: 32 },
  nk: { branch: () => "fvkSeed", info: () => utf8ToBytes("SCAAS-PQZ-POOL-NK-V1"), out: "W" },
  ivkSeedV: {
    branch: () => "ivkSeed",
    info: ({ version }) => concat(utf8ToBytes("SCAAS-PQZ-POOL-IVK-VER-V1"), be64(version)),
    out: 32,
  },
  d0: { branch: () => "ivkSeed", info: () => concat(utf8ToBytes("SCAAS-PQZ-POOL-ADDR-V1"), u32be(0)), out: "W" },
  dk: {
    branch: () => "ivkSeedV",
    info: ({ k }) => {
      if (!Number.isInteger(k) || k < 1 || k >= 2 ** 32) throw new RangeError("pqz-pool: d_k: 1 <= k < 2^32");
      return concat(utf8ToBytes("SCAAS-PQZ-POOL-ADDR-V1"), u32be(k));
    },
    out: "W",
  },
  rho: {
    branch: () => "fvkSeed",
    info: ({ chainUid, token, salt }) =>
      concat(
        utf8ToBytes("SCAAS-PQZ-POOL-RHO-V1"),
        sized(chainUid, 32, "chainUid"),
        sized(token, 20, "token"),
        sized(salt, 16, "salt"),
      ),
    out: "W",
  },
  rhoChange: { branch: () => "fvkSeed", info: (x) => spentInfo("SCAAS-PQZ-POOL-CHANGE-V1", x), out: "W" },
  rhoW: { branch: () => "poolSeed", info: (x) => spentInfo("SCAAS-PQZ-POOL-RHOW-V1", x), out: "W" },
  rhoL: { branch: () => "poolSeed", info: (x) => spentInfo("SCAAS-PQZ-POOL-LINK-V1", x), out: "W" },
  seedOut: {
    branch: () => "fvkSeed",
    info: (x) => {
      if (!["SCAAS-PQZ-POOL-OUT-V1", "SCAAS-PQZ-POOL-RQ-OUT-V1"].includes(x.label))
        throw new RangeError("pqz-pool: seed_out: the withdraw or the ragequit label");
      return concat(
        spentInfo(x.label, x),
        sized(x.recipient, 32, "recipient"),
        sized(x.pkRHash, 32, "keccak256(pk_R)"),
        be64(x.kvR),
        sized(x.pkAHash, 32, "keccak256(pk_a)"),
        be64(x.kvA),
        // a step B's three more (PQP-0064's Change of 2026-12-23): the epoch auditor's UA (zero without the copy), then
        // keccak256 of the recipient's and of the auditor's opening KEM key (of the empty string where there is none)
        ...(x.auditorUa === undefined
          ? []
          : [
              sized(x.auditorUa, 32, "the auditor's UA"),
              sized(x.openRHash, 32, "keccak256(openKem_R)"),
              sized(x.openAHash, 32, "keccak256(openKem_a)"),
            ]),
      );
    },
    out: 32,
  },
  linkSeed: {
    branch: () => "poolSeed",
    info: (x) => concat(spentInfo("SCAAS-PQZ-POOL-LINK-ENC-V1", x), sized(x.pkAHash, 32, "keccak256(pk_a)")),
    out: 32,
  },
  wMemoPad: { branch: () => "fvkSeed", info: (x) => spentInfo("SCAAS-PQZ-POOL-WMEMO-V1", x), out: 8 },
  boxKey: {
    branch: ({ branch }) => {
      if (!["poolSeed", "fvkSeed", "ivkSeed", "ivkSeedV"].includes(branch))
        throw new RangeError("pqz-pool: box: branch");
      return branch;
    },
    info: ({ ua }) => concat(utf8ToBytes("SCAAS-PQZ-POOL-BOX-V1"), sized(ua, 32, "ua")),
    out: 32,
  },
  creatorMemoKey: {
    branch: () => "fvkSeed",
    // `id`: a deposit's salt (16 B), or a passed change's spent `nf ‖ salt` (8 × u64be ‖ 16 B)
    info: ({ chainUid, token, salt, nf }) =>
      concat(
        utf8ToBytes("SCAAS-PQZ-POOL-CREATOR-MEMO-V1"),
        sized(chainUid, 32, "chainUid"),
        sized(token, 20, "token"),
        ...(nf === undefined ? [] : [nfBytes(nf)]),
        sized(salt, 16, "salt"),
      ),
    out: 32,
  },
});

/// a line's output over branch bytes `s` at modulus `q`
export function poolLineAt(q, s, name, inputs = {}) {
  const l = POOL_LINES[name];
  const info = l.info(inputs);
  return l.out === "W" ? poolW(q, s, info) : H(s, NO_SALT, info, l.out);
}

/// the branch bytes of a UA's `poolSeed` (`version` names `ivkSeed_v`): the table's 32-byte lines, chained
export function poolBranch(seed, branch, version) {
  const line = (s, name, inputs) => H(s, NO_SALT, POOL_LINES[name].info(inputs ?? {}), 32);
  const fvk = () => line(seed, "fvkSeed");
  const ivk = () => line(fvk(), "ivkSeed");
  switch (branch) {
    case "poolSeed":
      return seed;
    case "fvkSeed":
      return fvk();
    case "ivkSeed":
      return ivk();
    case "ivkSeedV":
      return line(ivk(), "ivkSeedV", { version });
  }
  throw new RangeError(`pqz-pool: no branch ${branch}`);
}

/// one table line from a UA's `poolSeed` (`inputs.version` also names the `ivkSeed_v` branch of `d_k` and the box key)
export const poolDerive = (q, seed, name, inputs = {}) =>
  poolLineAt(q, poolBranch(seed, POOL_LINES[name].branch(inputs), inputs.version), name, inputs);

/// PQP-0011's key chain at one hash instance (`hash`: poolHash of the set and matrix), no domain: `ak = H_13(ask)`,
/// `o = C_14(ak, nk)`, `a = C_3(o, d)`
const ZERO_DOM = Array(6).fill(0n);
export const poolAk = (hash, ask) => hash.sponge(13, ZERO_DOM, ask);
export const poolIvk = (hash, ak, nk) => hash.tcompress(14, ZERO_DOM, ak, nk);
export const poolAddress = (hash, o, d) => hash.tcompress(3, ZERO_DOM, o, d);

// ------------------------------------------------------------------ PQP-0126's wire form (pqz-pool L3 Task 3)
//
// u8(tier: 1 incoming, 2 full) ‖ u8(scope: 0 shared, 1 one version; 1 only with tier 1) ‖ ua 32 ‖ seed 32
//   ‖ keys 6 × (8 × u64be)  (o or ak per hash instance, PQP-0010's order)
//   ‖ scope 0: kemRoot 32 | scope 1: u64be(version) ‖ paymentKemSeed 96
//   ‖ u16be(n ≤ 1,024) ‖ n × (chainUid 32 ‖ token 20 ‖ u64be(version))      the dedication entries
//   ‖ scope 0 only: u16be(m ≤ 2,048) ‖ m × u64be(version), strictly ascending   knownVersions
//   ‖ check = keccak256("SCAAS-PQZ-POOL-VIEWKEY-V2" ‖ every byte before it)
// The reference of viewkeys.json's rows (`qs`: the six instances' q, in PQP-0010's order); not a wallet: no handle.

export const POOL_VIEW_DEDICATIONS_MAX = 1024;
export const POOL_VIEW_KNOWN_MAX = 2048;
const VIEW_INSTANCES = 6;
const VIEW_HEAD = 2 + 32 + 32 + VIEW_INSTANCES * 64;
const VIEW_ENTRY = 60;
const viewTail = (scope) => (scope === 0 ? 32 : 104);
export const POOL_VIEW_TAG = "SCAAS-PQZ-POOL-VIEWKEY-V2";

class PoolViewError extends Error {
  constructor(code, reason) {
    super(`${code}: ${reason}`);
    this.code = code;
  }
}
const refuse = (reason) => {
  throw new PoolViewError("Argument", reason);
};
const u16be = (n) => new Uint8Array([n >> 8, n & 0xff]);
const be64of = (b, i) => word(b, i);
const veq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/// `keccak256(tag ‖ body)` (`tag` the `-V2` domain by default; a row under `-V1` is built through it)
export const poolViewKeyCheck = (body, tag = POOL_VIEW_TAG) => keccak_256(concat(utf8ToBytes(tag), body));

/// the bytes before `check` of `k = {tier, scope, ua, seed, keys: 6 elements, kemRoot | version + paymentKemSeed,
/// dedications [{chainUid, token, version}], knownVersions [BigInt] (written when given)}`; no checks (the malformed rows
/// are built through it)
export function poolViewKeyBody(k) {
  const keys = k.keys.flatMap((e) => e.map((w) => be64(w)));
  const mid = k.scope === 0 ? [k.kemRoot] : [be64(k.version), k.paymentKemSeed];
  const list = k.dedications.map((e) => concat(e.chainUid, e.token, be64(e.version)));
  const known = k.knownVersions ? [u16be(k.knownVersions.length), ...k.knownVersions.map(be64)] : [];
  return concat(
    new Uint8Array([k.tier, k.scope]),
    k.ua,
    k.seed,
    ...keys,
    ...mid,
    u16be(k.dedications.length),
    ...list,
    ...known,
  );
}

/// PQP-0126's rules of a key's fields: tier and scope, every key word < q of its instance, at most 1,024 entries, a
/// scope-1 entry of its own version, at most one version per pool and, over every chain together, one pool per version;
/// `knownVersions` for scope 0 only, at most 2,048, strictly ascending. `Argument` for each.
function poolViewKeyRules(k, qs) {
  if (!((k.tier === 1 && (k.scope === 0 || k.scope === 1)) || (k.tier === 2 && k.scope === 0)))
    refuse("tier and scope");
  if (k.keys.length !== VIEW_INSTANCES) refuse("six keys");
  k.keys.forEach((e, i) => {
    if (e.length !== 8 || e.some((w) => w < 0n || w >= qs[i])) refuse("a key word >= q");
  });
  if (k.dedications.length > POOL_VIEW_DEDICATIONS_MAX) refuse("more than 1,024 dedications");
  const byPool = new Map();
  const byVersion = new Map();
  for (const e of k.dedications) {
    if (k.scope === 1 && BigInt(e.version) !== BigInt(k.version)) refuse("a scope-1 entry names another version");
    const pool = hex(e.chainUid) + hex(e.token);
    const v = BigInt(e.version).toString();
    if (byPool.has(pool) && byPool.get(pool) !== v) refuse("two versions for one pool");
    if (byVersion.has(v) && byVersion.get(v) !== pool) refuse("one version for two pools");
    byPool.set(pool, v);
    byVersion.set(v, pool);
  }
  if (k.scope === 1) {
    if (k.knownVersions !== undefined) refuse("knownVersions on a scope-1 key");
  } else {
    if (!Array.isArray(k.knownVersions)) refuse("knownVersions");
    if (k.knownVersions.length > POOL_VIEW_KNOWN_MAX) refuse("more than 2,048 knownVersions");
    k.knownVersions.forEach((v, i) => {
      if (i > 0 && k.knownVersions[i - 1] >= v) refuse("knownVersions not strictly ascending");
    });
  }
}

/// the export: PQP-0126's rules, then `body ‖ check`
export function poolViewKeyExport(k, qs) {
  poolViewKeyRules(k, qs);
  const body = poolViewKeyBody(k);
  return concat(body, poolViewKeyCheck(body));
}

/// the bytes' fields after the length (fixed by the scope and both counts, each count bounded, before any parse), then
/// `check`, then PQP-0126's rules
export function poolViewKeyParse(bytes, qs) {
  if (!(bytes instanceof Uint8Array) || bytes.length < VIEW_HEAD + 32 + 2 + 32) refuse("length");
  const [tier, scope] = bytes;
  if (scope !== 0 && scope !== 1) refuse("scope");
  const at = VIEW_HEAD + viewTail(scope);
  if (bytes.length < at + 2 + 32) refuse("length");
  const count = (bytes[at] << 8) | bytes[at + 1];
  if (count > POOL_VIEW_DEDICATIONS_MAX) refuse("more than 1,024 dedications");
  const end = at + 2 + VIEW_ENTRY * count;
  let known = 0;
  if (scope === 0) {
    if (bytes.length < end + 2 + 32) refuse("length");
    known = (bytes[end] << 8) | bytes[end + 1];
    if (known > POOL_VIEW_KNOWN_MAX) refuse("more than 2,048 knownVersions");
  }
  if (bytes.length !== end + (scope === 0 ? 2 + 8 * known : 0) + 32) refuse("length");
  const body = bytes.subarray(0, bytes.length - 32);
  const check = bytes.slice(body.length);
  if (!veq(poolViewKeyCheck(body), check)) refuse("check");
  const k = {
    tier,
    scope,
    ua: bytes.slice(2, 34),
    seed: bytes.slice(34, 66),
    keys: Array.from({ length: VIEW_INSTANCES }, (_, i) =>
      Array.from({ length: 8 }, (_, j) => be64of(bytes, 66 + 64 * i + 8 * j)),
    ),
  };
  if (scope === 0) k.kemRoot = bytes.slice(VIEW_HEAD, VIEW_HEAD + 32);
  else {
    k.version = be64of(bytes, VIEW_HEAD);
    k.paymentKemSeed = bytes.slice(VIEW_HEAD + 8, VIEW_HEAD + 104);
  }
  k.dedications = Array.from({ length: count }, (_, i) => {
    const e = bytes.subarray(at + 2 + VIEW_ENTRY * i, at + 2 + VIEW_ENTRY * (i + 1));
    return { chainUid: e.slice(0, 32), token: e.slice(32, 52), version: be64of(e, 52) };
  });
  if (scope === 0) k.knownVersions = Array.from({ length: known }, (_, i) => be64of(bytes, end + 2 + 8 * i));
  return { k, check };
}

/// `poolViewKeyImport(bytes, ua)`: the length, `check`, the bytes' `ua` equal to the named one, the key words and the
/// lists, then the carried KEM key rebuilt against `kemRecords` (`[{version, kemPkHash}]`, the registry's `(ua, 2)`
/// records; `kemPkOf(seed96)` the version's `kemPk`): a per-version key its version's, a shared or full key every record
/// its root rebuilds, at least one. Returns the fields, `check`, the rebuilt and the outside versions.
export function poolViewKeyImport(bytes, ua, kemRecords, qs, { kemSeedOf, kemPkHashOf }) {
  const { k, check } = poolViewKeyParse(bytes, qs);
  if (!veq(k.ua, ua)) refuse("named ua");
  poolViewKeyRules(k, qs);
  const rebuilt = [];
  const outside = [];
  for (const r of kemRecords) {
    const v = BigInt(r.version);
    const seed = k.scope === 0 ? kemSeedOf(k.kemRoot, v) : k.version === v ? k.paymentKemSeed : null;
    if (seed && veq(kemPkHashOf(seed), r.kemPkHash)) rebuilt.push(v);
    else outside.push(v);
  }
  if (k.scope === 1 ? !rebuilt.includes(k.version) : rebuilt.length === 0) refuse("no registered KEM record rebuilds");
  return { ...k, check, rebuilt, outside };
}

// ------------------------------------------------------------------ PQP-0115's wire forms (pqz-pool L3 Task 5)
// A payment request, its payout-key bundle and the off-chain resend come from another party: named fields, each its
// fixed length, every length (the bundle's too) checked before any field is read (`Argument`). Then the form's rules:
// family 2, `k >= 1` (0 is the unversioned self address `d_0`), every `a_k` word `< q` of the set, a bundle only on a
// request offering a hidden PQZ-account payout (never on a published one, which is note-only), its scope 1 to 3 and its
// opening fields by scope. The reference of requests.json's rows; the payer's checks against a key or a record are
// Task 6's. Public data only.

export const POOL_KEM_PK = 1601;
/** A payment request's fields and lengths (`bundle` beside them, optional). */
export const POOL_REQUEST = Object.freeze([
  ["recipient", 32],
  ["family", 1],
  ["kemVersion", 8],
  ["kemPkHash", 32],
  ["chainUid", 32],
  ["token", 20],
  ["k", 4],
  ["aK", 64],
  ["kemPk", POOL_KEM_PK],
]);
/** The bundle's fields at the set's PQZ key length `pkLen`; the two opening fields are optional. */
export const poolBundleForm = (pkLen) => [
  ["scope", 1],
  ["version", 8],
  ["pqzKey", pkLen],
  ["pqzKeyHash", 32],
];
export const POOL_BUNDLE_OPEN = Object.freeze([
  ["openKem", POOL_KEM_PK],
  ["openKemHash", 32],
]);
/** A resend's fields and lengths (PQP-0039). */
export const POOL_RESEND = Object.freeze([
  ["chainUid", 32],
  ["token", 20],
  ["depositNo", 8],
  ["leafIndex", 4],
  ["kemVersion", 8],
  ["kemCt", 1600],
  ["sealedNote", 133],
]);

/// every name of `o` in `form`, `optional` or `nested`, every name of `form` there, each byte string its length
function wireLengths(o, form, optional = [], nested) {
  if (typeof o !== "object" || o === null || o instanceof Uint8Array) refuse("not named fields");
  const all = [...form, ...optional];
  for (const n of Object.keys(o)) if (n !== nested && !all.some(([m]) => m === n)) refuse(`field ${n}`);
  for (const [n, len] of all) {
    if (!(n in o)) {
      if (form.some(([m]) => m === n)) refuse(`field ${n} missing`);
      continue;
    }
    if (!(o[n] instanceof Uint8Array) || o[n].length !== len) refuse(`${n}: ${len} bytes`);
  }
}

/// the wire length of every field; the PQZ key's is the set's, which the form's reader checks
const WIRE_LEN = new Map([...POOL_REQUEST, ...poolBundleForm(undefined), ...POOL_BUNDLE_OPEN, ...POOL_RESEND]);
const named = (o, what) =>
  typeof o === "object" && o !== null && !Array.isArray(o) ? o : refuse(`${what}: not named fields`);

/** A request's (or a resend's) named fields as their wire form spells them: `0x` and hex digits only (no sign, no space, no
 *  other prefix: every reader the same; Codex P3-10), an object at `bundle` alone, every name and length checked before a byte is
 *  decoded: their bytes, else `Argument`. */
export function poolWireFields(f) {
  const { bundle, ...top } = named(f, "the form");
  const parts = bundle === undefined ? [top] : [top, named(bundle, "bundle")];
  for (const [n, v] of parts.flatMap(Object.entries)) {
    if (!WIRE_LEN.has(n)) refuse(`field ${n}`);
    if (typeof v !== "string" || !v.startsWith("0x")) refuse(`${n}: not 0x hex`);
    const len = WIRE_LEN.get(n) ?? Math.floor(v.length / 2) - 1;
    if (v.length !== 2 + 2 * len) refuse(`${n}: ${len} bytes`);
  }
  const read = ([n, v]) => [n, /^0x[0-9a-fA-F]*$/.test(v) ? fromHex(v.slice(2)) : refuse(`${n}: not hex`)];
  const [o, b] = parts.map((x) => Object.fromEntries(Object.entries(x).map(read)));
  return b === undefined ? o : { ...o, bundle: b };
}

/** A payment request's named fields (`published`: read from the registry, note-only); `q` the set's, `pkLen` its PQZ key
 *  length. Returns `{ kemVersion, k, aK, bundle: { scope, version } | null }`. */
export function poolRequestForm(fields, { q, pkLen, published }) {
  wireLengths(fields, POOL_REQUEST, [], "bundle");
  const b = fields.bundle;
  if (b !== undefined) {
    if (published) refuse("a bundle on a note-only request");
    wireLengths(b, poolBundleForm(pkLen), POOL_BUNDLE_OPEN);
  }
  if (fields.family[0] !== 2) refuse("family");
  const k = Number(new DataView(fields.k.buffer, fields.k.byteOffset, 4).getUint32(0));
  if (k === 0) refuse("k = 0");
  const aK = Array.from({ length: 8 }, (_, i) => word(fields.aK, 8 * i));
  if (aK.some((w) => w >= BigInt(q))) refuse("a_k word >= q");
  let bundle = null;
  if (b !== undefined) {
    const scope = b.scope[0];
    if (scope < 1 || scope > 3) refuse("scope");
    const open = "openKem" in b;
    const hashed = "openKemHash" in b;
    // scope 2 (offchain-shared) always carries the opening key; scope 3 as its token's pqzOpening says (the payer's check)
    const nonzero = hashed && b.openKemHash.some((x) => x !== 0);
    if (scope === 1 ? open || hashed : scope === 2 ? !open || !nonzero : !hashed || open !== nonzero)
      refuse("the opening fields");
    bundle = { scope, version: word(b.version, 0) };
  }
  return { kemVersion: word(fields.kemVersion, 0), k, aK, bundle };
}

/** A resend's named fields, by length, then its integers (the sentinels `2^64 - 1` and `2^32 - 1` are values). */
export function poolResendForm(fields) {
  wireLengths(fields, POOL_RESEND);
  return {
    depositNo: word(fields.depositNo, 0),
    leafIndex: new DataView(fields.leafIndex.buffer, fields.leafIndex.byteOffset, 4).getUint32(0),
    kemVersion: word(fields.kemVersion, 0),
  };
}

// ------------------------------------------------------------------ PQP-0081's delivery (pqz-pool L3 Task 8)
//
// anchor      = 8 × be8: the deposit record's `commitment` for a record a deposit wrote (depositNo != 2^64 - 1), else
//               leaves[leafIndex]
// plain       = be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo) ‖ be32(k) ‖ seedLeg (32)          (117 B)
// sealedNote  = AES-256-GCM-SIV(deliveryKey(2, kemSecret, chainUid, token, anchor), nonce 0,
//                               AAD u8(2) ‖ chainUid ‖ token ‖ anchor, plain)                      (133 B)
// creatorMemo = AES-256-GCM-SIV(creator memo key (PQP-0090, `id`), nonce 0, AAD chainUid ‖ token ‖ id,
//                               a (8 × be8) ‖ u8(β))                                                (81 B)
// The reference of delivery.json's rows; not a wallet: the KEM key and the payer's fvkSeed are handed in. Every refusal of
// the open and of the memo's open is `Argument`, as ua-rs'.

export const POOL_KEM_CT = 1600;
export const POOL_SEALED_NOTE = 133;
export const POOL_CREATOR_MEMO = 81;
/** A withdraw's change record's `depositNo`, and the number a deposit's payer seals. */
export const POOL_NO_DEPOSIT = (1n << 64n) - 1n;
const DELIVERY_NONCE = new Uint8Array(12);
const elemBytes = (e) => {
  if (!Array.isArray(e) || e.length !== 8) throw new RangeError("pqz-pool: an element: 8 words");
  return concat(...e.map(be64));
};
const elemAt = (b, i) => Array.from({ length: 8 }, (_, j) => word(b, i + 8 * j));

/** The sealed note's 117 bytes (`beta` and `k` written as given: the malformed rows are built through it). */
export const poolNotePlain = ({ v, beta, rho, depositNo, k, seedLeg }) =>
  concat(be64(v), Uint8Array.of(beta), elemBytes(rho), be64(depositNo), u32be(k), sized(seedLeg, 32, "seedLeg"));

/** A delivery of `plain` to `kemPk` for `anchor` (8 words), with fixed encapsulation randomness `m`, `e` (vectors). */
export function poolSealDelivery({ kemPk, m, e, chainUid, token, anchor, plain }) {
  const { mlkemCt, x25519Eph, ss } = kemEncapsVector(kemPk, m, e);
  const a = elemBytes(anchor);
  const key = deliveryKey(2, ss, chainUid, token, a);
  const sealedNote = gcmsiv(key, DELIVERY_NONCE, deliveryAad(2, chainUid, token, a)).encrypt(plain);
  return { kemCt: concat(mlkemCt, x25519Eph), sealedNote };
}

/** The payee's open with its KEM key (kem.js `decaps`) at the set's `q`: the lengths and the anchor's words (picked by
 *  `depositNo`, each `< q`) first, then the note; a `β` other than 0 or 1 and a sealed `k = 0` refused. Returns the
 *  public outputs `{ v, beta, depositNo, k }`, never `ρ` or `seedLeg`. */
export function poolOpenDelivery({ kemKey, q, chainUid, token, depositNo, kemCt, sealedNote, commitment, leaf }) {
  if (!(kemCt instanceof Uint8Array) || kemCt.length !== POOL_KEM_CT) refuse("kemCt: 1,600 bytes");
  if (!(sealedNote instanceof Uint8Array) || sealedNote.length !== POOL_SEALED_NOTE) refuse("sealedNote: 133 bytes");
  const anchor = BigInt(depositNo) !== POOL_NO_DEPOSIT ? commitment : leaf;
  if (anchor === undefined) refuse("the anchor's words not given");
  if (anchor.some((w) => BigInt(w) >= BigInt(q))) refuse("an anchor word >= q");
  const a = elemBytes(anchor.map(BigInt));
  let p;
  try {
    const ss = kemKey.decaps(kemCt.subarray(0, 1568), kemCt.subarray(1568));
    p = gcmsiv(deliveryKey(2, ss, chainUid, token, a), DELIVERY_NONCE, deliveryAad(2, chainUid, token, a)).decrypt(
      sealedNote,
    );
  } catch {
    refuse("the delivery does not open");
  }
  const beta = p[8];
  const k = new DataView(p.buffer, p.byteOffset + 81, 4).getUint32(0);
  if (beta > 1) refuse("a β other than 0 or 1");
  if (k === 0) refuse("a sealed k = 0");
  return { v: word(p, 0), beta, depositNo: word(p, 73), k };
}

/** The creator memo's `id`: a deposit's `salt`, or a passed change's spent `nf ‖ salt`. */
const memoIdBytes = ({ nf, salt }) => concat(...(nf === undefined ? [] : [nfBytes(nf)]), sized(salt, 16, "salt"));
const creatorMemoAad = ({ chainUid, token, ...id }) => concat(chainUid, token, memoIdBytes(id));

/** The creator memo of `(a, β)` under the creator memo key of `fvk` and `id = { chainUid, token, salt, nf? }`. */
export const poolCreatorMemoSeal = (q, fvk, id, a, beta) =>
  gcmsiv(poolLineAt(q, fvk, "creatorMemoKey", id), DELIVERY_NONCE, creatorMemoAad(id)).encrypt(
    concat(elemBytes(a), Uint8Array.of(beta)),
  );

/** The creator memo opened: `{ a, beta }`; every memo that is not `fvk`'s for `id` refused. */
export function poolCreatorMemoOpen(q, fvk, id, memo) {
  if (!(memo instanceof Uint8Array) || memo.length !== POOL_CREATOR_MEMO) refuse("creatorMemo: 81 bytes");
  let p;
  try {
    p = gcmsiv(poolLineAt(q, fvk, "creatorMemoKey", id), DELIVERY_NONCE, creatorMemoAad(id)).decrypt(memo);
  } catch {
    refuse("the memo does not open");
  }
  if (p[64] > 1) refuse("a β other than 0 or 1");
  return { a: elemAt(p, 0), beta: p[64] };
}

// ------------------------------------------------------------------ the public trees (pqz-pool L3 Task 10)
// The reference of trees.json's rows (PQP-0115's public tree calls; PQP-0007, PQP-0037, PQP-0038): a depth-32 tree given
// by its written leaves `[[position, leaf], …]`, every other leaf `0^8`, computed whole and level by level over the
// written positions alone. Public data only.

/// an association leaf `H_5(label)` under π (PQP-0011)
export const poolAssocLeaf = (hash, pi, label) => hash.sponge(5, pi, label);

/** The tree of `leaves`: `{ root, path(position) }`, the path as `{ index, leaf, siblings }` from the leaf up. */
export function poolSparseTree(hash, leaves) {
  let empty = Array(8).fill(0n);
  let level = new Map(leaves);
  const levels = [];
  for (let d = 0; d < DEPTH; d++) {
    levels.push({ level, empty });
    const [cur, z] = [level, empty];
    const node = (i) => cur.get(i) ?? z;
    const parents = new Set([...cur.keys()].map((i) => Math.floor(i / 2)));
    level = new Map([...parents].map((i) => [i, hash.compress(node(2 * i), node(2 * i + 1))]));
    empty = hash.compress(z, z);
  }
  return {
    root: level.get(0) ?? empty,
    path: (index) => ({
      index,
      leaf: levels[0].level.get(index) ?? levels[0].empty,
      siblings: levels.map((l, d) => {
        const k = Math.floor(index / 2 ** d);
        return l.level.get(k % 2 ? k - 1 : k + 1) ?? l.empty;
      }),
    }),
  };
}

/** The association tree's written leaves by `poolAssocStep()`: where 1 every deposit's at step 1 and at the public deposit;
 *  where 2 a public deposit's and each completed one's (`completions`: the completion log's `depositNo`s). An excluded
 *  record's leaf is `0^8`: nothing written. `deposits`: `{ public, excluded }` per `depositNo`. */
export function poolAssocLeaves(hash, pi, step, deposits, completions) {
  if (step !== 1 && step !== 2) throw new RangeError("pqz-pool: poolAssocStep is 1 or 2");
  const landed = (d, n) => step === 1 || d.public || completions.includes(n);
  return deposits.flatMap((d, n) =>
    landed(d, n) && !d.excluded ? [[n, poolAssocLeaf(hash, pi, poolLabel(hash, pi, n))]] : [],
  );
}

/** An ASP list's tree (PQP-0038): `H_5(label)` at each record's position; a position `>= 2^32`, one named twice or a label
 *  word `>= q` refuses the list. */
export function poolAspTree(hash, pi, list) {
  const seen = new Set();
  for (const { position: p, label } of list) {
    if (!Number.isInteger(p) || p < 0 || p >= 2 ** DEPTH) refuse("a position outside [0, 2^32)");
    if (seen.has(p)) refuse("a position named twice");
    if (label.some((w) => big(w) >= hash.q)) refuse("a label word >= q");
    seen.add(p);
  }
  return poolSparseTree(
    hash,
    list.map((e) => [e.position, poolAssocLeaf(hash, pi, e.label)]),
  );
}

// ------------------------------------------------------------------ the verifier request (pqz-pool L3 Task 21, PQP-0113)

const fieldList = (s) =>
  s.split(",").map((f) => {
    const [type, name] = f.split(" ");
    return { type, name };
  });
/// VS-0003's map as VS-0007 encodes it: per entry the class of an entry `requestSig` authenticates, its `<Args>` (a pool
/// entry's or a payment's statement view's parameters without `binding`, a burn's argument struct), the authentication field, and the
/// fields of `op` it names beside `entry` and `args` (VS-0001: any other is absent in JSON and zero in ABI)
const ownAuth = (args, auth, op = "") => [undefined, args, auth, op.split(" ").filter(Boolean)];
/// a payment: its arguments in `op.args`, the auditor it names in `op` beside them and in `<Args>` (VS-0007's Change of 2026-12-26)
const AUDITOR = ["auditorUA", "auditorKeyVersion", "auditorCheck"];
const payment = (t) =>
  ownAuth(
    fieldList(`${t} t,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck`),
    "pqzAuth",
    `binding ${AUDITOR.join(" ")}`,
  );
const requestAuth = (cls, args) => [cls, fieldList(args), "requestSig", []];
export const PQZ_VERIFY_ENTRIES = Object.freeze({
  mtxConfidentialTransferSingle: payment("PqzTransferArgs"),
  mtxConfidentialTransferSingleCompact: payment("PqzTransferArgs"),
  mtxConfidentialTransfer: payment("PqzMultiArgs"),
  mtxConfidentialTransferCompact: payment("PqzMultiArgs"),
  mtxConfidentialPayWithTax: payment("PqzPayWithTaxArgs"),
  mtxUnshield: ownAuth(STRUCTS.PqzBurnArgs, "pqzAuth", "binding amount recipient"),
  mtxUnshieldUnwrap: ownAuth(STRUCTS.PqzBurnArgs, "pqzAuth", "binding unwrap"),
  mtxPoolDepositHidden: ownAuth(
    fieldList("PqzTransferArgs t,PqzPoolDigest commitment,PqzPoolDelivery delivery"),
    "pqzAuth",
    "binding",
  ),
  mtxPoolRagequit: ownAuth(fieldList("PqzPoolRagequit r,PqzPoolOutput out"), "poolAuth"),
  mtxPoolDepositComplete: requestAuth("poolNoteIn", "PqzPoolNoteIn n"),
  mtxPoolWithdraw: requestAuth("poolNoteOut", "PqzPoolWithdraw w"),
  mtxPoolWithdrawStepA: requestAuth("poolNoteOut", "PqzPoolWithdrawStepA w"),
  mtxPoolWithdrawHidden: requestAuth("poolNoteOut", "PqzPoolWithdrawHidden w,PqzPoolOutput out"),
  mtxPoolWithdrawStepB: requestAuth("poolNoteOut", "PqzPoolWithdrawStepB b,PqzPoolOutput out"),
  mtxPoolLink: requestAuth("poolNoteOut", "PqzPoolLinkOpen l,PqzPoolLink link"),
  mtxPoolPayWithTax: requestAuth("poolNoteOut", "PqzPoolPayWithTax b,PqzPoolTaxOutput out"),
  verifyTransferAmount: requestAuth(
    "disclose",
    "bytes32 entryRef,uint256 leg,uint256 amount,uint8 kind,uint64 keyVersion,uint8 subjectRole,uint64 senderCounter",
  ),
});
const VERIFY_AUTH = ["pqzAuth", "poolAuth", "requestSig"];
export const PQZ_WIRE_STRUCTS = Object.freeze({
  ...STRUCTS,
  ...TYPES,
  // the ABI-only structs (no struct is hashed over them): PQP-0027's packed ciphertexts, and VS-0007's
  PqzPoolOutput: fieldList("bytes u,bytes vRecipient,bytes vAuditor,PqzOpening openingTo,PqzOpening openingAuditor"),
  PqzPoolLink: fieldList("bytes u,bytes v"),
  // VS-0032: `MetaTxLib.UAEnvelope` as a request row's `signedForm` holds it
  Envelope: fieldList(
    "bytes32 from,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient",
  ),
  SignedForm: fieldList("Envelope envelope,UASig auth"),
  RequestRow: fieldList("uint8 v,bytes32 verifier,uint64 expiresAt,Request request,SignedForm signedForm"),
  PqzPoolTaxOutput: fieldList(
    "bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes vFee,bytes vFeeAuditor,bytes uFee,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFee,PqzOpening openingFeeAuditor,bytes envPayee,uint64 envPayeeKemVersion,bytes envTax,uint64 envTaxKemVersion,bytes sealedRef",
  ),
  Op: fieldList("string entry,Args args,bytes32 binding,uint256 amount,bytes32 recipient,Unwrap unwrap"),
  Request: fieldList(
    "uint8 v,uint256 chainId,address token,bytes32 verifier,uint32 pqzVerifierEpoch,Op op,bytes statement,bytes proof,uint64 verdictValidUntil,uint64 expiresAt,bytes32 subject,UASig pqzAuth,UASig poolAuth,UASig requestSig",
  ),
});
const ZERO_WORD = "0x" + "00".repeat(32);
const WIRE_ZERO = {
  binding: ZERO_WORD,
  amount: 0,
  recipient: ZERO_WORD,
  unwrap: { underlying: ZERO_ADDRESS, recipient: ZERO_WORD, amount: 0, minOut: 0 },
};
const NO_SIG = { keyData: "0x", signature: "0x", members: [] };

/// a type's ABI form, its structs as tuples
const wireType = (types, t) => {
  if (t.endsWith("[]")) return `${wireType(types, t.slice(0, -2))}[]`;
  return types[t] ? `(${types[t].map((f) => wireType(types, f.type)).join(",")})` : t;
};
/// an integer within its declared type `uint<bits>`
const wireUint = (bits, value) => {
  let n;
  try {
    n = intOf(value, `uint${bits}`);
  } catch (e) {
    refuse(e.message);
  }
  if (n < 0n || n >> BigInt(bits)) refuse(`uint${bits}: ${n}`);
  return n;
};
/// the ABI values of `value` as type `t`, a struct's every named field present and no other, an integer within its type, at most
/// 16 slots at a level of a `UASig` (VS-0005; `Argument`)
function wireValue(types, t, value) {
  if (t.endsWith("[]")) {
    const slots = t === "MemberSig[]" || t === "InnerSig[]";
    if (!Array.isArray(value) || (slots && value.length > 16)) refuse(`a list: ${t}`);
    return value.map((v) => wireValue(types, t.slice(0, -2), v));
  }
  if (!types[t]) return t.startsWith("uint") ? wireUint(Number(t.slice(4)), value) : value;
  const names = types[t].map((f) => f.name);
  if (Object.keys(value ?? {}).length !== names.length || !names.every((n) => Object.hasOwn(value, n)))
    refuse(`fields: ${names}`);
  return types[t].map((f) => wireValue(types, f.type, value[f.name]));
}

/// a request's wire value and the types it is encoded by, `sigs` its authentication
function wireRequest(request, sigs) {
  let { entry, args, ...rest } = request.op;
  const row = Object.hasOwn(PQZ_VERIFY_ENTRIES, entry) ? PQZ_VERIFY_ENTRIES[entry] : refuse(`op.entry ${entry}`);
  if (Object.keys(rest).length !== row[3].length || !row[3].every((n) => Object.hasOwn(rest, n)) || request.v !== 1)
    refuse("op, v");
  if (row[3].includes("auditorUA")) {
    const { auditorUA, auditorKeyVersion, auditorCheck, ...others } = rest;
    // canonical JSON alone: a `uint64` a decimal string, a `uint8` a number (VS-0007)
    if (typeof auditorKeyVersion !== "string" || typeof auditorCheck !== "number") refuse("the auditor's integers");
    if (wireUint(8, auditorCheck) > 2n) refuse(`auditorCheck ${auditorCheck}`);
    args = { t: args, auditorUA, auditorKeyVersion, auditorCheck };
    rest = others;
  }
  const body = Object.fromEntries(Object.entries(request).filter(([k]) => !VERIFY_AUTH.includes(k)));
  const none = Object.fromEntries(VERIFY_AUTH.map((k) => [k, NO_SIG]));
  const value = { ...body, op: { entry, args, ...WIRE_ZERO, ...rest }, ...none, ...sigs };
  return { types: { ...PQZ_WIRE_STRUCTS, Args: row[1] }, value };
}
function wireEncode(types, t, value) {
  const v = wireValue(types, t, value);
  try {
    return abiEncode([wireType(types, t)], [v]);
  } catch (e) {
    return refuse(e.message);
  }
}
/// `abi.encode(PqzVerifyRequestWire)` of a request's named fields, `sigs` its authentication
function verifyWire(request, sigs) {
  const { types, value } = wireRequest(request, sigs);
  return wireEncode(types, "Request", value);
}

/// VS-0002: `keccak256(abi.encode(PqzVerifyRequestWire))` of a request's named fields, its authentication field zeroed
export const pqzVerifyRequestId = (request) => hex(keccak_256(verifyWire(request, {})));

/// the one authentication field a request's entry names, and its value (`Argument`: another, none, an empty one)
function wireAuth(request) {
  const auth = PQZ_VERIFY_ENTRIES[request.op.entry]?.[2];
  const sig = request[auth];
  if (!sig || VERIFY_AUTH.some((k) => k !== auth && Object.hasOwn(request, k))) refuse(`authentication: ${auth}`);
  present(sig);
  return { [auth]: sig };
}
function present(sig) {
  const tuple = (v) => hex(wireEncode(PQZ_WIRE_STRUCTS, "UASig", v));
  if (tuple(sig) === tuple(NO_SIG)) refuse("no signature");
  // VS-0005: what stands in the signature's place beside `members` is a version tag, at most 8 bytes (CTR-UA-0074)
  for (const s of [sig, ...sig.members])
    if (s.members.length && (s.signature ?? s.sig).length > 18) refuse("a version tag over 8 bytes");
}
/// VS-0007's binary form of a request with the one authentication field its entry names
export const pqzVerifyRequestAbi = (request) => verifyWire(request, wireAuth(request));

/// The calldata of the direct form of a request's operation with the signed verdict `verdict` (`{pqzVerdict, sig}`; CTR-PQZ-0028): the
/// entry's own arguments, the proof, the operation's own authentication where it has one and an empty `accHint` beside a `pqzAuth`, the
/// verdict. `Argument`: a signed form, whose proof is over its envelope (`binding` not 0), a disclosure, a verdict missing a field
export function pqzDirectCalldata(request, verdict) {
  const sigs = wireAuth(request);
  const { types, value } = wireRequest(request, sigs);
  // the whole request: a field missing, unknown or out of its form is refused, the ones no call carries too
  wireEncode(types, "Request", value);
  const { entry, args, binding, amount, recipient, unwrap } = value.op;
  const [cls, fields, auth] = PQZ_VERIFY_ENTRIES[entry];
  if (cls === "disclose" || BigInt(binding) !== 0n) refuse("no direct form");
  const params =
    fields === STRUCTS.PqzBurnArgs ? [["PqzBurnArgs", args]] : fields.map(({ type, name }) => [type, args[name]]);
  if (entry === "mtxUnshield") params.push(["uint256", amount], ["bytes32", recipient]);
  if (entry === "mtxUnshieldUnwrap") params.push(["Unwrap", unwrap]);
  params.push(["bytes", request.proof]);
  if (auth !== "requestSig") params.push(["UASig", sigs[auth]]);
  if (auth === "pqzAuth") params.push(["bytes", "0x"]);
  params.push(["PqzSignedVerdict", verdict]);
  const tys = params.map(([t]) => wireType(types, t));
  const sel = keccak_256(utf8ToBytes(`${entry}(${tys.join(",")})`)).slice(0, 4);
  const values = params.map(([t, v]) => wireValue(types, t, v));
  return new Uint8Array([...sel, ...abiEncode(tys, values)]);
}

/// PQP-0129: the id of the job of a pool entry nobody signs, `keccak256(abi.encode(chainUid, token, keccak256(calldata)))` over its
/// direct call with the verdict zero-valued: known before the post, the same under a renewed verdict. `Argument`: an entry whose
/// operation carries a signature, whose job's id is its typed digest
export function pqzPoolIntentId(chainUid, request) {
  const { entry } = request.op;
  if (!entry.startsWith("mtxPool") || PQZ_VERIFY_ENTRIES[entry]?.[2] !== "requestSig") refuse("a signed entry");
  const call = keccak_256(pqzDirectCalldata(request, EMPTY_PQZ_VERDICT));
  return hex(keccak_256(abiEncode(["bytes32", "address", "bytes32"], [chainUid, request.token, hex(call)])));
}

const NO_FORM = {
  envelope: {
    from: ZERO_WORD,
    batch: 0,
    nonce: 0,
    validUntil: 0,
    mode: 0,
    relayer: ZERO_ADDRESS,
    fee: 0,
    feeRecipient: ZERO_ADDRESS,
  },
  auth: NO_SIG,
};
/// VS-0032's request row in VS-0007's binary form. `Argument`: a copied field that is not the request's, a `signedForm` of an entry
/// no `pqzAuth` authenticates, of a request that is not of the signed form (`binding` 0) or without a signature, null for none, any
/// other field
export function pqzRequestRowAbi({ v, verifier, expiresAt, request, signedForm, ...rest }) {
  const sigs = wireAuth(request);
  const copied = v === request.v && verifier === request.verifier && expiresAt === request.expiresAt;
  if (!copied || Object.keys(rest).length) refuse("a row's fields");
  const { types, value } = wireRequest(request, sigs);
  if (signedForm !== undefined) {
    if (!sigs.pqzAuth || BigInt(value.op.binding) === 0n || signedForm === null) refuse("signedForm");
    present(signedForm.auth);
  }
  return wireEncode(types, "RequestRow", { v, verifier, expiresAt, request: value, signedForm: signedForm ?? NO_FORM });
}

/// the `PqzVerifyRequest` of `request` sent as class `cls` under `requestId`: `{ message, digest }` in the token's domain.
/// `Argument`: a class that is not its entry's, an id its content does not recompute, another chain or token
export function pqzVerifyRequestDigest(domain, { cls, requestId, request }) {
  const id = pqzVerifyRequestId(request);
  // an entry of the operation's own signature has no class here: no `PqzVerifyRequest` is made for it
  if (cls === undefined || PQZ_VERIFY_ENTRIES[request.op.entry][0] !== cls) refuse(`class ${cls}`);
  if (id !== requestId) refuse("requestId does not recompute");
  if (BigInt(request.chainId) !== big(domain.chainId) || request.token !== domain.contract) refuse("domain");
  const { verifier, subject, pqzVerifierEpoch, verdictValidUntil, expiresAt } = request;
  return poolTypedDigest("PqzVerifyRequest", domain, {
    requestId: id,
    statementHash: hex(keccak_256(fromHex(request.statement))),
    proofHash: hex(keccak_256(fromHex(request.proof))),
    verifier,
    subject,
    pqzVerifierEpoch,
    verdictValidUntil,
    expiresAt,
  });
}
