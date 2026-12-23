// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ anonymity pool's hash and derivations in JS (pqz-pool L0 Task 17; core spec PQP-0010, PQP-0011; contract spec
// PQP-0005, PQP-0006), over BigInt. The hash's constants are the generator's (pqz-core/params/sets/gen_pool_hash.py), read from
// a hash row file smartcontracts/vectors/pqz-pool/<set>/hash-<matrix>.json (its `constants`, controller call on Task 17:
// one generator, every language reads the same rows); nothing is derived here. UNAUDITED.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes, hex, fromHex, abiEncode } from "./bytes.js";
import { encodeType, hashStruct, hashTypedData, salted, SALTED_DOMAIN_TYPE } from "./evm.js";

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

/// the EIP-712 `types` of every struct the strings define (each `Name(type name,…)` of each string)
const TYPES = (() => {
  const t = {};
  for (const str of Object.values(POOL_TYPES))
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

/// a signed pool struct's EIP-712 digest in the token's domain, over its canonical form: `{ message, digest }`
export function poolTypedDigest(name, { contract, chainId, chainUid }, value) {
  const message = poolCanonical(name, value);
  const digest = hashTypedData({
    types: { EIP712Domain: SALTED_DOMAIN_TYPE, ...TYPES },
    primaryType: name,
    domain: salted({ name: POOL_DOMAIN_NAME, contract, chainId, chainUid }),
    message,
  });
  return { message, digest: hex(digest) };
}
