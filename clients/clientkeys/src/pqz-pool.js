// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ anonymity pool's hash and derivations in JS (pqz-pool L0 Task 17; core spec PQP-10, PQP-11; contract spec
// PQP-5, PQP-6), over BigInt. The hash's constants are the generator's (pqz-core/params/sets/gen_pool_hash.py), read from
// a hash row file smartcontracts/vectors/pqz-pool/<set>/hash-<matrix>.json (its `constants`, controller call on Task 17:
// one generator, every language reads the same rows); nothing is derived here. UNAUDITED.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes } from "./bytes.js";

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

/// the pool hash of one hash row file (`hashJson`: the parsed hash-<matrix>.json): `{ q, permute, compress, capacity,
/// sponge, tcompress }`, every input and output an array of BigInt field words
export function poolHash(hashJson) {
  const c = hashJson.constants;
  if (!c) throw new Error("pqz-pool: the hash row file has no constants");
  const q = big(hashJson.q);
  const rf = hashJson.rf;
  const rcFull = c.RC_FULL.map((r) => r.map(big));
  const rcPart = c.RC_PART.map(big);
  const me = c.ME.map((r) => r.map(big));
  const mu = c.MU.map(big);
  const iv = c.IV.map(big);
  if (rcFull.length !== rf || rcPart.length !== hashJson.rp) throw new Error("pqz-pool: round counts");
  const cube = (x) => (((x * x) % q) * x) % q;
  const ext = (v) => me.map((row) => row.reduce((a, m, j) => a + m * v[j], 0n) % q);
  const permute = (s0) => {
    if (s0.length !== T) throw new Error("pqz-pool: 16 words");
    let s = ext(s0.map(big));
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
    const o = permute([...l, ...r]);
    return l.map((x, i) => (o[i] + big(x)) % q);
  };
  const capacity = (tag, n, dom) => [big(tag), big(n), ...iv.map((x, i) => (x + big(dom[i])) % q)];
  const sponge = (tag, dom, m) => {
    let s = [...Array(8).fill(0n), ...capacity(tag, m.length, dom)];
    for (let c0 = 0; c0 < m.length; c0 += 8) {
      m.slice(c0, c0 + 8).forEach((x, i) => {
        s[i] = (s[i] + big(x)) % q;
      });
      s = permute(s);
    }
    return s.slice(0, 8);
  };
  const tcompress = (tag, dom, x, y) => {
    const k = capacity(tag, 16, dom);
    return compress(
      x,
      y.map((v, i) => (big(v) + k[i]) % q),
    );
  };
  return { q, permute, compress, capacity, sponge, tcompress };
}

/// field words from keccak256(seed ‖ be64(ctr)), ctr from 0: 8-byte big-endian words masked to the bit length of
/// q - 1, accepted below q (the spike's `expand`, PQP-5 and PQP-6's method)
export function expand(seed, n, q) {
  q = big(q);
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

/// π (PQP-6): six words of keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid(32) ‖ token(20) ‖ be64(ctr))
export function poolDom(chainUid, token, q) {
  if (chainUid.length !== 32 || token.length !== 20) throw new Error("pqz-pool: chainUid 32 bytes, token 20 bytes");
  return expand(concat(utf8ToBytes("SCAAS-POOL-DOM-V0"), chainUid, token), 6, q);
}

/// the sink key's public seed (PQP-5): keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(bytes(setName))))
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

/// `pk_pool` (PQP-5): `n` coefficients expanded from the seed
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

/// every row of a hash row file recomputed with its own constants: the problems, [] if none (the generator's
/// `check_rows`)
export function checkHashRows(kat) {
  const h = poolHash(kat);
  const bad = [];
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
  const last = kat.index.last;
  const lr = last.frontier.reduce((cur, f) => h.compress(f, cur), last.leaf);
  eq(lr, last.root) || bad.push("last index row");
  return bad;
}
