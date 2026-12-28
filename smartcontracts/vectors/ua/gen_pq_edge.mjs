// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Spec 2026-12-21-pq-kind-path KP-22 (plan Task 10): writes pq_precompile_edge.json, the rows the chain step runs at a
// declared precompile address before any send. Each row is `pk ‖ sig ‖ 32-byte message` at the kind's lengths (the
// precompile's own layout, all the wrapper ever sends), its expected reading (1: the 32-byte word 1; 0: anything
// PqUA.callBool reads as false), its kind, class and the id of its valid twin.
//   - ML-DSA (mldsa44 / 65 / 87), on a real key pair of noble's keygen from a fixed seed:
//       z rows: a FIPS 204 signing loop rebuilt here on noble's primitives (genCrystals, XOF128, XOF256, shake256),
//         which with the standard z bound gives noble's deterministic `sign` byte for byte (checked per kind); its edge
//         mode differs in the z rejection alone: it keeps the first attempt whose ‖z‖∞ is the wanted value and passes
//         every other check (γ1 − β − 1 the valid twin, γ1 − β and γ1 − β + 1 refused);
//       hint rows: byte changes of a valid signature as test/ua/MlDsa.t.sol test_malformed_hints makes them (non-zero
//         padding; a repeated index with the count raised by one; two indices of one polynomial swapped).
//     Every 0 row is refused by its class's check alone: this file's own FIPS 204 verify (its answers equal noble's on
//     every row) refuses it with every check on and accepts it with exactly that class's check off.
//   - Falcon (fndsa512 / 1024): the wire classes of ../fndsa/verify.json at a 32-byte message (the classes it holds at
//     another length have their 32-byte twins there, `<kind>-m32-*`, by pqz-core/ffi/src/bin/fndsa-vectors.rs).
// Run from the repo root after `npm ci --ignore-scripts` in clients/clientkeys:
//   node smartcontracts/vectors/ua/gen_pq_edge.mjs            write the file
//   node smartcontracts/vectors/ua/gen_pq_edge.mjs --check    regenerate in memory: the file byte for byte, and its class
//                                                             list equal to the generator's per kind (both ways)
// UNAUDITED.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const NM = new URL("../../../clients/clientkeys/node_modules/", import.meta.url);
const pq = await import(new URL("@noble/post-quantum/ml-dsa.js", NM));
const cr = await import(new URL("@noble/post-quantum/_crystals.js", NM));
const { shake256 } = await import(new URL("@noble/hashes/sha3.js", NM));
const pkg = JSON.parse(readFileSync(new URL("@noble/post-quantum/package.json", NM)));
if (pkg.version !== "0.8.0") throw new Error(`@noble/post-quantum ${pkg.version}, want 0.8.0`);
// noble 0.7.1 made the committed file (its `noble` field and note say so); 0.8.0 gives the same rows, so the bytes stay
const MADE_WITH = "0.7.1";

const OUT = new URL("pq_precompile_edge.json", import.meta.url);
const N = 256;
const Q = 8380417;
const D = 13;
const G2_88 = Math.floor((Q - 1) / 88);
const G2_32 = Math.floor((Q - 1) / 32);
const crystals = cr.genCrystals({
  N,
  Q,
  F: 8347681,
  ROOT_OF_UNITY: 1753,
  brvBits: 8,
  isKyber: false,
  newPoly: (n) => new Int32Array(n),
});
const { mod, smod, NTT } = crystals;
const ML = {
  mldsa44: { K: 4, L: 4, G1: 2 ** 17, G2: G2_88, TAU: 39, ETA: 2, OMEGA: 80, CT: 32, alg: pq.ml_dsa44, set: 2 },
  mldsa65: { K: 6, L: 5, G1: 2 ** 19, G2: G2_32, TAU: 49, ETA: 4, OMEGA: 55, CT: 48, alg: pq.ml_dsa65, set: 3 },
  mldsa87: { K: 8, L: 7, G1: 2 ** 19, G2: G2_32, TAU: 60, ETA: 2, OMEGA: 75, CT: 64, alg: pq.ml_dsa87, set: 5 },
};
for (const [name, p] of Object.entries(ML))
  for (const [a, b] of [
    ["K", "K"],
    ["L", "L"],
    ["G1", "GAMMA1"],
    ["G2", "GAMMA2"],
    ["TAU", "TAU"],
    ["ETA", "ETA"],
    ["OMEGA", "OMEGA"],
  ])
    if (p[a] !== pq.PARAMS[p.set][b]) throw new Error(`${name}: ${a} is not noble's ${b}`);
const FN = { fndsa512: { pk: 897, sig: 666 }, fndsa1024: { pk: 1793, sig: 1280 } };
/** The classes per family, each row's class; the file's class list must equal these per kind, both ways. */
const ML_CLASSES = [
  "z-valid",
  "z-bound-pos",
  "z-bound-neg",
  "z-over-pos",
  "z-over-neg",
  "hint-valid",
  "hint-padding",
  "hint-repeat",
  "hint-order",
];
const FN_CLASSES = [
  "m32-valid",
  "norm-eq",
  "norm-over",
  "norm-wrap-i32",
  "norm-wrap-u32",
  "dec-2047",
  "dec-2048",
  "dec-minus-zero",
  "minus-zero",
  "unused-bit",
  "padding",
  "sig-header-unpadded",
  "pk-coeff-q",
  "m32q-valid",
  "pk-coeff-q-exact",
  "pk-header-other",
  "pk-header-high",
  "sig-header-other",
  "salt",
  "msg",
];
/** Falcon: the accepted counterpart of each class. The one-change classes are one change from theirs (`m32-valid`,
 *  `m32q-valid`); norm-over, norm-wrap-* and dec-minus-zero name norm-eq, and dec-2048 names dec-2047: a synthetic key
 *  and signature of the same construction, another key, not one change (review F-5). */
const FN_TWIN = {
  "norm-over": "norm-eq",
  "norm-wrap-i32": "norm-eq",
  "norm-wrap-u32": "norm-eq",
  "dec-2048": "dec-2047",
  "dec-minus-zero": "norm-eq",
  "norm-eq": "norm-eq",
  "pk-coeff-q-exact": "m32q-valid",
  "m32q-valid": "m32q-valid",
};
FN_TWIN["dec-2047"] = "dec-2047";
/** ML-DSA: each refused class's switch in the verify below (the check that alone refuses it), and its twin. */
const ML_SWITCH = {
  "z-bound-pos": "z",
  "z-bound-neg": "z",
  "z-over-pos": "z",
  "z-over-neg": "z",
  "hint-padding": "pad",
  "hint-repeat": "order",
  "hint-order": "order",
};
const ML_TWIN = (c) => (c.startsWith("z-") ? "z-valid" : "hint-valid");
/** The attempt bound of the z rows: per kind, this many messages, each over the whole 16-bit κ range. */
const Z_MESSAGES = 16;

const hex = (u) => "0x" + Buffer.from(u).toString("hex");
const unhex = (s) => Uint8Array.from(Buffer.from(s.replace(/^0x/, ""), "hex"));
const cat = (...a) => {
  const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of a) {
    o.set(x, i);
    i += x.length;
  }
  return o;
};
const seed = (...s) =>
  createHash("sha256")
    .update(new TextEncoder().encode(["scaas.pq-edge.v1", ...s].join("|")))
    .digest();

// ------------------------------------------------------------------ FIPS 204 on noble's primitives (this file only)

const coder = (d, f) => crystals.bitsCoder(d, { encode: f, decode: f });
const add = (a, b) => {
  for (let i = 0; i < N; i++) a[i] = mod(a[i] + b[i]);
  return a;
};
const sub = (a, b) => {
  for (let i = 0; i < N; i++) a[i] = mod(a[i] - b[i]);
  return a;
};
const mul = (a, b) => {
  const c = new Int32Array(N);
  for (let i = 0; i < N; i++) c[i] = mod(a[i] * b[i]);
  return c;
};
const normInf = (p) => p.reduce((m, x) => Math.max(m, Math.abs(smod(x))), 0);
const over = (p, B) => normInf(p) >= B;

/** RejNTTPoly(ρ ‖ j ‖ i) (FIPS 204 Algorithm 30) through noble's XOF128 reader. */
function rejNtt(xof) {
  const r = new Int32Array(N);
  for (let j = 0; j < N;) {
    const b = xof();
    for (let i = 0; j < N && i <= b.length - 3; i += 3) {
      const t = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) & 0x7fffff;
      if (t < Q) r[j++] = t;
    }
  }
  return r;
}

function mlKind(name) {
  const { K, L, G1, G2, TAU, ETA, OMEGA, CT } = ML[name];
  const BETA = TAU * ETA;
  const ETAC = coder(ETA === 2 ? 3 : 4, (i) => ETA - i);
  const T0C = coder(13, (i) => (1 << (D - 1)) - i);
  const T1C = coder(10, (i) => i);
  const ZC = coder(G1 === 2 ** 17 ? 18 : 20, (i) => smod(G1 - i));
  const W1C = coder(G2 === G2_88 ? 6 : 4, (i) => i);
  const PK = 32 + K * T1C.bytesLen;
  const SIG = CT + L * ZC.bytesLen + OMEGA + K;
  const HINT_M = Math.floor((Q - 1) / (2 * G2));
  const split = (b, ...lens) => {
    const out = [];
    let o = 0;
    for (const n of lens) {
      out.push(b.subarray(o, o + n));
      o += n;
    }
    return out;
  };
  const vec = (b, c, n) =>
    Array.from({ length: n }, (_, i) => c.decode(b.subarray(i * c.bytesLen, (i + 1) * c.bytesLen)));
  const encVec = (v, c) => cat(...v.map((p) => c.encode(p)));
  const decompose = (r) => {
    const rp = mod(r);
    const r0 = smod(rp, 2 * G2) | 0;
    if (rp - r0 === Q - 1) return { r1: 0, r0: (r0 - 1) | 0 };
    return { r1: Math.floor((rp - r0) / (2 * G2)) | 0, r0 };
  };
  const makeHint = (z, r) => (z <= G2 || z > Q - G2 || (z === Q - G2 && r === 0) ? 0 : 1);
  const useHint = (h, r) => {
    const { r1, r0 } = decompose(r);
    if (h === 1) return r0 > 0 ? mod(r1 + 1, HINT_M) : mod(r1 - 1, HINT_M);
    return r1;
  };
  /** SampleInBall (FIPS 204 Algorithm 29). */
  const ball = (s) => {
    const c = new Int32Array(N);
    const h = shake256.create({}).update(s);
    const buf = new Uint8Array(shake256.blockLen);
    h.xofInto(buf);
    const signs = buf.slice(0, 8);
    for (let i = N - TAU, pos = 8, sp = 0, sb = 0; i < N; i++) {
      let b = i + 1;
      while (b > i) {
        b = buf[pos++];
        if (pos >= shake256.blockLen) {
          h.xofInto(buf);
          pos = 0;
        }
      }
      c[i] = c[b];
      c[b] = 1 - (((signs[sp] >> sb++) & 1) << 1);
      if (sb >= 8) {
        sp++;
        sb = 0;
      }
    }
    return c;
  };
  const expandA = (rho) => {
    const xof = cr.XOF128(rho);
    const A = [];
    for (let i = 0; i < K; i++) A.push(Array.from({ length: L }, (_, j) => rejNtt(xof.get(j, i))));
    xof.clean();
    return A;
  };
  /** The hint vector's encoding (HintBitPack). */
  const hintEnc = (h) => {
    const r = new Uint8Array(OMEGA + K);
    for (let i = 0, k = 0; i < K; i++) {
      for (let j = 0; j < N; j++) if (h[i][j] !== 0) r[k++] = j;
      r[OMEGA + i] = k;
    }
    return r;
  };
  /** HintBitUnpack, each check on its switch (`order`: strictly increasing indices per polynomial; `pad`: zero padding);
   *  the count check (≤ ω, non-decreasing) is always on. */
  const hintDec = (b, sw) => {
    const h = [];
    let k = 0;
    for (let i = 0; i < K; i++) {
      const hi = new Int32Array(N);
      if (b[OMEGA + i] < k || b[OMEGA + i] > OMEGA) return null;
      for (let j = k; j < b[OMEGA + i]; j++) {
        if (sw.order && j > k && b[j] <= b[j - 1]) return null;
        hi[b[j]] = 1;
      }
      k = b[OMEGA + i];
      h.push(hi);
    }
    if (sw.pad) for (let j = k; j < OMEGA; j++) if (b[j] !== 0) return null;
    return h;
  };
  const mprime = (msg) => cat(new Uint8Array(2), msg); // the pure form, empty context: 0x00 ‖ 0x00 ‖ msg

  /** FIPS 204 Sign_internal, deterministic (rnd = 0), on noble's key layout. `want` null: the standard z bound (the
   *  result is noble's `sign`); else `onAttempt(z norm, sig | null)` sees every attempt whose other checks pass or fail
   *  (sig null) and returns true to stop. */
  function sign(sk, msg, want = null, onAttempt = null) {
    const [rho, key, tr, s1b, s2b, t0b] = split(sk, 32, 32, 64, L * ETAC.bytesLen, K * ETAC.bytesLen, K * T0C.bytesLen);
    const s1 = vec(s1b, ETAC, L).map((p) => NTT.encode(p));
    const s2 = vec(s2b, ETAC, K).map((p) => NTT.encode(p));
    const t0 = vec(t0b, T0C, K).map((p) => NTT.encode(p));
    const A = expandA(rho);
    const mu = shake256.create({ dkLen: 64 }).update(tr).update(mprime(msg)).digest();
    const rhoP = shake256.create({ dkLen: 64 }).update(key).update(new Uint8Array(32)).update(mu).digest();
    const x256 = cr.XOF256(rhoP, ZC.bytesLen);
    for (let kappa = 0; kappa + L <= 0x10000;) {
      const y = [];
      for (let i = 0; i < L; i++, kappa++) y.push(ZC.decode(x256.get(kappa & 0xff, kappa >> 8)()));
      const yh = y.map((p) => NTT.encode(p.slice()));
      const w = [];
      for (let i = 0; i < K; i++) {
        const wi = new Int32Array(N);
        for (let j = 0; j < L; j++) add(wi, mul(A[i][j], yh[j]));
        w.push(NTT.decode(wi));
      }
      const w1 = w.map((p) => p.map((x) => decompose(x).r1));
      const cT = shake256.create({ dkLen: CT }).update(mu).update(encVec(w1, W1C)).digest();
      const ch = NTT.encode(ball(cT));
      const z = s1.map((p, i) => add(NTT.decode(mul(p, ch)), y[i]));
      const zn = Math.max(...z.map(normInf));
      if (want === null ? zn >= G1 - BETA : zn !== want) continue;
      let ok = true;
      const h = [];
      let cnt = 0;
      for (let i = 0; i < K && ok; i++) {
        const cs2 = NTT.decode(mul(s2[i], ch));
        const r0 = sub(w[i], cs2).map((x) => decompose(x).r0);
        if (over(r0, G2 - BETA)) ok = false;
        const ct0 = NTT.decode(mul(t0[i], ch));
        if (ok && over(ct0, G2)) ok = false;
        if (!ok) break;
        add(r0, ct0);
        const hi = new Int32Array(N);
        for (let j = 0; j < N; j++) cnt += hi[j] = makeHint(r0[j], w1[i][j]);
        h.push(hi);
      }
      if (ok && cnt > OMEGA) ok = false;
      const sig = ok ? cat(cT, encVec(z, ZC), hintEnc(h)) : null;
      if (want === null) {
        if (ok) {
          x256.clean();
          return sig;
        }
        continue;
      }
      if (onAttempt(kappa / L, sig)) {
        x256.clean();
        return sig;
      }
    }
    x256.clean();
    return null;
  }

  /** FIPS 204 Verify_internal over `pk ‖ sig ‖ msg` (the pure form), each refused class's check on its switch. */
  function verify(pk, sig, msg, sw = { z: true, pad: true, order: true }) {
    if (pk.length !== PK || sig.length !== SIG) return false;
    const [rho, t1b] = split(pk, 32, K * T1C.bytesLen);
    const t1 = vec(t1b, T1C, K);
    const [cT, zb, hb] = split(sig, CT, L * ZC.bytesLen, OMEGA + K);
    const z = vec(zb, ZC, L);
    const h = hintDec(hb, sw);
    if (h === null) return false;
    if (sw.z && z.some((p) => over(p, G1 - BETA))) return false;
    const tr = shake256(pk, { dkLen: 64 });
    const mu = shake256.create({ dkLen: 64 }).update(tr).update(mprime(msg)).digest();
    const c = NTT.encode(ball(cT));
    const zh = z.map((p) => NTT.encode(p.slice()));
    const A = expandA(rho);
    const w1 = [];
    for (let i = 0; i < K; i++) {
      const t = t1[i].slice();
      for (let j = 0; j < N; j++) t[j] <<= D;
      const ct = mul(NTT.encode(t), c);
      const az = new Int32Array(N);
      for (let j = 0; j < L; j++) add(az, mul(A[i][j], zh[j]));
      const wa = NTT.decode(sub(az, ct));
      w1.push(wa.map((x, j) => useHint(h[i][j], x)));
    }
    if (h.reduce((n, p) => n + p.reduce((a, b) => a + b, 0), 0) > OMEGA) return false;
    const c2 = shake256.create({ dkLen: CT }).update(mu).update(encVec(w1, W1C)).digest();
    return Buffer.from(c2).equals(Buffer.from(cT));
  }
  /** Whether the signature's z holds the coefficient `v` (signed): the side of a z row (review F-2). */
  const zHolds = (sig, v) => vec(split(sig, CT, L * ZC.bytesLen)[1], ZC, L).some((p) => p.some((x) => smod(x) === v));
  return { K, L, G1, BETA, OMEGA, PK, SIG, sign, verify, zHolds };
}

// ------------------------------------------------------------------ the rows

const row = (kind, cls, expect, twin, input, extra = {}) => ({
  id: `${kind}-${cls}`,
  kind,
  class: cls,
  expect,
  twin: `${kind}-${twin}`,
  ...extra,
  input: hex(input),
});

function mldsaRows(name, log) {
  const m = mlKind(name);
  const { alg } = ML[name];
  const { publicKey: pk, secretKey: sk } = alg.keygen(seed(name, "key"));
  // the loop with the standard z bound is noble's deterministic sign, byte for byte
  const msg0 = seed(name, "noble");
  const mine = m.sign(sk, msg0);
  const nob = alg.sign(msg0, sk, { extraEntropy: false });
  if (!mine || hex(mine) !== hex(nob)) throw new Error(`${name}: the rebuilt signing loop differs from noble's sign`);
  const rows = [];
  // the z rows: the first attempt per wanted ‖z‖∞ (messages in order, κ in order), every other check passed; the
  // refused values once per side (review F-2: a verifier that bounds one side only, or is off by one on the negative
  // side of the encoding's asymmetric range, passes a row of the other side), the side a coefficient equal to ±‖z‖∞
  const [vb, vo] = [m.G1 - m.BETA, m.G1 - m.BETA + 1];
  const wants = {
    "z-valid": [m.G1 - m.BETA - 1, 0],
    "z-bound-pos": [vb, 1],
    "z-bound-neg": [vb, -1],
    "z-over-pos": [vo, 1],
    "z-over-neg": [vo, -1],
  };
  const found = {};
  let attempts = 0;
  for (let i = 0; i < Z_MESSAGES && Object.keys(found).length < Object.keys(wants).length; i++) {
    const msg = seed(name, "z", String(i));
    for (const [cls, [v, side]] of Object.entries(wants)) {
      if (found[cls]) continue;
      let at = 0x10000 / m.L;
      const hit = (idx, s) => s !== null && (side === 0 || m.zHolds(s, side * v)) && ((at = idx), true);
      const sig = m.sign(sk, msg, v, hit);
      attempts += Math.floor(at);
      if (sig) found[cls] = { msg, sig, v };
    }
  }
  for (const cls of Object.keys(wants))
    if (!found[cls])
      throw new Error(
        `${name}: no ${cls} row (‖z‖∞ = ${wants[cls][0]}) within ${Z_MESSAGES} messages, ${attempts} attempts: to the owner`,
      );
  for (const cls of Object.keys(wants)) {
    const f = found[cls];
    rows.push(row(name, cls, cls === "z-valid" ? 1 : 0, "z-valid", cat(pk, f.sig, f.msg), { zInf: f.v }));
  }
  log.push(`${name}: z rows after ${attempts} attempts`);
  // the hint rows: a signature with padding, a hint in its last polynomial and a polynomial with two hints
  let base = null;
  for (let i = 0; !base; i++) {
    if (i >= 256) throw new Error(`${name}: no signature with padding, a last-row hint and a two-hint row`);
    const msg = seed(name, "hint", String(i));
    const sig = m.sign(sk, msg);
    const y = sig.subarray(sig.length - m.OMEGA - m.K);
    const counts = Array.from(y.subarray(m.OMEGA));
    const used = counts[m.K - 1];
    const two = counts.findIndex((c, r) => c - (r ? counts[r - 1] : 0) >= 2);
    if (used < m.OMEGA && used > counts[m.K - 2] && two >= 0) base = { msg, sig, used, at: two ? counts[two - 1] : 0 };
  }
  const { msg, sig, used, at } = base;
  const y = m.SIG - m.OMEGA - m.K;
  const changed = (f) => {
    const b = Uint8Array.from(sig);
    f(b);
    return b;
  };
  rows.push(row(name, "hint-valid", 1, "hint-valid", cat(pk, sig, msg)));
  const padding = changed((b) => (b[y + m.OMEGA - 1] = 0x01));
  rows.push(row(name, "hint-padding", 0, "hint-valid", cat(pk, padding, msg)));
  const repeat = changed((b) => {
    b[y + used] = b[y + used - 1];
    b[m.SIG - 1] = used + 1;
  });
  rows.push(row(name, "hint-repeat", 0, "hint-valid", cat(pk, repeat, msg)));
  const order = changed((b) => ([b[y + at], b[y + at + 1]] = [b[y + at + 1], b[y + at]]));
  rows.push(row(name, "hint-order", 0, "hint-valid", cat(pk, order, msg)));
  // every row: this verify equals noble's; a 0 row is refused by its class's check alone
  for (const r of rows) {
    const b = unhex(r.input);
    const [p, s, g] = [b.subarray(0, m.PK), b.subarray(m.PK, m.PK + m.SIG), b.subarray(m.PK + m.SIG)];
    if (g.length !== 32 || b.length !== m.PK + m.SIG + 32) throw new Error(`${r.id}: not the kind's lengths`);
    const full = m.verify(p, s, g);
    if (full !== alg.verify(s, g, p)) throw new Error(`${r.id}: this verify and noble's differ`);
    if (full !== (r.expect === 1)) throw new Error(`${r.id}: verify answers ${full}, the row expects ${r.expect}`);
    if (r.expect === 0) {
      const sw = { z: true, pad: true, order: true, [ML_SWITCH[r.class]]: false };
      if (!m.verify(p, s, g, sw))
        throw new Error(`${r.id}: refused with its class's check (${ML_SWITCH[r.class]}) off: a second defect`);
    }
  }
  return rows;
}

function fndsaRows(name, fv) {
  const { pk, sig } = FN[name];
  const len = pk + sig + 32;
  const rows = [];
  for (const cls of FN_CLASSES) {
    const at = fv.wire.filter((r) => r.kind === name && r.class === cls && (r.input.length - 2) / 2 === len);
    if (at.length !== 1)
      throw new Error(`${name}: ${at.length} wire rows of class ${cls} at a 32-byte message, want 1`);
    const twin = FN_TWIN[cls] ?? "m32-valid";
    rows.push(row(name, cls, at[0].expect, twin, unhex(at[0].input), { from: at[0].id }));
  }
  return rows;
}

/** The EIP-8355 cases and the rejected ACVP rows: only the pure form of a 32-byte message (0x0000 ‖ 32 bytes) could be a
 *  row; none is today, and one appearing stops the generator (its class is to be added here). */
function externalCounts() {
  const ext = JSON.parse(readFileSync(new URL("pq_external.json", import.meta.url)));
  const pure = (mp) => typeof mp === "string" && /^(0x)?0000[0-9a-f]{64}$/i.test(mp);
  const out = {};
  for (const [src, cases] of [
    ["eip8355", ext.eip8355.cases],
    ["acvp_mldsa (rejected)", ext.acvp_mldsa.cases.filter((c) => c.valid === false)],
  ]) {
    const rows = cases.filter((c) => pure(c.mprime)).length;
    if (rows) throw new Error(`${src}: ${rows} pure 32-byte case(s): add their class to gen_pq_edge.mjs`);
    out[src] = { cases: cases.length, rows, leftOut: cases.length, absent: true };
  }
  return out;
}

function generate() {
  const log = [];
  const fv = JSON.parse(readFileSync(new URL("../fndsa/verify.json", import.meta.url)));
  const rows = [];
  for (const name of Object.keys(ML)) rows.push(...mldsaRows(name, log));
  for (const name of Object.keys(FN)) rows.push(...fndsaRows(name, fv));
  const out = {
    note:
      "Generated by gen_pq_edge.mjs (spec 2026-12-21-pq-kind-path KP-22), --check; do not edit. Each row is pk || sig || " +
      "32-byte message at its kind's lengths; expect 1 = the 32-byte word 1, expect 0 = anything PqUA.callBool reads " +
      "as false. ML-DSA: z-* rows from the generator's own signing loop (the z rejection alone changed; zInf the row's " +
      "||z||inf), hint-* rows as test_malformed_hints makes them; every 0 row is refused by its class's check alone. " +
      "Left out: a hint count above omega (a verifier without the count check reads the count bytes as indices, the " +
      "masks change and it refuses too, so no row on a real key shows that check missing; test_malformed_mldsa and " +
      "test_malformed_hintCount keep it on the software path); a decreasing hint count, the same check's other half " +
      "(a signature whose last non-empty polynomial holds one hint, at index 0, keeps every mask with its trailing " +
      "counts lowered, so a verifier without the check accepts a second encoding; such a signature is too rare to " +
      "generate, so no row); the degenerate-key tests (A = 0, which no public key gives). external: the EIP-8355 cases and the rejected ACVP rows, none in the pure form of a 32-byte message " +
      "(each source absent). Falcon: verify.json's wire rows at a 32-byte message (from), the m32-* ones its 32-byte " +
      "twins. UNAUDITED.",
    noble: MADE_WITH,
    classes: { mldsa: ML_CLASSES, fndsa: FN_CLASSES },
    external: externalCounts(),
    rows,
  };
  return { text: JSON.stringify(out, null, 1) + "\n", log };
}

/** The file's classes per kind against the generator's lists, both ways. */
function classProblems(file) {
  const bad = [];
  const kinds = [...Object.keys(ML), ...Object.keys(FN)];
  for (const k of kinds) {
    const want = k in ML ? ML_CLASSES : FN_CLASSES;
    const have = file.rows.filter((r) => r.kind === k).map((r) => r.class);
    for (const c of want) if (!have.includes(c)) bad.push(`${k}: class ${c} missing from the file`);
    for (const c of have) if (!want.includes(c)) bad.push(`${k}: class ${c} not the generator's`);
  }
  return bad;
}

const { text, log } = generate();
for (const l of log) console.log(l);
if (process.argv[2] === "--check") {
  const have = readFileSync(OUT, "utf8");
  // the file's classes, and the generator's own: a class it stopped writing is refused before anyone regenerates
  const bad = [...classProblems(JSON.parse(have)), ...classProblems(JSON.parse(text)).map((b) => `generated: ${b}`)];
  if (have !== text) {
    const a = have.split("\n");
    const b = text.split("\n");
    const i = a.findIndex((x, n) => x !== b[n]);
    bad.push(`pq_precompile_edge.json is not the generator's output (line ${i + 1})`);
  }
  if (bad.length) {
    for (const b of bad) console.log(`gen_pq_edge.mjs --check: FAIL ${b}`);
    process.exit(1);
  }
  console.log(`gen_pq_edge.mjs --check: ok (${JSON.parse(have).rows.length} rows)`);
} else if (process.argv[2]) {
  console.log(`gen_pq_edge.mjs: unknown argument ${process.argv[2]} (only --check)`);
  process.exit(1);
} else {
  const bad = classProblems(JSON.parse(text));
  if (bad.length) throw new Error(bad.join("; "));
  writeFileSync(OUT, text);
  console.log("gen_pq_edge.mjs: wrote pq_precompile_edge.json");
}
