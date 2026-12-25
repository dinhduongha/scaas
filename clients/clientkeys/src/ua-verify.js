// UNAUDITED. The UA kind verifiers of accounts.md §1.9, written from the spec (not from the generators' signing code):
// `verify(kind, keyData, msg, sig, pop)` per derived kind (any throw is a refusal), the native EOA rule `nativeOk`, and the
// client's re-check of a portable record (`verifyRegistration`, `verifyKemRecord`, `verifyPqzKeyRecord`; UA8-D24, C14): the
// rules of ua-rs `ua_portable::check_*` on the noble verifiers, the same rows and errors. Not in ua.js, which the signer bundles load:
// nothing here reaches them. The group kinds 0x0110–0x0113 are checked by `ua-group.js` (ARCH-POS-0018), as the registry checks them.
import { p256 } from "@noble/curves/nist.js";
import { secp256k1, schnorr } from "@noble/curves/secp256k1.js";
import { bn254 } from "@noble/curves/bn254.js";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { schnorrVerify as zetherVerify } from "./zether.js";
import { PQ_KINDS, pqMessage } from "./pq.js";
import * as ua from "./ua.js";
import { blsMultiOk } from "./bls-multi.js";
import { groupOk, groupVkLength } from "./ua-group.js";
import { PURPOSE_PQZ_SCOPED_KEY, pqzScopedKeyRecordDigest } from "./pqzopen.js";
import { hex, fromHex, keccak_256, utf8ToBytes, concatBytes, b64url, abiEncode, word } from "./bytes.js";
export const int = (b) => BigInt(hex(b));
export const B = (h) => fromHex(h);
export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const attempt = (f) => {
  try {
    return f();
  } catch {
    return false;
  }
};

// --- ABI reading (offsets as the decoder sees them) ---
export const wordAt = (b, o) => Number(int(b.subarray(o, o + 32)));
export const bytesAt = (b, base, head) => {
  const o = base + wordAt(b, head);
  return b.subarray(o + 32, o + 32 + wordAt(b, o));
};

// --- verifiers (§1.9) ---
export const P256_N = p256.Point.Fn.ORDER;
export const p256Ok = (xy, h, r, s) =>
  int(s) <= P256_N / 2n &&
  p256.verify(concatBytes(r, s), h, concatBytes(Uint8Array.of(4), xy), { prehash: false, lowS: true });

/** SmartKeyAccount._clientDataOk without the origin comparison. */
export function clientDataOk(cd, challenge) {
  const prefix = `{"type":"webauthn.get","challenge":"${b64url(challenge)}","origin":"`;
  const s = new TextDecoder().decode(cd);
  const n = s.length;
  if (n < prefix.length + 2 || !s.startsWith(prefix)) return false;
  const end = s.indexOf('"', prefix.length);
  if (end < 0 || end + 1 >= n) return false;
  if (s[end + 1] === "}") return end + 2 === n;
  const cross = ',"crossOrigin":false';
  const after = end + 1 + cross.length;
  if (after >= n || s.slice(end + 1, after) !== cross) return false;
  // C1-2 (WebAuthnClientData.sol): after `,"crossOrigin":false,` the object must still close (T21 L05)
  return s[after] === "}" ? after + 1 === n : s[after] === "," && s[n - 1] === "}";
}
/** `[authenticatorData, clientDataJSON]` only if `blob` is their canonical `abi.encode(authenticatorData, clientDataJSON,
 *  r, s)` (owner 2026-10-30, CTR-UA-0033 C; WebAuthnP256Verifier._fields): heads 0x80 and 0xa0 + pad32(len a), each field
 *  its length word ‖ data ‖ zero padding, no trailing bytes; else null. */
export function webauthnFields(blob) {
  const n = blob.length;
  const pad = (x) => Math.ceil(x / 32) * 32;
  if (n < 0xc0) return null;
  const la = wordAt(blob, 0x80);
  if (la > n) return null;
  const oc = 0xa0 + pad(la);
  if (oc + 32 > n) return null;
  const lc = wordAt(blob, oc);
  if (lc > n || n !== oc + 32 + pad(lc) || wordAt(blob, 0) !== 0x80 || wordAt(blob, 32) !== oc) return null;
  const zero = (from, to) => blob.subarray(from, to).every((x) => x === 0);
  if (!zero(0xa0 + la, oc) || !zero(oc + 32 + lc, n)) return null;
  return [blob.subarray(0xa0, 0xa0 + la), blob.subarray(oc + 32, oc + 32 + lc)];
}
export function webauthnOk(kd, msg, blob) {
  const f = webauthnFields(blob); // checked first
  if (!f) return false;
  const [authData, cd] = f;
  if (authData.length < 37 || !eq(authData.subarray(0, 32), kd.subarray(64, 96)) || (authData[32] & 0x05) !== 0x05)
    return false;
  if (!clientDataOk(cd, msg)) return false;
  return p256Ok(
    kd.subarray(0, 64),
    sha256(concatBytes(authData, sha256(cd))),
    blob.subarray(64, 96),
    blob.subarray(96, 128),
  );
}

export const hashToScalar = (seed, r) =>
  ((int(keccak_256(concatBytes(seed, Uint8Array.of(2)))) << 256n) +
    int(keccak_256(concatBytes(seed, Uint8Array.of(3))))) %
  r;
export const bnG1 = (b) => {
  const x = int(b.subarray(0, 32));
  const y = int(b.subarray(32, 64));
  if (x === 0n && y === 0n) throw new Error("identity");
  const P = bn254.G1.Point.fromAffine({ x, y });
  P.assertValidity();
  return P;
};
export const blsFp = (b) => {
  if (!b.subarray(0, 16).every((v) => v === 0)) throw new Error("padding");
  return int(b.subarray(16, 64));
};
export const blsG1 = (b) => {
  const x = blsFp(b.subarray(0, 64));
  const y = blsFp(b.subarray(64, 128));
  if (x === 0n && y === 0n) throw new Error("identity");
  const P = bls12_381.G1.Point.fromAffine({ x, y });
  P.assertValidity();
  return P; // assertValidity includes the subgroup
};
export const schnorrOk = (G, r, size, dec) => (kd, msg, sig) => {
  if (sig.length !== size + 32) return false;
  const Rb = sig.subarray(0, size);
  const z = int(sig.subarray(size));
  const R = dec(Rb);
  const Y = dec(kd);
  const e = hashToScalar(keccak_256(concatBytes(utf8ToBytes("scaas.ua.schnorr.v1"), Rb, kd, msg)), r);
  if (z >= r || e === 0n) return false;
  return G.BASE.multiplyUnsafe(z).equals(R.add(Y.multiply(e)));
};

export function mapToG1Bn254(prefix) {
  const { Fp } = bn254.fields;
  for (let ctr = 0; ; ctr++) {
    const c = new Uint8Array(4);
    new DataView(c.buffer).setUint32(0, ctr);
    const x = int(keccak_256(concatBytes(prefix, c))) % Fp.ORDER;
    const rhs = Fp.add(Fp.mul(Fp.sqr(x), x), 3n);
    let y = Fp.pow(rhs, (Fp.ORDER + 1n) / 4n);
    if (Fp.eql(Fp.sqr(y), rhs)) return bn254.G1.Point.fromAffine({ x, y: y & 1n ? Fp.ORDER - y : y });
  }
}
export const pairingEq = (curve, a, b, c, d) => curve.fields.Fp12.eql(curve.pairing(a, b), curve.pairing(c, d));
export function blsBn254Ok(kd, msg, sig, pop) {
  if (sig.length !== 64) return false;
  const S = bnG1(sig);
  const w = [0, 1, 2, 3].map((i) => int(kd.subarray(32 * i, 32 * i + 32)));
  const pk = bn254.G2.Point.fromAffine({ x: { c0: w[1], c1: w[0] }, y: { c0: w[3], c1: w[2] } });
  const H = mapToG1Bn254(
    concatBytes(utf8ToBytes(pop ? "SCAAS-UA-BLS-BN254-POP-V1" : "SCAAS-UA-BLS-BN254-SIG-V1"), msg),
  );
  return pairingEq(bn254, S, bn254.G2.Point.BASE, H, pk);
}
export function bls12381Ok(kd, msg, sig, pop) {
  if (sig.length !== 128) return false;
  const S = blsG1(sig);
  const w = [0, 1, 2, 3].map((i) => blsFp(kd.subarray(64 * i, 64 * i + 64)));
  const pk = bls12_381.G2.Point.fromAffine({ x: { c0: w[0], c1: w[1] }, y: { c0: w[2], c1: w[3] } });
  const H = bls12_381.G1.hashToCurve(msg, {
    DST: `SCAAS-UA-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_${pop ? "POP" : "SIG"}_`,
  });
  return pairingEq(bls12_381, S, bls12_381.G2.Point.BASE, H, pk);
}
// ed25519 (§1.9 "RFC 8032 strict"): noble zip215:false refuses non-canonical A / R, S ≥ L and small-order A and checks the
// cofactored equation; verify_strict also refuses small-order R and checks [S]B == R + [k]A without the cofactor.
export const ED_L = ed25519.Point.Fn.ORDER;
export const leInt = (b) => int(Uint8Array.from(b).reverse());
export const edNoble = (pk, msg, sig) => attempt(() => ed25519.verify(sig, msg, pk, { zip215: false }));
export function ed25519Ok(pk, msg, sig) {
  if (sig.length !== 64 || !edNoble(pk, msg, sig)) return false;
  const R = ed25519.Point.fromBytes(sig.subarray(0, 32));
  if (R.isSmallOrder()) return false;
  const k = leInt(sha512(concatBytes(sig.subarray(0, 32), pk, msg))) % ED_L;
  return ed25519.Point.BASE.multiplyUnsafe(leInt(sig.subarray(32))).equals(
    R.add(ed25519.Point.fromBytes(pk).multiplyUnsafe(k)),
  );
}
export const VERIFY = {
  0x0100: webauthnOk,
  0x0102: ed25519Ok,
  0x0101: (kd, msg, sig) => sig.length === 64 && p256Ok(kd, sha256(msg), sig.subarray(0, 32), sig.subarray(32)),
  0x0103: (kd, msg, sig) => sig.length === 64 && schnorr.verify(sig, msg, kd),
  0x0104: schnorrOk(bn254.G1.Point, bn254.fields.Fr.ORDER, 64, bnG1),
  0x0105: schnorrOk(bls12_381.G1.Point, bls12_381.fields.Fr.ORDER, 128, blsG1),
  0x0106: bls12381Ok,
  0x0107: blsBn254Ok,
  // UA-6: the Zether UA's Schnorr (tag SCAAS-ZETHER-SCHNORR-V1), verified by clientkeys' own zether.js (the prover's twin)
  0x0141: (kd, msg, sig) => zetherVerify("bls12381", kd, msg, sig),
  // secp256k1 (ECDSA): r‖s‖v over ua_msg recovering address(keccak256(x ‖ y)), as the native EOA rule
  0x0108: (kd, msg, sig) => kd.length === 64 && nativeOk(hex(keccak_256(kd).subarray(12)), msg, hex(sig)),
  // bls12381-multi (spec 2026-11-19): key data d; `pop` the registration PoP, else `minimal` picks verifyMinimal over verify
  0x0121: (kd, msg, sig, pop, minimal) => blsMultiOk(kd, msg, sig, minimal, pop),
  // the group kinds (ua-group.js): `pop` the record's own check on its key data (`verifyPop`), else the stored vk (`verify`)
  ...Object.fromEntries(
    [0x0110, 0x0111, 0x0112, 0x0113].map((k) => [k, (kd, msg, sig, pop) => groupOk(k, kd, msg, sig, pop)]),
  ),
};
/** `verify` / `verifyPop` (pop only matters for the BLS kinds); `minimal` (0x0121 only): the stored paths' verifyMinimal (spec
 *  2026-11-19-bls12381-multi §5.3). Any throw is a refusal. */
export const verify = (kind, kd, msg, sig, pop = false, minimal = false) =>
  attempt(() => VERIFY[kind](B(kd), B(msg), B(sig), pop, minimal) === true);

export const SECP_N = secp256k1.Point.Fn.ORDER;
/** Native EOA: low-s ECDSA r‖s‖v over UAAuth(ua, purpose, digest) under the registry domain. */
export function nativeOk(address, h, sig) {
  return attempt(() => {
    const s = B(sig);
    if (s.length !== 65 || (s[64] !== 27 && s[64] !== 28) || int(s.subarray(32, 64)) > SECP_N / 2n) return false;
    const pub = secp256k1.recoverPublicKey(concatBytes(Uint8Array.of(s[64] - 27), s.subarray(0, 64)), h, {
      prehash: false,
    });
    return eq(keccak_256(secp256k1.Point.fromBytes(pub).toBytes(false).subarray(1)).subarray(12), B(address));
  });
}

const pad32 = (n) => Math.ceil(n / 32) * 32;
const field = (v) => concatBytes(word(v.length), v, new Uint8Array(pad32(v.length) - v.length));
/** The ABI tail of a dynamic array: its length, the offsets, the items. */
function list(items) {
  const offsets = [];
  let o = 32 * items.length;
  for (const t of items) {
    offsets.push(word(o));
    o += t.length;
  }
  return concatBytes(word(items.length), ...offsets, ...items);
}
const innerSig = ({ index, sig }) => concatBytes(word(index), word(64), field(toBytes(sig)));
const memberSig = ({ index, members = [], sig }) => {
  const inner = list(members.map(innerSig));
  return concatBytes(word(index), word(96), word(96 + inner.length), inner, field(toBytes(sig)));
};
/** `abi.encode(MemberSig[])`, MemberSig = (uint16 index, InnerSig[] members, bytes sig), InnerSig = (uint16 index, bytes sig); empty for no
 *  slots, as the registries. `members` sits where the always-empty `keyData` sat, so a flat slot's bytes did not change. */
export function encodeMemberSigs(slots) {
  return slots.length === 0 ? new Uint8Array(0) : concatBytes(word(32), list(slots.map(memberSig)));
}
const toBytes = (v) => (v instanceof Uint8Array ? v : fromHex(v));
/** `abi.encode(InnerSig[])`: what `UAMemberSig` carries for an `msig` slot. */
export const encodeInnerSigs = (members) => concatBytes(word(32), list(members.map(innerSig)));
/** The `MemberSig` a copy sends to `acceptMembership` from the bytes of its `UAMemberSig` alone, which hash to `memberSigHashOf(ua, index)` (CTR-UA-0037, owner 2026-11-03): an `msig` slot's
 *  stored bytes are `abi.encode(InnerSig[])`, canonical, at most 16; a signing slot's its `sig`. */
export function replayedMemberSig(keyData, index, stored) {
  const m = ua.msigStructure(keyData).members[index] ?? refuse("UAUnauthorized", `slot ${index}`);
  if (m.kind !== 0x0120) return { index, members: [], sig: toBytes(stored) };
  // CTR-UA-0074: the list followed by the member's version tag, which comes back as `sig` (ua-rs `replayed_member_sig`)
  const [b, tag] = splitStoredTag(stored);
  if (tagVersion(tag) === null) refuse("UAUnauthorized", `slot ${index}`);
  const members = attempt(() => {
    // truncated bytes throw in the reads: a refusal like any other
    const n = b.length < 64 || wordAt(b, 0) !== 32 ? 17 : wordAt(b, 32);
    return (
      n <= 16 &&
      Array.from({ length: n }, (_, j) => {
        const u = 64 + wordAt(b, 64 + 32 * j);
        return { index: wordAt(b, u), sig: bytesAt(b, u, u + 32) };
      })
    );
  });
  return members && eq(encodeInnerSigs(members), b)
    ? { index, members, sig: tag }
    : refuse("UAUnauthorized", `slot ${index}`);
}
/** `abi.decode(blob, (MemberSig[]))`, canonical only (re-encoded and compared), at most 16 slots at each level; else null, no slots too. */
export const decodeMemberSigs = (blob) =>
  attempt(() => {
    const b = toBytes(blob);
    const n = wordAt(b, 32);
    if (wordAt(b, 0) !== 32 || n > 16) return null;
    const out = Array.from({ length: n }, (_, i) => {
      const t = 64 + wordAt(b, 64 + 32 * i);
      const l = t + wordAt(b, t + 32);
      const m = wordAt(b, l);
      if (m > 16) throw new Error("slots");
      const members = Array.from({ length: m }, (_, j) => {
        const u = l + 32 + wordAt(b, l + 32 + 32 * j);
        return { index: wordAt(b, u), sig: bytesAt(b, u, u + 32) };
      });
      return { index: wordAt(b, t), members, sig: bytesAt(b, t, t + 64) };
    });
    return out.every((s) => s.index <= 0xffff && s.members.every((x) => x.index <= 0xffff)) &&
      eq(encodeMemberSigs(out), b)
      ? out
      : null;
  }) || null;

const pqName = (kind) => Object.keys(PQ_KINDS).find((n) => PQ_KINDS[n].kind === kind);
/** A derived kind's signature over a 32-byte ua_msg: `VERIFY` (`pop` = the BLS PoP domain) or noble (PQ); any throw is a refusal. */
export function kindVerify(kind, keyData, msg, sig, pop, minimal = false) {
  const n = pqName(kind);
  if (!n) return verify(kind, hex(toBytes(keyData)), hex(toBytes(msg)), hex(toBytes(sig)), pop, minimal);
  const m = toBytes(msg);
  return attempt(
    () => PQ_KINDS[n].alg.verify(toBytes(sig), PQ_KINDS[n].pq ? pqMessage(n, m) : m, toBytes(keyData)) === true,
  );
}

const refuse = (code, reason) => {
  throw new ua.UAError(code, reason);
};
/** Each derived member's key by its id, in member order (native members: null), an `msig` member's its first structure (the one it
 *  signs by is its slot tag's version, `tagged`). `members(id)` → `{ kind, keyData }` is never trusted: the answer must be a canonical
 *  key that hashes to `id` under its stated kind, and an `msig` member holds no `msig` (two levels only, as the registry refused it). */
export const memberKeys = (d, members) =>
  ua.msigStructure(d).members.map((m) => {
    if (ua.isNativeKind(m.kind)) return null;
    const r = members(m.id);
    const ok =
      r?.kind === m.kind &&
      attempt(() => hex(ua.deriveUA(r.kind, r.keyData)) === m.id) &&
      (m.kind !== 0x0120 || ua.msigStructure(r.keyData).members.every((x) => x.kind !== 0x0120));
    return ok ? r.keyData : refuse("UAMemberUnknown", m.id);
  });
/** CTR-UA-0074 step 2 (ua-rs `tag_version`): the version a tag names: empty → 0n, exactly 8 bytes → that big-endian `uint64`, ≥ 1; any
 *  other length or 8 zero bytes: null (a lying read). */
export const tagVersion = (tag) => {
  const b = toBytes(tag ?? "0x");
  if (b.length === 0) return 0n;
  const v = b.length === 8 ? BigInt(hex(b)) : 0n;
  return v === 0n ? null : v;
};
/** A stored portable `msig` signature as `[body, tag]` (ua-rs `split_stored_tag`): the tag the trailing 8 bytes when the length is ≡ 8
 *  mod 32, else empty (version 0). */
export const splitStoredTag = (stored) => {
  const b = toBytes(stored);
  return b.length % 32 === 8 ? [b.subarray(0, b.length - 8), b.subarray(b.length - 8)] : [b, new Uint8Array(0)];
};
const ALL = (1n << 256n) - 1n;
/** CTR-UA-0074 (ua-rs `MsigAt`, `Cx::at`): an `msig` record answers `{ kind, keyData, versions }`: `keyData` the first structure
 *  (`registrationOf`; the id is its hash, checked here), `versions` `[{ version, msig, enabled }]` what the reader holds of `msigAt(id,
 *  version)` for versions ≥ 1 (the CTR-UA-0009 bytes, every slot, and the `enabled` word); the highest one is the current structure
 *  (`msigOf`, `msigStateOf`); none: never updated. `{ d, en, version }` of version `v` (null: the current one): version 0 is the first
 *  structure, every slot (the id commits to it, an answer for it is never read); a version ≥ 1 the reader does not hold, or threshold
 *  0: null. */
export function msigAt(r, v) {
  // version 0 is the first structure whatever is answered for it: the id commits to it (`uaOf(0x0120, s) == ua`), nothing is read
  const vs = (r.versions ?? []).filter((x) => BigInt(x.version) > 0n);
  const pick = (x) => ({ d: toBytes(x.msig), en: BigInt(x.enabled), version: BigInt(x.version) });
  if (v === null && vs.length) return pick(vs.reduce((a, x) => (BigInt(x.version) > BigInt(a.version) ? x : a)));
  if (v === null || v === 0n) return { d: toBytes(r.keyData), en: ALL, version: 0n };
  const x = vs.find((y) => BigInt(y.version) === v);
  return x && attempt(() => ua.msigStructure(x.msig).threshold !== 0) ? pick(x) : null;
}
/** `{ d, en }` of the `msig` `id` at the version the tag `tag` names (the reader rule, steps 2, 3 and 5; never another version), or
 *  null (refused). */
const tagged = (members, id, tag) => {
  const v = tagVersion(tag);
  const r = members(typeof id === "string" ? id : hex(toBytes(id)));
  return v === null || !r || r.kind !== 0x0120 ? null : msigAt(r, v);
};
/** The enabled slots only of `{ d, en }`, what eligibility and the bounds count (a disabled slot signs nothing). */
const enabledOnly = ({ d, en }) => {
  const s = ua.msigStructure(d);
  return ua.encodeMsig(
    s.threshold,
    s.members.filter((_, i) => ((en >> BigInt(i)) & 1n) === 1n),
  );
};
const isOn = (en, index) => index < 256 && ((en >> BigInt(index)) & 1n) === 1n;
/** An `msig` member's key data for eligibility: its enabled slots now (its current structure; a member that does not sign names no
 *  version). */
const innerOf = (members) => (id) => {
  const r = members(id);
  return r && (r.kind === 0x0120 ? enabledOnly(msigAt(r, null)) : r.keyData);
};
/** The accepted bits a verdict reads (CTR-UA-0037), `accepted(id, index)` → `msigStateOf(id).accepted` bit `index` of the target registry
 *  (permanent; each check masks it by the `enabled` word of the version it reads, CTR-UA-0074 step 4). `slot`: a bit the
 *  registry always reads (an inner `msig`'s, a pop exempting only its own record's; every bit of `requireAuthorized`); with no `accepted` it is
 *  marked unchecked, and `verdict` turns a pass into `UANotVerifiable`, never an acceptance. `record`: a record's own bits outside its pop
 *  (`setKemKey`, `setPqzKey`), read when `accepted` comes, else the chain's state as before nesting. */
const acceptance = (accepted) => {
  const a = { unchecked: false };
  a.slot = (id, index) => (accepted ? accepted(id, index) === true : (a.unchecked = true));
  a.record = (id, index) => !accepted || accepted(id, index) === true;
  return a;
};
const verdict = (ok, a, code, reason) => {
  if (!ok) refuse(code, reason);
  if (a.unchecked) refuse("UANotVerifiable", "an inner slot's acceptance: no accepted(id, index)");
};
/** ua-rs `signature_ok` (EVM `_sigOk` + `_msig(portable = true)`) over `uaMessage(kind, purpose, digest)`; throws for a part
 *  nothing here can check. An `msig`: no slots unless PQ-eligible (U8S-D2), then the canonical minimal `MemberSig[]` (U8S-D1, both
 *  levels), each slot accepted (`a.record`, outside the pop), enabled in `en` (the `enabled` word of `d`'s version) and by `slotOk`. */
function signatureOk(kind, d, id, purpose, digest, sig, members, a, eligible = d, en = ALL) {
  const message = ua.uaMessage(kind, purpose, digest);
  if (ua.hasSurplusForm(kind)) {
    // spec 2026-11-19-bls12381-multi §5.3: `pop` v2 → verifyPop(d), every other purpose → verifyMinimal
    const pop = eq(toBytes(purpose), toBytes(ua.POP_V2_TAG));
    return kindVerify(kind, d, message, sig, pop, !pop);
  }
  if (kind !== 0x0120) return kindVerify(kind, d, message, sig, true);
  const keys = memberKeys(d, members);
  if (!ua.msigPqzEligible(eligible, innerOf(members))) return toBytes(sig).length === 0;
  const slots = decodeMemberSigs(sig);
  if (
    !slots ||
    !ua.msigSlotsMinimal(
      d,
      slots.map((s) => s.index),
    )
  )
    return false;
  const all = ua.msigStructure(d).members;
  const md = ua.memberDigest(id, message);
  const pop = eq(toBytes(purpose), toBytes(ua.POP_V2_TAG));
  return slots.every(
    (s) =>
      (pop || a.record(hex(toBytes(id)), s.index)) &&
      isOn(en, s.index) &&
      slotOk(all[s.index], keys[s.index], digest, md, s, members, a),
  );
}
/** One member's slot: a derived member under `member` over `md`, an `evm-eoa` member over `digest` itself, no list on either; an `msig`
 *  member by its own list over its structure at the version its `sig` names (CTR-UA-0074, step 5), minimal, each leaf one level down an
 *  accepted and enabled slot of it (`a.slot`) over `innerDigest(id, md)`, `digest` the same; throws for a native member nothing here can
 *  check. */
function slotOk(m, key, digest, md, s, members, a) {
  const list = s.members ?? [];
  if (m.kind === 0x0120) {
    const t = tagged(members, m.id, s.sig);
    if (
      !t ||
      !ua.msigSlotsMinimal(
        t.d,
        list.map((x) => x.index),
      )
    )
      return false;
    const leaves = ua.msigStructure(t.d).members;
    const keys = memberKeys(t.d, members);
    const inner = ua.innerDigest(fromHex(m.id), md);
    return list.every(
      (x) =>
        a.slot(m.id, x.index) &&
        isOn(t.en, x.index) &&
        slotOk(leaves[x.index], keys[x.index], digest, inner, x, members, a),
    );
  }
  return list.length === 0 && leafOk(m, key, md, s.sig, digest, true);
}
/** A leaf: `evm-eoa` by ECDSA over `native`, a derived member under `member` over `md`; throws for a native member nothing here can
 *  check. `minimal`: a stored path (`slotOk`), where a surplus-form member (0x0121) takes its minimal form; `authOk` passes false. */
function leafOk(m, key, md, sig, native, minimal) {
  if (m.kind === 0x0001) return nativeOk(`0x${m.id.slice(26)}`, native, hex(sig));
  if (ua.isNativeKind(m.kind)) refuse("UANotVerifiable", `member ${m.id}`);
  // a group kind signs against its stored vk, the key data's head (ua-rs `leaf_ok`, the registry's `keyPtr`)
  if (groupVkLength(m.kind)) key = toBytes(key).subarray(0, groupVkLength(m.kind));
  return kindVerify(m.kind, key, ua.uaMessage(m.kind, ua.purposeTag("member"), md), sig, false, minimal);
}
/** A registration row `{ kind, keyData, attrs, pop, pqzPop }` as `register` checks it, on bytes and the accepted bits (ua-rs `check_registration`):
 *  the id from canonical key data, the attributes, the `pop`; the PQZ proof is not checked. Throws `UAError`; returns nothing.
 *  `attrs`: `{ pqzKey, pqzPopHash, kemPk }` or the typed `{ pqzKey, pqzPopHash, kem, kemPkHash }` (the hash commit). `accepted(id, index)`:
 *  the target registry's `msigStateOf(id).accepted` bit `index` (`acceptance`); the pop accepts its own record's slots, never an inner `msig`'s, so without it a pop with an inner
 *  list is `UANotVerifiable`. The same `accepted` in every verifier below. */
export function verifyRegistration({ kind, keyData, attrs, pop, pqzPop }, members, accepted) {
  const id = ua.deriveUA(kind, keyData);
  const digest = ua.registrationAttrsDigest(kind, { ua: id, keyData, attrs, pqzPop, inner: innerOf(members) });
  const a = acceptance(accepted);
  verdict(signatureOk(kind, keyData, id, ua.POP_V2_TAG, digest, pop, members, a), a, "UAPoP");
}
/** The record of `row.ua`, read through `members`: the row itself names no key data. An `msig` at the version `tag` names
 *  (CTR-UA-0074; `undefined`: the current one, for an acceptance): `keyData` that structure, `eligible` its enabled slots, `en` its
 *  `enabled` word; a tag that names nothing the reader holds: refused. */
function recordOf(row, members, tag) {
  const r = members(row.ua);
  if (!r || hex(ua.deriveUA(r.kind, r.keyData)) !== row.ua) refuse("UAUnauthorized", row.ua);
  if (r.kind !== 0x0120) return { kind: r.kind, keyData: r.keyData };
  const t = tag === undefined ? msigAt(r, null) : tagged(members, row.ua, tag);
  if (!t) refuse("UAUnauthorized", row.ua);
  return { kind: r.kind, keyData: t.d, eligible: enabledOnly(t), en: t.en };
}
/** A registry record's stored signature of `row.ua` (`pqzKeySigOf`, the scoped key's): an `msig`'s `MemberSig[]` and its trailing tag
 *  (CTR-UA-0074, ua-rs `stored_of`), a single key's bytes whole. */
function storedOf(row, members) {
  const r = members(row.ua);
  if (r?.kind !== 0x0120) return { ...recordOf(row, members, "0x"), raw: row.sig };
  const [raw, tag] = splitStoredTag(row.sig);
  return { ...recordOf(row, members, tag), raw };
}
/** A portable record's signature `{ ua, purpose, digest, sig }` as `requirePortable` judges it (ua-rs `check_portable_current`): a single
 *  key by its `signature`, an `msig` by its `members` (abi.encode(MemberSig[])), minimal, each slot accepted; the other field empty.
 *  `sig`: a hex string (a single key's signature) or `{ signature, members }` (the kept `UASig` without key data). Throws `UAError`. */
export function verifyPortable(row, members, accepted) {
  const s = typeof row.sig === "string" ? { signature: row.sig, members: "0x" } : row.sig;
  // CTR-UA-0074: an `msig`'s `signature` is its version tag (the reader rule)
  const isMsig = members(row.ua)?.kind === 0x0120;
  const { kind, keyData, eligible, en } = recordOf(row, members, isMsig ? s.signature : "0x");
  const raw = kind === 0x0120 ? s.members : s.signature;
  if ((kind !== 0x0120 && toBytes(s.members).length !== 0) || eq(toBytes(row.purpose), toBytes(ua.POP_V2_TAG)))
    refuse("UAUnauthorized", row.ua);
  const a = acceptance(accepted);
  verdict(
    signatureOk(kind, keyData, B(row.ua), row.purpose, row.digest, raw, members, a, eligible, en),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** CTR-UA-0074 step 6 (ua-rs `named_versions`): every `[msig, version]` a portable record's signature `sig` of `id` names: the signer's own
 *  tag (`signature`) and each signing `msig` member slot's (`sig`, the slot read in the signer's structure at that version), `version` a
 *  `BigInt`; none for a single key. Throws `UAUnauthorized` for a tag or a slot that names nothing the reader holds (a record a check
 *  refuses). What a reader holds along a chain of records: no version below one seen before. */
export function namedVersions(id, sig, members) {
  const r = members(id);
  if (r?.kind !== 0x0120) return [];
  const s = typeof sig === "string" ? { signature: sig, members: "0x" } : sig;
  const v = tagVersion(s.signature);
  const t = tagged(members, id, s.signature);
  if (v === null || !t) refuse("UAUnauthorized", id);
  const all = ua.msigStructure(t.d).members;
  const out = [[id, v]];
  for (const m of decodeMemberSigs(s.members) ?? refuse("UAUnauthorized", id)) {
    const x = all[m.index] ?? refuse("UAUnauthorized", id);
    if (x.kind !== 0x0120) continue;
    const w = tagVersion(m.sig);
    if (w === null) refuse("UAUnauthorized", id);
    out.push([hex(toBytes(x.id)), w]);
  }
  return out;
}
/** An acceptance `{ ua, index, sig, members }` as `acceptMembership` checks it, without its state (ua-rs `check_membership`, CTR-UA-0037): what
 *  a client runs on the bytes of a slot a relayer attested (Soroban `membership_sig_of`, CTR-UA-0034 rule 4). `members`: an `msig` member's list. */
export function verifyMembership(row, members, accepted) {
  const { kind, keyData } = recordOf(row, members, undefined);
  const m = kind === 0x0120 ? ua.msigStructure(keyData).members[row.index] : undefined;
  if (!m) refuse("UAUnauthorized", row.ua);
  const keys = memberKeys(keyData, members);
  const { digest, memberDigest } = ua.membershipMessage({ ua: B(row.ua), member: B(m.id) });
  const a = acceptance(accepted);
  verdict(
    slotOk(
      m,
      keys[row.index],
      digest,
      memberDigest,
      { index: row.index, sig: B(row.sig), members: row.members },
      members,
      a,
    ),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** A KEM record row `{ ua, version, kemPk, sig }` as `setKemKey` (version ≥ 1) checks it (ua-rs `check_kem_record`). */
export function verifyKemRecord(row, members, accepted) {
  // an `msig` holds no KEM key (refused below), so its signature never carries a tag
  const { kind, keyData, eligible } = recordOf(row, members, "0x");
  if (!ua.isKemHolder(kind)) refuse("UAKemHolder", row.ua);
  const digest = ua.kemRecordDigest(row);
  const a = acceptance(accepted);
  verdict(
    signatureOk(kind, keyData, B(row.ua), ua.KEM_TAG, digest, row.sig, members, a, eligible),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** A PQZ key record row `{ ua, pqzKey, pqzPopHash, sig }` as `setPqzKey` checks it, without its state (ua-rs
 *  `check_pqz_key_record`: a key already set is the chain's `UAPqzKeySet`). `sig` as `pqzKeySigOf` keeps it: an `msig`'s `MemberSig[]`
 *  followed by its version tag (CTR-UA-0074), judged at that version. */
export function verifyPqzKeyRecord(row, members, accepted) {
  const { kind, keyData, eligible, en, raw } = storedOf(row, members);
  const { recordDigest } = ua.pqzKeyRecordMessage(kind, {
    ua: row.ua,
    keyData: eligible ?? keyData,
    pqzKey: row.pqzKey,
    pqzPopHash: row.pqzPopHash,
    inner: innerOf(members),
  });
  const a = acceptance(accepted);
  verdict(
    signatureOk(kind, keyData, B(row.ua), ua.PQZ_KEY_TAG, recordDigest, raw, members, a, eligible, en),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** A PQZ key version row `{ ua, version, pqzKey, pqzPopHash, sig }` (group 3g, v >= 1) as `setPqzKey` checks it, without its state:
 *  the sequence (`UAPqzKeyVersion`) and the per-UA marker (`UAKeyInUse`) are the chain's. */
export function verifyPqzKeyVersionRecord(row, members, accepted) {
  const { kind, keyData, eligible, en, raw } = storedOf(row, members);
  const { recordDigest } = ua.pqzKeyVersionRecordOf(kind, {
    ua: row.ua,
    keyData: eligible ?? keyData,
    version: row.version,
    pqzKey: row.pqzKey,
    pqzPopHash: row.pqzPopHash,
    inner: innerOf(members),
  });
  const a = acceptance(accepted);
  verdict(
    signatureOk(kind, keyData, B(row.ua), ua.PQZ_KEY_TAG, recordDigest, raw, members, a, eligible, en),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** A scoped PQZ key record row `{ ua, scope, chainUid, version, pqzKey, pqzPopHash, openKem, validUntilBlock, sig }` as `setPqzScopedKey`
 *  (K3-0003, CTR-UA-0043) checks it, without its state (ua-rs `check_pqz_scoped_key_record_current`: the expiry against the block, the
 *  sequence, `pqzKeyUsed` and the scope's `pqzOpening` are the chain's): a holder, no `msig` at scope 0 (ruling 9), the proof hash, the
 *  opening key's public check (CTR-UA-0079), `sig` over `pqzScopedKeyRecordDigest`. `scope` the token (zero: class 2, else 3), `openKem` the opening `kemPk` (`0x`:
 *  none). An updated `msig` is judged by the version its stored signature's tag names (CTR-UA-0074, `members` answering `versions`). */
export function verifyPqzScopedKeyRecord(row, members, accepted) {
  const { kind, keyData, eligible, en, raw } = storedOf(row, members);
  const shared = toBytes(row.scope).every((b) => b === 0);
  if (!ua.isKeyHolder(kind, eligible ?? keyData, innerOf(members)) || (shared && kind === 0x0120))
    refuse("UAPqzHolder", row.ua);
  const pqzKeyHash = ua.pqzKeyHashOf(row.pqzKey);
  const popHash = toBytes(row.pqzPopHash);
  if (popHash.every((b) => b === 0) || hex(popHash) === hex(keccak_256(new Uint8Array(0))))
    refuse("UAPqzPopHash", row.ua);
  const kemPk = toBytes(row.openKem ?? "0x");
  ua.kemKeyOf(kemPk); // CTR-UA-0079: `UAKemScheme`, `UAKemKeyLength`, `UAKemCheck`; no key passes
  const recordDigest = pqzScopedKeyRecordDigest({
    ua: row.ua,
    keyClass: shared ? 2 : 3,
    chainUid: row.chainUid,
    token: row.scope,
    version: BigInt(row.version),
    pqzKeyHash,
    pqzPopHash: popHash,
    openKemHash: kemPk.length ? keccak_256(kemPk) : new Uint8Array(32),
    validUntilBlock: BigInt(row.validUntilBlock),
  });
  const a = acceptance(accepted);
  verdict(
    signatureOk(kind, keyData, B(row.ua), PURPOSE_PQZ_SCOPED_KEY, recordDigest, raw, members, a, eligible, en),
    a,
    "UAUnauthorized",
    row.ua,
  );
}
/** An `msig` row `{ ua, purposeTag, digest, signature, sig }` (`sig` = `abi.encode(MemberSig[])`, `signature` the tag, CTR-UA-0074) as
 *  `requireAuthorized(ua, purposeTag, digest, UASig{0x, signature, members})` checks it (UARegistry `_msig`, ua-rs `check_authorization`): at
 *  both levels strictly increasing accepted slots that stop at the threshold, no minimal rule, no eligibility; an `msig` slot by its list
 *  one level down over `innerDigest(id, md)`, its `sig` that member's tag; a
 *  derived leaf under `member` over its level's member digest, an `evm-eoa` leaf over `UAAuth(id, member, that digest)` in `domain`
 *  (`ua.uaAuthDigest`). Every bit is read: no `accepted` is `UANotVerifiable`. Throws `UAError`. */
export function verifyAuthorization(row, members, domain, accepted) {
  const { kind, keyData, en } = recordOf(row, members, row.signature ?? "0x");
  if (kind !== 0x0120) refuse("UANotVerifiable", `kind 0x${kind.toString(16)}`);
  const a = acceptance(accepted);
  const slots = decodeMemberSigs(row.sig);
  const md = ua.memberDigest(B(row.ua), ua.uaMessage(0x0120, B(row.purposeTag), B(row.digest)));
  verdict(!!slots && authOk(row.ua, keyData, en, md, slots, members, domain, a), a, "UAUnauthorized", row.ua);
}
function authOk(id, d, en, md, slots, members, domain, a) {
  const { threshold, members: all } = ua.msigStructure(d);
  const keys = memberKeys(d, members);
  let acc = 0;
  let next = 0;
  for (const s of slots) {
    const m = all[s.index];
    if (acc >= threshold || s.index < next || !m || !a.slot(id, s.index) || !isOn(en, s.index)) return false;
    next = s.index + 1;
    const list = s.members ?? [];
    const t = m.kind === 0x0120 ? tagged(members, m.id, s.sig) : null; // CTR-UA-0074: `sig` the member's tag
    const ok =
      m.kind === 0x0120 // `lift`: the inner slots carry no list, so a third level has nothing to sign with
        ? !!t &&
          authOk(
            m.id,
            t.d,
            t.en,
            ua.innerDigest(fromHex(m.id), md),
            list.map((x) => ({ ...x, members: [] })),
            members,
            domain,
            a,
          )
        : list.length === 0 &&
          leafOk(
            m,
            keys[s.index],
            md,
            s.sig,
            ua.uaAuthDigest(domain, fromHex(m.id), ua.purposeTag("member"), md),
            false,
          );
    if (!ok) return false;
    acc += m.weight;
  }
  return acc >= threshold;
}
