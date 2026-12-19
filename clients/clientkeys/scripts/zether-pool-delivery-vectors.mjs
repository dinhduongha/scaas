// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/zether-pool/delivery.json (zether-pool L2 Task 15; anonymity contract spec ZAP-0011,
// ZAP-0055): the one empty form (hash 0), populated records under CREATOR (`creatorMemo` 49 B) and LINEAGE (none), and the
// malformed forms the contract refuses (`DeliveryMalformed`). The lengths and hashes only: the bytes are a fixed stream,
// not a sealed note. `deliveryHash = keccak256(abi.encode(delivery))`, 0 for the empty form. The list `sealing` (L3
// Task 6) seals and opens real records and carries the request and resend wire forms.
//   node scripts/zether-pool-delivery-vectors.mjs [outDir]
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { abiEncode, concatBytes, fromHex, hex, keccak_256, utf8ToBytes } from "../src/bytes.js";
import * as zp from "../src/zether-pool.js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { fixture } from "./zether-pool-derive-vectors.mjs";

const OUT = process.argv[2] ?? fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/", import.meta.url));
export const KEM_CT = 1600;
export const SEALED_NOTE = 93;
export const CREATOR_MEMO = 49;

/** `n` bytes of the stream `keccak256(tag "/" j)`, j = 0, 1, ... */
function stream(tag, n) {
  const parts = [];
  for (let j = 0; parts.length * 32 < n; j++) parts.push(keccak_256(utf8ToBytes(`${tag}/${j}`)));
  return concatBytes(...parts).slice(0, n);
}

/** ZAP-0055: `bytes32(0)` for the one empty form, else `keccak256(abi.encode(delivery))`. */
export function deliveryHash({ kemScheme, kemCt, sealedNote, creatorMemo }) {
  if (kemScheme === 0 && kemCt.length === 0 && sealedNote.length === 0 && creatorMemo.length === 0)
    return `0x${"00".repeat(32)}`;
  return hex(keccak_256(abiEncode(["(uint8,bytes,bytes,bytes)"], [[kemScheme, kemCt, sealedNote, creatorMemo]])));
}

/** ZAP-0055's length rule: true for the empty form and a well-formed record (`creatorMemo` 49 B exactly under CREATOR). */
export function deliveryWellFormed({ kemScheme, kemCt, sealedNote, creatorMemo }, creator) {
  if (kemScheme === 0 && kemCt.length === 0 && sealedNote.length === 0 && creatorMemo.length === 0) return true;
  return (
    kemScheme === 1 &&
    kemCt.length === KEM_CT &&
    sealedNote.length === SEALED_NOTE &&
    creatorMemo.length === (creator ? CREATOR_MEMO : 0)
  );
}

const E = new Uint8Array(0);

export function deliveryRows() {
  const ct = stream("kemCt", KEM_CT + 1);
  const sn = stream("sealedNote", SEALED_NOTE + 1);
  const cm = stream("creatorMemo", CREATOR_MEMO + 1);
  const full = { kemScheme: 1, kemCt: ct.slice(0, KEM_CT), sealedNote: sn.slice(0, SEALED_NOTE) };
  const cases = [
    ["empty", true, { kemScheme: 0, kemCt: E, sealedNote: E, creatorMemo: E }],
    ["empty/lineage", false, { kemScheme: 0, kemCt: E, sealedNote: E, creatorMemo: E }],
    ["populated/creator", true, { ...full, creatorMemo: cm.slice(0, CREATOR_MEMO) }],
    ["populated/lineage", false, { ...full, creatorMemo: E }],
    ["scheme0/kemCt", true, { kemScheme: 0, kemCt: ct.slice(0, 1), sealedNote: E, creatorMemo: E }],
    ["scheme0/sealedNote", true, { kemScheme: 0, kemCt: E, sealedNote: sn.slice(0, 1), creatorMemo: E }],
    ["scheme0/creatorMemo", true, { kemScheme: 0, kemCt: E, sealedNote: E, creatorMemo: cm.slice(0, 1) }],
    ["scheme2", true, { ...full, kemScheme: 2, creatorMemo: cm.slice(0, CREATOR_MEMO) }],
    ["kemCt-1", true, { ...full, kemCt: ct.slice(0, KEM_CT - 1), creatorMemo: cm.slice(0, CREATOR_MEMO) }],
    ["kemCt+1", true, { ...full, kemCt: ct, creatorMemo: cm.slice(0, CREATOR_MEMO) }],
    [
      "sealedNote-1",
      true,
      { ...full, sealedNote: sn.slice(0, SEALED_NOTE - 1), creatorMemo: cm.slice(0, CREATOR_MEMO) },
    ],
    ["sealedNote+1", true, { ...full, sealedNote: sn, creatorMemo: cm.slice(0, CREATOR_MEMO) }],
    ["creatorMemo-1", true, { ...full, creatorMemo: cm.slice(0, CREATOR_MEMO - 1) }],
    ["creatorMemo+1", true, { ...full, creatorMemo: cm }],
    ["creator/noMemo", true, { ...full, creatorMemo: E }],
    ["lineage/memo", false, { ...full, creatorMemo: cm.slice(0, CREATOR_MEMO) }],
  ];
  return cases.map(([name, creator, d]) => {
    const ok = deliveryWellFormed(d, creator);
    return {
      name,
      creator,
      kemScheme: d.kemScheme,
      kemCt: hex(d.kemCt),
      sealedNote: hex(d.sealedNote),
      creatorMemo: hex(d.creatorMemo),
      result: ok ? "ok" : "DeliveryMalformed",
      deliveryHash: ok ? deliveryHash(d) : `0x${"00".repeat(32)}`,
    };
  });
}

// ------------------------------------------------------------------ zether-pool L3 Task 6: sealing, opening, wire forms

const fr = (x) => hex(zp.fr32(x));
const dec = (x) => BigInt(x).toString();
const w = (tag) => keccak_256(utf8ToBytes(tag));
const word = (tag) => zp.int(w(tag)) % zp.R;
const fieldsHex = (f) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, hex(v)]));
const outcome = (fn) => {
  try {
    const r = fn();
    return { outcome: "accept", ...r };
  } catch (e) {
    if (!e.code) throw e;
    return { outcome: e.code };
  }
};

/** The fixed KEM test keys (two versions), the encapsulation randomness, the pool and a recipient address. */
function sealingFixture() {
  const f = fixture();
  return {
    ...f,
    kemSeeds: [stream("dlv.kem.v1", 96), stream("dlv.kem.v2", 96)],
    m: stream("dlv.m", 32),
    e: stream("dlv.e", 32),
    a: zp.owner(word("dlv.o"), word("dlv.d")),
    fvk: w("dlv.fvk"),
  };
}

function sealedRow(name, x, creator, note, owner, kemSeed) {
  const leaf = zp.leafOf(note, owner);
  const kem = zp.paymentKem(kemSeed);
  const d = zp.sealDelivery({ kemPk: kem.kemPk, m: x.m, e: x.e, chainUid: x.chainUid, token: x.token, leaf, note });
  const anchor = zp.fr32(leaf);
  const memo = creator ? zp.sealCreatorMemo(x.fvk, x.chainUid, x.token, leaf, owner, note.passed) : new Uint8Array(0);
  return {
    name,
    creator,
    kemSeed: hex(kemSeed),
    kemPkHash: hex(kem.kemPkHash),
    m: hex(x.m),
    e: hex(x.e),
    chainUid: hex(x.chainUid),
    token: hex(x.token),
    note: { v: dec(note.v), label: fr(note.label), rho: fr(note.rho), passed: note.passed, k: note.k },
    owner: fr(owner),
    leaf: fr(leaf),
    plaintext: hex(zp.notePlain(note)),
    kemCt: hex(d.kemCt),
    mlkemCt: hex(d.kemCt.subarray(0, 1568)),
    x25519Eph: hex(d.kemCt.subarray(1568)),
    kemSecret: hex(d.kemSecret),
    key: hex(d.key),
    aad: hex(zp.deliveryAad(1, x.chainUid, x.token, anchor)),
    sealedNote: hex(d.sealedNote),
    ...(creator
      ? {
          creatorMemo: {
            fvkSeed: hex(x.fvk),
            plaintext: hex(concatBytes(zp.fr32(owner), Uint8Array.of(note.passed))),
            key: hex(zp.creatorMemoKey(x.fvk, x.chainUid, x.token, leaf)),
            aad: hex(zp.creatorMemoAad(x.chainUid, x.token, leaf)),
            memo: hex(memo),
          },
        }
      : {}),
    deliveryHash: deliveryHash({ kemScheme: 1, kemCt: d.kemCt, sealedNote: d.sealedNote, creatorMemo: memo }),
  };
}

function sealingRows() {
  const x = sealingFixture();
  const note = (over = {}) => ({
    v: 250000n,
    label: word("dlv.label"),
    rho: word("dlv.rho"),
    passed: 0,
    k: 3,
    ...over,
  });
  const sealed = [
    sealedRow("lineage", x, false, note(), x.a, x.kemSeeds[0]),
    sealedRow("creator/passed", x, true, note({ passed: 1 }), x.a, x.kemSeeds[0]),
    sealedRow("creator/passed0", x, true, note(), x.a, x.kemSeeds[0]),
  ];
  const by = Object.fromEntries(sealed.map((r) => [r.name, r]));
  const L = by.lineage;
  const leaf = BigInt(L.leaf);
  // R2-7: a second delivery under the same anchor leaf whose sealed value rebuilds another leaf
  const other = (() => {
    const n = note({ v: 250001n });
    const kem = zp.paymentKem(x.kemSeeds[0]);
    const d = zp.sealDelivery({
      kemPk: kem.kemPk,
      m: x.m,
      e: x.e,
      chainUid: x.chainUid,
      token: x.token,
      leaf,
      note: n,
    });
    return { kemCt: d.kemCt, sealedNote: d.sealedNote };
  })();
  const kemKey = (i) => zp.paymentKem(x.kemSeeds[i]).key;
  const open = (name, i, kemCt, sealedNote, chainUid = x.chainUid, token = x.token, at = leaf) => ({
    name,
    mode: "delivery",
    kemSeed: hex(x.kemSeeds[i]),
    kemCt: hex(kemCt),
    sealedNote: hex(sealedNote),
    chainUid: hex(chainUid),
    token: hex(token),
    leaf: fr(at),
    owner: L.owner,
    ...outcome(() => {
      const n = zp.openDelivery({
        kemKey: kemKey(i),
        kemCt,
        sealedNote,
        chainUid,
        token,
        leaf: at,
        addressOf: () => x.a,
      });
      return { note: { v: dec(n.v), label: fr(n.label), rho: fr(n.rho), passed: n.passed, k: n.k } };
    }),
  });
  const ct = fromHex(L.kemCt);
  const sn = fromHex(L.sealedNote);
  const aeadRow = (name, family, chainUid, token) => {
    const aad = zp.deliveryAad(family, chainUid, token, zp.fr32(leaf));
    return {
      name,
      mode: "aead",
      key: L.key,
      family,
      chainUid: hex(chainUid),
      token: hex(token),
      anchor: L.leaf,
      aad: hex(aad),
      sealedNote: L.sealedNote,
      ...outcome(() => ({ plaintext: hex(zp.aeadOpen(fromHex(L.key), aad, sn)) })),
    };
  };
  const memoRow = (name, of, token, memo = fromHex(by[of].creatorMemo.memo)) => {
    const r = by[of];
    const leafR = BigInt(r.leaf);
    return {
      name,
      mode: "creatorMemo",
      fvkSeed: hex(x.fvk),
      chainUid: hex(x.chainUid),
      token: hex(token),
      leaf: r.leaf,
      memo: hex(memo),
      ...outcome(() => {
        const o = zp.openCreatorMemo(x.fvk, x.chainUid, token, leafR, memo);
        return { owner: fr(o.a), passed: o.passed };
      }),
    };
  };
  // C-1 (ZAP-0055, as ua-rs): malformed plaintexts under tags that verify, each refused where the right key's twin
  // ("right-key", "memo/passed") opens. A passed byte 2 (anchor: the passed = 1 leaf, and "passed/2-unpassed" the
  // passed = 0 leaf, which a reader reading 2 as 0 would rebuild), a label or rho word + r (anchor: the reduced leaf)
  // rebuild no leaf (LeafMismatch); the creator memo's passed byte 2 is Aead.
  const n0 = note();
  const plain = (at, bytes) => {
    const p = zp.notePlain(n0);
    p.set(bytes, at);
    return p;
  };
  const sealRaw = (p, anchor) =>
    zp.sealDelivery({
      kemPk: zp.paymentKem(x.kemSeeds[0]).kemPk,
      m: x.m,
      e: x.e,
      chainUid: x.chainUid,
      token: x.token,
      leaf: anchor,
      plain: p,
    });
  const passed2 = zp.leafOf({ ...n0, passed: 1 }, x.a);
  const bad = {
    passed2: sealRaw(plain(72, [2]), passed2),
    passed2Unpassed: sealRaw(plain(72, [2]), leaf),
    label: sealRaw(plain(8, zp.fr32(n0.label + zp.R)), leaf),
    rho: sealRaw(plain(40, zp.fr32(n0.rho + zp.R)), leaf),
    // re-review RR1-2 (ZAP-0053, review F-4): a sealed k = 0 under the leaf it rebuilds (k names no part of this leaf's
    // owner here), refused as ua-rs refuses it (LeafMismatch); twin "right-key" (k = 3)
    k0: sealRaw(plain(73, zp.u32be(0)), leaf),
  };
  const P = by["creator/passed"];
  const memoPassed2 = gcmsiv(
    zp.creatorMemoKey(x.fvk, x.chainUid, x.token, BigInt(P.leaf)),
    new Uint8Array(12),
    zp.creatorMemoAad(x.chainUid, x.token, BigInt(P.leaf)),
  ).encrypt(concatBytes(zp.fr32(x.a), Uint8Array.of(2)));
  const pm = fromHex(P.creatorMemo.memo);
  const openings = [
    open("right-key", 0, ct, sn),
    open("other-version-key", 1, ct, sn),
    open("other-token", 0, ct, sn, x.chainUid, x.token2),
    open("other-chain", 0, ct, sn, x.chainUid2),
    open("kemCt-reversed", 0, concatBytes(ct.subarray(1568), ct.subarray(0, 1568)), sn),
    open("leaf/other", 0, other.kemCt, other.sealedNote),
    aeadRow("aad/right", 1, x.chainUid, x.token),
    aeadRow("aad/other-token", 1, x.chainUid, x.token2),
    aeadRow("aad/other-chain", 1, x.chainUid2, x.token),
    aeadRow("aad/other-family", 2, x.chainUid, x.token),
    memoRow("memo/passed", "creator/passed", x.token),
    memoRow("memo/passed0", "creator/passed0", x.token),
    memoRow("memo/other-token", "creator/passed", x.token2),
    open("passed/2", 0, bad.passed2.kemCt, bad.passed2.sealedNote, x.chainUid, x.token, passed2),
    open("passed/2-unpassed", 0, bad.passed2Unpassed.kemCt, bad.passed2Unpassed.sealedNote),
    open("label/+r", 0, bad.label.kemCt, bad.label.sealedNote),
    open("rho/+r", 0, bad.rho.kemCt, bad.rho.sealedNote),
    open("k/0", 0, bad.k0.kemCt, bad.k0.sealedNote),
    open("kemCt/1599", 0, ct.subarray(0, 1599), sn),
    open("kemCt/1601", 0, concatBytes(ct, new Uint8Array(1)), sn),
    open("sealedNote/92", 0, ct, sn.subarray(0, 92)),
    open("sealedNote/94", 0, ct, concatBytes(sn, new Uint8Array(1))),
    open("leaf/r", 0, ct, sn, x.chainUid, x.token, zp.R),
    memoRow("memo/passed2", "creator/passed", x.token, memoPassed2),
    memoRow("memo/48", "creator/passed", x.token, pm.subarray(0, 48)),
    memoRow("memo/50", "creator/passed", x.token, concatBytes(pm, new Uint8Array(1))),
  ];
  // ZAP-0076's wire forms
  const kem = zp.paymentKem(x.kemSeeds[0]);
  const req = {
    chainUid: x.chainUid,
    token: x.token,
    recipient: w("dlv.recipient"),
    family: zp.u8(1),
    kemVersion: zp.u64be(1),
    kemPkHash: kem.kemPkHash,
    kemPk: kem.kemPk,
    k: zp.u32be(3),
    aK: zp.fr32(x.a),
  };
  const paying = { chainUid: x.chainUid, token: x.token };
  const reqRow = (name, fields, pay = paying) => ({
    name,
    fields: fieldsHex(fields),
    paying: fieldsHex(pay),
    ...outcome(() => {
      const r = zp.requestCheck(fields, pay);
      return { kemVersion: dec(r.kemVersion), k: r.k, aK: fr(r.aK) };
    }),
  });
  const shortLong = (form, base, row) =>
    form.flatMap(([n]) => [
      row(`${n}/short`, { ...base, [n]: base[n].slice(0, -1) }),
      row(`${n}/long`, { ...base, [n]: concatBytes(base[n], new Uint8Array(1)) }),
    ]);
  const tampered = kem.kemPk.slice();
  tampered[100] ^= 1;
  const requests = [
    reqRow("genuine", req),
    ...shortLong(zp.REQUEST, req, reqRow),
    reqRow("aK/r", { ...req, aK: zp.fr32(zp.R) }),
    reqRow("aK/r-1", { ...req, aK: zp.fr32(zp.R - 1n) }),
    // re-review RR1-2 (ZAP-0053, review F-4): a receiving address has k >= 1; twin "genuine" (k = 3)
    reqRow("k/0", { ...req, k: zp.u32be(0) }),
    reqRow("kemPk/not-its-hash", { ...req, kemPk: tampered }),
    reqRow("foreign/token", req, { ...paying, token: x.token2 }),
    reqRow("foreign/chain", req, { ...paying, chainUid: x.chainUid2 }),
    reqRow("kemVersion/0x0102030405060708", { ...req, kemVersion: zp.u64be(0x0102030405060708n) }),
    // C-3 (ZAP-0076: family 1 only; Zether is not PQZ): every other field right, twin "genuine"
    reqRow("family/2", { ...req, family: zp.u8(2) }),
    reqRow("family/0", { ...req, family: zp.u8(0) }),
    // every named field, no other (before any parse)
    reqRow("fields/missing-aK", Object.fromEntries(Object.entries(req).filter(([n]) => n !== "aK"))),
    reqRow("fields/extra", { ...req, extra: zp.u8(0) }),
  ];
  const rs = {
    chainUid: x.chainUid,
    token: x.token,
    leafIndex: zp.u64be(41),
    kemVersion: zp.u64be(1),
    kemCt: ct,
    sealedNote: sn,
  };
  const rsRow = (name, fields) => ({
    name,
    fields: fieldsHex(fields),
    ...outcome(() => {
      const r = zp.resendCheck(fields);
      return { leafIndex: dec(r.leafIndex), kemVersion: dec(r.kemVersion) };
    }),
  });
  const resends = [
    rsRow("genuine", rs),
    ...shortLong(zp.RESEND, rs, rsRow),
    rsRow("kemVersion/0x0102030405060708", { ...rs, kemVersion: zp.u64be(0x0102030405060708n) }),
  ];
  return { sealed, openings, requests, resends, control: controlRow(x) };
}

/** U-18's control: a request issued from Task 5's seed-derived family-1 key and address, a delivery sealed to it and
 *  opened by that seed's key, its leaf rebuilt. */
function controlRow(x) {
  const s = x.seeds[0];
  const v = x.versions[0];
  const pool = zp.poolSeed(s.bip39, s.ua);
  const fvk = zp.fvkSeed(pool, x.chainUid, x.token);
  const ivk = zp.ivkSeed(fvk);
  const o = zp.ivk(zp.ak(zp.ask(pool, x.chainUid, x.token)), zp.nk(fvk));
  const addressOf = (k) => zp.owner(o, zp.address(ivk, v, k));
  const kem = zp.paymentKem(zp.paymentKemSeed(zp.paymentKemRoot(s.bip39, 1, s.ua), v));
  const k = 1;
  const request = {
    chainUid: x.chainUid,
    token: x.token,
    recipient: s.ua,
    family: zp.u8(1),
    kemVersion: zp.u64be(v),
    kemPkHash: kem.kemPkHash,
    kemPk: kem.kemPk,
    k: zp.u32be(k),
    aK: zp.fr32(addressOf(k)),
  };
  const r = zp.requestCheck(request, { chainUid: x.chainUid, token: x.token });
  const note = { v: 77000n, label: word("dlv.control.label"), rho: word("dlv.control.rho"), passed: 0, k: r.k };
  const leaf = zp.leafOf(note, r.aK);
  const d = zp.sealDelivery({ kemPk: request.kemPk, m: x.m, e: x.e, chainUid: x.chainUid, token: x.token, leaf, note });
  const opened = zp.openDelivery({
    kemKey: kem.key,
    kemCt: d.kemCt,
    sealedNote: d.sealedNote,
    chainUid: x.chainUid,
    token: x.token,
    leaf,
    addressOf,
  });
  return {
    seed: s.id,
    ua: hex(s.ua),
    kemVersion: dec(v),
    request: fieldsHex(request),
    note: { v: dec(note.v), label: fr(note.label), rho: fr(note.rho), passed: 0, k },
    leaf: fr(leaf),
    kemCt: hex(d.kemCt),
    sealedNote: hex(d.sealedNote),
    opened: { v: dec(opened.v), label: fr(opened.label), rho: fr(opened.rho), passed: opened.passed, k: opened.k },
  };
}

export function sealingVectors() {
  return {
    comment:
      "zether-pool L3 Task 6 (ZAP-0055, ZAP-0054's delivery KDF and AAD, ZAP-0076's wire forms): sealed deliveries to fixed KEM test keys (kemSeed, 96 B: d, z, sk_X) with fixed encapsulation randomness (m, e); kemCt = mlkemCt (1,568 B) || x25519Eph (32 B); the sealed note under AES-256-GCM-SIV, zero nonce; the creator memo; the openings (mode delivery: the recipient's opening and its leaf check; aead: the row's key under the AAD of the row's fields; creatorMemo); the payment request and the resend as named fixed-length fields, their integers big-endian; the outcome accept or an error code; control: a request from derivations.json's seed pq_kat (family 1, version 1, k = 1), sealed and opened. UNAUDITED.",
    ...sealingRows(),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const out = {
    note:
      "Generated by clients/clientkeys/scripts/zether-pool-delivery-vectors.mjs (zether-pool L2 Task 15; ZAP-11, ZAP-55). " +
      "creator: the pool's ragequitMode is CREATOR (1), else LINEAGE (0). deliveryHash is 0 for the empty form and for a " +
      "malformed row (not computed: the entry refuses it first). The bytes are a fixed stream, not a sealed note. Do not edit.",
    version: 1,
    rows: deliveryRows(),
    sealing: sealingVectors(),
  };
  writeFileSync(join(OUT, "delivery.json"), JSON.stringify(out, null, 1) + "\n");
  const S = out.sealing;
  console.log(
    `delivery.json: ${out.rows.length} rows; sealing: ${S.sealed.length} sealed, ${S.openings.length} openings, ${S.requests.length} requests, ${S.resends.length} resends, a control`,
  );
}
