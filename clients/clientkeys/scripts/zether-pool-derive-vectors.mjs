// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/zether-pool/derivations.json (zether-pool L3 Task 5; ZAP-0053, ZAP-0054's seed path
// and delivery KDF, ZAP-0087's wire form and import, ZAP-0074's box; ZAP-0079): from fixed BIP-39 seeds (ua/keys.json's
// `pq_kat` and `bip39_test`), the seed branches, `F_s` (its 64-byte expansion, and the re-draw through an injected
// first output, marked), the key chain for two addresses under two payment KEM versions, `ρ`, `ρ′`, `ρ′_free`, the
// creator memo key, the payment KEM root, per-version seed and key and `deliveryKey` for both families, the box's key
// and AAD per handle and per field, the SDK records' key and AAD (Task 10), and the view-key wire form by tier and
// scope with its malformed forms and the import's rows. Integers are decimal strings; bytes and words 0x-hex.
// UNAUDITED.
//   node scripts/zether-pool-derive-vectors.mjs [outDir]
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, fromHex, hex, keccak_256, utf8ToBytes } from "../src/bytes.js";
import { seedFromWords } from "../src/seed.js";
import * as zp from "../src/zether-pool.js";

const VEC = fileURLToPath(new URL("../../../smartcontracts/vectors/", import.meta.url));
const OUT = process.argv[2] ?? join(VEC, "zether-pool");
const w = (tag) => keccak_256(utf8ToBytes(tag));
const fr = (x) => hex(zp.fr32(x));
const dec = (x) => BigInt(x).toString();

/** The fixed inputs every reader rebuilds: the mnemonics by id, the UAs and the pool `(chainUid, token)`s. */
export function fixture() {
  const keys = JSON.parse(readFileSync(join(VEC, "ua/keys.json")));
  const derive = JSON.parse(readFileSync(join(VEC, "zether-pool/derive.json")));
  const m = (id) => keys.mnemonics.find((x) => x.id === id);
  const pool = derive.pools[0];
  return {
    seeds: ["pq_kat", "bip39_test"].map((id) => ({
      id,
      bip39: seedFromWords(m(id).words, m(id).passphrase),
      ua: w(`zether-pool.derive.ua.${id}`),
    })),
    chainUid: fromHex(pool.chainUid),
    token: fromHex(pool.token),
    token2: w("zether-pool.derive.token2").slice(0, 20),
    chainUid2: w("zether-pool.derive.chainUid2"),
    versions: [1n, 7n],
  };
}

/** One seed's branches and chain on `(chainUid, token)`: `d_0`, `a_0`, and `d_k`, `a_k` (k = 1, 2) per version. */
export function chain(s, f) {
  const pool = zp.poolSeed(s.bip39, s.ua);
  const fvk = zp.fvkSeed(pool, f.chainUid, f.token);
  const ivk = zp.ivkSeed(fvk);
  const ask = zp.ask(pool, f.chainUid, f.token);
  const nk = zp.nk(fvk);
  const ak = zp.ak(ask);
  const o = zp.ivk(ak, nk);
  const d0 = zp.address(ivk, 0n, 0);
  return {
    pool,
    fvk,
    ivk,
    ask,
    nk,
    ak,
    o,
    d0,
    a0: zp.owner(o, d0),
    versions: f.versions.map((v) => {
      const ivkV = zp.ivkSeedV(ivk, v);
      return {
        version: v,
        ivkV,
        addresses: [1, 2].map((k) => {
          const d = zp.address(ivk, v, k);
          return { k, d, a: zp.owner(o, d) };
        }),
      };
    }),
  };
}

function fsRows(c) {
  const info = utf8ToBytes("SCAAS-ZAP-NK-V1");
  const expansion = zp.hkdf64(c.fvk, info);
  const injectedInfo = concatBytes(info, zp.u32be(1));
  return [
    { name: "nk", s: hex(c.fvk), info: hex(info), expansion: hex(expansion), out: fr(zp.F(c.fvk, info)) },
    {
      name: "nk/redraw",
      injectedFirstZero: true,
      s: hex(c.fvk),
      info: hex(info),
      drawnInfo: hex(injectedInfo),
      expansion: hex(zp.hkdf64(c.fvk, injectedInfo)),
      out: fr(zp.F(c.fvk, info, (i) => (i === info ? new Uint8Array(64) : zp.hkdf64(c.fvk, i)))),
    },
  ];
}

function seedRow(s, f, c, kems) {
  return {
    id: s.id,
    bip39Seed: hex(s.bip39),
    ua: hex(s.ua),
    chainUid: hex(f.chainUid),
    token: hex(f.token),
    poolSeed: hex(c.pool),
    fvkSeed: hex(c.fvk),
    ivkSeed: hex(c.ivk),
    ask: fr(c.ask),
    nk: fr(c.nk),
    ak: fr(c.ak),
    o: fr(c.o),
    d0: fr(c.d0),
    a0: fr(c.a0),
    versions: c.versions.map((v, i) => ({
      version: dec(v.version),
      ivkSeedV: hex(v.ivkV),
      kemPkHash: hex(kems[i].kemPkHash),
      addresses: v.addresses.map((a) => ({ k: a.k, d: fr(a.d), a: fr(a.a) })),
    })),
  };
}

function rhoRows(c, f, payee) {
  const base = { chainUid: f.chainUid, token: f.token, source: 1, nonce: 5n, salt: w("rho.salt").slice(0, 16) };
  const row = (name, owner, over = {}) => {
    const x = { ...base, ...over, owner };
    return {
      name,
      source: x.source,
      nonce: dec(x.nonce),
      salt: hex(x.salt),
      owner: fr(owner),
      rho: fr(zp.rho(c.fvk, x)),
    };
  };
  const nf = zp.int(w("rho.nf")) % zp.R;
  const ch = { chainUid: f.chainUid, token: f.token, nf };
  return {
    rho: [row("own", c.a0), row("payee", payee), row("public", c.a0, { source: 2, nonce: 0n })],
    change: {
      nf: fr(nf),
      lineage: fr(zp.rhoChange(c.fvk, ch)),
      free: [c.a0, payee].map((o2) => ({ owner2: fr(o2), rho: fr(zp.rhoChange(c.fvk, { ...ch, owner2: o2 })) })),
    },
    creatorMemoKey: (() => {
      const leaf = zp.int(w("rho.leaf")) % zp.R;
      return { leaf: fr(leaf), key: hex(zp.creatorMemoKey(c.fvk, f.chainUid, f.token, leaf)) };
    })(),
  };
}

function kemRows(s, f) {
  return [1, 2].map((family) => {
    const root = zp.paymentKemRoot(s.bip39, family, s.ua);
    const kemSecret = w(`delivery.kemSecret.${family}`);
    const anchor = family === 1 ? w("delivery.leaf") : concatBytes(w("delivery.anchor.0"), w("delivery.anchor.1"));
    return {
      family,
      ua: hex(s.ua),
      root: hex(root),
      versions: f.versions.map((v) => {
        const seed = zp.paymentKemSeed(root, v);
        const k = zp.paymentKem(seed);
        return { version: dec(v), seed: hex(seed), kemPk: hex(k.kemPk), kemPkHash: hex(k.kemPkHash) };
      }),
      deliveryKey: {
        kemSecret: hex(kemSecret),
        chainUid: hex(f.chainUid),
        token: hex(f.token),
        anchor: hex(anchor),
        key: hex(zp.deliveryKey(family, kemSecret, f.chainUid, f.token, anchor)),
      },
    };
  });
}

function boxRows(s, f, c) {
  const v = f.versions[1];
  const handles = [
    { name: "spend", tier: 0, scope: 0, version: 0n, branch: c.pool },
    { name: "full", tier: 2, scope: 0, version: 0n, branch: c.fvk },
    { name: "incoming/shared", tier: 1, scope: 0, version: 0n, branch: c.ivk },
    { name: "incoming/version", tier: 1, scope: 1, version: v, branch: zp.ivkSeedV(c.ivk, v) },
  ];
  const row = (h, over = {}) => {
    const x = { ua: s.ua, chainUid: f.chainUid, token: f.token, ...h, ...over };
    return {
      ua: hex(x.ua),
      chainUid: hex(x.chainUid),
      token: hex(x.token),
      tier: x.tier,
      scope: x.scope,
      version: dec(x.version),
      branchSeed: hex(h.branch),
      key: hex(zp.boxKey(h.branch, x)),
      aad: hex(zp.boxAad(x)),
    };
  };
  const base = handles[3];
  const changes = [
    ["ua", { ua: w("box.otherUa") }],
    ["chainUid", { chainUid: f.chainUid2 }],
    ["token", { token: f.token2 }],
    ["tier", { tier: 2 }],
    ["scope", { scope: 0 }],
    ["version", { version: f.versions[0] }],
  ];
  return {
    handles: handles.map((h) => ({ name: h.name, ...row(h) })),
    changed: { of: base.name, rows: changes.map(([field, over]) => ({ field, ...row(base, over) })) },
  };
}

/** The SDK records' key and AAD (ZAP-0074 "The SDK's own records", Task 10): the spend handle under a pool's scope and
 *  under the UA's (chainUid and token zero), then one row per field changed alone: the label (the box's in its place),
 *  the type, the scope byte. */
function recordRows(s, f, c) {
  const Z32 = new Uint8Array(32);
  const Z20 = new Uint8Array(20);
  const spend = { tier: 0, scope: 0, version: 0n };
  const row = (x, label = "record") => {
    const y = { ua: s.ua, ...spend, ...x };
    return {
      ua: hex(y.ua),
      chainUid: hex(y.chainUid),
      token: hex(y.token),
      tier: y.tier,
      scope: y.scope,
      version: dec(y.version),
      type: y.type,
      recordScope: y.recordScope,
      branchSeed: hex(c.pool),
      label: label === "record" ? "SCAAS-ZAP-RECORD-V1" : "SCAAS-ZAP-BOX-V1",
      key: hex(label === "record" ? zp.recordKey(c.pool, y) : zp.boxKey(c.pool, y)),
      aad: hex(label === "record" ? zp.recordAad(y) : concatBytes(zp.boxAad(y), zp.u8(y.type), zp.u8(y.recordScope))),
    };
  };
  const pool = { chainUid: f.chainUid, token: f.token, type: zp.RECORD_TYPE.paidRequest, recordScope: 0 };
  const ua = { chainUid: Z32, token: Z20, type: zp.RECORD_TYPE.dedications, recordScope: 1 };
  return {
    handles: [
      { name: "spend/pool", ...row(pool) },
      { name: "spend/ua", ...row(ua) },
    ],
    changed: {
      of: "spend/pool",
      rows: [
        { field: "label", ...row(pool, "box") },
        { field: "type", ...row({ ...pool, type: zp.RECORD_TYPE.issuedRequest }) },
        { field: "recordScope", ...row({ ...pool, recordScope: 1 }) },
      ],
    },
  };
}

// ------------------------------------------------------------------ view keys

const ded = (e) => ({ chainUid: hex(e.chainUid), token: hex(e.token), version: dec(e.version) });

/** The three view keys of `c` on `(chainUid, token)`: full, shared incoming, per-version incoming. */
function keysOf(s, f, c, root, dedications) {
  const v = f.versions[0];
  return {
    full: {
      tier: 2,
      scope: 0,
      ua: s.ua,
      chainUid: f.chainUid,
      token: f.token,
      seed: c.fvk,
      key: c.ak,
      kemRoot: root,
      dedications,
      knownVersions: f.versions,
    },
    shared: {
      tier: 1,
      scope: 0,
      ua: s.ua,
      chainUid: f.chainUid,
      token: f.token,
      seed: c.ivk,
      key: c.o,
      kemRoot: root,
      dedications,
      knownVersions: f.versions,
    },
    version: {
      tier: 1,
      scope: 1,
      ua: s.ua,
      chainUid: f.chainUid,
      token: f.token,
      seed: zp.ivkSeedV(c.ivk, v),
      key: c.o,
      version: v,
      paymentKemSeed: zp.paymentKemSeed(root, v),
      dedications: dedications.filter((e) => e.version === v),
    },
  };
}

const keyRow = (name, k) => {
  const bytes = zp.viewKeyExport(k);
  return {
    name,
    tier: k.tier,
    scope: k.scope,
    ...(k.scope === 1 ? { version: dec(k.version) } : {}),
    dedications: k.dedications.map(ded),
    ...(k.scope === 0 ? { knownVersions: k.knownVersions.map(dec) } : {}),
    bytes: hex(bytes),
    check: hex(bytes.subarray(bytes.length - 32)),
  };
};

/** Raw bytes `body ‖ check(body)` of fields no export would take. */
const forced = (k) => {
  const body = zp.viewKeyBody(k);
  return concatBytes(body, zp.viewKeyCheck(body));
};

/** `n` dedications on `chainUid`, each its own token and version. */
const many = (f, n) =>
  Array.from({ length: n }, (_, i) => ({
    chainUid: f.chainUid,
    token: w(`ded.token.${i}`).slice(0, 20),
    version: 1000n + BigInt(i),
  }));

function verdict(bytes) {
  try {
    zp.viewKeyParse(bytes);
    return { accept: true };
  } catch (e) {
    return { error: e.code };
  }
}

function malformedRows(f, keys) {
  const rows = [];
  const add = (name, bytes) => rows.push({ name, ...verdict(bytes), bytes: hex(bytes) });
  const ver = zp.viewKeyExport(keys.version);
  const sh = zp.viewKeyExport(keys.shared);
  const fields1 = [
    ["tier", 0, 1],
    ["scope", 1, 1],
    ["ua", 2, 32],
    ["chainUid", 34, 32],
    ["token", 66, 20],
    ["seed", 86, 32],
    ["key", 118, 32],
    ["version", 150, 8],
    ["paymentKemSeed", 158, 96],
    ["count", 254, 2],
    ["entry.chainUid", 256, 32],
    ["entry.token", 288, 20],
    ["entry.version", 308, 8],
    ["check", 316, 32],
  ];
  const cut = (b, at, len, long) =>
    long
      ? concatBytes(b.subarray(0, at + len), new Uint8Array(1), b.subarray(at + len))
      : concatBytes(b.subarray(0, at + len - 1), b.subarray(at + len));
  add("genuine/version", ver);
  for (const [name, at, len] of fields1) {
    add(`${name}/short`, cut(ver, at, len, false));
    add(`${name}/long`, cut(ver, at, len, true));
  }
  add("genuine/shared", sh);
  add("kemRoot/short", cut(sh, 150, 32, false));
  add("kemRoot/long", cut(sh, 150, 32, true));
  // the shared form's knownVersions (one dedication entry, versions [1, 7]): count at 244, the versions from 246
  for (const [name, at, len] of [
    ["knownVersions.count", 244, 2],
    ["knownVersions.version", 246, 8],
    ["shared.check", sh.length - 32, 32],
  ]) {
    add(`${name}/short`, cut(sh, at, len, false));
    add(`${name}/long`, cut(sh, at, len, true));
  }
  const kv = (knownVersions) => forced({ ...keys.shared, knownVersions });
  const asc = (n) => Array.from({ length: n }, (_, i) => BigInt(i + 1));
  add("known/ascending", kv([1n, 7n, 9n]));
  add("known/out-of-order", kv([1n, 9n, 7n]));
  add("known/duplicate", kv([1n, 7n, 7n]));
  add("known/2048", kv(asc(2048)));
  add("known/2049", kv(asc(2049)));
  add("scope1/known-versions", forced({ ...keys.version, knownVersions: [keys.version.version] }));
  const body = sh.subarray(0, sh.length - 32);
  add("check/v1", concatBytes(body, sha256(concatBytes(utf8ToBytes("SCAAS-ZAP-VIEWKEY-V1"), body))));
  const changed = sh.slice();
  changed[246 + 8 + 7] = 8; // versions [1, 7] -> [1, 8]: still ascending, the check left as it was
  add("known/changed-under-original-check", changed);
  add("key/r", forced({ ...keys.shared, key: zp.R }));
  add("key/r-1", forced({ ...keys.shared, key: zp.R - 1n }));
  const v = keys.version.version;
  add(
    "scope1/entry-other-version",
    forced({ ...keys.version, dedications: [{ chainUid: f.chainUid, token: f.token, version: v + 1n }] }),
  );
  add(
    "scope1/entry-own-version",
    forced({ ...keys.version, dedications: [{ chainUid: f.chainUid, token: f.token, version: v }] }),
  );
  add("dedications/1024", forced({ ...keys.shared, dedications: many(f, 1024) }));
  add("dedications/1025", forced({ ...keys.shared, dedications: many(f, 1025) }));
  const t = (token, version, chainUid = f.chainUid) => ({ chainUid, token, version });
  add("list/two-versions-one-token", forced({ ...keys.shared, dedications: [t(f.token, 1n), t(f.token, 7n)] }));
  add("list/two-versions-two-tokens", forced({ ...keys.shared, dedications: [t(f.token, 1n), t(f.token2, 7n)] }));
  add("list/one-version-two-tokens", forced({ ...keys.shared, dedications: [t(f.token, 1n), t(f.token2, 1n)] }));
  add(
    "list/one-version-two-chains",
    forced({ ...keys.shared, dedications: [t(f.token, 1n), t(f.token2, 1n, f.chainUid2)] }),
  );
  // C-4 (ZAP-0087's tier and scope): check-valid bytes naming a pair outside (1, 0), (1, 1), (2, 0); twins tier/2,
  // genuine/shared, genuine/version
  add("tier/0", forced({ ...keys.shared, tier: 0 }));
  add("tier/2", forced({ ...keys.shared, tier: 2 }));
  add("tier/3", forced({ ...keys.shared, tier: 3 }));
  add("tier2/scope1", forced({ ...keys.version, tier: 2 }));
  add("scope/2", forced({ ...keys.version, scope: 2 }));
  return rows;
}

function importRows(s, f, c, root, keys, kems) {
  const records = [
    ...kems.map((k, i) => ({ version: f.versions[i], kemPkHash: k.kemPkHash })),
    { version: 99n, kemPkHash: w("import.otherMemberRecord") },
  ];
  const named = (k) => ({
    ua: k.ua,
    chainUid: k.chainUid,
    token: k.token,
    tier: k.tier,
    scope: k.scope,
    version: k.scope === 1 ? k.version : null,
  });
  const rows = [];
  const add = (name, bytes, nm, recs, genuine) => {
    let out;
    try {
      const r = zp.viewKeyImport(bytes, nm, recs);
      out = { check: hex(r.check), rebuilt: r.rebuilt.map(dec), outside: r.outside.map(dec) };
      if (r.scope === 0) out.knownVersions = r.knownVersions.map(dec);
    } catch (e) {
      out = { error: e.code };
    }
    rows.push({
      name,
      bytes: hex(bytes),
      named: {
        ua: hex(nm.ua),
        chainUid: hex(nm.chainUid),
        token: hex(nm.token),
        tier: nm.tier,
        scope: nm.scope,
        version: nm.version === null ? null : dec(nm.version),
      },
      kemRecords: recs.map((r) => ({ version: dec(r.version), kemPkHash: hex(r.kemPkHash) })),
      ...(genuine ? { genuineCheck: hex(genuine.subarray(genuine.length - 32)) } : {}),
      ...out,
    });
  };
  const sh = zp.viewKeyExport(keys.shared);
  const ver = zp.viewKeyExport(keys.version);
  add("genuine/shared", sh, named(keys.shared), records);
  add("genuine/version", ver, named(keys.version), records);
  add("genuine/full", zp.viewKeyExport(keys.full), named(keys.full), records);
  const flip = (b, at) => {
    const x = b.slice();
    x[at] ^= 1;
    return x;
  };
  add("changed/seed", flip(sh, 86), named(keys.shared), records);
  add("changed/key", flip(sh, 149), named(keys.shared), records);
  add("changed/dedication", flip(sh, 184 + 59), named(keys.shared), records);
  const nm = named(keys.shared);
  add("named/ua", sh, { ...nm, ua: w("import.otherUa") }, records);
  add("named/chainUid", sh, { ...nm, chainUid: f.chainUid2 }, records);
  add("named/token", sh, { ...nm, token: f.token2 }, records);
  add("named/tier", sh, { ...nm, tier: 2 }, records);
  add("named/scope", sh, { ...nm, scope: 1, version: f.versions[0] }, records);
  add("named/version", ver, { ...named(keys.version), version: f.versions[1] }, records);
  add("kemRecords/none", sh, nm, []);
  add("kemRecords/version-missing", ver, named(keys.version), records.slice(1));
  add(
    "substituted/seed-key",
    forced({ ...keys.shared, seed: w("import.seed"), key: zp.int(w("import.key")) % zp.R }),
    nm,
    records,
    sh,
  );
  const fvk2 = zp.fvkSeed(c.pool, f.chainUid, f.token2);
  const o2 = zp.ivk(zp.ak(zp.ask(c.pool, f.chainUid, f.token2)), zp.nk(fvk2));
  add("substituted/other-token", forced({ ...keys.shared, seed: zp.ivkSeed(fvk2), key: o2 }), nm, records, sh);
  return rows;
}

export function deriveVectors() {
  const f = fixture();
  const chains = f.seeds.map((s) => chain(s, f));
  const kemsOf = (s) => f.versions.map((v) => zp.paymentKem(zp.paymentKemSeed(zp.paymentKemRoot(s.bip39, 1, s.ua), v)));
  const [a, b] = chains;
  const sA = f.seeds[0];
  const rootA = zp.paymentKemRoot(sA.bip39, 1, sA.ua);
  const dedications = [{ chainUid: f.chainUid, token: f.token, version: f.versions[0] }];
  const keys = keysOf(sA, f, a, rootA, dedications);
  const be = { ...keys.version, version: 0x0102030405060708n, dedications: [] };
  be.seed = zp.ivkSeedV(a.ivk, be.version);
  be.paymentKemSeed = zp.paymentKemSeed(rootA, be.version);
  return {
    comment:
      "Generated by clients/clientkeys/scripts/zether-pool-derive-vectors.mjs, do not edit. ZAP-0053 (seed branches, F_s, the key chain, rho, rho', the creator memo key), ZAP-0054 (the payment KEM root, per-version seed and key, deliveryKey; family 1 zether-pool, 2 pqz-pool), ZAP-0074's box key and AAD and the SDK records' (record: types deposit 1, paidRequest 2, issuedRequest 3, dedications 4, pendingSetPaymentRequest 5, role2Attestation 6, checkConfirmation 7, line 8, owedStep 9; recordScope 0 a pool, 1 the UA with chainUid and token zero), ZAP-0087's view-key wire form (check under SCAAS-ZAP-VIEWKEY-V2, knownVersions for scope 0), its malformed forms and the import. Integers decimal strings. UNAUDITED.",
    fixture: {
      mnemonics: f.seeds.map((s) => s.id),
      uaRule: "keccak256(utf8('zether-pool.derive.ua.' + id))",
      chainUid: hex(f.chainUid),
      token: hex(f.token),
      token2: hex(f.token2),
      chainUid2: hex(f.chainUid2),
    },
    fs: fsRows(a),
    seeds: f.seeds.map((s, i) => seedRow(s, f, chains[i], kemsOf(s))),
    ...rhoRows(a, f, b.versions[0].addresses[0].a),
    paymentKem: kemRows(sA, f),
    box: boxRows(sA, f, a),
    record: recordRows(sA, f, a),
    viewKeys: [
      keyRow("full", keys.full),
      keyRow("incoming/shared", keys.shared),
      keyRow("incoming/version", keys.version),
      keyRow("incoming/version/0x0102030405060708", be),
      keyRow("full/dedications-258", { ...keys.full, dedications: many(f, 258) }),
      // the default wallet: version 1 shared, no dedication
      keyRow("full/default-wallet", { ...keys.full, dedications: [], knownVersions: [1n] }),
      keyRow("incoming/shared/default-wallet", { ...keys.shared, dedications: [], knownVersions: [1n] }),
      // more than 255 versions, one above 2^32, beside an entry
      keyRow("full/known-300", {
        ...keys.full,
        knownVersions: [...Array.from({ length: 299 }, (_, i) => BigInt(i + 1)), (1n << 32n) + 5n],
      }),
    ],
    viewKeyMalformed: malformedRows(f, keys),
    viewKeyImport: importRows(sA, f, a, rootA, keys, kemsOf(sA)),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const v = deriveVectors();
  writeFileSync(join(OUT, "derivations.json"), JSON.stringify(v, null, 2) + "\n");
  console.log(
    `derivations.json: ${v.seeds.length} seeds, ${v.viewKeys.length} view keys, ${v.viewKeyMalformed.length} malformed, ${v.viewKeyImport.length} import rows`,
  );
}
