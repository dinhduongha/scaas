// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 5 (ZAP-0053, ZAP-0054, ZAP-0074's box, ZAP-0087, ZAP-0079): src/zether-pool.js reads the L0 rows
// (poseidon.json, hash2.json, notes.json's key chain, derive.json's (Y, UA) rows, transfer_pool.json), and
// smartcontracts/vectors/zether-pool/derivations.json is what scripts/zether-pool-derive-vectors.mjs gives, its rows
// held to expectations written here apart (HKDF by Node's crypto, the reduction by BigInt, `check` by Node's SHA-256).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { browserVectors } from "../scripts/zether-pool-browser-vectors.mjs";
import { deriveVectors } from "../scripts/zether-pool-derive-vectors.mjs";
import * as zp from "../src/zether-pool.js";
import { ekModulusOk } from "../src/kem.js";
import { uaOf } from "../src/ua.js";
import { deriveConfKey, zetherKind } from "../src/zether.js";
import { fromHex, hex } from "../src/bytes.js";

const V = (f) =>
  JSON.parse(readFileSync(fileURLToPath(new URL(`../../../smartcontracts/vectors/${f}`, import.meta.url))));
const file = V("zether-pool/derivations.json");
const B = (h) => Buffer.from(fromHex(h));
const big = (h) => BigInt(h);
const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

test("derivation vectors regenerate byte for byte", () => {
  assert.deepEqual(file, JSON.parse(JSON.stringify(deriveVectors())));
});

test("browser.json regenerates, its genuine and altered keys import under their own checks", () => {
  const f = V("zether-pool/browser.json");
  assert.deepEqual(f, JSON.parse(JSON.stringify(browserVectors())));
  const named = { ua: B(f.ua), chainUid: B(f.chainUid), token: B(f.token), tier: 1, scope: 0, version: null };
  const word = (v) => "0x" + v.toString(16).padStart(64, "0");
  const slots = Object.entries(f.storage);
  const records = [f.sharedVersion, f.ownVersion].map((v) => {
    const i = slots.findIndex(([, x]) => x === word(v));
    return { version: BigInt(v), kemPkHash: B(slots[i + 1][1]) };
  });
  assert.equal(slots[0][1], word(2), "two versions listed");
  const check = (h) => hex(zp.viewKeyImport(B(h), named, records).check);
  assert.equal(check(f.genuine), f.shared.check);
  assert.notEqual(check(f.altered), f.shared.check);
});

test("Poseidon reads poseidon.json, hash2.json and notes.json's key chain (ZAP-0027, ZAP-0028)", () => {
  const p = V("zether-pool/poseidon.json");
  assert.equal(Buffer.from(zp.constantsDigest()).toString("hex"), p.constantsDigest);
  assert.equal(p.constantsDigest, V("zether-pool/poseidon-reference.json").referenceDigest);
  for (const r of p.perm) assert.deepEqual(zp.perm(r.in.map(big)), r.out.map(big));
  const h = V("zether-pool/hash2.json").rows;
  assert.ok(h.length >= 11);
  for (const r of h) assert.equal(zp.hash2(zp.TAG[r.tag], big(r.x), big(r.y)), big(r.out), r.tag);
  const k = V("zether-pool/notes.json").keyChain;
  assert.equal(zp.ak(big(k.ask)), big(k.ak));
  assert.equal(zp.ivk(big(k.ak), big(k.nk)), big(k.o));
  for (const a of k.addresses) assert.equal(zp.owner(big(k.o), big(a.d)), big(a.a));
});

test("derive.json's (Y, UA) rows and transfer_pool.json's rows (CTR-UA-0022, ZAP-0079)", () => {
  const d = V("zether-pool/derive.json");
  assert.equal(d.zetherUas.length, 3);
  for (const r of d.zetherUas) assert.equal(hex(uaOf(zetherKind("bls12381"), fromHex(r.y))), r.ua);
  const t = V("zether-pool/transfer_pool.json").transfers;
  assert.equal(t.length, 2);
  assert.notEqual(t[0].opTag, t[1].opTag, "one row per pool opTag");
  for (const r of t) {
    const st = r.statement.slice(2);
    assert.equal(`0x${st.slice(0, 64)}`, r.opTag, "the statement opens with its opTag");
    assert.equal(r.hPool, d.pools[0].hPool, "the sink is the pool's H_pool");
    const key = deriveConfKey(fromHex(r.key.seed), { curve: "bls12381", ...r.key });
    assert.ok(st.includes(key.Y.slice(2)), "the sender's Y in the statement");
    assert.ok(st.includes(r.hPool.slice(2)), "H_pool in the statement");
  }
});

// --- expectations written apart ---

const hk = (ikm, salt, info, n) => Buffer.from(hkdfSync("sha256", ikm, salt, info, n));
const E = Buffer.alloc(0);
const s = (t) => Buffer.from(t, "utf8");
const be = (v, n) => {
  const b = Buffer.alloc(n);
  for (let i = n - 1, x = BigInt(v); i >= 0; i--, x >>= 8n) b[i] = Number(x & 0xffn);
  return b;
};
const Fx = (k, info) => {
  for (let c = 0; ; c++) {
    const v = BigInt(`0x${hk(k, E, c ? Buffer.concat([info, be(c, 4)]) : info, 64).toString("hex")}`) % R;
    if (v) return v;
  }
};
const w32 = (x) => `0x${x.toString(16).padStart(64, "0")}`;

test("one seed's branches, F_s, ρ, ρ′ and the creator memo key, rebuilt apart (ZAP-0053)", () => {
  const a = file.seeds[0];
  const [seed, ua, cu, tk] = [B(a.bip39Seed), B(a.ua), B(a.chainUid), B(a.token)];
  const pool = hk(seed, s("scaas.zether-pool.v1"), Buffer.concat([s("scaas.zether-pool.1"), ua]), 32);
  assert.equal(`0x${pool.toString("hex")}`, a.poolSeed);
  const fvk = hk(pool, E, Buffer.concat([s("SCAAS-ZAP-FVK-V1"), cu, tk]), 32);
  assert.equal(`0x${fvk.toString("hex")}`, a.fvkSeed);
  const ivk = hk(fvk, E, s("SCAAS-ZAP-IVK-V1"), 32);
  assert.equal(`0x${ivk.toString("hex")}`, a.ivkSeed);
  assert.equal(w32(Fx(pool, Buffer.concat([s("SCAAS-ZAP-ASK-V1"), cu, tk]))), a.ask);
  assert.equal(w32(Fx(fvk, s("SCAAS-ZAP-NK-V1"))), a.nk);
  assert.equal(w32(Fx(ivk, Buffer.concat([s("SCAAS-ZAP-ADDR-V1"), be(0, 4)]))), a.d0);
  for (const v of a.versions) {
    const iv = hk(ivk, E, Buffer.concat([s("SCAAS-ZAP-IVK-VER-V1"), be(v.version, 8)]), 32);
    assert.equal(`0x${iv.toString("hex")}`, v.ivkSeedV);
    for (const x of v.addresses) {
      assert.equal(w32(Fx(iv, Buffer.concat([s("SCAAS-ZAP-ADDR-V1"), be(x.k, 4)]))), x.d);
      assert.equal(zp.owner(big(a.o), big(x.d)), big(x.a));
      assert.equal(w32(zp.address(new Uint8Array(ivk), BigInt(v.version), x.k)), x.d, "the module's d_k");
    }
  }
  assert.equal(zp.ak(big(a.ask)), big(a.ak));
  assert.equal(zp.ivk(big(a.ak), big(a.nk)), big(a.o));
  assert.equal(zp.owner(big(a.o), big(a.d0)), big(a.a0));
  // two versions, one k: two addresses (the version branch)
  assert.notEqual(a.versions[0].addresses[0].a, a.versions[1].addresses[0].a);
  // F_s: the 64-byte expansion, and the re-draw after an injected zero
  const [f0, f1] = file.fs;
  assert.equal(hk(B(f0.s), E, B(f0.info), 64).toString("hex"), f0.expansion.slice(2));
  assert.equal(w32(BigInt(f0.expansion) % R), f0.out);
  assert.equal(f0.out, a.nk);
  assert.ok(f1.injectedFirstZero);
  assert.equal(f1.drawnInfo, `${f1.info}00000001`);
  assert.equal(w32(BigInt(`0x${hk(B(f1.s), E, B(f1.drawnInfo), 64).toString("hex")}`) % R), f1.out);
  assert.notEqual(f1.out, f0.out);
  assert.equal(w32(zp.F(fromHex(f0.s), fromHex(f0.info))), f0.out, "the module's F_s");
  const injected = (i) => (hex(i) === f1.info ? new Uint8Array(64) : zp.hkdf64(fromHex(f1.s), i));
  assert.equal(w32(zp.F(fromHex(f1.s), fromHex(f1.info), injected)), f1.out, "the module's re-draw");
  // ρ: two payees at one nonce and salt give two values
  for (const r of file.rho) {
    const info = Buffer.concat([s("SCAAS-ZAP-RHO-V1"), cu, tk, be(r.source, 1), be(r.nonce, 8), B(r.salt), B(r.owner)]);
    assert.equal(w32(Fx(fvk, info)), r.rho, r.name);
    const x = {
      chainUid: cu,
      token: tk,
      source: r.source,
      nonce: BigInt(r.nonce),
      salt: fromHex(r.salt),
      owner: big(r.owner),
    };
    assert.equal(w32(zp.rho(new Uint8Array(fvk), x)), r.rho, `the module's ρ: ${r.name}`);
  }
  const [own, payee] = file.rho;
  assert.equal(own.nonce, payee.nonce);
  assert.equal(own.salt, payee.salt);
  assert.notEqual(own.rho, payee.rho);
  const ch = file.change;
  assert.equal(w32(Fx(fvk, Buffer.concat([s("SCAAS-ZAP-CHANGE-V1"), cu, tk, B(ch.nf)]))), ch.lineage);
  for (const r of ch.free)
    assert.equal(w32(Fx(fvk, Buffer.concat([s("SCAAS-ZAP-CHANGE-V1"), cu, tk, B(ch.nf), B(r.owner2)]))), r.rho);
  assert.notEqual(ch.free[0].rho, ch.free[1].rho, "two owners, two ρ′_free");
  const m = file.creatorMemoKey;
  const mk = hk(fvk, E, Buffer.concat([s("SCAAS-ZAP-CREATOR-MEMO-V1"), cu, tk, B(m.leaf)]), 32);
  assert.equal(`0x${mk.toString("hex")}`, m.key);
});

test("the payment KEM root, per-version seed, key and deliveryKey for both families (ZAP-0054)", () => {
  const a = file.seeds[0];
  assert.deepEqual(
    file.paymentKem.map((k) => k.family),
    [1, 2],
  );
  for (const k of file.paymentKem) {
    const root = hk(
      B(a.bip39Seed),
      s("scaas.ua.payment-kem.v1"),
      Buffer.concat([s("scaas.payment-kem.1"), be(k.family, 1), B(k.ua)]),
      32,
    );
    assert.equal(`0x${root.toString("hex")}`, k.root);
    for (const v of k.versions) {
      const seed = hk(root, E, Buffer.concat([s("SCAAS-PAYMENT-KEM-VER-V1"), be(v.version, 8)]), 96);
      assert.equal(`0x${seed.toString("hex")}`, v.seed);
      const key = zp.paymentKem(new Uint8Array(seed));
      assert.equal(hex(key.kemPk), v.kemPk);
      assert.equal(hex(key.kemPkHash), v.kemPkHash);
      // a genuine key pair FIPS 203 accepts (the request → payment → delivery → recovery control, D-12)
      assert.ok(ekModulusOk(key.kemPk.subarray(1, 1569)));
      key.key.wipe();
    }
    const d = k.deliveryKey;
    assert.equal(B(d.anchor).length, k.family === 1 ? 32 : 64);
    const dk = hk(
      B(d.kemSecret),
      E,
      Buffer.concat([s("SCAAS-POOL-DELIVERY-V1"), be(k.family, 1), B(d.chainUid), B(d.token), B(d.anchor)]),
      32,
    );
    assert.equal(`0x${dk.toString("hex")}`, d.key);
  }
  assert.notEqual(file.paymentKem[0].root, file.paymentKem[1].root, "the family byte");
  // the addresses of seed 0 are issued with its family-1 versions' keys
  for (const [i, v] of a.versions.entries()) assert.equal(v.kemPkHash, file.paymentKem[0].versions[i].kemPkHash);
});

test("the box's key and AAD per handle and per field (ZAP-0074, R3-5)", () => {
  const rows = [...file.box.handles, ...file.box.changed.rows];
  assert.deepEqual(
    file.box.handles.map((h) => [h.name, h.tier, h.scope]),
    [
      ["spend", 0, 0],
      ["full", 2, 0],
      ["incoming/shared", 1, 0],
      ["incoming/version", 1, 1],
    ],
  );
  const a = file.seeds[0];
  assert.deepEqual(
    file.box.handles.map((h) => h.branchSeed),
    [a.poolSeed, a.fvkSeed, a.ivkSeed, a.versions[1].ivkSeedV],
  );
  for (const r of rows) {
    const tail = [be(r.tier, 1), be(r.scope, 1)];
    const key = hk(
      B(r.branchSeed),
      E,
      Buffer.concat([s("SCAAS-ZAP-BOX-V1"), ...tail, B(r.chainUid), B(r.token), be(r.version, 8)]),
      32,
    );
    assert.equal(`0x${key.toString("hex")}`, r.key);
    const aad = Buffer.concat([s("SCAAS-ZAP-BOX-V1"), B(r.ua), B(r.chainUid), B(r.token), ...tail, be(r.version, 8)]);
    assert.equal(`0x${aad.toString("hex")}`, r.aad);
  }
  const base = file.box.handles[3];
  for (const r of file.box.changed.rows) {
    assert.notEqual(r.aad, base.aad, r.field);
    if (r.field === "ua") assert.equal(r.key, base.key, "the UA is in the AAD and the branch, not the key's info");
    else assert.notEqual(r.key, base.key, r.field);
  }
});

test("the SDK records' key and AAD per scope and per field (ZAP-0074 \"The SDK's own records\", Task 10)", () => {
  const rows = [...file.record.handles, ...file.record.changed.rows];
  assert.deepEqual(
    file.record.handles.map((h) => [h.name, h.type, h.recordScope]),
    [
      ["spend/pool", 2, 0],
      ["spend/ua", 4, 1],
    ],
  );
  const ua = file.record.handles[1];
  assert.equal(ua.chainUid, `0x${"00".repeat(32)}`, "the UA's scope: chainUid zero");
  assert.equal(ua.token, `0x${"00".repeat(20)}`, "the UA's scope: token zero");
  for (const r of rows) {
    assert.equal(r.branchSeed, file.seeds[0].poolSeed, "the spend handle's poolSeed");
    const tail = [be(r.tier, 1), be(r.scope, 1)];
    const key = hk(
      B(r.branchSeed),
      E,
      Buffer.concat([s(r.label), ...tail, B(r.chainUid), B(r.token), be(r.version, 8)]),
      32,
    );
    assert.equal(`0x${key.toString("hex")}`, r.key);
    const aad = Buffer.concat([
      s(r.label),
      B(r.ua),
      B(r.chainUid),
      B(r.token),
      ...tail,
      be(r.version, 8),
      be(r.type, 1),
      be(r.recordScope, 1),
    ]);
    assert.equal(`0x${aad.toString("hex")}`, r.aad);
  }
  const base = file.record.handles[0];
  assert.equal(base.label, "SCAAS-ZAP-RECORD-V1");
  const box = file.box.handles[0];
  assert.notEqual(base.key, box.key, "the record key is not the box key");
  for (const r of file.record.changed.rows) {
    assert.notEqual(r.aad, base.aad, r.field);
    if (r.field === "label") assert.equal(r.key, box.key, "the label row's key is the box key");
    else assert.equal(r.key, base.key, `${r.field} is in the AAD only`);
  }
});

test("the view-key wire form: fields, check, big-endian integers (ZAP-0087)", () => {
  for (const r of file.viewKeys) {
    const b = B(r.bytes);
    const body = b.subarray(0, b.length - 32);
    assert.equal(
      createHash("sha256")
        .update(Buffer.concat([s("SCAAS-ZAP-VIEWKEY-V2"), body]))
        .digest("hex"),
      r.check.slice(2),
      r.name,
    );
    assert.equal(b[0], r.tier);
    assert.equal(b[1], r.scope);
    const at = r.scope === 0 ? 182 : 254;
    assert.equal(b.readUInt16BE(at), r.dedications.length);
    const end = at + 2 + 60 * r.dedications.length;
    const k = zp.viewKeyParse(new Uint8Array(b));
    assert.equal(k.dedications.length, r.dedications.length);
    if (r.scope === 1) {
      assert.equal(b.readBigUInt64BE(150).toString(), r.version);
      assert.equal(b.length, end + 32);
      assert.equal(r.knownVersions, undefined, `${r.name}: scope 1 has no knownVersions`);
      assert.equal(k.knownVersions, undefined);
    } else {
      // knownVersions (the second Change of 2026-12-14): u16be count, then u64be versions, strictly ascending
      const n = b.readUInt16BE(end);
      assert.equal(n, r.knownVersions.length, r.name);
      assert.equal(b.length, end + 2 + 8 * n + 32, r.name);
      const vs = Array.from({ length: n }, (_, i) => b.readBigUInt64BE(end + 2 + 8 * i));
      assert.deepEqual(vs.map(String), r.knownVersions, r.name);
      assert.ok(
        vs.every((v, i) => i === 0 || vs[i - 1] < v),
        `${r.name}: ascending`,
      );
      assert.deepEqual(k.knownVersions.map(String), r.knownVersions);
    }
  }
  const by = Object.fromEntries(file.viewKeys.map((r) => [r.name, r]));
  for (const n of ["full/default-wallet", "incoming/shared/default-wallet"]) {
    assert.deepEqual(by[n].knownVersions, ["1"], n);
    assert.deepEqual(by[n].dedications, [], n);
  }
  const big = by["full/known-300"];
  assert.equal(big.knownVersions.length, 300);
  assert.ok(big.dedications.length > 0, "beside entries");
  assert.ok(
    big.knownVersions.some((v) => BigInt(v) > 2n ** 32n),
    "one above 2^32",
  );
  const [full, shared, version, endian, many] = file.viewKeys;
  const a = file.seeds[0];
  assert.equal(full.bytes.slice(2 + 2 * 86, 2 + 2 * 150), a.fvkSeed.slice(2) + a.ak.slice(2));
  assert.equal(shared.bytes.slice(2 + 2 * 86, 2 + 2 * 150), a.ivkSeed.slice(2) + a.o.slice(2));
  assert.equal(version.bytes.slice(2 + 2 * 86, 2 + 2 * 118), a.versions[0].ivkSeedV.slice(2));
  assert.equal(endian.bytes.slice(2 + 2 * 150, 2 + 2 * 158), "0102030405060708");
  assert.equal(hex(zp.u64be(0x0102030405060708n)), "0x0102030405060708");
  assert.equal(many.bytes.slice(2 + 2 * 182, 2 + 2 * 184), "0102", "258 entries");
});

test("the malformed wire forms and their accept twins (ZAP-0087)", () => {
  const rows = file.viewKeyMalformed;
  assert.equal(rows.length, 61, "viewKeyMalformed: every row run (RFP-0004)");
  const by = Object.fromEntries(rows.map((r) => [r.name, r]));
  for (const r of rows) {
    let got;
    try {
      zp.viewKeyParse(new Uint8Array(B(r.bytes)));
      got = { accept: true };
    } catch (e) {
      got = { error: e.code };
    }
    assert.deepEqual(got, r.error ? { error: r.error } : { accept: true }, r.name);
    if (r.error) assert.equal(r.error, "Argument", r.name);
  }
  for (const f of ["tier", "scope", "ua", "chainUid", "token", "seed", "key", "version", "paymentKemSeed", "count"])
    for (const x of ["short", "long"]) assert.equal(by[`${f}/${x}`].error, "Argument", `${f}/${x}`);
  for (const f of ["entry.chainUid", "entry.token", "entry.version", "check", "kemRoot"])
    for (const x of ["short", "long"]) assert.equal(by[`${f}/${x}`].error, "Argument", `${f}/${x}`);
  for (const f of ["knownVersions.count", "knownVersions.version", "shared.check"])
    for (const x of ["short", "long"]) assert.equal(by[`${f}/${x}`].error, "Argument", `${f}/${x}`);
  const twins = [
    ["key/r", "key/r-1"],
    ["scope1/entry-other-version", "scope1/entry-own-version"],
    ["dedications/1025", "dedications/1024"],
    ["list/two-versions-one-token", "list/two-versions-two-tokens"],
    ["list/one-version-two-tokens", "list/one-version-two-chains"],
    ["known/out-of-order", "known/ascending"],
    ["known/duplicate", "known/ascending"],
    ["known/2049", "known/2048"],
    ["scope1/known-versions", "genuine/version"],
    ["check/v1", "genuine/shared"],
    ["known/changed-under-original-check", "genuine/shared"],
    ["tier/0", "genuine/shared"],
    ["tier/3", "tier/2"],
    ["tier2/scope1", "genuine/version"],
    ["scope/2", "genuine/version"],
  ];
  for (const [bad, ok] of twins) {
    assert.equal(by[bad].error, "Argument", bad);
    assert.equal(by[ok].accept, true, ok);
  }
  assert.ok(by["genuine/version"].accept && by["genuine/shared"].accept);
  // the `-V1` check over the same body, and one listed version changed (still ascending) under the original check
  const sh = B(by["genuine/shared"].bytes);
  const body = sh.subarray(0, sh.length - 32);
  const v1 = createHash("sha256")
    .update(Buffer.concat([s("SCAAS-ZAP-VIEWKEY-V1"), body]))
    .digest("hex");
  assert.equal(by["check/v1"].bytes, `0x${body.toString("hex")}${v1}`);
  const changed = B(by["known/changed-under-original-check"].bytes);
  assert.equal(changed.length, sh.length);
  assert.equal(changed.subarray(-32).toString("hex"), sh.subarray(-32).toString("hex"), "the original check");
  assert.equal(B(by["known/2048"].bytes).readUInt16BE(B(by["known/2048"].bytes).length - 32 - 2 - 8 * 2048), 2048);
  assert.equal(B(by["key/r"].bytes).subarray(118, 150).toString("hex"), R.toString(16).padStart(64, "0"));
});

test("the import's rows (ZAP-0087; U-3, U-18)", () => {
  const rows = file.viewKeyImport;
  assert.equal(rows.length, 16, "viewKeyImport: every row run (RFP-0004)");
  const by = Object.fromEntries(rows.map((r) => [r.name, r]));
  for (const r of rows) {
    const n = r.named;
    const named = {
      ua: fromHex(n.ua),
      chainUid: fromHex(n.chainUid),
      token: fromHex(n.token),
      tier: n.tier,
      scope: n.scope,
      version: n.version === null ? null : BigInt(n.version),
    };
    const recs = r.kemRecords.map((x) => ({ version: BigInt(x.version), kemPkHash: fromHex(x.kemPkHash) }));
    let got;
    try {
      const k = zp.viewKeyImport(new Uint8Array(B(r.bytes)), named, recs);
      got = { check: hex(k.check), rebuilt: k.rebuilt.map(String), outside: k.outside.map(String) };
      if (k.scope === 0) got.knownVersions = k.knownVersions.map(String);
    } catch (e) {
      got = { error: e.code };
    }
    const want = r.error ? { error: r.error } : { check: r.check, rebuilt: r.rebuilt, outside: r.outside };
    if (r.knownVersions) want.knownVersions = r.knownVersions;
    assert.deepEqual(got, want, r.name);
  }
  for (const n of ["changed/seed", "changed/key", "changed/dedication"]) {
    assert.equal(by[n].error, "Argument", n);
    assert.equal(by[n].bytes.slice(-64), by["genuine/shared"].bytes.slice(-64), `${n}: check left as it was`);
    assert.equal(by[n].bytes.length, by["genuine/shared"].bytes.length);
  }
  for (const n of ["ua", "chainUid", "token", "tier", "scope", "version"])
    assert.equal(by[`named/${n}`].error, "Argument", n);
  assert.equal(by["kemRecords/none"].error, "Argument");
  assert.deepEqual(by["genuine/shared"].outside, ["99"], "another member's version shown outside the key");
  assert.deepEqual(by["genuine/shared"].knownVersions, ["1", "7"], "the import returns the carried knownVersions");
  assert.equal(by["genuine/version"].knownVersions, undefined);
  for (const n of ["substituted/seed-key", "substituted/other-token"]) {
    const r = by[n];
    assert.equal(r.genuineCheck, by["genuine/shared"].check);
    assert.notEqual(r.check, r.genuineCheck, `${n}: the devices' comparison is what tells them apart`);
  }
});
