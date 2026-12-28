// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's view keys in clientkeys (pqz-pool L3 Task 3; ua-rs spec PQP-0126): viewkeys.json reproduced, its one
// file read by every pool build; each exportable form rebuilt from its fields; every malformed form with its outcome
// (RFP-0004); a stale input of the stage and a missing viewkeys.json refused. Task 5 (PQP-0115): each pool set's
// requests.json, the payment request, its bundle and the resend, every row with its outcome; a changed requests.json
// refused. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  poolHash,
  poolViewKeyParse,
  poolViewKeyExport,
  poolViewKeyImport,
  poolRequestForm,
  poolResendForm,
  poolWireFields,
} from "../src/pqz-pool.js";
import { paymentKemSeed, paymentKem } from "../src/zether-pool.js";
import { fromHex, hex } from "../src/bytes.js";
import { pqzBrowserVectors } from "../scripts/pqz-pool-browser-vectors.mjs";

const VEC = fileURLToPath(new URL("../../../smartcontracts/vectors", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });
const rows = JSON.parse(readFileSync(join(VEC, "pqz-pool/viewkeys.json"), "utf8"));
// the six instances' q, in the file's (PQP-0010's) order
const qs = rows.instances.map((i) => {
  const [set, m] = i.split("/");
  return poolHash(JSON.parse(readFileSync(join(VEC, "pqz-pool", set, `hash-${m}.json`), "utf8"))).q;
});
const KEM = { kemSeedOf: paymentKemSeed, kemPkHashOf: (s) => paymentKem(s).kemPkHash };
const records = rows.kemRecords.map((r) => ({ version: BigInt(r.version), kemPkHash: fromHex(r.kemPkHash) }));
const ua = fromHex(rows.ua);

test("viewkeys rows reproduce", () => {
  const r = run("--check");
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /viewkeys\.json/);
});

test("each exportable form rebuilt from its fields, its terms as carried (PQP-0126)", () => {
  assert.equal(rows.viewKeys.length, 6);
  for (const r of rows.viewKeys) {
    const b = fromHex(r.bytes);
    const { k, check } = poolViewKeyParse(b, qs);
    assert.equal(hex(check), r.check, r.name);
    assert.deepEqual([k.tier, k.scope], [r.tier, r.scope], r.name);
    assert.deepEqual(
      k.dedications.map((e) => ({ chainUid: hex(e.chainUid), token: hex(e.token), version: Number(e.version) })),
      r.dedications,
      r.name,
    );
    assert.deepEqual(k.knownVersions?.map(Number), r.knownVersions, r.name);
    assert.equal(hex(poolViewKeyExport(k, qs)), r.bytes, r.name);
    const i = poolViewKeyImport(b, ua, records, qs, KEM);
    assert.equal(hex(i.check), r.check, r.name);
  }
});

test("browser.json regenerates, its genuine and altered keys import under their own checks", () => {
  const f = JSON.parse(readFileSync(join(VEC, "pqz-pool/browser.json"), "utf8"));
  assert.deepEqual(f, JSON.parse(JSON.stringify(pqzBrowserVectors())));
  const kems = f.kems.map((k) => ({ version: BigInt(k.version), kemPkHash: fromHex(k.kemPkHash) }));
  const check = (b) => hex(poolViewKeyImport(fromHex(b), fromHex(f.ua), kems, qs, KEM).check);
  assert.equal(check(f.genuine), f.shared.check);
  assert.notEqual(check(f.altered), f.shared.check);
});

test("the malformed view keys and their accept twins (PQP-0126)", () => {
  let ran = 0;
  for (const r of rows.viewKeyMalformed) {
    let out;
    let err;
    try {
      out = poolViewKeyImport(fromHex(r.bytes), fromHex(r.ua), records, qs, KEM);
    } catch (e) {
      err = e;
    }
    if (r.error !== undefined) {
      assert.equal(err?.code, r.error, r.name);
      assert.equal(out, undefined, `${r.name}: nothing returned`);
    } else {
      assert.equal(r.accept, true, r.name);
      assert.equal(err, undefined, `${r.name}: ${err?.message}`);
      assert.ok(out.check.length === 32, r.name);
    }
    if (r.twin)
      assert.ok(
        rows.viewKeyMalformed.some((t) => t.name === r.twin && t.accept === true),
        r.name,
      );
    ran++;
  }
  assert.equal(ran, rows.viewKeyMalformed.length);
});

test("check refuses a stale input of viewkeys.json and a missing one", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-forms-"));
  try {
    const set = "n2304-kmax4096";
    const files = [
      ...[
        "hash-mds.json",
        "hash-p2.json",
        "derive.json",
        "notes.json",
        "typed.json",
        "stmts.json",
        "auth.json",
        "step1.json",
        "seeds.json",
        "requests.json",
        "delivery.json",
        "trees.json",
        "typed-signer.json",
        "proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json",
      ].map((f) => `pqz-pool/${set}/${f}`),
      `pqz/${set}/statement_transfer.json`,
      `pqz/${set}/proof_pqzl_split.json`,
      "ua/keys.json",
      "pqz-pool/viewkeys.json",
      ...["n2048-kmax1024", "n2560-kmax16384"].flatMap((s) => ["mds", "p2"].map((m) => `pqz-pool/${s}/hash-${m}.json`)),
    ];
    for (const f of files) {
      mkdirSync(dirname(join(t, f)), { recursive: true });
      copyFileSync(join(VEC, f), join(t, f));
    }
    const dir = join(t, "pqz-pool");
    const ok = run("--check", "--set", set, "--dir", dir);
    assert.equal(ok.status, 0, "the positive control: an unchanged copy passes " + ok.stdout + ok.stderr);
    // another set's hash rows: an input of viewkeys.json, whichever set --set names
    const h = join(dir, "n2560-kmax16384", "hash-p2.json");
    writeFileSync(h, readFileSync(h, "utf8") + "\n");
    const bad = run("--check", "--set", set, "--dir", dir);
    assert.equal(bad.status, 1, bad.stdout);
    assert.match(bad.stdout, /STALE_INPUT n2560-kmax16384\/hash-p2\.json/);
    copyFileSync(join(VEC, "pqz-pool/n2560-kmax16384/hash-p2.json"), h);
    // requests.json is read, row for row (pqz-pool L3 Task 5)
    const rq = join(dir, set, "requests.json");
    writeFileSync(rq, readFileSync(rq, "utf8").replace('"k":1,', '"k":2,'));
    const changed = run("--check", "--set", set, "--dir", dir);
    assert.equal(changed.status, 1, changed.stdout);
    assert.match(changed.stdout, /n2304-kmax4096\/requests\.json differs/);
    copyFileSync(join(VEC, `pqz-pool/${set}/requests.json`), rq);
    rmSync(join(dir, "viewkeys.json"));
    const missing = run("--check", "--set", set, "--dir", dir);
    assert.equal(missing.status, 1, missing.stdout);
    assert.match(missing.stdout, /missing viewkeys\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

/// a row's named fields as bytes (the bundle nested), as the wire form is read: hex digits only
const bytesOf = poolWireFields;

test("the wire form is `0x` hex of each field's length, an object at bundle alone, else Argument", () => {
  const f = JSON.parse(readFileSync(join(VEC, "pqz-pool/n2304-kmax4096/requests.json"), "utf8"));
  const good = f.requests.find((r) => r.accept && r.fields.bundle).fields;
  const { bundle } = poolWireFields(good);
  assert.equal(bundle.scope.length, 1, "the positive control, its bundle nested");
  assert.deepEqual(poolWireFields({ ...good, aK: "0x" + good.aK.slice(2).toUpperCase() }), poolWireFields(good));
  const refused = (what, fields) =>
    assert.throws(
      () => poolWireFields(fields),
      (e) => e.code === "Argument",
      what,
    );
  for (const [what, k] of [
    ["0X", `0X${good.k.slice(2)}`],
    ["no prefix", good.k.slice(2)],
    ["no prefix, at the length", `00${good.k.slice(2)}`],
    ["odd digits", good.k.slice(0, -1)],
    ["a byte short", good.k.slice(0, -2)],
    ["a byte long", good.k + "00"],
    ["a sign", "0x+" + good.k.slice(3)],
    ["an object", { x: good.k }],
    ["an array", [good.k]],
    ["bytes", new Uint8Array(4)],
    ["a number", 1],
    ["null", null],
  ])
    refused(`k: ${what}`, { ...good, k });
  for (const [what, b] of [
    ["a string", "0x00"],
    ["null", null],
    ["an array", [good.bundle]],
    ["an empty array", []],
    ["a bundle in it", { ...good.bundle, bundle: good.bundle }],
    ["0X in it", { ...good.bundle, scope: "0X01" }],
    ["an odd key", { ...good.bundle, pqzKey: good.bundle.pqzKey.slice(0, -1) }],
  ])
    refused(`bundle: ${what}`, { ...good, bundle: b });
  for (const x of [null, "0x00", [good], [], undefined]) refused("the form", x);
  // each field well formed, one of them no name of the form
  refused("an unknown name", { ...good, x: "0x00" });
  refused("an unknown name in the bundle", { ...good, bundle: { ...good.bundle, x: "0x00" } });
  // lengths before bytes: a wrong length is told ahead of another field's digits, whichever comes first
  assert.throws(() => poolWireFields({ aK: "0x" + "zz".repeat(64), k: "0x" }), /k: 4 bytes/);
});

test("the payment request and resend forms, every row with its outcome (PQP-0115)", () => {
  let ran = 0;
  for (const set of ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"]) {
    const f = JSON.parse(readFileSync(join(VEC, "pqz-pool", set, "requests.json"), "utf8"));
    assert.equal(f.set, set);
    const ctx = { q: BigInt(f.q), pkLen: f.pqzKeyLen };
    const replay = (rows, read, outputs) => {
      for (const r of rows) {
        let out;
        let err;
        try {
          out = read(r);
        } catch (e) {
          err = e;
        }
        if (r.error !== undefined) {
          assert.equal(err?.code, r.error, `${set} ${r.name}`);
          assert.equal(out, undefined, `${set} ${r.name}: nothing returned`);
          assert.ok(
            rows.some((t) => t.name === r.twin && t.accept === true),
            `${set} ${r.name}: its accepted twin`,
          );
        } else {
          assert.equal(r.accept, true, r.name);
          assert.equal(err, undefined, `${set} ${r.name}: ${err?.message}`);
          assert.deepEqual(outputs(out), outputs(r), `${set} ${r.name}`);
        }
        ran++;
      }
    };
    replay(
      f.requests,
      (r) => poolRequestForm(bytesOf(r.fields), { ...ctx, published: r.origin === "published" }),
      (x) => ({
        kemVersion: String(x.kemVersion),
        k: x.k,
        aK: x.aK.map(String),
        scope: x.bundle?.scope ?? x.scope,
        bundleVersion: x.bundle ? String(x.bundle.version) : x.bundleVersion,
      }),
    );
    replay(
      f.resends,
      (r) => poolResendForm(bytesOf(r.fields)),
      (x) => ({ depositNo: String(x.depositNo), leafIndex: x.leafIndex, kemVersion: String(x.kemVersion) }),
    );
  }
  assert.equal(ran, 3 * (57 + 19));
});
