// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's view keys in clientkeys (pqz-pool L3 Task 3; ua-rs spec PQP-0126): viewkeys.json reproduced, its one
// file read by every pool build; each exportable form rebuilt from its fields; every malformed form with its outcome
// (RFP-0004); a stale input of the stage and a missing viewkeys.json refused. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { poolHash, poolViewKeyParse, poolViewKeyExport, poolViewKeyImport } from "../src/pqz-pool.js";
import { paymentKemSeed, paymentKem } from "../src/zether-pool.js";
import { fromHex, hex } from "../src/bytes.js";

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
    rmSync(join(dir, "viewkeys.json"));
    const missing = run("--check", "--set", set, "--dir", dir);
    assert.equal(missing.status, 1, missing.stdout);
    assert.match(missing.stdout, /missing viewkeys\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});
