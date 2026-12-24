// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's seed derivations and key chain in clientkeys (pqz-pool L3 Task 1; ua-rs spec PQP-0090): seeds.json
// reproduced at the three pool sets, a stale input of the stage and a missing seeds.json refused. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const VEC = fileURLToPath(new URL("../../../smartcontracts/vectors", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });

test("seeds rows reproduce", () => {
  const r = run("--check");
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /seeds\.json/);
});

test("check refuses stale input", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-seeds-"));
  try {
    const set = "n2304-kmax4096";
    // the repository's layout under the scratch root: pqz-pool/<set>, pqz/<set>, ua (seeds.json's inputs outside its set)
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
      // the stage forms' one file and its inputs: every pool set's hash rows (pqz-pool L3 Task 3, P-24)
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
    const s1 = join(t, "pqz-pool", set, "step1.json");
    writeFileSync(s1, readFileSync(s1, "utf8").replace('"set": "', '"set": " '));
    const bad = run("--check", "--set", set, "--dir", dir);
    assert.equal(bad.status, 1, bad.stdout);
    assert.match(bad.stdout, /STALE_INPUT step1\.json/);
    copyFileSync(join(VEC, "pqz-pool", set, "step1.json"), s1);
    const keys = join(t, "ua/keys.json");
    writeFileSync(keys, readFileSync(keys, "utf8") + "\n");
    const ext = run("--check", "--set", set, "--dir", dir);
    assert.equal(ext.status, 1, ext.stdout);
    assert.match(ext.stdout, /STALE_INPUT \.\.\/\.\.\/ua\/keys\.json/);
    copyFileSync(join(VEC, "ua/keys.json"), keys);
    rmSync(join(t, "pqz-pool", set, "seeds.json"));
    const missing = run("--check", "--set", set, "--dir", dir);
    assert.equal(missing.status, 1, missing.stdout);
    assert.match(missing.stdout, /missing n2304-kmax4096\/seeds\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});
