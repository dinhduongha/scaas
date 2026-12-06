// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's hash and derivations in clientkeys (pqz-pool L0 Task 17): every hash row of the three pool sets
// recomputed from the rows' constants, derive.json reproduced, a stale input refused, the label's range. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  readFileSync,
  readdirSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  copyFileSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { poolHash, poolDom, poolLabel, checkHashRows } from "../src/pqz-pool.js";

const DIR = fileURLToPath(new URL("../../../smartcontracts/vectors/pqz-pool", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const SETS = readdirSync(DIR).filter((s) => existsSync(join(DIR, s, "hash-mds.json")));
const kat = (set, m) => JSON.parse(readFileSync(join(DIR, set, `hash-${m}.json`), "utf8"));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });

test("hash rows reproduce", () => {
  assert.deepEqual(SETS.sort(), ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"]);
  for (const s of SETS) for (const m of ["mds", "p2"]) assert.deepEqual(checkHashRows(kat(s, m)), [], `${s} ${m}`);
});

test("derive rows reproduce", () => {
  const r = run("--check");
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("check refuses stale input", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-"));
  try {
    const set = "n2304-kmax4096";
    mkdirSync(join(t, set));
    for (const f of ["hash-mds.json", "hash-p2.json", "derive.json"]) copyFileSync(join(DIR, set, f), join(t, set, f));
    const ok = run("--check", "--dir", t);
    assert.equal(ok.status, 0, "the positive control: an unchanged copy passes " + ok.stdout);
    const j = kat(set, "mds");
    j.permute[0].output[0] = j.permute[0].output[0] + 1;
    writeFileSync(join(t, set, "hash-mds.json"), JSON.stringify(j));
    const bad = run("--check", "--dir", t);
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /STALE_INPUT hash-mds\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

test("label below 2^32 only", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const pi = poolDom(new Uint8Array(32).fill(7), new Uint8Array(20).fill(0x11), h.q);
  assert.equal(poolLabel(h, pi, 2 ** 32 - 1).length, 8);
  assert.throws(() => poolLabel(h, pi, 2 ** 32), RangeError);
});
