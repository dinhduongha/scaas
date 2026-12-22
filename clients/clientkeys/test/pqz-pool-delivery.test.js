// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's delivery in clientkeys (pqz-pool L3 Task 8; contract spec PQP-0081, ZAP-0054's KDF and AAD with family
// 2): each pool set's delivery.json, its seal reproduced at the row's fixed randomness, every delivery and creator memo
// with its outcome, the k = 2^32 - 1 row read back as a resend; a stale input of the stage, a changed row refused.
// UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  poolSeed,
  poolBranch,
  poolNotePlain,
  poolSealDelivery,
  poolOpenDelivery,
  poolCreatorMemoSeal,
  poolCreatorMemoOpen,
  poolResendForm,
  POOL_KEM_CT,
  POOL_SEALED_NOTE,
  POOL_CREATOR_MEMO,
} from "../src/pqz-pool.js";
import { paymentKemRoot, paymentKemSeed, paymentKem } from "../src/zether-pool.js";
import { seedFromWords } from "../src/seed.js";
import { fromHex, hex } from "../src/bytes.js";

const VEC = fileURLToPath(new URL("../../../smartcontracts/vectors", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });
const SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"];
const mn = JSON.parse(readFileSync(join(VEC, "ua/keys.json"), "utf8")).mnemonics.find((m) => m.id === "pq_kat");
const bip39 = seedFromWords(mn.words, mn.passphrase);
const big = (v) => v?.map(BigInt);

const files = SETS.map((set) => {
  const f = JSON.parse(readFileSync(join(VEC, "pqz-pool", set, "delivery.json"), "utf8"));
  assert.equal(f.set, set);
  const root = paymentKemRoot(bip39, 2, fromHex(f.payee));
  const keys = [1, 2].map((v) => paymentKem(paymentKemSeed(root, BigInt(v))));
  return { set, f, q: BigInt(f.q), keys, fvk: poolBranch(poolSeed(bip39, fromHex(f.payer)), "fvkSeed") };
});
const openRow = ({ q, keys }, r) =>
  poolOpenDelivery({
    kemKey: keys[Number(r.kemVersion) - 1].key,
    q,
    chainUid: fromHex(r.chainUid),
    token: fromHex(r.token),
    depositNo: BigInt(r.depositNo),
    kemCt: fromHex(r.kemCt),
    sealedNote: fromHex(r.sealedNote),
    commitment: big(r.commitment),
    leaf: big(r.leaf),
  });
const shown = (x) => ({ v: String(x.v), beta: x.beta, depositNo: String(x.depositNo), k: x.k });
const idOf = (r) => ({
  chainUid: fromHex(r.chainUid),
  token: fromHex(r.token),
  salt: fromHex(r.memoId.salt),
  ...(r.memoId.nf ? { nf: big(r.memoId.nf) } : {}),
});
/// every row of `rows` read by `read`: its outputs, or its code with an accepted twin
function replay(set, rows, read) {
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
      assert.ok(
        rows.some((t) => t.name === r.twin && t.accept === true),
        `${set} ${r.name}: its accepted twin`,
      );
    } else {
      assert.equal(r.accept, true, r.name);
      assert.equal(err, undefined, `${set} ${r.name}: ${err?.message}`);
      assert.deepEqual(out, r.opened, `${set} ${r.name}`);
    }
  }
}

test("the deliveries, every row with its outcome (PQP-0081)", () => {
  for (const x of files) {
    assert.equal(x.f.deliveries.length, 4 + 16);
    replay(x.set, x.f.deliveries, (r) => shown(openRow(x, r)));
  }
});

test("the creator memos, every row with its outcome (PQP-0081)", () => {
  for (const { set, f, q, fvk } of files) {
    assert.equal(f.memos.length, 4 + 9);
    replay(set, f.memos, (r) => {
      const o = poolCreatorMemoOpen(q, fvk, idOf(r), fromHex(r.creatorMemo));
      return { a: o.a.map(String), beta: o.beta };
    });
  }
});

test("the seal and the memo at the rows' fixed randomness, their lengths", () => {
  for (const { set, f, q, keys, fvk } of files)
    for (const r of f.deliveries.filter((x) => x.accept)) {
      const n = r.note;
      const plain = poolNotePlain({
        v: BigInt(n.v),
        beta: n.beta,
        rho: big(n.rho),
        depositNo: BigInt(n.depositNo),
        k: r.opened.k,
        seedLeg: fromHex(n.seedLeg),
      });
      assert.equal(plain.length, 117);
      const d = poolSealDelivery({
        kemPk: keys[0].kemPk,
        m: fromHex(r.m),
        e: fromHex(r.e),
        chainUid: fromHex(r.chainUid),
        token: fromHex(r.token),
        anchor: big(r[r.anchor]),
        plain,
      });
      assert.deepEqual([hex(d.kemCt), hex(d.sealedNote)], [r.kemCt, r.sealedNote], `${set} ${r.name}`);
      const a = big(f.memos.find((m) => m.name === r.name).opened.a);
      const memo = poolCreatorMemoSeal(q, fvk, idOf(r), a, n.beta);
      assert.equal(hex(memo), r.creatorMemo, `${set} ${r.name}`);
      assert.deepEqual(
        [d.kemCt.length, d.sealedNote.length, memo.length],
        [POOL_KEM_CT, POOL_SEALED_NOTE, POOL_CREATOR_MEMO],
      );
    }
});

test("the sealed k = 2^32 - 1 read back as a resend and opened (PQP-0039)", () => {
  for (const x of files) {
    const r = x.f.deliveries.find((d) => d.name === "k-max");
    const w = Object.fromEntries(Object.entries(r.resend).map(([n, v]) => [n, fromHex(v)]));
    const p = poolResendForm(w);
    assert.equal(p.leafIndex, r.leafIndex);
    const o = openRow(x, { ...r.resend, depositNo: p.depositNo, kemVersion: p.kemVersion, leaf: r.leaf });
    assert.equal(o.k, 2 ** 32 - 1);
  }
});

test("check refuses a stale input of delivery.json and a changed row", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-delivery-"));
  try {
    const set = "n2304-kmax4096";
    // the repository's layout under the scratch root, as pqz-pool.test.js' copy (P-24)
    const copy = [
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
    for (const f of copy) {
      mkdirSync(dirname(join(t, f)), { recursive: true });
      copyFileSync(join(VEC, f), join(t, f));
    }
    const dir = join(t, "pqz-pool");
    const check = () => run("--check", "--set", set, "--dir", dir);
    const ok = check();
    assert.equal(ok.status, 0, "the positive control: an unchanged copy passes " + ok.stdout + ok.stderr);
    const dj = join(dir, set, "delivery.json");
    const text = readFileSync(dj, "utf8");
    // its own recorded input digest changed: the stage's own stale input, no other file's
    const { "notes.json": digest } = JSON.parse(text).inputs;
    writeFileSync(dj, text.replace(digest, "0".repeat(64)));
    const stale = check();
    assert.equal(stale.status, 1, stale.stdout);
    assert.match(stale.stdout, /STALE_INPUT notes\.json/);
    writeFileSync(dj, text.replace("Argument", "Aead"));
    const changed = check();
    assert.equal(changed.status, 1, changed.stdout);
    assert.match(changed.stdout, /n2304-kmax4096\/delivery\.json differs/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});
